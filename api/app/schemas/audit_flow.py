import ipaddress
import json
from datetime import datetime
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from app.models import (
    CategoryType,
    CheckStatus,
    CredentialType,
    DeadLetterStatus,
    ExecutionType,
    JobScope,
    JobStatus,
    NetworkCheckMode,
    NetworkVendor,
    NotificationChannelType,
    NotificationEventType,
    ScriptKind,
    ScheduledReportDelivery,
    ScheduledReportFormat,
    UserRole,
    WaiverStatus,
)

from secaudit_core.aag_client import AAG_MAX_TIMEOUT_SECONDS
from secaudit_core.cron import validate_cron_expression
from secaudit_core.directory_discovery import (
    DIRECTORY_IMPORT_LIMIT_MAX,
    normalize_ou_field_map,
    validate_computer_filter,
)
from secaudit_core.maintenance_windows import validate_hhmm, validate_tz
from secaudit_core.sensitive_data import reject_secret_config

from app.schemas.core import StrippedStr

T = TypeVar("T")



class AuditFlowCredentialIn(BaseModel):
    label: str | None = None
    credential_type: CredentialType
    username: StrippedStr
    secret: str = Field(..., min_length=1)
    key_passphrase: str | None = None
    service_username: StrippedStr | None = None
    service_secret: str | None = None
    skip_become: bool = False


class AuditFlowCredentialAdd(AuditFlowCredentialIn):
    host_id: int | None = None


class AuditFlowCatalogCredentialAdd(BaseModel):
    credential_id: int
    host_id: int | None = None


class AuditFlowReprobe(BaseModel):
    host_ids: list[int] | None = None
    credential_id: int | None = None


class AuditFlowCreate(BaseModel):
    targets: list[StrippedStr] = Field(..., min_length=1, max_length=16)
    credentials: list[AuditFlowCredentialIn] = Field(default_factory=list, max_length=20)
    save_to_inventory: bool = False


class AuditFlowInventoryScope(BaseModel):
    """Tag and site rule stored on a template. Hosts are read at run time."""

    tags: list[StrippedStr] = Field(default_factory=list, max_length=20)
    site: str | None = None

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in value:
            tag = item.strip()[:64]
            if not tag or tag.lower() in seen:
                continue
            seen.add(tag.lower())
            cleaned.append(tag)
        return cleaned

    @field_validator("site", mode="before")
    @classmethod
    def clean_site(cls, value: object) -> str | None:
        if value is None:
            return None
        site = str(value).strip()[:64]
        return site or None

    @model_validator(mode="after")
    def require_tag_or_site(self) -> "AuditFlowInventoryScope":
        if not self.tags and not self.site:
            raise ValueError("tag or site is required")
        return self


class AuditFlowTemplateCreate(BaseModel):
    name: StrippedStr = Field(..., min_length=1, max_length=128)
    description: str | None = None
    targets: list[StrippedStr] = Field(default_factory=list, max_length=16)
    inventory_scope: AuditFlowInventoryScope | None = None
    credentials: list[AuditFlowCredentialIn] = Field(default_factory=list, max_length=20)
    save_to_inventory: bool = False
    cron_expression: str | None = None
    is_scheduled: bool = False
    auto_execute: bool = False
    is_active: bool = True

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @model_validator(mode="after")
    def require_cron_when_scheduled(self) -> "AuditFlowTemplateCreate":
        if self.is_scheduled and not self.cron_expression:
            raise ValueError("cron_expression is required when is_scheduled is true")
        if not self.is_scheduled:
            self.cron_expression = None
        return self

    @model_validator(mode="after")
    def require_targets_or_scope(self) -> "AuditFlowTemplateCreate":
        written = [item for item in self.targets if item.strip()]
        if not written and self.inventory_scope is None:
            raise ValueError("targets or inventory_scope is required")
        self.targets = written
        return self


class AuditFlowTemplateUpdate(BaseModel):
    name: StrippedStr | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = None
    targets: list[StrippedStr] | None = Field(default=None, max_length=16)
    inventory_scope: AuditFlowInventoryScope | None = None
    credentials: list[AuditFlowCredentialIn] | None = Field(default=None, max_length=20)
    save_to_inventory: bool | None = None
    cron_expression: str | None = None
    is_scheduled: bool | None = None
    auto_execute: bool | None = None
    is_active: bool | None = None

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)


class AuditFlowTemplateCredentialRead(BaseModel):
    label: str
    credential_type: CredentialType
    username: str
    service_username: str | None = None
    has_secret: bool = True
    has_service_secret: bool = False
    skip_become: bool = False


class AuditFlowTemplateRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    targets: list[str] = Field(default_factory=list)
    inventory_scope: AuditFlowInventoryScope | None = None
    credentials: list[AuditFlowTemplateCredentialRead] = Field(default_factory=list)
    save_to_inventory: bool = False
    cron_expression: str | None = None
    is_scheduled: bool = False
    auto_execute: bool = False
    last_scheduled_at: datetime | None = None
    is_active: bool = True
    owner_sub: str | None = None
    created_at: datetime
    updated_at: datetime


class AuditFlowCredentialRead(BaseModel):
    id: int
    label: str
    credential_type: CredentialType
    username: str
    service_username: str | None = None
    has_service_secret: bool = False
    skip_become: bool = False


class AuditFlowExtraProfilePatch(BaseModel):
    profile_id: int
    selected: bool


class AuditFlowHostPatch(BaseModel):
    id: int
    selected: bool | None = None
    profile_id: int | None = None
    credential_id: int | None = None
    extra_profiles: list[AuditFlowExtraProfilePatch] | None = None


class AuditFlowHostsPatch(BaseModel):
    hosts: list[AuditFlowHostPatch] = Field(..., min_length=1)


class AuditFlowHostRead(BaseModel):
    id: int
    ip_address: str
    hostname: str | None = None
    platform: str | None = None
    os_guess: str | None = None
    open_ports: list[int] = Field(default_factory=list)
    credential_id: int | None = None
    credential_label: str | None = None
    profile_id: int | None = None
    profile_name: str | None = None
    confidence: int = 0
    alternatives: list[dict] = Field(default_factory=list)
    match_hints: list[dict] = Field(default_factory=list)
    extra_profiles: list[dict] = Field(default_factory=list)
    extra_checks: list[dict] = Field(default_factory=list)
    check_summary: dict | None = None
    selected: bool = False
    skip_reason: str | None = None
    skip_detail: str | None = None
    job_run_id: int | None = None
    ephemeral_host_id: int | None = None
    inventory_reused: bool = False
    ssh_host_key_fingerprint: str | None = None


class AuditFlowInventoryDriftHost(BaseModel):
    change: Literal["appeared", "disappeared", "unchanged", "changed"]
    ip_address: str
    hostname: str | None = None
    ssh_host_key_fingerprint: str | None = None
    os_guess: str | None = None
    profile_id: int | None = None
    profile_name: str | None = None
    left_run_id: int | None = None
    right_run_id: int | None = None
    left_os_guess: str | None = None
    right_os_guess: str | None = None
    left_profile_name: str | None = None
    right_profile_name: str | None = None


class AuditFlowInventoryDriftSummary(BaseModel):
    left_run_id: int
    right_run_id: int
    left_hosts: int
    right_hosts: int
    appeared: int
    disappeared: int
    unchanged: int
    changed: int


class AuditFlowInventoryDriftReport(BaseModel):
    summary: AuditFlowInventoryDriftSummary
    items: list[AuditFlowInventoryDriftHost]


class AuditFlowProgress(BaseModel):
    phase: str | None = None
    target: str | None = None
    address: str | None = None


class AuditFlowRunRead(BaseModel):
    id: int
    status: str
    targets: list[str] = Field(default_factory=list)
    error_message: str | None = None
    hosts_found: int = 0
    save_to_inventory: bool = False
    template_id: int | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime
    hosts: list[AuditFlowHostRead] = Field(default_factory=list)
    credentials: list[AuditFlowCredentialRead] = Field(default_factory=list)
    progress: AuditFlowProgress | None = None


class AuditFlowLogEntry(BaseModel):
    audit_flow_run_id: int
    level: str
    message: str
    timestamp: str


