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

T = TypeVar("T")



from app.schemas.hosts import DynamicHostFilter

class CredentialBase(BaseModel):
    name: str
    credential_type: CredentialType
    username: str | None = None
    service_username: str | None = None
    become_method: str | None = None
    become_username: str | None = None
    snmp_priv_protocol: str | None = None
    description: str | None = None


class CredentialCreate(CredentialBase):
    secret: str = Field(..., min_length=1, description="Password, private key, or token")
    key_passphrase: str | None = Field(
        default=None,
        description="Passphrase for encrypted SSH private keys",
    )
    service_secret: str | None = Field(
        default=None,
        description="Password or token for the target service (database, middleware, etc.)",
    )
    become_password: str | None = Field(
        default=None,
        description="Password for privilege escalation (sudo/doas/su/dzdo)",
    )


class CredentialUpdate(BaseModel):
    name: str | None = None
    credential_type: CredentialType | None = None
    username: str | None = None
    secret: str | None = None
    key_passphrase: str | None = None
    service_username: str | None = None
    service_secret: str | None = None
    become_method: str | None = None
    become_username: str | None = None
    become_password: str | None = None
    snmp_priv_protocol: str | None = None
    description: str | None = None


class CredentialRead(CredentialBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    has_service_secret: bool = False
    has_become_password: bool = False
    created_at: datetime


# --- Notifications ---


class NotificationChannelBase(BaseModel):
    name: str
    channel_type: NotificationChannelType
    is_active: bool = True
    events: list[str] = Field(default_factory=list)
    config_json: dict | None = None

    _reject_config_secrets = field_validator("config_json", mode="before")(
        reject_secret_config
    )


class NotificationChannelCreate(NotificationChannelBase):
    secret: str | None = Field(default=None, description="Webhook URL, SMTP password, or API token")

    @field_validator("events", mode="before")
    @classmethod
    def _normalize_events(cls, value: object) -> list[str]:
        if not value:
            return []
        normalized: list[str] = []
        for item in value:
            normalized.append(item.value if hasattr(item, "value") else str(item))
        return normalized


class NotificationChannelUpdate(BaseModel):
    name: str | None = None
    channel_type: NotificationChannelType | None = None
    is_active: bool | None = None
    events: list[str] | None = None
    config_json: dict | None = None
    secret: str | None = None

    _reject_config_secrets = field_validator("config_json", mode="before")(
        reject_secret_config
    )


class NotificationChannelRead(NotificationChannelBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_sub: str | None = None
    has_secret: bool = False
    created_at: datetime
    updated_at: datetime


class NotificationTestResponse(BaseModel):
    sent: int
    skipped: int
    errors: list[str]


# --- Scheduled reports ---


class ScheduledReportBase(BaseModel):
    name: str
    job_id: int | None = None
    scope_site: str | None = None
    scope_environment: str | None = None
    profile_id: int | None = None
    cron_expression: str
    is_active: bool = True
    report_format: ScheduledReportFormat = ScheduledReportFormat.PDF
    delivery_type: ScheduledReportDelivery
    config_json: dict | None = None

    _reject_config_secrets = field_validator("config_json", mode="before")(
        reject_secret_config
    )

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str) -> str:
        validated = validate_cron_expression(value)
        if not validated:
            raise ValueError("Cron expression is required")
        return validated


class ScheduledReportCreate(ScheduledReportBase):
    secret: str | None = Field(
        default=None,
        description="SMTP password or S3 secret key override",
    )


class ScheduledReportUpdate(BaseModel):
    name: str | None = None
    job_id: int | None = None
    scope_site: str | None = None
    scope_environment: str | None = None
    profile_id: int | None = None
    cron_expression: str | None = None
    is_active: bool | None = None
    report_format: ScheduledReportFormat | None = None
    delivery_type: ScheduledReportDelivery | None = None
    config_json: dict | None = None
    secret: str | None = None

    _reject_config_secrets = field_validator("config_json", mode="before")(
        reject_secret_config
    )

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)


class ScheduledReportRead(ScheduledReportBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    has_secret: bool = False
    last_delivered_at: datetime | None = None
    last_delivered_run_id: int | None = None
    created_at: datetime
    updated_at: datetime


class ScheduledReportDeliverResponse(BaseModel):
    delivered: bool
    reason: str | None = None
    run_id: int | None = None
    delivery_type: str | None = None
    attachments: list[str] = Field(default_factory=list)
    locations: list[str] = Field(default_factory=list)
    delivered_at: str | None = None


# --- Jobs ---


class JobBase(BaseModel):
    name: str
    profile_id: int | None = None
    profile_version_id: int | None = None
    playbook_id: int | None = None
    execution_type: ExecutionType | None = None
    dynamic_filter: DynamicHostFilter | None = None
    cron_expression: str | None = None
    is_scheduled: bool = False
    is_active: bool = True
    scope: JobScope = JobScope.STANDARD
    network_check_mode: NetworkCheckMode | None = None
    webhook_enabled: bool = False
    webhook_events: list[NotificationEventType] = Field(
        default_factory=lambda: [NotificationEventType.RUN_COMPLETED, NotificationEventType.RUN_FAILED]
    )
    # Opt-in auto-enforce (R&D §3.2.3). Empty list with enabled=True is rejected in the router.
    auto_enforce_enabled: bool = False
    auto_enforce_rules: list[str] = Field(default_factory=list)


class JobCreate(JobBase):
    host_ids: list[int] = Field(default_factory=list)
    profile_ids: list[int] | None = None
    webhook_url: str | None = None

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @model_validator(mode="after")
    def require_hosts_or_group(self) -> "JobCreate":
        if not self.host_ids and self.dynamic_filter is None:
            raise ValueError("host_ids or dynamic_filter is required")
        return self


class JobUpdate(BaseModel):
    name: str | None = None
    profile_id: int | None = None
    profile_version_id: int | None = None
    playbook_id: int | None = None
    profile_ids: list[int] | None = None
    execution_type: ExecutionType | None = None
    dynamic_filter: DynamicHostFilter | None = None
    cron_expression: str | None = None
    is_scheduled: bool | None = None
    is_active: bool | None = None
    scope: JobScope | None = None
    network_check_mode: NetworkCheckMode | None = None
    host_ids: list[int] | None = None
    webhook_enabled: bool | None = None
    webhook_events: list[NotificationEventType] | None = None
    webhook_url: str | None = None
    clear_webhook_url: bool | None = None
    auto_enforce_enabled: bool | None = None
    auto_enforce_rules: list[str] | None = None

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @model_validator(mode="after")
    def require_hosts_or_dynamic_filter(self) -> "JobUpdate":
        if self.host_ids == [] and self.dynamic_filter is None:
            raise ValueError("host_ids or dynamic_filter is required")
        return self


class JobRead(JobBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    host_ids: list[int] = Field(default_factory=list)
    profile_ids: list[int] = Field(default_factory=list)
    owner_sub: str | None = None
    has_webhook_url: bool = False


class JobTemplateBase(BaseModel):
    name: str
    description: str | None = None
    profile_id: int | None = None
    playbook_id: int | None = None
    execution_type: ExecutionType | None = None
    dynamic_filter: DynamicHostFilter | None = None
    cron_expression: str | None = None
    is_scheduled: bool = False
    is_active: bool = True

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)


class JobTemplateCreate(JobTemplateBase):
    host_ids: list[int] = Field(default_factory=list)

    @model_validator(mode="after")
    def require_profile_or_playbook(self) -> "JobTemplateCreate":
        if not self.profile_id and not self.playbook_id:
            raise ValueError("profile_id or playbook_id is required")
        return self


class JobTemplateUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    profile_id: int | None = None
    playbook_id: int | None = None
    execution_type: ExecutionType | None = None
    dynamic_filter: DynamicHostFilter | None = None
    cron_expression: str | None = None
    is_scheduled: bool | None = None
    is_active: bool | None = None
    host_ids: list[int] | None = None

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)


class JobTemplateRead(JobTemplateBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime
    host_ids: list[int] = Field(default_factory=list)
    profile_name: str | None = None
    playbook_name: str | None = None
    owner_sub: str | None = None


class JobTemplateApply(BaseModel):
    name: str | None = None
    host_ids: list[int] | None = None
    dynamic_filter: DynamicHostFilter | None = None
    run_after_create: bool = False


class JobRunLogEntry(BaseModel):
    job_run_id: int
    level: str
    message: str
    timestamp: str


# --- Playbooks ---


class PlaybookBase(BaseModel):
    name: str
    description: str | None = None
    content: str
    is_active: bool = True
    scope: JobScope = JobScope.STANDARD
    platform: Literal["linux", "windows", "unix", "network"] = "linux"
    kind: Literal["user", "compliance_template"] = "user"
    version: str = "1.0"
    profile_id: int | None = None


class PlaybookCreate(BaseModel):
    name: str
    description: str | None = None
    content: str
    is_active: bool = True
    scope: JobScope = JobScope.STANDARD
    platform: Literal["linux", "windows", "unix", "network"] = "linux"


class PlaybookUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    content: str | None = None
    is_active: bool | None = None
    platform: Literal["linux", "windows", "unix", "network"] | None = None


class PlaybookContentUpdate(BaseModel):
    content: str = Field(min_length=1)


class PlaybookChangelogEntry(BaseModel):
    id: str
    at: str
    actor: str | None = None
    playbook_version_before: str | None = None
    playbook_version_after: str | None = None
    changes: dict[str, dict[str, str | None]] = {}


class PlaybookRead(PlaybookBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_sub: str | None = None
    profile_name: str | None = None
    created_at: datetime
    updated_at: datetime


class PlaybookContentUpdateResult(BaseModel):
    playbook: PlaybookRead
    playbook_version: str
    changelog_entry: PlaybookChangelogEntry


class PlaybookValidateResponse(BaseModel):
    valid: bool
    message: str


class PlaybookTemplateRead(BaseModel):
    id: str
    name: str
    description: str
    category: str
    scope: JobScope = JobScope.STANDARD
    content: str
    content_fast: str | None = None


class PlaybookRunRequest(BaseModel):
    host_ids: list[int] = Field(min_length=1)
    connection_mode: Literal["auto", "ssh", "paramiko", "winrm"] = "auto"
    check_mode: bool = False


class PlaybookRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    job_id: int
    playbook_id: int | None = None
    playbook_name: str | None = None
    status: JobStatus
    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    created_at: datetime
    host_count: int = 0
    host_ids: list[int] = Field(default_factory=list)
    check_mode: bool = False


class JobRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    job_id: int
    status: JobStatus
    started_at: datetime | None
    finished_at: datetime | None
    celery_task_id: str | None
    error_message: str | None
    created_at: datetime
    check_mode: bool = False
    host_ids: list[int] | None = None
    is_partial: bool = False
    subset_kind: Literal["failed", "skipped", "selected", "central", "zone", "collector"] | None = None
    zone: str | None = None
    source_run_id: int | None = None
    hosts_total: int | None = None
    hosts_done: int | None = None
    hosts_failed: int | None = None


class JobRunHostRead(BaseModel):
    host_id: int
    host_name: str
    status: str


class JobRunRerunRequest(BaseModel):
    """Restart a finished run for all hosts, failures, skips, or a manual subset."""

    subset: Literal["failed", "skipped", "selected", "all"] = "failed"
    host_ids: list[int] | None = None


class JobRunRerunTargets(BaseModel):
    source_run_id: int
    is_partial: bool = False
    host_ids: list[int] = Field(default_factory=list)
    failed_host_ids: list[int] = Field(default_factory=list)
    skipped_host_ids: list[int] = Field(default_factory=list)


class CveRefRead(BaseModel):
    """Advisory CVE note. It is not a check status."""

    cve_id: str
    summary: str | None = None
    matched_by: Literal["rule", "package", "rule_and_package"]


class CheckResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    host_id: int
    host_name: str | None = None
    rule_tech_name: str
    status: CheckStatus
    message: str | None
    raw_output: str | None = None
    created_at: datetime
    is_waived: bool = False
    waiver_id: int | None = None
    cve_refs: list[CveRefRead] = Field(default_factory=list)


class JobRunDetail(JobRunRead):
    check_results: list[CheckResultRead] = []


# --- Remediation ---

