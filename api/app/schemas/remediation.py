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

class RemediationJobBase(BaseModel):
    name: str
    profile_id: int
    remediation_script_id: int | None = None
    dynamic_filter: DynamicHostFilter | None = None
    execution_type: ExecutionType
    scope: JobScope = JobScope.STANDARD
    cron_expression: str | None = None
    is_scheduled: bool = False
    is_active: bool = True
    webhook_enabled: bool = False
    webhook_events: list[NotificationEventType] = Field(
        default_factory=lambda: [NotificationEventType.RUN_COMPLETED, NotificationEventType.RUN_FAILED]
    )
    canary_enabled: bool = False
    canary_environment: str | None = None
    canary_percent: int = Field(default=10, ge=1, le=100)
    canary_stop_percent: int = Field(default=10, ge=0, le=100)

    @field_validator("canary_environment")
    @classmethod
    def blank_canary_environment(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RemediationJobCreate(RemediationJobBase):
    host_ids: list[int] = Field(default_factory=list)
    profile_ids: list[int] | None = None
    webhook_url: str | None = None

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @model_validator(mode="after")
    def require_targets(self) -> "RemediationJobCreate":
        if not self.host_ids and self.dynamic_filter is None:
            raise ValueError("host_ids or dynamic_filter is required")
        return self


class RemediationJobUpdate(BaseModel):
    name: str | None = None
    profile_id: int | None = None
    profile_ids: list[int] | None = None
    remediation_script_id: int | None = None
    dynamic_filter: DynamicHostFilter | None = None
    execution_type: ExecutionType | None = None
    scope: JobScope | None = None
    cron_expression: str | None = None
    is_scheduled: bool | None = None
    is_active: bool | None = None
    host_ids: list[int] | None = None
    webhook_enabled: bool | None = None
    webhook_events: list[NotificationEventType] | None = None
    webhook_url: str | None = None
    clear_webhook_url: bool | None = None
    canary_enabled: bool | None = None
    canary_environment: str | None = None
    canary_percent: int | None = Field(default=None, ge=1, le=100)
    canary_stop_percent: int | None = Field(default=None, ge=0, le=100)

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @model_validator(mode="after")
    def require_hosts_or_dynamic_filter(self) -> "RemediationJobUpdate":
        if self.host_ids == [] and self.dynamic_filter is None:
            raise ValueError("host_ids or dynamic_filter is required")
        return self


class RemediationJobRead(RemediationJobBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    host_ids: list[int] = Field(default_factory=list)
    profile_ids: list[int] = Field(default_factory=list)
    owner_sub: str | None = None
    has_webhook_url: bool = False
    source_run_id: int | None = None
    rule_tech_names: list[str] | None = None
    check_mode: bool = False
    auto_recheck_failed: bool = False


class RemediationApprovalRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: Literal["run", "rollback"]
    status: Literal["pending", "approved", "rejected"]
    host_id: int | None = None
    requested_by: str
    requested_at: datetime
    change_ticket: str | None = None
    decided_by: str | None = None
    decided_at: datetime | None = None


class RemediationApprovalDecision(BaseModel):
    approve: bool
    # Attached to the run on approval; a scheduled request has no ticket of its own.
    change_ticket: str | None = None


class RemediationImpactRead(BaseModel):
    hosts: int
    safe: int
    service_restart: int
    reboot_required: int
    # Fix steps whose rule has no remediation_risk yet.
    unknown: int
    requires_approval: bool


class RemediationRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    remediation_job_id: int
    status: JobStatus
    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    change_ticket: str | None = None
    backup_status: str = "none"
    created_at: datetime
    host_ids: list[int] | None = None
    wave_index: int | None = None
    wave_count: int | None = None
    canary_stopped: bool = False
    error_host_count: int | None = None
    canary_next_started: bool = False

    @field_validator("canary_stopped", mode="before")
    @classmethod
    def none_canary_stopped(cls, value: bool | None) -> bool:
        return False if value is None else value
    # Latest four-eyes decision on this run, when the endpoint loaded approvals.
    approval: RemediationApprovalRead | None = None


class RemediationResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    remediation_run_id: int
    host_id: int
    script_name: str
    rule_tech_name: str = ""
    status: CheckStatus
    message: str | None
    raw_output: str | None
    created_at: datetime


class RemediationBackupArtifactRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    remediation_run_id: int
    host_id: int
    platform: str
    kind: str
    path_or_key: str
    sha256: str
    byte_size: int
    created_at: datetime


class RemediationRunDetail(RemediationRunRead):
    results: list[RemediationResultRead] = []
    backup_artifacts: list[RemediationBackupArtifactRead] = []
    rollback_results_json: dict | None = None


class RemediationRunStartRequest(BaseModel):
    change_ticket: str | None = None


class MaintenanceWindowBase(BaseModel):
    site: str | None = None
    environment: str | None = None
    days_of_week: str = "0,1,2,3,4"
    start_time: str = "00:00"
    end_time: str = "23:59"
    tz: str = "UTC"
    enabled: bool = True

    @field_validator("start_time", "end_time")
    @classmethod
    def _check_hhmm(cls, value: str) -> str:
        if not validate_hhmm(value):
            raise ValueError(f"Invalid time {value!r}: expected H:MM or HH:MM (00:00–23:59)")
        return value

    @field_validator("tz")
    @classmethod
    def _check_tz(cls, value: str) -> str:
        if not validate_tz(value):
            raise ValueError(f"Unknown timezone {value!r}")
        return value


class MaintenanceWindowCreate(MaintenanceWindowBase):
    pass


class MaintenanceWindowUpdate(BaseModel):
    site: str | None = None
    environment: str | None = None
    days_of_week: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    tz: str | None = None
    enabled: bool | None = None

    @field_validator("start_time", "end_time")
    @classmethod
    def _check_hhmm(cls, value: str | None) -> str | None:
        if value is not None and not validate_hhmm(value):
            raise ValueError(f"Invalid time {value!r}: expected H:MM or HH:MM (00:00–23:59)")
        return value

    @field_validator("tz")
    @classmethod
    def _check_tz(cls, value: str | None) -> str | None:
        if value is not None and not validate_tz(value):
            raise ValueError(f"Unknown timezone {value!r}")
        return value


class MaintenanceWindowRead(MaintenanceWindowBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


class RemediationRunLogEntry(BaseModel):
    remediation_run_id: int
    level: str
    message: str
    timestamp: str


class FailedCheckSummary(BaseModel):
    host_id: int
    host_name: str | None = None
    rule_tech_name: str
    status: CheckStatus
    message: str | None = None


class RemediationScriptOption(BaseModel):
    id: int
    name: str
    execution_type: ExecutionType


class RemediationSuggestion(BaseModel):
    source_run_id: int
    source_job_id: int
    source_job_name: str
    profile_id: int
    profile_name: str
    host_ids: list[int]
    failed_count: int
    failed_checks: list[FailedCheckSummary]
    remediation_scripts: list[RemediationScriptOption]
    suggested_name: str
    default_execution_type: ExecutionType
    default_remediation_script_id: int | None = None


class RemediationFromRunRequest(BaseModel):
    source_run_id: int
    name: str | None = None
    remediation_script_id: int | None = None
    run_remediation: bool = True
    set_baseline: bool = True
    rule_tech_names: list[str] | None = None
    check_mode: bool = False
    auto_recheck_failed: bool = True
    change_ticket: str | None = None


class RemediationFromRunResponse(BaseModel):
    remediation_job_id: int
    remediation_run_id: int | None = None
    baseline_run_id: int | None = None
    source_run_id: int
    source_job_id: int
    # The run waits for a second admin instead of starting.
    approval_pending: bool = False


class RemediationWorkflowRead(BaseModel):
    source_run_id: int
    source_job_id: int | None = None
    remediation_job_id: int
    remediation_run_id: int | None = None
    reaudit_run_id: int | None = None
    reaudit_completed: bool = False
    check_mode: bool = False
    auto_recheck_failed: bool = False


class RemediationWorkflowReauditUpdate(BaseModel):
    reaudit_run_id: int


# --- Users ---

