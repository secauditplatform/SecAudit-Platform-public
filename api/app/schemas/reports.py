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



class UserBase(BaseModel):
    username: str
    email: str
    full_name: str | None = None
    role: UserRole = UserRole.OPERATOR
    access_sites: list[str] = Field(default_factory=list)
    access_environments: list[str] = Field(default_factory=list)
    access_tags: list[str] = Field(default_factory=list)

    @field_validator("access_sites", "access_environments", "access_tags", mode="before")
    @classmethod
    def _null_scope_is_empty(cls, value: object) -> object:
        return [] if value is None else value


class UserCreate(UserBase):
    password: str = Field(..., min_length=8)


class UserUpdate(BaseModel):
    username: str | None = None
    email: str | None = None
    full_name: str | None = None
    role: UserRole | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=8)
    access_sites: list[str] | None = None
    access_environments: list[str] | None = None
    access_tags: list[str] | None = None


class UserRead(UserBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    is_active: bool
    created_at: datetime
    mfa_enabled: bool = False

    @field_validator("mfa_enabled", mode="before")
    @classmethod
    def _coerce_mfa_enabled(cls, value: object) -> bool:
        # Rows created before the MFA migration (and unflushed ORM objects) read None.
        return bool(value)


# --- API keys / service accounts ---

API_KEY_SCOPE_LITERAL = Literal["jobs:run", "reports:read", "inventory:scan"]


class ApiKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    scopes: list[API_KEY_SCOPE_LITERAL] = Field(..., min_length=1)
    expires_at: datetime | None = None


class ApiKeyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    scopes: list[API_KEY_SCOPE_LITERAL] | None = Field(default=None, min_length=1)
    expires_at: datetime | None = None
    is_active: bool | None = None


class ApiKeyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    key_prefix: str
    scopes: list[str]
    created_by: str | None = None
    created_at: datetime
    last_used_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    is_active: bool


class ApiKeyCreated(ApiKeyRead):
    """Create/rotate response includes the plaintext secret once."""

    secret: str


# --- Reports ---


class ReportSummary(BaseModel):
    job_run_id: int
    total_checks: int
    passed: int
    failed: int
    skipped: int
    errors: int
    waived: int = 0
    compliance_percent: float
    compliance_percent_raw: float | None = None


class ComplianceWaiverBase(BaseModel):
    profile_id: int
    rule_tech_name: str
    rule_tech_names: list[str] | None = None
    host_id: int | None = None
    job_id: int | None = None
    scope_site: str | None = None
    scope_environment: str | None = None
    scope_tag: str | None = None
    reason: str
    change_ticket: str | None = None
    expires_at: datetime | None = None


class ComplianceWaiverCreate(ComplianceWaiverBase):
    auto_approve: bool = False


class ComplianceWaiverUpdate(BaseModel):
    reason: str | None = None
    change_ticket: str | None = None
    expires_at: datetime | None = None


class ComplianceWaiverApprove(BaseModel):
    change_ticket: str | None = None


class ComplianceWaiverReject(BaseModel):
    reason: str | None = None


class ComplianceWaiverRenew(BaseModel):
    expires_at: datetime


class ComplianceWaiverHistoryEntry(BaseModel):
    id: int
    created_at: datetime
    actor_username: str
    action: str
    outcome: str
    metadata_json: dict | None = None


class ComplianceWaiversBulkApproveRequest(BaseModel):
    waiver_ids: list[int]
    change_ticket: str | None = None


class ComplianceWaiversBulkRejectRequest(BaseModel):
    waiver_ids: list[int]
    reason: str | None = None


class ComplianceWaiversBulkActionError(BaseModel):
    waiver_id: int
    message: str
    code: str | None = None


class ComplianceWaiversBulkActionResult(BaseModel):
    succeeded: list[int]
    failed: list[ComplianceWaiversBulkActionError]


class ComplianceWaiverRead(ComplianceWaiverBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    status: WaiverStatus
    requested_by: str
    approved_by: str | None = None
    approved_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    rejection_reason: str | None = None
    is_active: bool
    owner_sub: str | None = None
    created_at: datetime
    updated_at: datetime


class DriftItem(BaseModel):
    host_id: int
    rule_tech_name: str
    baseline_status: CheckStatus | None
    current_status: CheckStatus | None
    baseline_message: str | None = None
    current_message: str | None = None
    change: Literal["improved", "regressed", "unchanged", "new", "removed"]


class DriftSummary(BaseModel):
    current_run_id: int
    baseline_run_id: int
    improved: int
    regressed: int
    unchanged: int
    new: int
    removed: int
    baseline_compliance_percent: float
    current_compliance_percent: float
    compliance_delta: float
    baseline_failed: int = 0
    closed_failed: int = 0
    closed_fail_percent: float | None = None


class DriftReport(BaseModel):
    summary: DriftSummary
    items: list[DriftItem]


class DiffRow(BaseModel):
    """Paired check row for side-by-side Diff (left = run A, right = run B)."""

    key: str
    host_id: int
    rule_tech_name: str
    left_status: CheckStatus | None
    right_status: CheckStatus | None
    left_message: str | None = None
    right_message: str | None = None
    change: Literal["improved", "regressed", "unchanged", "new", "removed"]


class DiffSummary(BaseModel):
    left_run_id: int
    right_run_id: int
    improved: int
    regressed: int
    unchanged: int
    new: int
    removed: int
    left_compliance_percent: float
    right_compliance_percent: float
    compliance_delta: float
    baseline_failed: int = 0
    closed_failed: int = 0
    closed_fail_percent: float | None = None


class DiffReport(BaseModel):
    summary: DiffSummary
    items: list[DiffRow]


class MultiRunCompareRunSummary(BaseModel):
    run_id: int
    job_id: int
    status: JobStatus
    finished_at: datetime | None = None
    compliance_percent: float
    total_checks: int
    passed: int
    failed: int
    skipped: int
    errors: int


class MultiRunCompareCell(BaseModel):
    run_id: int
    status: CheckStatus | None = None
    message: str | None = None


class MultiRunCompareRow(BaseModel):
    host_id: int
    rule_tech_name: str
    severity: str | None = None
    cells: list[MultiRunCompareCell]


class MultiRunCompareReport(BaseModel):
    job_id: int
    run_ids: list[int]
    runs: list[MultiRunCompareRunSummary]
    rows: list[MultiRunCompareRow]


class ReportArtifactRead(BaseModel):
    id: int
    job_run_id: int
    kind: str
    mode: str
    locale: str
    status: str
    error_message: str | None = None
    created_at: datetime | None = None
    finished_at: datetime | None = None


class JobBaselineRead(BaseModel):
    baseline_run_id: int | None


class JobBaselineSet(BaseModel):
    run_id: int


class DeadLetterRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    celery_task_id: str | None = None
    task_name: str
    queue: str
    args_json: str
    kwargs_json: str | None = None
    exception_type: str | None = None
    exception_message: str | None = None
    traceback_text: str | None = None
    retry_count: int
    status: DeadLetterStatus
    replay_task_id: str | None = None
    created_at: datetime
    replayed_at: datetime | None = None
    discarded_at: datetime | None = None


# --- Network operations ---


class NetworkDeviceConfigRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    job_id: int
    host_id: int | None = None
    vendor: NetworkVendor
    filename: str
    created_at: datetime


class NetworkRemediationConfigRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    remediation_run_id: int
    host_id: int | None = None
    vendor: NetworkVendor
    filename: str
    created_at: datetime


class NetworkRemediationConfigGenerate(BaseModel):
    vendor: NetworkVendor
    host_id: int | None = None
    hostname: str | None = None
    commands: list[str] = Field(default_factory=list)
    content: str = ""
    filename: str | None = None


# --- Trends ---


class ComplianceTimelinePoint(BaseModel):
    run_id: int
    job_id: int
    job_name: str
    finished_at: datetime
    compliance_percent: float
    passed: int
    failed: int
    total_checks: int


class HostCompliancePoint(BaseModel):
    host_id: int
    host_name: str
    compliance_percent: float
    passed: int
    failed: int
    total_checks: int


class ProfileCompliancePoint(BaseModel):
    profile_id: int
    profile_name: str
    job_count: int
    avg_compliance_percent: float
    latest_run_id: int | None


class StatusCountPoint(BaseModel):
    key: str
    count: int


class DailyOpsPoint(BaseModel):
    day: str
    runs: int
    passed: int
    failed: int
    avg_compliance_percent: float


class PlatformOpsPoint(BaseModel):
    platform: str
    hosts: int
    checks: int
    avg_compliance_percent: float


class JobOpsPoint(BaseModel):
    job_id: int
    job_name: str
    runs: int
    avg_compliance_percent: float
    passed: int
    failed: int
    latest_run_id: int | None = None


class RuleFailPoint(BaseModel):
    rule_tech_name: str
    fail_count: int


class ComplianceBandPoint(BaseModel):
    band: str
    count: int


class WeekdayHeatCell(BaseModel):
    weekday: int
    week_index: int
    week_start: str | None = None
    day: str | None = None
    avg_compliance_percent: float | None
    runs: int


class ComplianceOpsKpis(BaseModel):
    avg_compliance_percent: float | None = None
    prev_avg_compliance_percent: float | None = None
    completed_runs: int = 0
    failed_runs: int = 0
    running_runs: int = 0
    total_checks: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errors: int = 0
    hosts: int = 0
    profiles: int = 0
    jobs: int = 0
    waivers_approved: int = 0
    waivers_pending: int = 0


class ComplianceOpsOverview(BaseModel):
    days: int
    kpis: ComplianceOpsKpis
    outcome_mix: list[StatusCountPoint] = Field(default_factory=list)
    run_status_mix: list[StatusCountPoint] = Field(default_factory=list)
    bands: list[ComplianceBandPoint] = Field(default_factory=list)
    daily: list[DailyOpsPoint] = Field(default_factory=list)
    by_platform: list[PlatformOpsPoint] = Field(default_factory=list)
    by_job: list[JobOpsPoint] = Field(default_factory=list)
    top_failing_rules: list[RuleFailPoint] = Field(default_factory=list)
    heatmap: list[WeekdayHeatCell] = Field(default_factory=list)

