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
    RemediationRisk,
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



class CategoryBase(BaseModel):
    name: str
    slug: str
    category_type: CategoryType
    description: str | None = None
    parent_id: int | None = None


class CategoryCreate(CategoryBase):
    pass


class CategoryRead(CategoryBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


# --- Profiles ---


class ProfileBase(BaseModel):
    profile_name: str
    version: str = "1.0"
    summary: str | None = None
    category_id: int | None = None
    package_path: str | None = None
    source_format: str = "custom"
    profile_family: str | None = None
    scap_profile_id: str | None = None
    profile_title: str | None = None
    benchmark_ref: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_vendor: str | None = None
    is_active: bool = True
    variable_schema: list[dict] = []


class ProfileCreate(ProfileBase):
    pass


class ProfileRead(ProfileBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    category_name: str | None = None
    package_version: str | None = None
    needs_update: bool = False
    rules_count: int = 0
    audit_scripts_count: int = 0
    remediation_scripts_count: int = 0


class InterpreterRuleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    regex: str
    extraction_type: str
    tech_name: str


class CheckScriptRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    execution_type: ExecutionType
    script_file: str
    script_kind: ScriptKind = ScriptKind.AUDIT
    is_primary: bool = False
    description: str | None
    interpreter_rules: list[InterpreterRuleRead] = []


class CheckScriptContentRead(BaseModel):
    script_file: str
    content: str


class CheckScriptContentUpdate(BaseModel):
    content: str


class ProfileRuleRead(BaseModel):
    num: str | None = None
    tech_name: str
    requirement_id: str
    title: str | None = None
    explanation: str | None = None
    impact: str | None = None
    scope: str | None = None
    backup_paths: list[str] = []
    check_script: str | None = None
    scap_rule_id: str | None = None
    criticality: str | None = None
    remediation_risk: RemediationRisk | None = None


class ProfileRuleUpdate(BaseModel):
    title: str | None = None
    explanation: str | None = None
    impact: str | None = None
    scope: str | None = None
    backup_paths: str | list[str] | None = None
    remediation_risk: RemediationRisk | None = None


class ProfileRuleChangelogEntry(BaseModel):
    id: str
    at: str
    actor: str | None = None
    requirement_id: str
    profile_version_before: str | None = None
    profile_version_after: str | None = None
    changes: dict[str, dict[str, str | None]] = {}


class ProfileRuleUpdateResult(BaseModel):
    rule: ProfileRuleRead
    profile_version: str
    changelog_entry: ProfileRuleChangelogEntry


class ProfileVersionCreate(BaseModel):
    label: str | None = None
    requirement_ids: list[str] | None = None
    activate: bool = True
    variable_values: dict | None = None

    @field_validator("label")
    @classmethod
    def _trim_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        trimmed = value.strip()
        return trimmed[:128] or None

    @field_validator("requirement_ids")
    @classmethod
    def _non_empty(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and not value:
            raise ValueError("Select at least one check")
        return value


class ProfileVersionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    profile_id: int
    number: int
    label: str | None = None
    enabled_count: int = 0
    is_active: bool
    created_by: str | None = None
    created_at: datetime


class ProfileVersionDetail(ProfileVersionRead):
    requirement_ids: list[str] = []
    variable_values: dict | None = None


class ProfileVersionDependencies(BaseModel):
    jobs: int = 0
    job_runs: int = 0
    check_results: int = 0
    active_runs: int = 0


class ProfileDetail(ProfileRead):
    check_scripts: list[CheckScriptRead] = []
    remediation_scripts: list[CheckScriptRead] = []
    remediation_backup_scripts: list[CheckScriptRead] = []
    remediation_restore_scripts: list[CheckScriptRead] = []


class ProfilesCatalogEntry(BaseModel):
    package_path: str
    profile_name: str
    version: str
    summary: str | None = None
    profile_family: str
    category_slug: str
    benchmark_ref: str | None = None
    platform: str
    os_name: str | None = None
    os_version: str | None = None
    os_vendor: str | None = None
    imported: bool
    profile_id: int | None = None
    imported_version: str | None = None
    is_latest: bool = False
    update_available: bool = False


class ProfilesCatalogSyncStatus(BaseModel):
    enabled: bool
    interval_seconds: int
    update_existing: bool
    mount_path: str
    mount_available: bool
    pending_imports: int
    pending_updates: int
    last_run_at: datetime | None = None
    last_run_skipped: bool = False
    last_run_skip_reason: str | None = None
    last_imported_count: int = 0
    last_updated_count: int = 0
    last_skipped_count: int = 0
    last_error_count: int = 0


class ProfilesBulkImportRequest(BaseModel):
    package_paths: list[str]
    skip_existing: bool = True
    update_existing: bool = False


class ProfilesBulkImportError(BaseModel):
    package_path: str
    message: str


class ProfilesBulkImportResult(BaseModel):
    imported: list[ProfileRead]
    skipped: list[str]
    errors: list[ProfilesBulkImportError]


class ProfileDependencies(BaseModel):
    jobs: int = 0
    remediation_jobs: int = 0
    waivers: int = 0
    playbooks: int = 0
    job_runs: int = 0
    check_results: int = 0
    remediation_runs: int = 0
    active_runs: int = 0

    @property
    def has_blocking(self) -> bool:
        return (
            self.jobs > 0
            or self.remediation_jobs > 0
            or self.waivers > 0
            or self.playbooks > 0
        )

    @property
    def reports(self) -> int:
        """Runs that appear under Reports for this profile's jobs."""
        return self.job_runs + self.remediation_runs


class ProfileDeleteOptions(BaseModel):
    """What else to remove with the profile. Unchecked items are detached/kept."""

    delete_playbooks: bool = False
    delete_jobs: bool = False
    delete_reports: bool = False


class ProfilesBulkActionRequest(BaseModel):
    profile_ids: list[int]
    cascade: bool = False
    delete_playbooks: bool | None = None
    delete_jobs: bool | None = None
    delete_reports: bool | None = None


class ProfilesBulkActionError(BaseModel):
    profile_id: int
    message: str
    code: str | None = None
    dependencies: ProfileDependencies | None = None


class ProfilesBulkActionResult(BaseModel):
    succeeded: list[int]
    failed: list[ProfilesBulkActionError]


class ProfileSyncResult(BaseModel):
    profile: ProfileRead
    updated: bool


class ScapProfilePreview(BaseModel):
    profile_id: str
    title: str
    description: str = ""
    benchmark_title: str
    profile_family: str


# --- Hosts ---

HostCriticality = Literal["low", "medium", "high", "critical"]

