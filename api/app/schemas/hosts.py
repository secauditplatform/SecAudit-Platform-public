import json
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from app.models import (
    CredentialType,
    JobStatus,
    NetworkVendor,
)

from secaudit_core.cron import validate_cron_expression
from secaudit_core.directory_discovery import (
    DIRECTORY_IMPORT_LIMIT_MAX,
    normalize_ou_field_map,
    validate_computer_filter,
)

from app.schemas.core import StrippedStr
from app.schemas.profiles import HostCriticality


def _normalize_host_label(value: str | None, *, max_len: int) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return cleaned[:max_len]


def _validate_host_address(value: str) -> str:
    """Accept IPv4/IPv6 or a DNS hostname; reject typos and shell metacharacters."""
    from secaudit_core.ssh_fingerprint import validate_ssh_scan_host

    try:
        return validate_ssh_scan_host(value)
    except ValueError as exc:
        cleaned = (value or "").strip()
        if "." in cleaned and all(ch.isdigit() or ch == "." for ch in cleaned):
            raise ValueError("Hostname looks like an IP address but is not valid") from exc
        raise ValueError("Hostname must be a valid IP address or DNS name") from exc


class HostBase(BaseModel):
    name: StrippedStr
    hostname: StrippedStr
    port: int = 22
    os_type: str | None = None
    site: str | None = None
    environment: str | None = None
    criticality: HostCriticality | None = None
    network_vendor: NetworkVendor | None = None
    network_transport: str | None = Field(default=None, max_length=16)
    os_family: str | None = Field(default=None, max_length=32)
    credential_id: int | None = None
    # Execution zone: set = a relay worker in that segment runs this host's checks.

    @field_validator("network_transport")
    @classmethod
    def _check_network_transport(cls, value: str | None) -> str | None:
        if value is None or not str(value).strip():
            return None
        from secaudit_core.transports import normalize_network_transport

        return normalize_network_transport(value)

    zone: str | None = Field(default=None, max_length=64)
    is_active: bool = True

    @field_validator("hostname", mode="after")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        return _validate_host_address(value)

    @field_validator("site", "environment", "zone", mode="before")
    @classmethod
    def _normalize_site_environment(cls, value: object) -> str | None:
        if value is None:
            return None
        return _normalize_host_label(str(value), max_len=64)

    @field_validator("criticality", mode="before")
    @classmethod
    def _normalize_criticality(cls, value: object) -> str | None:
        if value is None or value == "":
            return None
        cleaned = str(value).strip().lower()
        if not cleaned:
            return None
        allowed = {"low", "medium", "high", "critical"}
        if cleaned not in allowed:
            raise ValueError("criticality must be one of: low, medium, high, critical")
        return cleaned


class HostLinkedCredentialRead(BaseModel):
    id: int
    name: str
    credential_type: CredentialType
    username: str | None = None


class HostCreate(HostBase):
    credential_ids: list[int] = Field(default_factory=list)


class HostUpdate(BaseModel):
    name: StrippedStr | None = None
    hostname: StrippedStr | None = None
    port: int | None = None
    os_type: str | None = None
    site: str | None = None
    environment: str | None = None
    criticality: HostCriticality | None = None
    network_vendor: NetworkVendor | None = None
    network_transport: str | None = Field(default=None, max_length=16)
    os_family: str | None = Field(default=None, max_length=32)
    credential_id: int | None = None
    credential_ids: list[int] | None = None

    @field_validator("network_transport")
    @classmethod
    def _check_network_transport(cls, value: str | None) -> str | None:
        if value is None or not str(value).strip():
            return None
        from secaudit_core.transports import normalize_network_transport

        return normalize_network_transport(value)

    zone: str | None = Field(default=None, max_length=64)
    is_active: bool | None = None
    ssh_host_key_fingerprint: str | None = None
    clear_ssh_host_key: bool = False

    @field_validator("hostname", mode="after")
    @classmethod
    def _check_hostname(cls, value: str | None) -> str | None:
        return None if value is None else _validate_host_address(value)

    @field_validator("site", "environment", "zone", mode="before")
    @classmethod
    def _normalize_site_environment(cls, value: object) -> str | None:
        if value is None:
            return None
        return _normalize_host_label(str(value), max_len=64)

    @field_validator("criticality", mode="before")
    @classmethod
    def _normalize_criticality(cls, value: object) -> str | None:
        if value is None or value == "":
            return None
        cleaned = str(value).strip().lower()
        if not cleaned:
            return None
        allowed = {"low", "medium", "high", "critical"}
        if cleaned not in allowed:
            raise ValueError("criticality must be one of: low, medium, high, critical")
        return cleaned


class HostCredentialLinkRequest(BaseModel):
    credential_id: int


class HostRead(HostBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    tags: list[str] = Field(default_factory=list)
    owner_sub: str | None = None
    ssh_host_key_fingerprint: str | None = None
    credential_ids: list[int] = Field(default_factory=list)
    linked_credentials: list[HostLinkedCredentialRead] = Field(default_factory=list)
    power_state: str | None = None


class HostHistoryProfile(BaseModel):
    id: int
    name: str


class HostHistoryRun(BaseModel):
    id: int
    job_id: int
    job_name: str
    profile_id: int | None
    profile_name: str | None
    status: str
    at: datetime
    pass_count: int = 0
    fail_count: int = 0
    job_scope: str = "standard"
    job_platform: str = "linux"


class HostHistoryPoint(BaseModel):
    at: datetime
    job_run_id: int
    status: str
    waived: bool


class HostHistoryRead(BaseModel):
    profiles: list[HostHistoryProfile]
    rules: list[str]
    runs: list[HostHistoryRun]
    timeline: list[HostHistoryPoint]


class HostsSummary(BaseModel):
    total: int
    active: int
    inactive: int


class PreflightCheckResult(BaseModel):
    name: str
    status: Literal["ok", "fail", "skip"]
    detail: str | None = None


class PreflightProbeResponse(BaseModel):
    ok: bool
    target: str
    credential_id: int | None = None
    platform: str | None = None
    checks: list[PreflightCheckResult] = Field(default_factory=list)
    duration_ms: int = 0
    error: str | None = None


class CredentialProbeRequest(BaseModel):
    host_id: int


class ProfileApplicabilityRequest(BaseModel):
    host_ids: list[int] = Field(default_factory=list)
    profile_version_id: int | None = None


class ProfileApplicabilityHost(BaseModel):
    host_id: int
    host_name: str
    os_type: str | None = None
    applicable: bool
    reason: str | None = None


class ProfileApplicabilityResponse(BaseModel):
    profile_id: int
    profile_name: str
    profile_platform: str
    rules_count: int
    hosts_total: int
    hosts_applicable: int
    hosts_inapplicable: int
    hosts: list[ProfileApplicabilityHost] = Field(default_factory=list)


class JobPreflightStatus(BaseModel):
    task_id: str
    status: Literal["pending", "ready", "failed"]
    error: str | None = None
    probes: list[PreflightProbeResponse] = Field(default_factory=list)
    applicability: ProfileApplicabilityResponse | None = None


class HostSshFingerprintScanResponse(BaseModel):
    fingerprint: str
    saved: bool


class HostTagRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    created_at: datetime


class HostTagAssignRequest(BaseModel):
    tag_names: list[StrippedStr] = Field(default_factory=list)


class HostCsvRejectedRow(BaseModel):
    row: int
    reason: str


class HostCsvImportResult(BaseModel):
    apply: bool
    created: int
    updated: int
    unchanged: int
    truncated: bool
    rejected: list[HostCsvRejectedRow]


class DynamicHostFilter(BaseModel):
    tags: list[StrippedStr] = Field(default_factory=list)
    active_only: bool = True
    search: str | None = None
    os_type: str | None = None
    site: str | None = None
    environment: str | None = None
    criticality: HostCriticality | None = None

    @field_validator("site", "environment", mode="before")
    @classmethod
    def _normalize_site_environment(cls, value: object) -> str | None:
        if value is None:
            return None
        return _normalize_host_label(str(value), max_len=64)

    @field_validator("criticality", mode="before")
    @classmethod
    def _normalize_criticality(cls, value: object) -> str | None:
        if value is None or value == "":
            return None
        cleaned = str(value).strip().lower()
        if not cleaned:
            return None
        allowed = {"low", "medium", "high", "critical"}
        if cleaned not in allowed:
            raise ValueError("criticality must be one of: low, medium, high, critical")
        return cleaned


class HostBulkDeleteRequest(BaseModel):
    host_ids: list[int] = Field(..., min_length=1)


class HostBulkClassifyRequest(BaseModel):
    """Set site, environment, and criticality on many hosts.

    Omitted or blank fields are not written, so an empty input keeps the stored value.
    """

    host_ids: list[int] = Field(..., min_length=1, max_length=500)
    site: str | None = None
    environment: str | None = None
    criticality: HostCriticality | None = None

    @field_validator("site", "environment", mode="before")
    @classmethod
    def _normalize_site_environment(cls, value: object) -> str | None:
        if value is None:
            return None
        return _normalize_host_label(str(value), max_len=64)

    @field_validator("criticality", mode="before")
    @classmethod
    def _normalize_criticality(cls, value: object) -> str | None:
        if value is None or value == "":
            return None
        cleaned = str(value).strip().lower()
        if not cleaned:
            return None
        allowed = {"low", "medium", "high", "critical"}
        if cleaned not in allowed:
            raise ValueError("criticality must be one of: low, medium, high, critical")
        return cleaned


class HostBulkClassifySkip(BaseModel):
    host_id: int
    detail: str


class HostBulkClassifyResponse(BaseModel):
    updated: list[int]
    skipped: list[HostBulkClassifySkip]


class HostBulkDeleteConflict(BaseModel):
    host_id: int
    detail: str


class HostBulkDeleteResponse(BaseModel):
    deleted: list[int]
    conflicts: list[HostBulkDeleteConflict]


# --- Inventory scans ---


def _coerce_open_ports(value: object) -> list[int]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        import json

        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


class InventoryScanCreate(BaseModel):
    target: str = Field(..., min_length=1, max_length=256, description="CIDR, IP, hostname, or nmap range")
    method: str = Field(default="nmap", description="nmap (default) or snmp")
    nmap_flags: str | None = Field(
        None,
        max_length=256,
        description="Optional custom nmap flags (empty = default two-phase scan)",
    )
    credential_id: int | None = None
    snmp_port: int | None = Field(default=None, ge=1, le=65535)


class InventoryScanResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    resolved_hostname: str | None
    host_id: int | None
    open_ports: Annotated[list[int], BeforeValidator(_coerce_open_ports)] = []
    ports_scanned: bool = True
    platform_hint: str | None = None
    is_active: bool = False
    created_at: datetime

    @model_validator(mode="before")
    @classmethod
    def _derive_ports_scanned(cls, data: object) -> object:
        """None open_ports means port scan not finished yet for this host."""
        if hasattr(data, "open_ports"):
            raw = getattr(data, "open_ports")
            return {
                "id": data.id,
                "ip_address": data.ip_address,
                "resolved_hostname": data.resolved_hostname,
                "host_id": data.host_id,
                "open_ports": raw,
                "ports_scanned": raw is not None,
                "platform_hint": getattr(data, "platform_hint", None),
                "is_active": data.is_active,
                "created_at": data.created_at,
            }
        if isinstance(data, dict) and "ports_scanned" not in data:
            return {**data, "ports_scanned": data.get("open_ports") is not None}
        return data


class InventoryScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target: str
    status: JobStatus
    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    hosts_found: int
    hosts_created: int
    nmap_flags: str | None = None
    method: str = "nmap"
    credential_id: int | None = None
    snmp_port: int | None = None
    owner_sub: str | None = None
    created_at: datetime


class InventoryScanDetail(InventoryScanRead):
    results: list[InventoryScanResultRead] = []


class DirectorySourceCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    server: str = Field(..., min_length=1, max_length=256)
    port: int = Field(default=389, ge=1, le=65535)
    use_ssl: bool = False
    start_tls: bool = True
    verify_tls: bool = False
    base_dn: str = Field(..., min_length=3, max_length=512)
    bind_dn: str = Field(..., min_length=3, max_length=512)
    bind_password: str = Field(..., min_length=1, max_length=256)
    enabled_only: bool = True
    map_ou_to_site: bool = True
    import_limit: int | None = Field(default=None, ge=1, le=DIRECTORY_IMPORT_LIMIT_MAX)
    computer_filter: str | None = None
    ou_field_map: dict[str, str] | None = None
    is_active: bool = True
    cron_expression: str | None = None
    is_scheduled: bool = False
    missing_host_policy: str = Field(default="none", pattern="^(none|inactive|stale)$")

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @field_validator("computer_filter")
    @classmethod
    def validate_filter(cls, value: str | None) -> str | None:
        return validate_computer_filter(value)

    @field_validator("ou_field_map")
    @classmethod
    def validate_ou_map(cls, value: dict | None) -> dict[str, str] | None:
        if value is None:
            return None
        cleaned = normalize_ou_field_map(value)
        return cleaned or None

    @model_validator(mode="before")
    @classmethod
    def verify_tls_when_start_tls(cls, data):
        if isinstance(data, dict) and "verify_tls" not in data and data.get("start_tls", True):
            data = dict(data)
            data["verify_tls"] = True
        return data

    @model_validator(mode="after")
    def require_cron_when_scheduled(self) -> "DirectorySourceCreate":
        if self.is_scheduled and not self.cron_expression:
            raise ValueError("cron_expression is required when is_scheduled is true")
        if not self.is_scheduled:
            self.cron_expression = None
        return self


class DirectorySourceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    server: str | None = Field(default=None, min_length=1, max_length=256)
    port: int | None = Field(default=None, ge=1, le=65535)
    use_ssl: bool | None = None
    start_tls: bool | None = None
    verify_tls: bool | None = None
    base_dn: str | None = Field(default=None, min_length=3, max_length=512)
    bind_dn: str | None = Field(default=None, min_length=3, max_length=512)
    bind_password: str | None = Field(default=None, max_length=256)
    enabled_only: bool | None = None
    map_ou_to_site: bool | None = None
    import_limit: int | None = Field(default=None, ge=1, le=DIRECTORY_IMPORT_LIMIT_MAX)
    computer_filter: str | None = None
    ou_field_map: dict[str, str] | None = None
    is_active: bool | None = None
    cron_expression: str | None = None
    is_scheduled: bool | None = None
    missing_host_policy: str | None = Field(default=None, pattern="^(none|inactive|stale)$")

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @field_validator("computer_filter")
    @classmethod
    def validate_filter(cls, value: str | None) -> str | None:
        return validate_computer_filter(value)

    @field_validator("ou_field_map")
    @classmethod
    def validate_ou_map(cls, value: dict | None) -> dict[str, str] | None:
        if value is None:
            return None
        cleaned = normalize_ou_field_map(value)
        return cleaned or None


class DirectorySourceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    server: str
    port: int
    use_ssl: bool
    start_tls: bool
    verify_tls: bool
    base_dn: str
    bind_dn: str
    enabled_only: bool
    map_ou_to_site: bool
    import_limit: int | None = None
    computer_filter: str | None = None
    ou_field_map: dict[str, str] | None = None
    is_active: bool
    cron_expression: str | None = None
    is_scheduled: bool = False
    last_scheduled_at: datetime | None = None
    missing_host_policy: str = "none"
    has_bind_password: bool = True
    created_at: datetime


class DirectorySourceTest(BaseModel):
    server: str = Field(..., min_length=1, max_length=256)
    port: int = Field(default=389, ge=1, le=65535)
    use_ssl: bool = False
    start_tls: bool = True
    verify_tls: bool = False
    base_dn: str = Field(..., min_length=3, max_length=512)
    bind_dn: str = Field(..., min_length=3, max_length=512)
    bind_password: str | None = Field(default=None, max_length=256)
    enabled_only: bool = True
    computer_filter: str | None = None
    source_id: int | None = None

    @field_validator("computer_filter")
    @classmethod
    def validate_filter(cls, value: str | None) -> str | None:
        return validate_computer_filter(value)

    @model_validator(mode="before")
    @classmethod
    def verify_tls_when_start_tls(cls, data):
        if isinstance(data, dict) and "verify_tls" not in data and data.get("start_tls", True):
            data = dict(data)
            data["verify_tls"] = True
        return data


class DirectoryProbeRead(BaseModel):
    computers: int
    sample: list[str] = []
    truncated: bool = False


class DirectorySyncRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_id: int
    status: JobStatus
    hosts_found: int
    hosts_created: int
    hosts_updated: int
    hosts_matched: int
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class InventorySourceCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    kind: str = Field(..., min_length=1, max_length=16)
    base_url: str = Field(..., min_length=1, max_length=512)
    username: str | None = Field(default=None, max_length=256)
    secret: str = Field(..., min_length=1, max_length=512)
    verify_tls: bool = True
    is_active: bool = True
    cron_expression: str | None = None
    is_scheduled: bool = False

    @field_validator("kind")
    @classmethod
    def validate_kind(cls, value: str) -> str:
        from secaudit_core.inventory_connectors import normalize_connector_kind

        return normalize_connector_kind(value)

    @field_validator("base_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        from secaudit_core.inventory_connectors import normalize_connector_url

        return normalize_connector_url(value)

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)

    @model_validator(mode="after")
    def require_cron_when_scheduled(self) -> "InventorySourceCreate":
        if self.is_scheduled and not self.cron_expression:
            raise ValueError("cron_expression is required when is_scheduled is true")
        if not self.is_scheduled:
            self.cron_expression = None
        return self


class InventorySourceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    kind: str | None = Field(default=None, min_length=1, max_length=16)
    base_url: str | None = Field(default=None, min_length=1, max_length=512)
    username: str | None = Field(default=None, max_length=256)
    secret: str | None = Field(default=None, max_length=512)
    verify_tls: bool | None = None
    is_active: bool | None = None
    cron_expression: str | None = None
    is_scheduled: bool | None = None

    @field_validator("kind")
    @classmethod
    def validate_kind(cls, value: str | None) -> str | None:
        if value is None:
            return None
        from secaudit_core.inventory_connectors import normalize_connector_kind

        return normalize_connector_kind(value)

    @field_validator("base_url")
    @classmethod
    def validate_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        from secaudit_core.inventory_connectors import normalize_connector_url

        return normalize_connector_url(value)

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, value: str | None) -> str | None:
        return validate_cron_expression(value)


class InventorySourceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    kind: str
    base_url: str
    username: str | None = None
    verify_tls: bool
    is_active: bool
    cron_expression: str | None = None
    is_scheduled: bool = False
    last_scheduled_at: datetime | None = None
    has_secret: bool = True
    created_at: datetime


class InventorySourceTest(BaseModel):
    kind: str = Field(..., min_length=1, max_length=16)
    base_url: str = Field(..., min_length=1, max_length=512)
    username: str | None = Field(default=None, max_length=256)
    secret: str | None = Field(default=None, max_length=512)
    verify_tls: bool = True
    source_id: int | None = None

    @field_validator("kind")
    @classmethod
    def validate_kind(cls, value: str) -> str:
        from secaudit_core.inventory_connectors import normalize_connector_kind

        return normalize_connector_kind(value)

    @field_validator("base_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        from secaudit_core.inventory_connectors import normalize_connector_url

        return normalize_connector_url(value)


class InventorySourceProbeRead(BaseModel):
    assets: int
    sample: list[str] = []
    truncated: bool = False


class InventorySourceSyncRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_id: int
    status: JobStatus
    hosts_found: int
    hosts_created: int
    hosts_updated: int
    hosts_matched: int
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


# --- Credentials ---

