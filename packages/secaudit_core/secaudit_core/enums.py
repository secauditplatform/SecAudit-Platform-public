import enum


class CategoryType(str, enum.Enum):
    OS = "os"
    MIDDLEWARE = "middleware"
    NETWORK = "network"
    CONTAINER = "container"
    DATABASE = "database"
    WEB = "web"
    OTHER = "other"


class AssetIdentityKind(str, enum.Enum):
    SSH_FINGERPRINT = "ssh_fingerprint"
    WINRM_THUMBPRINT = "winrm_thumbprint"
    SNMP_SERIAL = "snmp_serial"
    MACHINE_ID = "machine_id"
    MAC = "mac"
    EXTERNAL_ID = "external_id"


class ExecutionType(str, enum.Enum):
    SSH = "ssh"
    WINRM = "winrm"
    ANSIBLE = "ansible"
    PYTHON = "python"


class ScriptKind(str, enum.Enum):
    AUDIT = "audit"
    REMEDIATION = "remediation"
    REMEDIATION_BACKUP = "remediation_backup"
    REMEDIATION_RESTORE = "remediation_restore"


class RemediationRisk(str, enum.Enum):
    """What a remediation step costs the host. Used for the impact preview and four-eyes."""

    SAFE = "safe"
    SERVICE_RESTART = "service_restart"
    REBOOT_REQUIRED = "reboot_required"


class PlaybookKind(str, enum.Enum):
    USER = "user"
    COMPLIANCE_TEMPLATE = "compliance_template"


class CheckStatus(str, enum.Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"
    PENDING = "pending"
    # Remediation JSONL outcomes (also stored on RemediationResult).
    CHANGED = "changed"
    UNCHANGED = "unchanged"


class WaiverStatus(str, enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"


class JobStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobScope(str, enum.Enum):
    STANDARD = "standard"
    NETWORK = "network"


class NetworkCheckMode(str, enum.Enum):
    REMOTE = "remote"
    CONFIG_UPLOAD = "config_upload"
    BOTH = "both"


class NetworkVendor(str, enum.Enum):
    CISCO_IOS = "cisco_ios"
    CISCO_NXOS = "cisco_nxos"
    CISCO_ASA = "cisco_asa"
    JUNIPER_JUNOS = "juniper_junos"
    ARISTA_EOS = "arista_eos"
    HUAWEI = "huawei"
    H3C = "h3c"
    FORTINET = "fortinet"
    PALO_ALTO = "palo_alto"
    CHECK_POINT = "check_point"
    ELTEX = "eltex"
    MIKROTIK = "mikrotik"
    USERGATE = "usergate"
    CONTINENT = "continent"
    QTECH = "qtech"
    GENERIC = "generic"


class OutboxStatus(str, enum.Enum):
    PENDING = "pending"
    DISPATCHING = "dispatching"
    SENT = "sent"
    FAILED = "failed"
    CANCELLED = "cancelled"


class DeadLetterStatus(str, enum.Enum):
    PENDING = "pending"
    REPLAYED = "replayed"
    DISCARDED = "discarded"


class UserRole(str, enum.Enum):
    ADMIN = "admin"
    OPERATOR = "operator"
    AUDITOR = "auditor"
    SECURITY_APPROVER = "security_approver"


class CredentialType(str, enum.Enum):
    SSH_PASSWORD = "ssh_password"
    SSH_KEY = "ssh_key"
    WINRM = "winrm"
    ANSIBLE_VAULT = "ansible_vault"
    SNMP_V2C = "snmp_v2c"
    SNMP_V3 = "snmp_v3"


class NotificationChannelType(str, enum.Enum):
    EMAIL = "email"
    WEBHOOK = "webhook"
    SLACK = "slack"
    TEAMS = "teams"
    TELEGRAM = "telegram"
    SIEM = "siem"


class NotificationEventType(str, enum.Enum):
    RUN_FAILED = "run_failed"
    RUN_COMPLETED = "run_completed"
    RUN_STALE = "run_stale"
    DISPATCH_FAILED = "dispatch_failed"
    WORKER_HEARTBEAT_STALE = "worker_heartbeat_stale"
    WORKER_HEARTBEAT_RECOVERED = "worker_heartbeat_recovered"
    COMPLIANCE_REGRESSED = "compliance_regressed"
    WAIVER_EXPIRING = "waiver_expiring"
    AUDIT_EVENT = "audit_event"
    AUDIT_FAILED = "audit_failed"
    FINDING_FAILED = "finding_failed"
    FINDING_REGRESSED = "finding_regressed"
    FINDING_RESOLVED = "finding_resolved"
    INVENTORY_HOST_NEW = "inventory_host_new"
    INVENTORY_PORT_NEW = "inventory_port_new"


class ScheduledReportFormat(str, enum.Enum):
    HTML = "html"
    PDF = "pdf"
    BOTH = "both"


class ScheduledReportDelivery(str, enum.Enum):
    EMAIL = "email"
    S3 = "s3"


class AuditFlowStatus(str, enum.Enum):
    PENDING = "pending"
    SCANNING = "scanning"
    READY = "ready"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
