from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from secaudit_core.base import Base
from secaudit_core.enums import (
    AssetIdentityKind,
    AuditFlowStatus,
    CategoryType,
    CheckStatus,
    CredentialType,
    ExecutionType,
    JobScope,
    JobStatus,
    NetworkCheckMode,
    NetworkVendor,
    NotificationChannelType,
    OutboxStatus,
    DeadLetterStatus,
    PlaybookKind,
    ScriptKind,
    UserRole,
    ScheduledReportDelivery,
    ScheduledReportFormat,
    WaiverStatus,
)

# PostgreSQL native enum type names (lowercase, matching SQLAlchemy defaults).
_PG_ENUM_KW = {"native_enum": True}


def _pg_str_enum(enum_cls, name: str) -> Enum:
    return Enum(
        enum_cls,
        name=name,
        values_callable=lambda choices: [item.value for item in choices],
        create_constraint=False,
        native_enum=True,
        create_type=False,
    )


class Category(Base):
    __tablename__ = "categories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    category_type: Mapped[CategoryType] = mapped_column(
        Enum(CategoryType, name="categorytype", **_PG_ENUM_KW), nullable=False
    )
    description: Mapped[str | None] = mapped_column(Text)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("categories.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    parent: Mapped["Category | None"] = relationship(remote_side=[id], back_populates="children")
    children: Mapped[list["Category"]] = relationship(back_populates="parent")
    profiles: Mapped[list["Profile"]] = relationship(back_populates="category")


class Profile(Base):
    __tablename__ = "profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_name: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    version: Mapped[str] = mapped_column(String(32), default="1.0")
    summary: Mapped[str | None] = mapped_column(Text)
    category_id: Mapped[int | None] = mapped_column(ForeignKey("categories.id"))
    package_path: Mapped[str | None] = mapped_column(String(512))
    source_format: Mapped[str] = mapped_column(String(32), default="custom", nullable=False)
    profile_family: Mapped[str | None] = mapped_column(String(32))
    scap_profile_id: Mapped[str | None] = mapped_column(String(256))
    profile_title: Mapped[str | None] = mapped_column(String(512))
    benchmark_ref: Mapped[str | None] = mapped_column(String(512))
    os_name: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(64))
    os_vendor: Mapped[str | None] = mapped_column(String(128))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Declarations from the package variables.json. Empty until the package is synced.
    variable_schema: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # Cached at import/resync/rule edit so GET /profiles does not read package files.
    rules_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    category: Mapped["Category | None"] = relationship(back_populates="profiles")
    check_scripts: Mapped[list["CheckScript"]] = relationship(back_populates="profile")
    rules: Mapped[list["Rule"]] = relationship(back_populates="profile")
    remediation_jobs: Mapped[list["RemediationJob"]] = relationship(back_populates="profile")
    compliance_playbooks: Mapped[list["Playbook"]] = relationship(back_populates="profile")


class ProfileVersion(Base):
    """Immutable snapshot of the requirement set a run evaluates.

    ``requirement_ids`` is always explicit so a package resync cannot widen an
    existing version. A profile without versions evaluates every requirement.
    """

    __tablename__ = "profile_versions"
    __table_args__ = (
        UniqueConstraint("profile_id", "number", name="uq_profile_version_number"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(
        ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    label: Mapped[str | None] = mapped_column(String(128))
    requirement_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    # Frozen at create. Null means the package defaults from variable_schema.
    variable_values: Mapped[dict | None] = mapped_column(JSON)
    # At most one active version per profile; enforced by a partial unique index.
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Script file -> sha256 at the moment this version was captured.
    script_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class CheckScript(Base):
    __tablename__ = "check_scripts"
    __table_args__ = (
        # One active audit script and one active remediation script per profile.
        Index(
            "uq_check_script_primary",
            "profile_id",
            "script_kind",
            unique=True,
            postgresql_where=text("is_primary"),
            sqlite_where=text("is_primary"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    execution_type: Mapped[ExecutionType] = mapped_column(
        Enum(ExecutionType, name="executiontype", **_PG_ENUM_KW), nullable=False
    )
    script_file: Mapped[str] = mapped_column(String(512), nullable=False)
    script_kind: Mapped[ScriptKind] = mapped_column(
        Enum(ScriptKind, name="scriptkind", **_PG_ENUM_KW),
        default=ScriptKind.AUDIT,
        nullable=False,
    )
    # No primary script means every audit script of the job type runs (legacy behavior).
    is_primary: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    description: Mapped[str | None] = mapped_column(Text)

    profile: Mapped["Profile"] = relationship(back_populates="check_scripts")
    interpreter_rules: Mapped[list["InterpreterRule"]] = relationship(back_populates="check_script")


class CheckScriptVersion(Base):
    """Immutable snapshot of a check script write: content, hash, author, origin.

    Every path that writes a script file records a row here, so the executed
    content can always be traced back to who changed it and when.
    """

    __tablename__ = "check_script_versions"
    __table_args__ = (Index("ix_check_script_versions_script", "check_script_id", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_script_id: Mapped[int] = mapped_column(
        ForeignKey("check_scripts.id", ondelete="CASCADE"), nullable=False
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CheckOutput(Base):
    """One raw-output blob per (run, host): replaces per-rule duplication (R&D 3.3.4)."""

    __tablename__ = "check_outputs"
    __table_args__ = (
        UniqueConstraint("job_run_id", "host_id", name="uq_check_output_run_host"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_run_id: Mapped[int] = mapped_column(
        ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id"), nullable=False, index=True
    )
    output: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CollectorEnrollment(Base):
    """One offline collector download: binds its results to a per-collector trust root."""

    __tablename__ = "collector_enrollments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Random per-download secret; Windows launchers sign results with it (HMAC).
    token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    # Ed25519 public key generated on the isolated host, pinned at the first import.
    public_key: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CollectorImport(Base):
    """One accepted offline bundle; the unique key rejects replays of the same results."""

    __tablename__ = "collector_imports"
    __table_args__ = (
        UniqueConstraint("bundle_key", name="uq_collector_import_bundle"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    bundle_key: Mapped[str] = mapped_column(String(200), nullable=False)
    enrollment_id: Mapped[int | None] = mapped_column(
        ForeignKey("collector_enrollments.id", ondelete="SET NULL"), nullable=True, index=True
    )
    results_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    job_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True
    )
    imported_by: Mapped[str | None] = mapped_column(String(128))
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Rule(Base):
    """Profile check metadata. Not used for output parsing — see InterpreterRule."""

    __tablename__ = "rules"
    __table_args__ = (UniqueConstraint("profile_id", "tech_name", name="uq_profile_rule"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), nullable=False)
    tech_name: Mapped[str] = mapped_column(String(256), nullable=False)
    title: Mapped[str | None] = mapped_column(String(512))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(String(32))
    scap_rule_id: Mapped[str | None] = mapped_column(String(256))
    # RemediationRisk value; null = not assessed.
    remediation_risk: Mapped[str | None] = mapped_column(String(32))

    profile: Mapped["Profile"] = relationship(back_populates="rules")


class InterpreterRule(Base):
    __tablename__ = "interpreter_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_script_id: Mapped[int] = mapped_column(ForeignKey("check_scripts.id"), nullable=False)
    regex: Mapped[str] = mapped_column(String(512), nullable=False)
    extraction_type: Mapped[str] = mapped_column(String(32), default="SINGLE")
    tech_name: Mapped[str] = mapped_column(String(256), nullable=False)

    check_script: Mapped["CheckScript"] = relationship(back_populates="interpreter_rules")


class User(Base):
    """Platform users for local authentication (managed via /users admin API)."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(256), nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(256))
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="userrole", **_PG_ENUM_KW), default=UserRole.OPERATOR
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Incremented on password change so every previously issued JWT is rejected.
    token_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    totp_secret_encrypted: Mapped[str | None] = mapped_column(Text)
    # Bcrypt hashes of single-use recovery codes; plaintext is shown once at enrollment.
    mfa_recovery_codes_json: Mapped[list[str] | None] = mapped_column(JSON)
    # Empty lists mean the operator is not limited. Admin and auditor ignore these.
    access_sites: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    access_environments: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    access_tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)


class ApiKey(Base):
    """Scoped service-account API keys for CI/CD (Bearer sa_<prefix>_<secret>)."""

    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), unique=True, nullable=False, index=True)
    key_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))


class RelayAgent(Base):
    """Per-zone relay worker credentials (R&D §3.2.2)."""

    __tablename__ = "relay_agents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    zone: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    encrypted_signing_key: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active", server_default="active")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    actor_username: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_roles: Mapped[list[str] | None] = mapped_column(JSON)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128))
    resource_name: Mapped[str | None] = mapped_column(String(256))
    outcome: Mapped[str] = mapped_column(String(32), default="success", nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(512))
    metadata_json: Mapped[dict | None] = mapped_column(JSON)


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    channel_type: Mapped[NotificationChannelType] = mapped_column(
        _pg_str_enum(NotificationChannelType, "notificationchanneltype"),
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    events: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    config_json: Mapped[dict | None] = mapped_column(JSON)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class NotificationDelivery(Base):
    """One attempt to deliver one payload to one channel. Retries skip status=sent."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (
        Index("ix_notification_deliveries_dedupe", "target_key", "delivery_key"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int | None] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="SET NULL"), nullable=True, index=True
    )
    target_key: Mapped[str] = mapped_column(String(128), nullable=False)
    delivery_key: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class InboxNotification(Base):
    """In-app notice for run completion, run failure, and a waiver about to expire."""

    __tablename__ = "inbox_notifications"
    __table_args__ = (UniqueConstraint("dedupe_key", name="uq_inbox_notifications_dedupe"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(160), nullable=False)
    job_name: Mapped[str | None] = mapped_column(String(256))
    run_id: Mapped[int | None] = mapped_column(Integer)
    waiver_id: Mapped[int | None] = mapped_column(Integer)
    rule_name: Mapped[str | None] = mapped_column(String(256))
    days_left: Mapped[int | None] = mapped_column(Integer)
    href: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class InboxNotificationRead(Base):
    __tablename__ = "inbox_notification_reads"

    notification_id: Mapped[int] = mapped_column(
        ForeignKey("inbox_notifications.id", ondelete="CASCADE"), primary_key=True
    )
    user_sub: Mapped[str] = mapped_column(String(256), primary_key=True)
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    dismissed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, server_default="false")


class Credential(Base):
    __tablename__ = "credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    credential_type: Mapped[CredentialType] = mapped_column(
        Enum(CredentialType, name="credentialtype", **_PG_ENUM_KW), nullable=False
    )
    username: Mapped[str | None] = mapped_column(String(128))
    encrypted_secret: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_key_passphrase: Mapped[str | None] = mapped_column(Text)
    service_username: Mapped[str | None] = mapped_column(String(128))
    encrypted_service_secret: Mapped[str | None] = mapped_column(Text)
    become_method: Mapped[str | None] = mapped_column(String(32))
    become_username: Mapped[str | None] = mapped_column(String(128))
    encrypted_become_secret: Mapped[str | None] = mapped_column(Text)
    skip_become: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    snmp_priv_protocol: Mapped[str | None] = mapped_column(String(32))
    # WinRM only: ntlm (default), kerberos, credssp. NTLM stays the stored default.
    winrm_auth: Mapped[str] = mapped_column(String(16), nullable=False, default="ntlm", server_default="ntlm")
    description: Mapped[str | None] = mapped_column(Text)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    is_ephemeral: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    hostname: Mapped[str] = mapped_column(String(256), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=22)
    os_type: Mapped[str | None] = mapped_column(String(64))
    site: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    environment: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    criticality: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    # Execution zone (R&D §3.3.1): set = a relay worker in that segment runs the
    # host's checks; null = the central worker.
    zone: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("credentials.id", ondelete="SET NULL"))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Hypervisor power: "powered_off" drops the host from scheduled runs.
    power_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    is_ephemeral: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    ssh_host_key_fingerprint: Mapped[str | None] = mapped_column(String(128))
    ssh_known_hosts_entry: Mapped[str | None] = mapped_column(Text)
    network_vendor: Mapped[NetworkVendor | None] = mapped_column(
        _pg_str_enum(NetworkVendor, "networkvendor"), nullable=True
    )
    # cli/netmiko when empty. Also netconf, restconf, rest.
    network_transport: Mapped[str | None] = mapped_column(String(16), nullable=True)
    os_family: Mapped[str | None] = mapped_column(String(32), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    credential: Mapped["Credential | None"] = relationship()
    credential_links: Mapped[list["HostCredentialLink"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    tags: Mapped[list["HostTagLink"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    identities: Mapped[list["AssetIdentity"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class AssetIdentity(Base):
    """Stable hardware/software identity used to merge hosts when the IP changes."""

    __tablename__ = "asset_identities"
    __table_args__ = (
        UniqueConstraint("kind", "value", name="uq_asset_identity_kind_value"),
        Index("ix_asset_identities_host_id", "host_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[AssetIdentityKind] = mapped_column(
        _pg_str_enum(AssetIdentityKind, "assetidentitykind"),
        nullable=False,
    )
    value: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    host: Mapped["Host"] = relationship(back_populates="identities")


class InventoryScan(Base):
    __tablename__ = "inventory_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="jobstatus", **_PG_ENUM_KW), default=JobStatus.PENDING
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)
    hosts_found: Mapped[int] = mapped_column(Integer, default=0)
    hosts_created: Mapped[int] = mapped_column(Integer, default=0)
    nmap_flags: Mapped[str | None] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="nmap", server_default="nmap")
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("credentials.id", ondelete="SET NULL"))
    snmp_port: Mapped[int | None] = mapped_column(Integer)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    results: Mapped[list["InventoryScanResult"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class InventoryScanResult(Base):
    __tablename__ = "inventory_scan_results"
    __table_args__ = (UniqueConstraint("scan_id", "ip_address", name="uq_inventory_scan_result"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("inventory_scans.id", ondelete="CASCADE"), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    resolved_hostname: Mapped[str | None] = mapped_column(String(256))
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id"))
    open_ports: Mapped[str | None] = mapped_column(Text)
    platform_hint: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    scan: Mapped["InventoryScan"] = relationship(back_populates="results")
    host: Mapped["Host | None"] = relationship()


class DirectorySource(Base):
    """Read-only AD/LDAP connection used to import computer objects."""

    __tablename__ = "directory_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    server: Mapped[str] = mapped_column(String(256), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=389)
    use_ssl: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    start_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    base_dn: Mapped[str] = mapped_column(String(512), nullable=False)
    bind_dn: Mapped[str] = mapped_column(String(512), nullable=False)
    encrypted_bind_password: Mapped[str] = mapped_column(Text, nullable=False)
    enabled_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    map_ou_to_site: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    import_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    computer_filter: Mapped[str | None] = mapped_column(String(512), nullable=True)
    ou_field_map: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    cron_expression: Mapped[str | None] = mapped_column(String(128))
    is_scheduled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    missing_host_policy: Mapped[str] = mapped_column(
        String(16), nullable=False, default="none", server_default="none"
    )
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    syncs: Mapped[list["DirectorySync"]] = relationship(
        back_populates="source", cascade="all, delete-orphan"
    )


class DirectorySync(Base):
    __tablename__ = "directory_syncs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("directory_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="jobstatus", **_PG_ENUM_KW), default=JobStatus.PENDING
    )
    hosts_found: Mapped[int] = mapped_column(Integer, default=0)
    hosts_created: Mapped[int] = mapped_column(Integer, default=0)
    hosts_updated: Mapped[int] = mapped_column(Integer, default=0)
    hosts_matched: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    source: Mapped["DirectorySource"] = relationship(back_populates="syncs")


class InventorySource(Base):
    """Read-only inventory connector: FreeIPA, ALD Pro, NetBox, Proxmox, vSphere."""

    __tablename__ = "inventory_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    username: Mapped[str | None] = mapped_column(String(256), nullable=True)
    encrypted_secret: Mapped[str] = mapped_column(Text, nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    cron_expression: Mapped[str | None] = mapped_column(String(128))
    is_scheduled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    syncs: Mapped[list["InventorySourceSync"]] = relationship(
        back_populates="source", cascade="all, delete-orphan"
    )


class InventorySourceSync(Base):
    __tablename__ = "inventory_source_syncs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("inventory_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="jobstatus", **_PG_ENUM_KW), default=JobStatus.PENDING
    )
    hosts_found: Mapped[int] = mapped_column(Integer, default=0)
    hosts_created: Mapped[int] = mapped_column(Integer, default=0)
    hosts_updated: Mapped[int] = mapped_column(Integer, default=0)
    hosts_matched: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    source: Mapped["InventorySource"] = relationship(back_populates="syncs")


class TaskOutbox(Base):
    __tablename__ = "task_outbox"
    __table_args__ = (
        UniqueConstraint("celery_task_id", name="uq_task_outbox_celery_task_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_name: Mapped[str] = mapped_column(String(256), nullable=False)
    args_json: Mapped[str] = mapped_column(Text, nullable=False)
    kwargs_json: Mapped[str | None] = mapped_column(Text)
    queue: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[OutboxStatus] = mapped_column(
        Enum(OutboxStatus, name="outboxstatus", **_PG_ENUM_KW), default=OutboxStatus.PENDING
    )
    callback_kind: Mapped[str | None] = mapped_column(String(32))
    callback_ref_id: Mapped[int | None] = mapped_column(Integer)
    celery_task_id: Mapped[str | None] = mapped_column(String(128))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    dispatch_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TaskDeadLetter(Base):
    __tablename__ = "task_dead_letters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    celery_task_id: Mapped[str | None] = mapped_column(String(128), index=True)
    task_name: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    queue: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    args_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    kwargs_json: Mapped[str | None] = mapped_column(Text)
    exception_type: Mapped[str | None] = mapped_column(String(256))
    exception_message: Mapped[str | None] = mapped_column(Text)
    traceback_text: Mapped[str | None] = mapped_column(Text)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[DeadLetterStatus] = mapped_column(
        Enum(DeadLetterStatus, name="deadletterstatus", **_PG_ENUM_KW),
        default=DeadLetterStatus.PENDING,
        index=True,
    )
    replay_task_id: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    replayed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    discarded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class HostCredentialLink(Base):
    __tablename__ = "host_credentials"

    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    credential_id: Mapped[int] = mapped_column(
        ForeignKey("credentials.id", ondelete="CASCADE"), primary_key=True
    )
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    host: Mapped["Host"] = relationship(back_populates="credential_links")
    credential: Mapped["Credential"] = relationship()


class HostTag(Base):
    __tablename__ = "host_tags"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    hosts: Mapped[list["HostTagLink"]] = relationship(
        back_populates="tag", cascade="all, delete-orphan"
    )


class HostTagLink(Base):
    __tablename__ = "host_tag_links"

    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    tag_id: Mapped[int] = mapped_column(ForeignKey("host_tags.id", ondelete="CASCADE"), primary_key=True)

    host: Mapped["Host"] = relationship(back_populates="tags")
    tag: Mapped["HostTag"] = relationship(back_populates="hosts")


class Playbook(Base):
    __tablename__ = "playbooks"
    __table_args__ = (
        Index(
            "uq_playbooks_compliance_profile",
            "profile_id",
            unique=True,
            postgresql_where=text("kind = 'compliance_template' AND profile_id IS NOT NULL"),
            sqlite_where=text("kind = 'compliance_template' AND profile_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    kind: Mapped[PlaybookKind] = mapped_column(
        _pg_str_enum(PlaybookKind, "playbookkind"),
        default=PlaybookKind.USER,
        nullable=False,
    )
    profile_id: Mapped[int | None] = mapped_column(
        ForeignKey("profiles.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    scope: Mapped[JobScope] = mapped_column(
        _pg_str_enum(JobScope, "jobscope"),
        default=JobScope.STANDARD,
        nullable=False,
    )
    # linux | windows | unix | network — UI platform tab (orthogonal to JobScope for standard).
    platform: Mapped[str] = mapped_column(String(16), default="linux", nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    profile: Mapped["Profile | None"] = relationship(back_populates="compliance_playbooks")


class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id"), nullable=True)
    profile_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("profile_versions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    playbook_id: Mapped[int | None] = mapped_column(ForeignKey("playbooks.id"), nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    enforce_host_owner_scope: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    cron_expression: Mapped[str | None] = mapped_column(String(128))
    execution_type: Mapped[ExecutionType | None] = mapped_column(
        Enum(ExecutionType, name="executiontype", create_constraint=False, native_enum=True),
        nullable=True,
    )
    dynamic_filter: Mapped[dict | None] = mapped_column(JSON)
    is_scheduled: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    baseline_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"))
    webhook_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    encrypted_webhook_url: Mapped[str | None] = mapped_column(Text)
    webhook_events: Mapped[list | None] = mapped_column(JSON)
    # Opt-in auto-enforce (R&D §3.2.3): rule tech names remediated automatically
    # after a completed scheduled run. Empty list + disabled flag = off.
    auto_enforce_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    auto_enforce_rules: Mapped[list | None] = mapped_column(JSON)
    scope: Mapped[JobScope] = mapped_column(
        _pg_str_enum(JobScope, "jobscope"),
        default=JobScope.STANDARD,
        nullable=False,
    )
    network_check_mode: Mapped[NetworkCheckMode | None] = mapped_column(
        _pg_str_enum(NetworkCheckMode, "networkcheckmode"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    profile: Mapped["Profile"] = relationship()
    baseline_run: Mapped["JobRun | None"] = relationship(foreign_keys=[baseline_run_id])
    runs: Mapped[list["JobRun"]] = relationship(
        back_populates="job",
        foreign_keys="JobRun.job_id",
    )
    job_hosts: Mapped[list["JobHost"]] = relationship(back_populates="job", cascade="all, delete-orphan")
    job_profiles: Mapped[list["JobProfile"]] = relationship(
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="JobProfile.position",
    )


class JobHost(Base):
    __tablename__ = "job_hosts"

    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)

    job: Mapped["Job"] = relationship(back_populates="job_hosts")
    host: Mapped["Host"] = relationship()


class JobProfile(Base):
    """Extra audit profiles for one job. jobs.profile_id stays the first profile."""

    __tablename__ = "job_profiles"
    __table_args__ = (UniqueConstraint("job_id", "profile_id", name="uq_job_profile"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False)
    profile_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("profile_versions.id", ondelete="SET NULL"), nullable=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    job: Mapped["Job"] = relationship(back_populates="job_profiles")


class JobRun(Base):
    __tablename__ = "job_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id"), nullable=False, index=True)
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="jobstatus", create_constraint=False, native_enum=True),
        default=JobStatus.PENDING,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Comma-separated ids: the run's task plus chord shard ids for sharded runs.
    celery_task_id: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    check_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    profile_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Explicit host set for this run. Null until the worker snapshots targets (full run)
    # or the API sets a partial restart subset. Never mutates job_hosts / dynamic_filter.
    host_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)
    is_partial: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    subset_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # Execution zone (R&D §3.3.1): set = this run is claimed by the zone relay
    # through the /relay API, never dispatched to the central worker.
    zone: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # How the results entered the platform: collector_signed / collector_token /
    # collector_unverified for offline imports; null for regular runs.
    ingress: Mapped[str | None] = mapped_column(String(32), nullable=True)
    source_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Denormalised check counters; null until backfilled / written at run completion.
    pass_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fail_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    skip_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    check_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hosts_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hosts_done: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hosts_failed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Set when this run checks a profile other than jobs.profile_id.
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    job: Mapped["Job"] = relationship(back_populates="runs", foreign_keys=[job_id])
    check_results: Mapped[list["CheckResult"]] = relationship(back_populates="job_run")
    run_hosts: Mapped[list["JobRunHost"]] = relationship(
        back_populates="job_run",
        passive_deletes="all",
    )


class JobRunHost(Base):
    """Per-host progress for one job run. JobHost is the job's target set, not this."""

    __tablename__ = "job_run_hosts"

    job_run_id: Mapped[int] = mapped_column(
        ForeignKey("job_runs.id", ondelete="CASCADE"), primary_key=True
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")

    job_run: Mapped["JobRun"] = relationship(back_populates="run_hosts")
    host: Mapped["Host"] = relationship()


class ReportArtifact(Base):
    __tablename__ = "report_artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_run_id: Mapped[int] = mapped_column(
        ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    locale: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    file_path: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CheckResult(Base):
    __tablename__ = "check_results"
    __table_args__ = (
        UniqueConstraint(
            "job_run_id",
            "host_id",
            "rule_tech_name",
            name="uq_check_result_run_host_rule",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_run_id: Mapped[int] = mapped_column(ForeignKey("job_runs.id"), nullable=False, index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), nullable=False, index=True)
    rule_tech_name: Mapped[str] = mapped_column(String(256), nullable=False)
    # Raw script output lives in check_outputs (R&D 3.3.4); legacy runs keep the
    # inline raw_output column filled.
    output_id: Mapped[int | None] = mapped_column(
        ForeignKey("check_outputs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    status: Mapped[CheckStatus] = mapped_column(
        Enum(CheckStatus, name="checkstatus", **_PG_ENUM_KW), nullable=False
    )
    message: Mapped[str | None] = mapped_column(Text)
    raw_output: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)

    job_run: Mapped["JobRun"] = relationship(back_populates="check_results")
    host: Mapped["Host"] = relationship()


class ComplianceWaiver(Base):
    __tablename__ = "compliance_waivers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), nullable=False, index=True)
    rule_tech_name: Mapped[str] = mapped_column(String(256), nullable=False)
    rule_tech_names: Mapped[list | None] = mapped_column(JSON)
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id"), nullable=True, index=True)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id"), nullable=True, index=True)
    scope_site: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope_environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope_tag: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    change_ticket: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    status: Mapped[WaiverStatus] = mapped_column(
        Enum(WaiverStatus, name="waiverstatus", **_PG_ENUM_KW),
        nullable=False,
        default=WaiverStatus.PENDING,
        index=True,
    )
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(128))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rejected_by: Mapped[str | None] = mapped_column(String(128))
    rejected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rejection_reason: Mapped[str | None] = mapped_column(Text)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    profile: Mapped["Profile"] = relationship()
    host: Mapped["Host | None"] = relationship()
    job: Mapped["Job | None"] = relationship()


class FindingCampaign(Base):
    """One finding chased to closure: a profile rule, a scope, an owner, a status.

    Progress is computed from the latest CheckResult of the rule per host in
    scope — no dedicated scorecard rows (R&D §3.2.4).
    """

    __tablename__ = "finding_campaigns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), nullable=False, index=True)
    rule_tech_name: Mapped[str] = mapped_column(String(256), nullable=False)
    scope_site: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope_environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope_tags: Mapped[list | None] = mapped_column(JSON)
    # open | in_progress | closed
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open", server_default="open")
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    profile: Mapped["Profile"] = relationship()


class RemediationJob(Base):
    __tablename__ = "remediation_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), nullable=False)
    remediation_script_id: Mapped[int | None] = mapped_column(ForeignKey("check_scripts.id"), nullable=True)
    execution_type: Mapped[ExecutionType] = mapped_column(
        Enum(ExecutionType, name="executiontype", create_constraint=False, native_enum=True),
        nullable=False,
    )
    dynamic_filter: Mapped[dict | None] = mapped_column(JSON)
    cron_expression: Mapped[str | None] = mapped_column(String(128))
    is_scheduled: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    enforce_host_owner_scope: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    webhook_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    encrypted_webhook_url: Mapped[str | None] = mapped_column(Text)
    webhook_events: Mapped[list | None] = mapped_column(JSON)
    scope: Mapped[JobScope] = mapped_column(
        _pg_str_enum(JobScope, "jobscope"),
        default=JobScope.STANDARD,
        nullable=False,
    )
    source_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    workflow_reaudit_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True
    )
    # Optional rule-scoped remediation (rule_tech_name list). Empty/null = all scripts.
    rule_tech_names: Mapped[list | None] = mapped_column(JSON)
    check_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Re-audit after remediation ships enabled (R&D 3.3.7).
    auto_recheck_failed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    canary_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    canary_environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    canary_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    canary_stop_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    profile: Mapped["Profile"] = relationship(back_populates="remediation_jobs")
    remediation_script: Mapped["CheckScript | None"] = relationship()
    runs: Mapped[list["RemediationRun"]] = relationship(back_populates="remediation_job")
    job_hosts: Mapped[list["RemediationJobHost"]] = relationship(
        back_populates="remediation_job", cascade="all, delete-orphan"
    )
    profiles: Mapped[list["RemediationJobProfile"]] = relationship(
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="RemediationJobProfile.position",
    )


class RemediationJobProfile(Base):
    """Extra remediation profiles. remediation_jobs.profile_id stays the first."""

    __tablename__ = "remediation_job_profiles"
    __table_args__ = (UniqueConstraint("job_id", "profile_id", name="uq_remediation_job_profile"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False)
    remediation_script_id: Mapped[int | None] = mapped_column(
        ForeignKey("check_scripts.id", ondelete="SET NULL"), nullable=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    job: Mapped["RemediationJob"] = relationship(back_populates="profiles")


class RemediationJobHost(Base):
    __tablename__ = "remediation_job_hosts"

    remediation_job_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_jobs.id", ondelete="CASCADE"), primary_key=True
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)

    remediation_job: Mapped["RemediationJob"] = relationship(back_populates="job_hosts")
    host: Mapped["Host"] = relationship()


class RemediationRun(Base):
    __tablename__ = "remediation_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remediation_job_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_jobs.id"), nullable=False, index=True
    )
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="jobstatus", create_constraint=False, native_enum=True),
        default=JobStatus.PENDING,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Comma-separated ids: the run's task plus chord shard ids for sharded runs.
    celery_task_id: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    change_ticket: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True)
    remediation_script_id: Mapped[int | None] = mapped_column(
        ForeignKey("check_scripts.id", ondelete="SET NULL"), nullable=True
    )
    # none | skipped | ok | failed
    backup_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="none", server_default="none"
    )
    rollback_results_json: Mapped[dict | None] = mapped_column(JSON)
    # Set on a canary wave. Null host_ids means the whole job target list.
    host_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)
    wave_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    wave_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    wave_plan: Mapped[list | None] = mapped_column(JSON, nullable=True)
    canary_stopped: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error_host_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    remediation_job: Mapped["RemediationJob"] = relationship(back_populates="runs")
    results: Mapped[list["RemediationResult"]] = relationship(back_populates="remediation_run")
    backup_artifacts: Mapped[list["RemediationBackupArtifact"]] = relationship(
        back_populates="remediation_run", cascade="all, delete-orphan"
    )
    approvals: Mapped[list["RemediationApproval"]] = relationship(
        back_populates="remediation_run", cascade="all, delete-orphan", order_by="RemediationApproval.id"
    )

    @property
    def approval(self) -> "RemediationApproval | None":
        # Loaded rows only: an unloaded relationship would lazy-load, which async sessions forbid.
        approvals = self.__dict__.get("approvals")
        return approvals[-1] if approvals else None


class RemediationApproval(Base):
    """Four-eyes decision on a remediation run (kind=run) or on rolling it back (kind=rollback)."""

    __tablename__ = "remediation_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remediation_run_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="run")
    # Rollback scope; null = the whole run.
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))
    # pending | approved | rejected
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", index=True
    )
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    change_ticket: Mapped[str | None] = mapped_column(String(128))
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    remediation_run: Mapped["RemediationRun"] = relationship(back_populates="approvals")


class RemediationBackupArtifact(Base):
    """Encrypted pre-remediation snapshot for one path/key/config on one host."""

    __tablename__ = "remediation_backup_artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remediation_run_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    platform: Mapped[str] = mapped_column(String(16), nullable=False)  # linux | windows | network
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # file | registry | running_config
    path_or_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    encrypted_blob: Mapped[str | None] = mapped_column(Text)
    storage_ref: Mapped[str | None] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    remediation_run: Mapped["RemediationRun"] = relationship(back_populates="backup_artifacts")
    host: Mapped["Host"] = relationship()


class MaintenanceWindow(Base):
    """Weekly change window by site/environment. Outside the window remediation is blocked."""

    __tablename__ = "maintenance_windows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    environment: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Comma-separated weekday numbers 0=Mon .. 6=Sun (ISO), e.g. "0,1,2,3,4"
    days_of_week: Mapped[str] = mapped_column(String(32), nullable=False, default="0,1,2,3,4")
    start_time: Mapped[str] = mapped_column(String(8), nullable=False, default="00:00")  # HH:MM local
    end_time: Mapped[str] = mapped_column(String(8), nullable=False, default="23:59")
    tz: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class RemediationResult(Base):
    __tablename__ = "remediation_results"
    __table_args__ = (
        UniqueConstraint(
            "remediation_run_id",
            "host_id",
            "script_name",
            "rule_tech_name",
            name="uq_remediation_result_run_host_script_rule",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remediation_run_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_runs.id"), nullable=False, index=True
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), nullable=False, index=True)
    script_name: Mapped[str] = mapped_column(String(256), nullable=False)
    # Empty string = script-level row (legacy / no per-rule JSONL).
    rule_tech_name: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    status: Mapped[CheckStatus] = mapped_column(
        Enum(CheckStatus, name="checkstatus", create_constraint=False, native_enum=True),
        nullable=False,
    )
    message: Mapped[str | None] = mapped_column(Text)
    raw_output: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    remediation_run: Mapped["RemediationRun"] = relationship(back_populates="results")
    host: Mapped["Host"] = relationship()


class NetworkDeviceConfig(Base):
    __tablename__ = "network_device_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True)
    vendor: Mapped[NetworkVendor] = mapped_column(
        _pg_str_enum(NetworkVendor, "networkvendor"),
        nullable=False,
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    owner_sub: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    job: Mapped["Job"] = relationship()
    host: Mapped["Host | None"] = relationship()


class NetworkRemediationConfig(Base):
    __tablename__ = "network_remediation_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remediation_run_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True)
    vendor: Mapped[NetworkVendor] = mapped_column(
        _pg_str_enum(NetworkVendor, "networkvendor"),
        nullable=False,
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    remediation_run: Mapped["RemediationRun"] = relationship()
    host: Mapped["Host | None"] = relationship()


class ScheduledReport(Base):
    __tablename__ = "scheduled_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), nullable=True)
    scope_site: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope_environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True)
    cron_expression: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    report_format: Mapped[ScheduledReportFormat] = mapped_column(
        _pg_str_enum(ScheduledReportFormat, "scheduledreportformat"),
        nullable=False,
        default=ScheduledReportFormat.PDF,
    )
    delivery_type: Mapped[ScheduledReportDelivery] = mapped_column(
        _pg_str_enum(ScheduledReportDelivery, "scheduledreportdelivery"),
        nullable=False,
    )
    config_json: Mapped[dict | None] = mapped_column(JSON)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)
    last_delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_delivered_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("job_runs.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    job: Mapped["Job | None"] = relationship()
    profile: Mapped["Profile | None"] = relationship()
    last_delivered_run: Mapped["JobRun | None"] = relationship(foreign_keys=[last_delivered_run_id])


class ScheduledReportDeliveryAttempt(Base):
    """Durable claim for scheduled report delivery (idempotency)."""

    __tablename__ = "scheduled_report_delivery_attempts"
    __table_args__ = (
        UniqueConstraint("schedule_id", "delivery_key", name="uq_scheduled_report_delivery_key"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    schedule_id: Mapped[int] = mapped_column(
        ForeignKey("scheduled_reports.id", ondelete="CASCADE"), nullable=False, index=True
    )
    delivery_key: Mapped[str] = mapped_column(String(256), nullable=False)
    job_run_id: Mapped[int] = mapped_column(ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="claimed")
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    schedule: Mapped["ScheduledReport"] = relationship()
    job_run: Mapped["JobRun"] = relationship()


class JobTemplate(Base):
    __tablename__ = "job_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="SET NULL"))
    playbook_id: Mapped[int | None] = mapped_column(ForeignKey("playbooks.id", ondelete="SET NULL"))
    execution_type: Mapped[ExecutionType | None] = mapped_column(
        Enum(ExecutionType, name="executiontype", create_constraint=False, native_enum=True),
        nullable=True,
    )
    dynamic_filter: Mapped[dict | None] = mapped_column(JSON)
    cron_expression: Mapped[str | None] = mapped_column(String(128))
    is_scheduled: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    profile: Mapped["Profile | None"] = relationship()
    playbook: Mapped["Playbook | None"] = relationship()
    template_hosts: Mapped[list["JobTemplateHost"]] = relationship(
        back_populates="template", cascade="all, delete-orphan"
    )


class JobTemplateHost(Base):
    __tablename__ = "job_template_hosts"

    template_id: Mapped[int] = mapped_column(
        ForeignKey("job_templates.id", ondelete="CASCADE"), primary_key=True
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)

    template: Mapped["JobTemplate"] = relationship(back_populates="template_hosts")
    host: Mapped["Host"] = relationship()


class AuditFlowTemplate(Base):
    """Saved AuditFlow session: targets + encrypted creds + optional cron."""

    __tablename__ = "audit_flow_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    targets_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # Tag and site rule. Resolved to hosts when a run starts, not stored as IPs.
    inventory_scope_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Encrypted credential snapshots (ciphertext), never returned as plaintext.
    credentials_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    save_to_inventory: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    cron_expression: Mapped[str | None] = mapped_column(String(128))
    is_scheduled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # After scan reaches READY, launch compliance for auto-selected (high-confidence) hosts.
    auto_execute: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class AuditFlowRun(Base):
    __tablename__ = "audit_flow_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    status: Mapped[AuditFlowStatus] = mapped_column(
        _pg_str_enum(AuditFlowStatus, "auditflowstatus"),
        default=AuditFlowStatus.PENDING,
        nullable=False,
    )
    targets_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    error_message: Mapped[str | None] = mapped_column(Text)
    owner_sub: Mapped[str | None] = mapped_column(String(256), index=True)
    hosts_found: Mapped[int] = mapped_column(Integer, default=0)
    save_to_inventory: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    template_id: Mapped[int | None] = mapped_column(
        ForeignKey("audit_flow_templates.id", ondelete="SET NULL"), index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    template: Mapped["AuditFlowTemplate | None"] = relationship()
    credentials: Mapped[list["AuditFlowCredential"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    hosts: Mapped[list["AuditFlowHost"]] = relationship(
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="AuditFlowHost.id",
    )


class AuditFlowCredential(Base):
    __tablename__ = "audit_flow_credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("audit_flow_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_type: Mapped[CredentialType] = mapped_column(
        Enum(CredentialType, name="credentialtype", create_constraint=False, native_enum=True),
        nullable=False,
    )
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    encrypted_secret: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_key_passphrase: Mapped[str | None] = mapped_column(Text)
    service_username: Mapped[str | None] = mapped_column(String(128))
    encrypted_service_secret: Mapped[str | None] = mapped_column(Text)
    skip_become: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    run: Mapped["AuditFlowRun"] = relationship(back_populates="credentials")


class AuditFlowHost(Base):
    __tablename__ = "audit_flow_hosts"
    __table_args__ = (UniqueConstraint("run_id", "ip_address", name="uq_audit_flow_host_ip"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("audit_flow_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(256))
    platform: Mapped[str | None] = mapped_column(String(16))
    os_guess: Mapped[str | None] = mapped_column(String(256))
    open_ports: Mapped[str | None] = mapped_column(Text)
    nmap_services: Mapped[str | None] = mapped_column(Text)
    credential_id: Mapped[int | None] = mapped_column(
        ForeignKey("audit_flow_credentials.id", ondelete="SET NULL")
    )
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="SET NULL"))
    profile_name: Mapped[str | None] = mapped_column(String(256))
    confidence: Mapped[int] = mapped_column(Integer, default=0)
    alternatives_json: Mapped[list | None] = mapped_column(JSON)
    match_hints_json: Mapped[list | None] = mapped_column(JSON)
    extra_profiles_json: Mapped[list | None] = mapped_column(JSON)
    extra_runs_json: Mapped[list | None] = mapped_column(JSON)
    selected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    skip_reason: Mapped[str | None] = mapped_column(String(64))
    skip_detail: Mapped[str | None] = mapped_column(Text)
    ssh_host_key_fingerprint: Mapped[str | None] = mapped_column(String(128))
    ssh_known_hosts_entry: Mapped[str | None] = mapped_column(Text)
    ephemeral_host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))
    ephemeral_credential_id: Mapped[int | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="SET NULL")
    )
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    run: Mapped["AuditFlowRun"] = relationship(back_populates="hosts")
    credential: Mapped["AuditFlowCredential | None"] = relationship()
    profile: Mapped["Profile | None"] = relationship()


class AuditMapLayout(Base):
    """Per-user node positions. A layout never creates a host."""

    __tablename__ = "audit_map_layouts"
    __table_args__ = (
        UniqueConstraint("owner_sub", "host_id", "view", name="uq_audit_map_layout_owner_host_view"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_sub: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    view: Mapped[str] = mapped_column(String(32), nullable=False, default="network", server_default="network")
    x: Mapped[float] = mapped_column(Float, nullable=False)
    y: Mapped[float] = mapped_column(Float, nullable=False)


class AuditMapService(Base):
    """Operator-confirmed service on an existing host. Scan ports are not copied here."""

    __tablename__ = "audit_map_services"
    __table_args__ = (UniqueConstraint("host_id", "port", name="uq_audit_map_service_host_port"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)


class CveFeedEntry(Base):
    """Customer-supplied CVE reference for a rule or profile package.

    This is not a vulnerability scan result and does not affect check status.
    """

    __tablename__ = "cve_feed_entries"
    __table_args__ = (
        UniqueConstraint(
            "cve_id",
            "requirement_id",
            "profile_name",
            name="uq_cve_feed_entry",
        ),
        CheckConstraint(
            "requirement_id <> '' OR profile_name <> ''",
            name="ck_cve_feed_entry_target",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    requirement_id: Mapped[str] = mapped_column(String(128), nullable=False, default="", server_default="")
    profile_name: Mapped[str] = mapped_column(String(256), nullable=False, default="", server_default="")
    summary: Mapped[str | None] = mapped_column(Text)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AuditMapEdge(Base):
    """Manual 'checked together' link between two services. Not a host and not a cable."""

    __tablename__ = "audit_map_edges"
    __table_args__ = (
        UniqueConstraint(
            "source_host_id",
            "source_port",
            "target_host_id",
            "target_port",
            name="uq_audit_map_edge_endpoints",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    source_port: Mapped[int] = mapped_column(Integer, nullable=False)
    target_host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    target_port: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(256))


class AagProviderConfig(Base):
    """Saved AAG providers. One selected row is the working provider.

    Task screens read the selected row. The external API key is stored encrypted
    and is never returned, logged, or written to call artifacts.
    """

    __tablename__ = "aag_provider_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(16), nullable=False, default="none", server_default="none")
    # Admin switch from the Connection screen. Off until an administrator saves it on.
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # The working provider. Other saved rows stay offline.
    selected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    internal_base_url: Mapped[str | None] = mapped_column(String(2048))
    external_base_url: Mapped[str | None] = mapped_column(String(2048))
    model_name: Mapped[str | None] = mapped_column(String(256))
    encrypted_external_key: Mapped[str | None] = mapped_column(Text)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=7200, server_default="7200", nullable=False)
    max_tokens: Mapped[int] = mapped_column(Integer, default=2000, server_default="2000", nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(256))
    last_test_ok: Mapped[bool | None] = mapped_column(Boolean)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class AagCallLog(Base):
    """AAG provider call journal without prompts and without keys.

    The row records where a request went and how it ended. It never stores the
    prompt, the model text, or the API key.
    """

    __tablename__ = "aag_call_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    target_host: Mapped[str | None] = mapped_column(String(512))
    model_name: Mapped[str | None] = mapped_column(String(256))
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str | None] = mapped_column(String(16))
    draft_type: Mapped[str | None] = mapped_column(String(32))
    outcome: Mapped[str] = mapped_column(String(16), nullable=False, default="ok", server_default="ok")
    error_code: Mapped[str | None] = mapped_column(String(32))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    run_id: Mapped[int | None] = mapped_column(Integer)
    in_perimeter: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    token_count: Mapped[int | None] = mapped_column(Integer)
    created_by: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )


class AagArtifact(Base):
    """One AAG task result, stored apart from job results.

    The prompt stored here is already redacted. The external API key is never
    written on this row. A failure here does not change a compliance run.
    """

    __tablename__ = "aag_artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", server_default="pending")
    requested_by: Mapped[str | None] = mapped_column(String(256))
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    model_name: Mapped[str | None] = mapped_column(String(256))
    target_host: Mapped[str | None] = mapped_column(String(512))
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    response_text: Mapped[str | None] = mapped_column(Text)
    citations_json: Mapped[dict | None] = mapped_column(JSON)
    meta_json: Mapped[dict | None] = mapped_column(JSON)
    run_id: Mapped[int | None] = mapped_column(Integer, index=True)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
