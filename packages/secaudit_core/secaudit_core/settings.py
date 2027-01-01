from pydantic_settings import BaseSettings, SettingsConfigDict


class SecAuditSettings(BaseSettings):
    """Base settings shared by API and workers."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    app_version: str = "2.3.0"
    secret_key: str = "dev-secret-key"

    # Data-at-rest encryption backend: fernet (dev), vault (Transit), aws_kms (BYO-KMS).
    secrets_backend: str = "fernet"
    secrets_fernet_allowed_in_production: bool = False
    # Dedicated key material for secret encryption (former R&D 3.2.4): independent
    # from SECRET_KEY, so rotating it never invalidates sessions or tokens.
    secrets_key: str = ""
    # Comma-separated previous key materials; decryption-only, used during rotation.
    secrets_key_previous: str = ""
    # Outside production a random per-installation key is generated here (0600)
    # when SECRETS_KEY is unset.
    secrets_key_file: str = "/data/profiles/.secrets.key"
    vault_addr: str | None = None
    vault_token: str | None = None
    vault_token_file: str | None = None
    vault_transit_mount: str = "transit"
    vault_transit_key: str = "secaudit"
    aws_kms_key_id: str | None = None
    aws_kms_region: str | None = None

    ssh_known_hosts_path: str | None = None
    ssh_strict_host_key_checking: bool | None = None
    winrm_server_cert_validation: str | None = None
    # False skips plaintext WinRM (5985) after HTTPS.
    winrm_allow_http: bool = True

    # Legacy shared relay token. Per-zone agents in ``relay_agents`` replaced it.
    relay_api_token: str = ""

    @property
    def ssh_strict_host_key_checking_effective(self) -> bool:
        if self.ssh_strict_host_key_checking is not None:
            return self.ssh_strict_host_key_checking
        return self.app_env == "production"

    @property
    def winrm_server_cert_validation_effective(self) -> str:
        if self.winrm_server_cert_validation is not None:
            return self.winrm_server_cert_validation
        return "validate" if self.app_env == "production" else "ignore"

    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "secaudit"
    postgres_user: str = "secaudit"
    postgres_password: str = "secaudit_dev"

    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/0"
    celery_result_backend: str = "redis://localhost:6379/1"
    # Redis Sentinel HA (when REDIS_SENTINEL_HOSTS is set, app Redis + Celery use Sentinel)
    redis_sentinel_hosts: str | None = None
    redis_sentinel_master_name: str = "secaudit-master"
    redis_sentinel_password: str | None = None
    redis_password: str | None = None
    redis_db: int = 0
    redis_ssl: bool = False
    redis_ssl_cert_reqs: str = "required"

    # Redis visibility timeout must exceed the longest task (soft limit up to 12h),
    # or an unacked long task is redelivered to a second worker mid-run (R&D 3.3.1).
    celery_visibility_timeout: int = 13 * 3600
    celery_task_soft_time_limit: int = 3600
    celery_task_time_limit: int = 3900
    stale_run_timeout_seconds: int | None = None
    pending_orphan_timeout_seconds: int | None = None
    # Two scheduling intervals: a slow tick must not outlive its own lock (R&D 3.3.10).
    beat_lock_ttl_seconds: int = 120
    # Cross-JobRun host mutex (SSH/WinRM); TTL covers package/SCAP script defaults.
    host_lock_ttl_seconds: int = 1800
    # How long a run queues for a busy host. None = wait up to host_lock_ttl_seconds.
    host_lock_wait_seconds: float | None = None
    job_host_concurrency: int = 4
    job_host_concurrency_max: int = 16
    # Split large JobRuns into Celery chord shards when host count exceeds this.
    job_host_shard_size: int = 64
    # Wall-clock budget per host when sizing soft time limit for a JobRun.
    job_host_time_budget_seconds: int = 180
    # Hard wall-clock for one ansible-playbook child (kills hung SSH/process tree).
    ansible_playbook_timeout_seconds: int = 1800
    # Notify when an approved waiver expires within this many days.
    waiver_expiring_days: int = 7
    job_log_ttl_seconds: int = 86400
    # Cap on the per-run Redis log list; the UI reads at most 500 entries.
    job_log_max_entries: int = 500
    # Purge terminal JobRuns older than N days (0 = disabled). Protects baselines / waiver jobs.
    job_run_retention_days: int = 365
    # Null check_results.raw_output older than N days (0 = keep). Not a monthly partition:
    # see archive_check_raw_output.
    check_result_raw_retention_days: int = 180
    # Retention for tables the job-run purge never covered (0 = keep forever).
    # Sent outbox rows are pure bookkeeping; dead letters stay longer for replay.
    task_outbox_retention_days: int = 7
    task_dead_letter_retention_days: int = 30
    # Security evidence — keep a full year by default.
    audit_log_retention_days: int = 365
    # Results + encrypted backups of old terminal runs (rollback becomes impossible after this).
    remediation_artifact_retention_days: int = 90
    report_artifact_retention_days: int = 90
    inventory_scan_result_retention_days: int = 30
    aag_retention_days: int = 90
    # Default computer cap for a directory import when the source has no import_limit.
    directory_max_computers: int = 5000
    raw_output_max_chars: int = 16000

    profiles_path: str = "/profiles"
    profiles_storage_path: str = "/data/profiles"
    # Under profiles volume so lab/prod mounts stay writable without a separate reports volume.
    report_artifacts_path: str = "/data/profiles/reports"
    remediation_backups_path: str = "/data/profiles/remediation_backups"
    remediation_require_ticket_envs: str = "prod"
    # Host environments whose remediation (and rollback) waits for a second admin to approve.
    remediation_require_approval_envs: str = "prod"
    # Restore-flow gate (R&D 3.3.7): without a restore script remediation runs
    # only in check mode unless an administrator explicitly flips this.
    remediation_allow_missing_restore: bool = False
    remediation_backup_max_bytes: int = 2 * 1024 * 1024
    evidence_signing_key_path: str = "/data/profiles/reports/evidence_ed25519.pem"
    # Offline collector trust: enrollment lifetime and how old a bundle may be.
    collector_enrollment_ttl_days: int = 30
    collector_freshness_hours: int = 48
    report_pack_async_threshold: int = 2000
    profiles_auto_seed: bool = False
    profiles_catalog_sync_enabled: bool = False
    profiles_catalog_sync_interval_seconds: int = 3600
    profiles_catalog_sync_update_existing: bool = True

    # Inventory / AuditFlow CIDR size policy (minimum IPv4 prefix length = largest net).
    # Default /20 for operators; admins may use a wider limit (smaller number), e.g. /16.
    inventory_max_cidr_prefix_len: int = 20
    inventory_max_cidr_prefix_len_admin: int = 16

    # Public demo stand: guest execute/mutate locks + hard local-network allowlist for runs.
    demo_mode: bool = False
    # Comma-separated CIDRs that compliance/remediation/playbook targets may resolve to.
    # Empty while DEMO_MODE=true rejects every remote execution target.
    demo_exec_allowed_cidrs: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

    notifications_enabled: bool = True
    # Empty: outbound webhooks are not signed. Set to sign the raw JSON body.
    notification_webhook_hmac_secret: str = ""
    # Journal rows in notification_deliveries. 0 keeps them forever.
    notification_delivery_retention_days: int = 30
    # When true, webhook/SIEM URLs may target RFC1918 hosts (still blocks metadata/loopback).
    outbound_webhooks_allow_private: bool = False
    frontend_base_url: str = "http://localhost:5173"
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_use_tls: bool = True

    scheduled_reports_enabled: bool = True
    object_rbac_enabled: bool = True
    # When true, nobody can approve a waiver they requested, including an admin.
    # Default on: four-eyes is the shipped posture (former R&D 3.2.3).
    waiver_strict_four_eyes: bool = True
    # Explicit single-administrator mode: lets an admin auto-approve own waivers
    # at creation. Every such approval is recorded in the audit journal.
    waiver_single_admin_mode: bool = False
    # AAG (AI Audit Generation): advisory-only contour, off by default.
    # Task screens never write check results; provider is perimeter-local or external API.
    ai_enabled: bool = False
    ai_provider: str = "none"
    ai_internal_base_url: str | None = None
    ai_external_base_url: str | None = None
    ai_model: str | None = None
    ai_timeout_seconds: int = 120 * 60
    # Abort an AAG stream when the provider sends no tokens for this long.
    ai_idle_read_timeout_seconds: int = 90
    ai_max_tokens: int = 2000
    ai_retry_on_network_error: bool = True
    s3_endpoint_url: str | None = None
    s3_region: str = "us-east-1"
    s3_bucket: str | None = None
    s3_access_key: str | None = None
    s3_secret_key: str | None = None
    s3_prefix: str = "reports"

    @property
    def stale_run_timeout_effective(self) -> int:
        if self.stale_run_timeout_seconds is not None:
            return self.stale_run_timeout_seconds
        # Stay ahead of job_soft_time_limit_for_hosts cap (12h) + hard buffer.
        return max(self.celery_task_time_limit * 2, 12 * 3600 + 900)

    @property
    def pending_orphan_timeout_effective(self) -> int:
        if self.pending_orphan_timeout_seconds is not None:
            return self.pending_orphan_timeout_seconds
        return min(600, max(120, self.celery_task_soft_time_limit // 4))

    @property
    def host_lock_wait_effective(self) -> float:
        """Seconds to queue for ``host_lock`` before giving up (SKIP HOST_BUSY)."""
        if self.host_lock_wait_seconds is not None:
            return max(0.0, float(self.host_lock_wait_seconds))
        return float(max(1, int(self.host_lock_ttl_seconds)))

    def job_host_concurrency_for(self, host_count: int) -> int:
        """Scale in-task host pool with fleet size, capped by job_host_concurrency_max."""
        base = max(1, int(self.job_host_concurrency))
        if host_count <= 0:
            return base
        # Roughly one extra worker slot per 25 hosts above the base pool.
        scaled = base + max(0, host_count - base) // 25
        return min(max(base, scaled), max(base, int(self.job_host_concurrency_max)))

    def job_soft_time_limit_for_hosts(self, host_count: int) -> int:
        """Soft time limit so large fleets are not killed by the default 1h ceiling."""
        concurrency = self.job_host_concurrency_for(host_count)
        budget = max(30, int(self.job_host_time_budget_seconds))
        waves = max(1, (max(0, host_count) + concurrency - 1) // concurrency)
        needed = waves * budget + 600
        # Cap at 12h so a stuck run still eventually soft-fails.
        return min(max(int(self.celery_task_soft_time_limit), needed), 12 * 3600)

    worker_heartbeat_max_age_seconds: int = 120
    outbox_poll_batch_size: int = 50
    redis_socket_connect_timeout_seconds: float = 2.0
    redis_socket_timeout_seconds: float = 2.0

    # Observability endpoint protection (Bearer / X-Observability-Token)
    metrics_bearer_token: str | None = None
    readiness_bearer_token: str | None = None
    readiness_cache_seconds: float = 5.0
    readiness_redact_details: bool = True

    # OpenTelemetry — off by default; enable per-service via env
    otel_enabled: bool = False
    otel_service_name: str | None = None
    otel_service_namespace: str = "secaudit"
    otel_exporter_otlp_endpoint: str | None = None
    otel_exporter_otlp_protocol: str = "http/protobuf"
    otel_exporter_otlp_headers: str | None = None
    otel_resource_attributes: str | None = None
    otel_sampler_ratio: float = 1.0
    otel_console_export: bool = False
    otel_instrument_logging: bool = True

    @property
    def aws_kms_region_effective(self) -> str:
        return self.aws_kms_region or self.s3_region or "us-east-1"

    @property
    def secrets_backend_effective(self) -> str:
        return (self.secrets_backend or "fernet").strip().lower()

    @property
    def database_url_sync(self) -> str:
        return (
            f"postgresql://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def redis_sentinel_enabled(self) -> bool:
        return bool(self.redis_sentinel_hosts and self.redis_sentinel_hosts.strip())

    @property
    def parsed_sentinel_hosts(self) -> list[tuple[str, int]]:
        from secaudit_core.redis_config import parse_sentinel_hosts

        return parse_sentinel_hosts(self.redis_sentinel_hosts or "")

    @property
    def celery_broker_url_effective(self) -> str:
        from secaudit_core.redis_config import build_sentinel_url, parse_redis_db

        if not self.redis_sentinel_enabled:
            return self.celery_broker_url
        db = parse_redis_db(self.celery_broker_url, default=0)
        return build_sentinel_url(
            hosts=self.parsed_sentinel_hosts,
            db=db,
            password=self.redis_sentinel_password,
        )

    @property
    def celery_result_backend_effective(self) -> str:
        from secaudit_core.redis_config import build_sentinel_url, parse_redis_db

        if not self.redis_sentinel_enabled:
            return self.celery_result_backend
        db = parse_redis_db(self.celery_result_backend, default=1)
        return build_sentinel_url(
            hosts=self.parsed_sentinel_hosts,
            db=db,
            password=self.redis_sentinel_password,
        )

    def celery_transport_options(self) -> dict:
        from secaudit_core.redis_config import celery_transport_options

        options = {}
        if self.redis_sentinel_enabled:
            options.update(
                celery_transport_options(
                    master_name=self.redis_sentinel_master_name,
                    sentinel_password=self.redis_sentinel_password,
                )
            )
        options["visibility_timeout"] = int(self.celery_visibility_timeout)
        return options
