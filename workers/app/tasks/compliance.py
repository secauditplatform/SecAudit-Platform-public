import hashlib
import logging
import re
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import and_, create_engine, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker, aliased

from app.celery_app import celery_app, settings
from secaudit_core.beat_lock import acquire_beat_lock, release_beat_lock
from secaudit_core.task_outbox import enqueue_outbox_row
from secaudit_core.celery_reliability import TASK_RETRY_KWARGS
from secaudit_core.package_paths import resolve_script_under_package
from secaudit_core.transient import is_transient_error, reraise_if_transient
from secaudit_core.host_credentials import linked_credentials
from secaudit_core.hosts import load_active_hosts, resolve_job_targets
from secaudit_core.interpreter import InterpreterTimeoutError, apply_interpreter_rules
from secaudit_core.script_selection import select_active_scripts
from secaudit_core.script_subset import materialize_subset_script, normalize_allowed_ids
from secaudit_core.profile_packages import rule_identity_keys
from secaudit_core.oscap import (
    merge_scap_and_script_results,
    resolve_oval_path,
    resolve_scap_benchmark_path,
    resolve_scap_content_files,
    resolve_scap_profile_id,
)
from secaudit_core.tracing import set_current_span_attributes
from secaudit_core.evidence_profile import profile_snapshot_from_profile
from secaudit_core.profile_variables import build_tailoring_xml, resolve_profile_variables, variable_env_for
from secaudit_core.models import (
    CheckResult,
    CheckScript,
    CheckStatus,
    Credential,
    CredentialType,
    ExecutionType,
    Host,
    InterpreterRule,
    Job,
    JobRun,
    JobStatus,
    NetworkCheckMode,
    NetworkDeviceConfig,
    Playbook,
    Profile,
    ProfileVersion,
    Rule,
    ScriptKind,
)
from secaudit_core.enums import JobScope, NetworkVendor
from secaudit_core.network_config import parse_network_config
from secaudit_core.network_scope import host_is_network
from app.executors.ansible_exec import (
    AnsiblePlaybookError,
    extract_script_module_refs,
    load_playbook_sidecar_files,
    playbook_without_become,
    run_playbook,
)
from secaudit_core.playbook_compliance import parse_playbook_compliance_checks
from app.executors.oscap_exec import (
    OscapNotAvailableError,
    run_oscap_eval_over_ssh,
    run_oval_eval_over_ssh,
)
from app.executors.network_exec import fetch_running_config
from app.host_lock_guard import hold_host_lock, host_tcp_ready, wrap_process_host
from app.host_parallel import run_hosts_parallel
from secaudit_core.connectivity_playbook import upgrade_connectivity_check_content
from app.logging_pub import publish_job_log
from app.notify import emit_run_notification
from app.run_profile import apply_run_profile
from secaudit_core.credential_auth import ssh_auth_from_credential
from secaudit_core.drift_alert import detect_compliance_regression
from secaudit_core.enums import NotificationEventType
from secaudit_core.notifications import enqueue_run_notification
from secaudit_core.secrets import decrypt_secret, decrypt_stored_text
from secaudit_core.service_credentials import service_env_from_credential
from secaudit_core.result_upsert import upsert_check_result
from secaudit_core.run_progress import seed_run_progress
from secaudit_core.run_state import (
    claim_pending_run,
    current_run_status,
    rebind_run_task_id,
    release_running_run_for_retry,
    transition_running_run,
)
from secaudit_core.siem_export import enqueue_compliance_siem_findings


engine = create_engine(settings.database_url_sync)
SessionLocal = sessionmaker(bind=engine)
logger = logging.getLogger(__name__)


HOST_BUSY_MESSAGE = "Host locked by another job or remediation run"
HOST_UNREACHABLE_RULE = "HOST_UNREACHABLE"


def _skip_host_busy(job_run_id: int, host: Host) -> tuple[int, list[str]]:
    with SessionLocal() as host_db:
        publish_job_log(
            job_run_id,
            f"SKIP [{host.name}]: {HOST_BUSY_MESSAGE}",
            level="warning",
        )
        upsert_check_result(
            host_db,
            job_run_id=job_run_id,
            host_id=host.id,
            rule_tech_name="HOST_BUSY",
            status=CheckStatus.SKIP,
            message=HOST_BUSY_MESSAGE,
        )
        host_db.commit()
    return 1, [HOST_BUSY_MESSAGE]


def _skip_host_unreachable(
    job_run_id: int, host: Host, detail: str
) -> tuple[int, list[str]]:
    message = f"Host unreachable before run: {detail}"
    with SessionLocal() as host_db:
        publish_job_log(
            job_run_id,
            f"SKIP [{host.name}]: {message}",
            level="warning",
        )
        upsert_check_result(
            host_db,
            job_run_id=job_run_id,
            host_id=host.id,
            rule_tech_name=HOST_UNREACHABLE_RULE,
            status=CheckStatus.SKIP,
            message=message[:500],
        )
        host_db.commit()
    return 1, [message]


def _locked_process_host(job_run_id: int, process_host):
    return wrap_process_host(
        settings,
        process_host,
        label=f"job_run:{job_run_id}",
        on_busy=lambda host: _skip_host_busy(job_run_id, host),
        on_unreachable=lambda host, detail: _skip_host_unreachable(
            job_run_id, host, detail
        ),
    )


def _emit_compliance_regression_if_needed(
    db: Session,
    *,
    job: Job,
    job_run_id: int,
    counts: dict[str, int] | None = None,
) -> None:
    counts = counts or {}
    regressed, detail = False, None
    if job.baseline_run_id:
        # Regressions and summary counts are computed in the database (R&D 3.3.3):
        # loading both runs into Python does not scale to millions of results.
        baseline = aliased(CheckResult)
        new_fails = db.scalar(
            select(func.count())
            .select_from(CheckResult)
            .join(
                baseline,
                and_(
                    baseline.job_run_id == job.baseline_run_id,
                    baseline.host_id == CheckResult.host_id,
                    baseline.rule_tech_name == CheckResult.rule_tech_name,
                ),
            )
            .where(
                CheckResult.job_run_id == job_run_id,
                baseline.status == CheckStatus.PASS,
                CheckResult.status.in_([CheckStatus.FAIL, CheckStatus.ERROR]),
            )
        ) or 0
        def _run_counts(run_id: int) -> dict[str, int]:
            rows = db.execute(
                select(CheckResult.status, func.count())
                .where(CheckResult.job_run_id == run_id)
                .group_by(CheckResult.status)
            ).all()
            counts = {row[0].value if hasattr(row[0], "value") else str(row[0]): int(row[1]) for row in rows}
            return counts
        def _pct(counts: dict[str, int]) -> float:
            passed = counts.get(CheckStatus.PASS.value, 0)
            failed = counts.get(CheckStatus.FAIL.value, 0)
            errors = counts.get(CheckStatus.ERROR.value, 0)
            applicable = passed + failed + errors
            return round((passed / applicable) * 100, 2) if applicable else 0.0
        base_counts = _run_counts(job.baseline_run_id)
        cur_counts = _run_counts(job_run_id)
        baseline_pct = _pct(base_counts)
        current_pct = _pct(cur_counts)
        pct_dropped = current_pct < baseline_pct
        regressed = bool(new_fails) or pct_dropped
        parts = []
        if new_fails:
            parts.append(f"{new_fails} new FAIL/ERROR vs baseline PASS")
        if pct_dropped:
            parts.append(f"compliance {baseline_pct:.1f}% → {current_pct:.1f}%")
        detail = "; ".join(parts) or None
    if regressed:
        enqueue_run_notification(
            broker_url=settings.celery_broker_url,
            settings=settings,
            trigger_events=[NotificationEventType.COMPLIANCE_REGRESSED.value],
            run_kind="job",
            run_id=job_run_id,
            job_id=job.id,
            job_name=job.name,
            status=JobStatus.COMPLETED.value,
            error_message=detail,
            owner_sub=job.owner_sub,
        )
    enqueue_compliance_siem_findings(
        db,
        settings=settings,
        job_run_id=job_run_id,
        job_id=job.id,
        job_name=job.name,
        counts=counts,
        regressed_detail=detail if regressed else None,
    )
    db.commit()


def _raw_output_limit() -> int:
    return settings.raw_output_max_chars


def _resolve_profile_version(
    db: Session, job: Job, job_run: JobRun | None = None
) -> ProfileVersion | None:
    if not job.profile_id:
        return None
    snapshot = getattr(job_run, "profile_snapshot", None) if job_run else None
    if isinstance(snapshot, dict) and snapshot.get("version_id"):
        recorded = db.get(ProfileVersion, snapshot["version_id"])
        if recorded is not None and recorded.profile_id == job.profile_id:
            return recorded
    if job.profile_version_id:
        version = db.get(ProfileVersion, job.profile_version_id)
        if version is not None and version.profile_id == job.profile_id:
            return version
    return db.execute(
        select(ProfileVersion).where(
            ProfileVersion.profile_id == job.profile_id,
            ProfileVersion.is_active.is_(True),
        )
    ).scalars().first()


def _allowed_rule_names(version: ProfileVersion | None) -> set[str] | None:
    """None means every requirement is evaluated (the profile has no versions)."""
    if version is None:
        return None
    allowed: set[str] = set()
    for requirement_id in version.requirement_ids or []:
        name = str(requirement_id)
        for key in rule_identity_keys(name):
            allowed.add(key)
        # Legacy Rule.tech_name rows may still be truncated to 64 characters.
        if len(name) > 64:
            allowed.add(name[:64])
            for key in rule_identity_keys(name[:64]):
                allowed.add(key)
    return allowed


def _rules_allowlist_env(allowed: set[str] | None) -> dict[str, str] | None:
    """SECAUDIT_RULES for remote scripts; unset/None means run every unit."""
    if allowed is None:
        return None
    if not allowed:
        # Explicit empty ProfileVersion selection — match no RULE ids.
        return {"SECAUDIT_RULES": "__NONE__"}
    # Prefer canonical RULE<n> tokens for shell/ps1 helpers.
    tokens: list[str] = []
    seen: set[str] = set()
    for name in sorted(allowed):
        keys = rule_identity_keys(name)
        pick = next((k for k in keys if re.fullmatch(r"RULE\d+", k, flags=re.IGNORECASE)), keys[0] if keys else name)
        canon = pick.upper() if pick.upper().startswith("RULE") else pick
        if canon not in seen:
            seen.add(canon)
            tokens.append(canon)
    return {"SECAUDIT_RULES": ",".join(tokens)}


def _filter_rule_results(items: list[dict], allowed: set[str] | None) -> list[dict]:
    if allowed is None:
        return items
    expanded = normalize_allowed_ids(allowed)
    if expanded is None:
        expanded = allowed
    return [
        item
        for item in items
        if item.get("tech_name") in expanded
        or any(k in expanded for k in rule_identity_keys(str(item.get("tech_name") or "")))
    ]


def _audit_script_hashes(db: Session, profile: Profile) -> dict[str, str]:
    """sha256 of every audit script file at capture time; unreadable files are omitted."""
    if not profile.package_path:
        return {}
    hashes: dict[str, str] = {}
    scripts = db.execute(
        select(CheckScript).where(
            CheckScript.profile_id == profile.id,
            CheckScript.script_kind == ScriptKind.AUDIT,
        )
    ).scalars().all()
    for script in scripts:
        try:
            path = resolve_script_under_package(Path(profile.package_path), script.script_file)
            hashes[script.script_file] = hashlib.sha256(path.read_bytes()).hexdigest()
        except (OSError, ValueError, FileNotFoundError):
            continue
    return hashes


def _remember_profile_snapshot(
    db: Session, job: Job, job_run: JobRun
) -> ProfileVersion | None:
    """Record profile identity once, when the run starts. Later edits do not rewrite it."""
    if not job.profile_id:
        return None
    version = _resolve_profile_version(db, job, job_run)
    if job_run.profile_snapshot:
        return version
    profile = db.get(Profile, job.profile_id)
    if profile is None:
        return version
    rule_names = list(
        db.execute(select(Rule.tech_name).where(Rule.profile_id == profile.id)).scalars().all()
    )
    snapshot = profile_snapshot_from_profile(
        profile, version, all_rule_tech_names=rule_names
    )
    snapshot["script_hashes"] = _audit_script_hashes(db, profile)
    db.execute(
        update(JobRun)
        .where(JobRun.id == job_run.id, JobRun.profile_snapshot.is_(None))
        .values(profile_snapshot=snapshot)
    )
    db.commit()
    job_run.profile_snapshot = snapshot
    return version


def _safe_status(value: str | CheckStatus) -> CheckStatus:
    if isinstance(value, CheckStatus):
        return value
    try:
        return CheckStatus(value)
    except ValueError:
        return CheckStatus.ERROR


def _upsert_playbook_compliance_checks(
    db: Session,
    *,
    job_run_id: int,
    host_id: int,
    output: str,
    allowed: set[str] | None = None,
) -> list[dict]:
    checks = _filter_rule_results(parse_playbook_compliance_checks(output), allowed)
    for item in checks:
        upsert_check_result(
            db,
            job_run_id=job_run_id,
            host_id=host_id,
            rule_tech_name=item["tech_name"],
            status=_safe_status(item["status"]),
            message=item.get("message") or None,
            raw_output=None,
        )
    return checks


def _playbook_shell_message(output: str, checks: list[dict], *, fallback: str) -> str:
    if not checks:
        first = output.split("\n", 1)[0].strip()
        return (first or fallback)[:500]
    passed = sum(1 for item in checks if item["status"] == CheckStatus.PASS)
    failed = sum(1 for item in checks if item["status"] == CheckStatus.FAIL)
    skipped = sum(1 for item in checks if item["status"] == CheckStatus.SKIP)
    errored = sum(1 for item in checks if item["status"] == CheckStatus.ERROR)
    parts = [f"{passed} passed", f"{failed} failed"]
    if skipped:
        parts.append(f"{skipped} skipped")
    if errored:
        parts.append(f"{errored} errors")
    return f"{', '.join(parts)} ({len(checks)} checks)"[:500]


def _persist_playbook_host_results(
    db: Session,
    *,
    job_run_id: int,
    host_id: int,
    output: str,
    raw_limit: int,
    ok: bool,
    error_message: str | None = None,
    allowed: set[str] | None = None,
) -> int:
    checks = _upsert_playbook_compliance_checks(
        db,
        job_run_id=job_run_id,
        host_id=host_id,
        output=output,
        allowed=allowed,
    )
    fail_count = sum(1 for item in checks if item["status"] == CheckStatus.FAIL)
    error_count = sum(1 for item in checks if item["status"] == CheckStatus.ERROR)

    if ok:
        # Ansible finished, but CRE failures should surface on the host shell row.
        if fail_count or error_count:
            shell_status = CheckStatus.FAIL
        else:
            shell_status = CheckStatus.PASS
        shell_rule = "PLAYBOOK_OK"
        shell_message = _playbook_shell_message(
            output,
            checks,
            fallback="Playbook completed successfully",
        )
    else:
        shell_status = CheckStatus.ERROR
        shell_rule = "PLAYBOOK_ERROR"
        shell_message = (error_message or _playbook_shell_message(output, checks, fallback="Playbook execution failed"))[
            :500
        ]

    upsert_check_result(
        db,
        job_run_id=job_run_id,
        host_id=host_id,
        rule_tech_name=shell_rule,
        status=shell_status,
        message=shell_message,
        raw_output=output[:raw_limit] if output else None,
    )
    return 1 + len(checks)


def _load_interpreter_rules(db: Session, script: CheckScript) -> list[dict]:
    db_rules = db.execute(
        select(InterpreterRule).where(InterpreterRule.check_script_id == script.id)
    ).scalars().all()
    if db_rules:
        return [{"regex": rule.regex, "tech_name": rule.tech_name} for rule in db_rules]
    return []


def _assert_demo_exec_hosts(hosts: list[Host]) -> None:
    if not getattr(settings, "demo_mode", False) or not hosts:
        return
    from secaudit_core.demo_exec_guard import assert_hostnames_in_demo_cidrs

    assert_hostnames_in_demo_cidrs(
        [host.hostname for host in hosts],
        allowed_cidrs_raw=getattr(settings, "demo_exec_allowed_cidrs", ""),
    )


def _resolve_hosts(db: Session, job: Job, job_run: JobRun | None = None) -> list[Host]:
    if job_run is not None and job_run.host_ids:
        hosts = load_active_hosts(db, [int(host_id) for host_id in job_run.host_ids])
        _assert_demo_exec_hosts(hosts)
        return hosts
    host_ids = resolve_job_targets(
        db,
        job.id,
        job.dynamic_filter,
        owner_sub=job.owner_sub,
        enforce_owner_scope=job.enforce_host_owner_scope,
    )
    hosts = load_active_hosts(db, host_ids)
    # Snapshot the full target set on the run so reports know which hosts were intended.
    if job_run is not None and job_run.host_ids is None and hosts:
        job_run.host_ids = [host.id for host in hosts]
        db.flush()
    _assert_demo_exec_hosts(hosts)
    return hosts


def _is_run_cancelled(db: Session, job_run_id: int) -> bool:
    from secaudit_core.run_cancel import is_run_cancel_requested

    if is_run_cancel_requested(settings.redis_url, "job", job_run_id):
        return True
    return current_run_status(db, JobRun, job_run_id) == JobStatus.CANCELLED


def _credential_secret(cred: Credential) -> str:
    return decrypt_secret(cred.encrypted_secret, settings)


def _primary_credential(host: Host) -> Credential | None:
    creds = linked_credentials(host)
    return creds[0] if creds else None


def _become_kwargs(cred: Credential | None) -> dict[str, str | None]:
    if cred is None or not getattr(cred, "become_method", None):
        return {}
    password = None
    if getattr(cred, "encrypted_become_secret", None):
        password = decrypt_secret(cred.encrypted_become_secret, settings)
    return {
        "become_method": cred.become_method,
        "become_username": getattr(cred, "become_username", None) or "root",
        "become_password": password,
    }


def _ssh_auth_tuple(cred: Credential) -> tuple[str, str | None, str | None, str | None]:
    secret = _credential_secret(cred)
    username = cred.username or "root"
    password, private_key, key_passphrase = ssh_auth_from_credential(cred, secret, settings)
    return username, password, private_key, key_passphrase


def _iter_ssh_credentials(host: Host):
    for cred in linked_credentials(host):
        if cred.credential_type not in (CredentialType.SSH_PASSWORD, CredentialType.SSH_KEY):
            continue
        username, password, private_key, key_passphrase = _ssh_auth_tuple(cred)
        if password or private_key:
            yield cred, username, password, private_key, key_passphrase


def _host_known_hosts_entry(host: Host) -> str | None:
    return host.ssh_known_hosts_entry


# Env names the worker injects for service audits plus the DB scripts' CLI flags.
SERVICE_CREDENTIAL_MARKERS = (
    "SECAUDIT_SERVICE_USER",
    "SECAUDIT_SERVICE_PASS",
    "DB_USER",
    "DB_PASS",
    "SERVICE_USER",
    "SERVICE_PASS",
    "-software_user",
    "-software_password",
)


def _scripts_need_service_credentials(package_dir: Path, script_files: list[str]) -> bool:
    """A profile needs service credentials only when an audit script reads them."""
    for script_file in script_files:
        try:
            script_path = resolve_script_under_package(package_dir, script_file)
            if script_path.stat().st_size > 4_000_000:
                continue
            text = script_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, ValueError):
            continue
        if any(marker in text for marker in SERVICE_CREDENTIAL_MARKERS):
            return True
    return False


def _service_env_for_profile(
    host: Host, profile: Profile, *, requires_service: bool
) -> dict[str, str]:
    """Build service-layer env vars when the profile's audit script consumes them."""
    if not requires_service:
        return {}
    for cred in linked_credentials(host):
        env = service_env_from_credential(cred, settings)
        if env:
            return env
    raise ValueError(
        f"Profile '{profile.profile_name}' requires service credentials "
        "(set service username/password on the host credential)"
    )


def _variable_env(db: Session, job: Job, profile: Profile) -> dict[str, str] | None:
    version = db.get(ProfileVersion, job.profile_version_id) if job.profile_version_id else None
    env = variable_env_for(profile, version)
    return env or None


def _tailoring_file(db: Session, job: Job, profile: Profile, scap_profile_id: str | None) -> Path | None:
    """Write XCCDF tailoring when a variable names an xccdf value. Current shell packages do not."""
    if not scap_profile_id:
        return None
    version = db.get(ProfileVersion, job.profile_version_id) if job.profile_version_id else None
    try:
        resolved = resolve_profile_variables(
            profile.variable_schema or [],
            version.variable_values if version is not None else None,
        )
    except ValueError:
        resolved = resolve_profile_variables(profile.variable_schema or [], None)
    xml = build_tailoring_xml(resolved, profile_id=scap_profile_id)
    if not xml:
        return None
    directory = Path(tempfile.mkdtemp(prefix="secaudit-tailor-"))
    path = directory / "tailoring.xml"
    path.write_text(xml, encoding="utf-8")
    return path


def _merge_extra_env(*parts: dict[str, str] | None) -> dict[str, str] | None:
    merged: dict[str, str] = {}
    for part in parts:
        if part:
            merged.update(part)
    return merged or None


def _host_inventory_entry(host: Host) -> dict:
    """Build Ansible inventory metadata without embedding secrets.

    Passwords/keys are supplied separately via ``credentials`` to ansible-runner.
    """
    entry: dict = {
        "name": host.name.strip(),
        "hostname": host.hostname.strip(),
        "port": host.port,
        "ansible_vars": {},
        "ssh_known_hosts_entry": host.ssh_known_hosts_entry,
    }
    if not host.credential and not host.credential_links:
        return entry

    cred = _primary_credential(host)
    if not cred:
        return entry
    if cred.username:
        entry["ansible_vars"]["ansible_user"] = cred.username

    if cred.credential_type == CredentialType.WINRM:
        from app.executors.winrm_exec import normalize_winrm_port

        entry["ansible_vars"]["ansible_connection"] = "winrm"
        entry["ansible_vars"]["ansible_winrm_transport"] = "ntlm"
        entry["ansible_vars"]["ansible_winrm_server_cert_validation"] = (
            settings.winrm_server_cert_validation_effective
        )
        entry["port"] = normalize_winrm_port(host.port)

    return entry


def _run_with_progress_logs(
    job_run_id: int,
    host_name: str,
    script_name: str,
    execute,
    *,
    interval_seconds: int = 60,
) -> str:
    """Execute a remote check and emit periodic live-log heartbeats while it runs."""
    result: dict[str, str] = {}
    error: dict[str, BaseException] = {}
    done = threading.Event()

    def _worker() -> None:
        try:
            result["value"] = execute()
        except BaseException as exc:
            error["exc"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()

    elapsed_minutes = 0
    while not done.wait(timeout=interval_seconds):
        elapsed_minutes += 1
        publish_job_log(
            job_run_id,
            f"[{host_name}] Still running {script_name} ({elapsed_minutes} min)...",
        )

    thread.join()
    if "exc" in error:
        raise error["exc"]
    return result["value"]


def _package_has_sidecars(package_dir: Path, script_path: Path) -> bool:
    script_resolved = script_path.resolve()
    for path in package_dir.rglob("*"):
        if path.is_file() and path.resolve() != script_resolved:
            return True
    return False


def _execute_check(
    host: Host,
    script_path: Path,
    execution_type: ExecutionType,
    job_run_id: int,
    *,
    extra_env: dict[str, str] | None = None,
    package_dir: Path | None = None,
    script_file: str | None = None,
    allowed: set[str] | None = None,
) -> str:
    creds = linked_credentials(host)
    cred = creds[0] if creds else None
    has_config_file = bool(extra_env and extra_env.get("SECAUDIT_CONFIG_FILE"))
    if not cred and not (host_is_network(host) and has_config_file and execution_type == ExecutionType.PYTHON):
        raise ValueError(f"Host '{host.name}' has no credential assigned")

    secret = _credential_secret(cred) if cred else None
    username = (cred.username if cred else None) or "root"

    run_script_path = materialize_subset_script(script_path, allowed, kind="audit")
    script_override: str | None = None
    if run_script_path != script_path:
        script_override = run_script_path.read_text(encoding="utf-8", errors="replace")

    publish_job_log(job_run_id, f"[{host.name}] Running {execution_type.value}: {script_path.name}")
    encoding_hint = "utf-8"
    if package_dir is not None:
        try:
            from secaudit_core.profile_packages import package_encoding_hint
            encoding_hint = package_encoding_hint(package_dir) or "utf-8"
        except OSError:
            pass
    known_hosts_entry = _host_known_hosts_entry(host)
    use_package = bool(
        package_dir
        and script_file
        and package_dir.is_dir()
        and _package_has_sidecars(package_dir, script_path)
    )

    def _dispatch() -> str:
        from app.executors.adapter import run_audit_script

        return run_audit_script(
            host,
            execution_type,
            job_run_id=job_run_id,
            run_script_path=run_script_path,
            package_dir=package_dir,
            script_file=script_file,
            extra_env=extra_env,
            script_override=script_override,
            use_package=use_package,
            allowed=allowed,
            cred=cred,
            creds=creds,
            secret=secret,
            username=username,
            known_hosts_entry=known_hosts_entry,
            has_config_file=has_config_file,
            encoding=encoding_hint,
        )

    try:
        return _run_with_progress_logs(
            job_run_id,
            host.name,
            script_path.name,
            _dispatch,
        )
    finally:
        if run_script_path != script_path:
            run_script_path.unlink(missing_ok=True)


def _network_script_extra_env(db: Session, job: Job, host: Host) -> dict[str, str]:
    """Inject uploaded config for Network Platform package scripts (same rules as remote).

    Modes:
    - remote: no config file env (live Netmiko only)
    - config_upload: offline — vendor profile scripts + uploaded config, no device dial
    - both: prefer uploaded config when present (offline collectors); otherwise remote
    """
    mode = job.network_check_mode or NetworkCheckMode.BOTH
    if mode == NetworkCheckMode.REMOTE:
        return {}

    env: dict[str, str] = {
        "SECAUDIT_NETWORK_CHECK_MODE": mode.value,
    }

    configs = db.execute(
        select(NetworkDeviceConfig)
        .where(
            NetworkDeviceConfig.job_id == job.id,
            or_(
                NetworkDeviceConfig.host_id == host.id,
                NetworkDeviceConfig.host_id.is_(None),
            ),
        )
        .order_by(NetworkDeviceConfig.id.desc())
    ).scalars().all()

    if configs:
        latest = next((c for c in configs if c.host_id == host.id), configs[0])
        tmp = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".cfg",
            prefix=f"secaudit_netcfg_{host.id}_",
            delete=False,
        )
        with tmp:
            tmp.write(decrypt_stored_text(latest.content, settings))
        env["SECAUDIT_CONFIG_FILE"] = tmp.name
        env["SECAUDIT_PREFER_CONFIG_FILE"] = "1"

    # Pure offline for config_upload; for both, go offline when a config was uploaded
    # so the same vendor profile rule IDs evaluate without dialing the device.
    if mode == NetworkCheckMode.CONFIG_UPLOAD or (
        mode == NetworkCheckMode.BOTH and "SECAUDIT_CONFIG_FILE" in env
    ):
        env["SECAUDIT_OFFLINE_MODE"] = "1"

    return env


def _host_ssh_credentials(
    host: Host,
) -> tuple[str, str | None, str | None, str | None, Credential]:
    attempts = list(_iter_ssh_credentials(host))
    if not attempts:
        raise ValueError(f"Host '{host.name}' has no credential assigned")
    cred, username, password, private_key, key_passphrase = attempts[0]
    return username, password, private_key, key_passphrase, cred


from app.tasks import compliance_jobs as _compliance_jobs


def _publish_compliance_helpers() -> None:
    for name, value in globals().items():
        if name.startswith("__"):
            continue
        _compliance_jobs.__dict__.setdefault(name, value)


_publish_compliance_helpers()
from app.tasks.compliance_jobs import (  # noqa: E402
    _run_network_compliance_job,
    _run_playbook_job,
    _run_profile_job,
)



def _chunk_hosts(hosts: list[Host], shard_size: int) -> list[list[Host]]:
    size = max(1, int(shard_size))
    return [hosts[i : i + size] for i in range(0, len(hosts), size)]


def _execute_job_hosts(
    db: Session,
    job: Job,
    job_run: JobRun,
    hosts: list[Host],
    allowed: set[str] | None,
    *,
    connection_mode: str,
    check_mode: bool,
) -> tuple[int, list[str]]:
    """Run checks for a host subset; does not finalize JobRun status."""
    if job.scope == JobScope.NETWORK:
        if job.profile_id:
            profile = db.get(Profile, job.profile_id)
            if not profile:
                raise ValueError("Profile not found")
            publish_job_log(
                job_run.id,
                f"Network job via vendor profile «{profile.profile_name}» "
                f"(mode={(job.network_check_mode or NetworkCheckMode.BOTH).value})",
            )
            return _run_profile_job(db, job, job_run, profile, hosts, allowed)
        publish_job_log(
            job_run.id,
            "WARNING: network job has no vendor profile — using thin network_config baseline",
        )
        return _run_network_compliance_job(db, job, job_run, hosts, allowed)
    if job.playbook_id:
        return _run_playbook_job(
            db,
            job,
            job_run,
            hosts,
            connection_mode=connection_mode,
            check_mode=check_mode or bool(getattr(job_run, "check_mode", False)),
            allowed=allowed,
        )
    if job.profile_id:
        profile = db.get(Profile, job.profile_id)
        if not profile:
            raise ValueError("Profile not found")
        return _run_profile_job(db, job, job_run, profile, hosts, allowed)
    raise ValueError("Job has no profile_id or playbook_id")


def _finalize_compliance_outcome(
    db: Session,
    *,
    job: Job,
    job_run_id: int,
    results_count: int,
    errors: list[str],
) -> dict:
    from secaudit_core.run_cancel import clear_run_cancel_state

    if _is_run_cancelled(db, job_run_id):
        transition_running_run(db, JobRun, job_run_id, JobStatus.CANCELLED)
        publish_job_log(job_run_id, "Job run cancelled")
        clear_run_cancel_state(settings.redis_url, "job", job_run_id)
        return {"job_run_id": job_run_id, "status": JobStatus.CANCELLED.value}

    by_status = dict(
        db.execute(
            select(CheckResult.status, func.count())
            .where(CheckResult.job_run_id == job_run_id)
            .group_by(CheckResult.status)
        ).all()
    )
    counters = {
        "pass_count": by_status.get(CheckStatus.PASS, 0),
        "fail_count": by_status.get(CheckStatus.FAIL, 0),
        "skip_count": by_status.get(CheckStatus.SKIP, 0),
        "error_count": by_status.get(CheckStatus.ERROR, 0),
        "check_count": sum(by_status.values()),
    }
    # Committed together with the status transition below.
    db.execute(update(JobRun).where(JobRun.id == job_run_id).values(**counters))
    has_check_errors = counters["error_count"] > 0 or bool(errors)

    if results_count == 0:
        final_status = JobStatus.FAILED
        final_error = "; ".join(errors) or "No results produced"
    elif has_check_errors:
        final_status = JobStatus.FAILED
        final_error = (
            "; ".join(errors)[:2000]
            if errors
            else "One or more checks failed with errors"
        )
    else:
        final_status = JobStatus.COMPLETED
        final_error = None

    transition_running_run(
        db,
        JobRun,
        job_run_id,
        final_status,
        error_message=final_error,
    )
    job_run = db.get(JobRun, job_run_id)
    publish_job_log(job_run_id, f"Job run finished: {job_run.status.value}")
    emit_run_notification(
        settings,
        run_kind="job",
        run_id=job_run_id,
        job_id=job.id,
        job_name=job.name,
        status=job_run.status,
        error_message=job_run.error_message,
        owner_sub=job.owner_sub,
    )
    if final_status == JobStatus.COMPLETED:
        _emit_compliance_regression_if_needed(db, job=job, job_run_id=job_run_id, counts=counters)
        # Opt-in auto-enforce (§3.2.3) must never break run finalization.
        try:
            from app.auto_enforce import auto_enforce_from_run

            auto_enforce_from_run(db, job=job, job_run=job_run)
        except Exception:
            logger.exception("auto-enforce failed for job_run %s", job_run_id)
    clear_run_cancel_state(settings.redis_url, "job", job_run_id)
    return {"job_run_id": job_run_id, "status": job_run.status.value}


@celery_app.task(
    bind=True,
    name="app.tasks.run_compliance_shard",
    **TASK_RETRY_KWARGS,
)
def run_compliance_shard(
    self,
    job_run_id: int,
    shard_host_ids: list[int],
    connection_mode: str = "auto",
    check_mode: bool = False,
    **_kwargs,
) -> dict:
    """Process one host chunk of a sharded JobRun; does not finalize status."""
    set_current_span_attributes(
        {
            "secaudit.job_run_id": job_run_id,
            "secaudit.connection_mode": connection_mode,
            "secaudit.check_mode": check_mode,
            "secaudit.shard_hosts": len(shard_host_ids or []),
        }
    )
    from app.cancel_context import active_run_scope

    with SessionLocal() as db:
        if _is_run_cancelled(db, job_run_id):
            raise InterruptedError("Job run cancelled")
        status = current_run_status(db, JobRun, job_run_id)
        if status != JobStatus.RUNNING:
            return {
                "job_run_id": job_run_id,
                "results_count": 0,
                "errors": [],
                "skipped": True,
                "status": status.value if status else "not_found",
            }
        job_run = db.get(JobRun, job_run_id)
        if not job_run:
            return {"job_run_id": job_run_id, "results_count": 0, "errors": ["job_run not found"]}
        job = apply_run_profile(db, db.get(Job, job_run.job_id), job_run)
        if not job:
            return {"job_run_id": job_run_id, "results_count": 0, "errors": ["job not found"]}
        version = _remember_profile_snapshot(db, job, job_run)
        allowed = _allowed_rule_names(version)
        hosts = load_active_hosts(db, [int(host_id) for host_id in shard_host_ids])
        publish_job_log(
            job_run_id,
            f"Shard started: {len(hosts)} host(s) "
            f"(ids={','.join(str(h.id) for h in hosts[:8])}{'…' if len(hosts) > 8 else ''})",
        )
        active_run_cm = active_run_scope("job", job_run_id)
        active_run_cm.__enter__()
        try:
            results_count, errors = _execute_job_hosts(
                db,
                job,
                job_run,
                hosts,
                allowed,
                connection_mode=connection_mode,
                check_mode=check_mode,
            )
            return {
                "job_run_id": job_run_id,
                "results_count": results_count,
                "errors": errors,
                "shard_hosts": len(hosts),
            }
        except InterruptedError:
            raise
        finally:
            active_run_cm.__exit__(None, None, None)


@celery_app.task(
    bind=True,
    name="app.tasks.finalize_compliance_job",
    **TASK_RETRY_KWARGS,
)
def finalize_compliance_job(self, shard_results: list, job_run_id: int) -> dict:
    """Chord callback: aggregate shard outcomes and transition JobRun to a terminal status."""
    results = shard_results if isinstance(shard_results, list) else []
    results_count = 0
    errors: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        results_count += int(item.get("results_count") or 0)
        for err in item.get("errors") or []:
            if err:
                errors.append(str(err))

    with SessionLocal() as db:
        job_run = db.get(JobRun, job_run_id)
        if not job_run:
            return {"error": "job_run not found"}
        job = apply_run_profile(db, db.get(Job, job_run.job_id), job_run)
        if not job:
            transition_running_run(
                db, JobRun, job_run_id, JobStatus.FAILED, error_message="Job not found"
            )
            return {"error": "job not found"}
        try:
            return _finalize_compliance_outcome(
                db,
                job=job,
                job_run_id=job_run_id,
                results_count=results_count,
                errors=errors,
            )
        except Exception as exc:
            reraise_if_transient(exc)
            from secaudit_core.run_cancel import clear_run_cancel_state

            publish_job_log(job_run_id, f"Job failed: {exc}", level="error")
            transition_running_run(
                db, JobRun, job_run_id, JobStatus.FAILED, error_message=str(exc)
            )
            job_run = db.get(JobRun, job_run_id)
            emit_run_notification(
                settings,
                run_kind="job",
                run_id=job_run_id,
                job_id=job.id,
                job_name=job.name,
                status=job_run.status,
                error_message=job_run.error_message,
                owner_sub=job.owner_sub,
            )
            clear_run_cancel_state(settings.redis_url, "job", job_run_id)
            return {"job_run_id": job_run_id, "status": "failed", "error": str(exc)}


@celery_app.task(name="app.tasks.finalize_compliance_job_error")
def finalize_compliance_job_error(job_run_id: int, *args) -> dict:
    """Chord error callback when a shard raises before finalize runs."""
    from secaudit_core.run_cancel import clear_run_cancel_state

    # Celery may pass (request, exc, traceback) either before or after bound args.
    exc = next((item for item in args if isinstance(item, BaseException)), None)
    message = str(exc) if exc is not None else "Compliance shard failed"
    # Degradation handling (R&D 3.3.6): sibling shards keep writing results while
    # this callback fires. Wait for every shard task to reach a terminal state
    # before transitioning, so late results do not land in a finished run.
    try:
        with SessionLocal() as wait_db:
            run = wait_db.get(JobRun, job_run_id)
            shard_ids = [s for s in (run.celery_task_id or "").split(",") if s] if run else []
        deadline = time.monotonic() + 900
        while shard_ids and time.monotonic() < deadline:
            pending = [i for i in shard_ids if celery_app.AsyncResult(i).state in ("PENDING", "STARTED", "RETRY")]
            if not pending:
                break
            time.sleep(5)
    except Exception:
        logger.warning("Shard wait failed for run %s", job_run_id, exc_info=True)
    with SessionLocal() as db:
        if _is_run_cancelled(db, job_run_id):
            transition_running_run(db, JobRun, job_run_id, JobStatus.CANCELLED)
            clear_run_cancel_state(settings.redis_url, "job", job_run_id)
            return {"job_run_id": job_run_id, "status": JobStatus.CANCELLED.value}
        job_run = db.get(JobRun, job_run_id)
        job = apply_run_profile(db, db.get(Job, job_run.job_id), job_run) if job_run else None
        publish_job_log(job_run_id, f"Job failed (degraded): {message}", level="error")
        transition_running_run(db, JobRun, job_run_id, JobStatus.FAILED, error_message=("[degraded] " + message)[:2000])
        if job_run and job:
            job_run = db.get(JobRun, job_run_id)
            emit_run_notification(
                settings,
                run_kind="job",
                run_id=job_run_id,
                job_id=job.id,
                job_name=job.name,
                status=job_run.status,
                error_message=job_run.error_message,
                owner_sub=job.owner_sub,
            )
        clear_run_cancel_state(settings.redis_url, "job", job_run_id)
    return {"job_run_id": job_run_id, "status": "failed", "error": message}


@celery_app.task(
    bind=True,
    name="app.tasks.run_compliance_job",
    **TASK_RETRY_KWARGS,
)
def run_compliance_job(self, job_run_id: int, connection_mode: str = "auto", **_kwargs) -> dict:
    check_mode = bool(_kwargs.get("check_mode", False))
    already_claimed = bool(_kwargs.get("_already_claimed"))
    limits_scaled = bool(_kwargs.get("_limits_scaled"))
    set_current_span_attributes(
        {
            "secaudit.job_run_id": job_run_id,
            "secaudit.connection_mode": connection_mode,
            "secaudit.check_mode": check_mode,
        }
    )
    job_run = None
    for attempt in range(5):
        with SessionLocal() as db:
            job_run = db.get(JobRun, job_run_id)
        if job_run:
            break
        if attempt < 4:
            time.sleep(0.2)

    if not job_run:
        with SessionLocal() as db:
            stale = db.get(JobRun, job_run_id)
            if stale:
                if stale.status == JobStatus.PENDING:
                    claim_pending_run(db, JobRun, job_run_id)
                transition_running_run(
                    db,
                    JobRun,
                    job_run_id,
                    JobStatus.FAILED,
                    error_message="Worker could not load job run record",
                )
        return {"error": "job_run not found"}

    with SessionLocal() as db:
        if already_claimed:
            # Rescaled child (or acks_late redelivery): the parent claimed the run.
            status = current_run_status(db, JobRun, job_run_id)
            if status != JobStatus.RUNNING:
                return {
                    "job_run_id": job_run_id,
                    "status": status.value if status else "not_found",
                    "claimed": False,
                }
            # The parent may have crashed between dispatching this child and
            # storing its id — point the run at the task that now owns it.
            rebind_run_task_id(db, JobRun, job_run_id, self.request.id)
        elif not claim_pending_run(db, JobRun, job_run_id, celery_task_id=self.request.id):
            job_run = db.get(JobRun, job_run_id)
            if not (
                self.request.id
                and job_run
                and job_run.celery_task_id == self.request.id
                and job_run.status == JobStatus.RUNNING
            ):
                # Another live task owns the run, or it is already terminal.
                status = current_run_status(db, JobRun, job_run_id)
                return {
                    "job_run_id": job_run_id,
                    "status": status.value if status else "not_found",
                    "claimed": False,
                }
            # acks_late redelivery of the very task that claimed the run before
            # its worker died — continue the run instead of abandoning it.
            publish_job_log(job_run_id, "Worker restarted mid-run; continuing job run")
        job_run = db.get(JobRun, job_run_id)
        if not job_run:
            return {"error": "job_run not found"}

        job = apply_run_profile(db, db.get(Job, job_run.job_id), job_run)
        if not job:
            transition_running_run(
                db, JobRun, job_run_id, JobStatus.FAILED, error_message="Job not found"
            )
            job_run = db.get(JobRun, job_run_id)
            emit_run_notification(
                settings,
                run_kind="job",
                run_id=job_run_id,
                job_id=job_run.job_id,
                job_name=f"Job #{job_run.job_id}",
                status=job_run.status,
                error_message=job_run.error_message,
                owner_sub=None,
            )
            return {"error": "job not found"}

        version = _remember_profile_snapshot(db, job, job_run)
        allowed = _allowed_rule_names(version)
        if not already_claimed:
            publish_job_log(job_run_id, f"Job run #{job_run_id} started")

        hosts = _resolve_hosts(db, job, job_run)
        if job_run.is_partial:
            publish_job_log(
                job_run_id,
                f"Partial run ({job_run.subset_kind or 'selected'}): "
                f"{len(hosts)} host(s) from source run #{job_run.source_run_id}",
            )
        if not hosts:
            publish_job_log(job_run_id, "No hosts available", level="error")
            transition_running_run(
                db,
                JobRun,
                job_run_id,
                JobStatus.FAILED,
                error_message="No active hosts assigned to job",
            )
            job_run = db.get(JobRun, job_run_id)
            emit_run_notification(
                settings,
                run_kind="job",
                run_id=job_run_id,
                job_id=job.id,
                job_name=job.name,
                status=job_run.status,
                error_message=job_run.error_message,
                owner_sub=job.owner_sub,
            )
            return {"error": "no hosts"}

        seed_run_progress(db, job_run, [host.id for host in hosts])
        db.commit()
        job_run = db.get(JobRun, job_run_id)

        shard_size = max(1, int(settings.job_host_shard_size))
        if len(hosts) > shard_size:
            from celery import chord

            chunks = _chunk_hosts(hosts, shard_size)
            publish_job_log(
                job_run_id,
                f"Sharding JobRun across {len(chunks)} Celery tasks "
                f"({len(hosts)} hosts, shard_size={shard_size})",
            )
            header = [
                run_compliance_shard.s(
                    job_run_id,
                    [host.id for host in chunk],
                    connection_mode=connection_mode,
                    check_mode=check_mode or bool(getattr(job_run, "check_mode", False)),
                )
                for chunk in chunks
            ]
            # Freeze shard ids before dispatch so reconcile_worker_lost_runs can
            # see them; a chord otherwise publishes without exposing ids here.
            for shard_sig in header:
                shard_sig.freeze()
            callback = finalize_compliance_job.s(job_run_id)
            callback.link_error(finalize_compliance_job_error.si(job_run_id))
            async_result = chord(header)(callback)
            task_ids = [async_result.id, *(sig.id for sig in header)]
            job_run.celery_task_id = ",".join(str(tid) for tid in task_ids if tid)
            db.commit()
            # Do not clear_run_cancel_state here — shards / finalize own the lifecycle.
            return {
                "job_run_id": job_run_id,
                "status": "sharded",
                "shards": len(chunks),
                "hosts": len(hosts),
                "celery_task_id": async_result.id,
            }

        concurrency = settings.job_host_concurrency_for(len(hosts))
        needed_soft = settings.job_soft_time_limit_for_hosts(len(hosts))
        current_soft = None
        if self.request.timelimit:
            current_soft = self.request.timelimit[0] or self.request.timelimit[1]
        if current_soft is None:
            current_soft = settings.celery_task_soft_time_limit
        if not limits_scaled and needed_soft > int(current_soft):
            publish_job_log(
                job_run_id,
                f"Rescaling soft time limit for {len(hosts)} host(s): "
                f"{int(current_soft)}s → {needed_soft}s (concurrency={concurrency})",
            )
            child_kwargs = {
                key: value
                for key, value in _kwargs.items()
                if not str(key).startswith("_")
            }
            child_kwargs["connection_mode"] = connection_mode
            child_kwargs["_already_claimed"] = True
            child_kwargs["_limits_scaled"] = True
            async_result = self.apply_async(
                args=[job_run_id],
                kwargs=child_kwargs,
                soft_time_limit=needed_soft,
                time_limit=needed_soft + 300,
            )
            # The rescaled child is the live task now; the parent exits right away.
            job_run.celery_task_id = str(async_result.id) if async_result.id else job_run.celery_task_id
            db.commit()
            return {
                "job_run_id": job_run_id,
                "status": "rescaled",
                "soft_time_limit": needed_soft,
                "celery_task_id": async_result.id,
            }

        publish_job_log(
            job_run_id,
            f"Host pool: {len(hosts)} host(s), concurrency={concurrency}, "
            f"soft_time_limit={needed_soft}s",
        )

        from app.cancel_context import active_run_scope
        from secaudit_core.run_cancel import clear_run_cancel_state

        active_run_cm = active_run_scope("job", job_run_id)
        active_run_cm.__enter__()
        try:
            results_count, errors = _execute_job_hosts(
                db,
                job,
                job_run,
                hosts,
                allowed,
                connection_mode=connection_mode,
                check_mode=check_mode,
            )
            return _finalize_compliance_outcome(
                db,
                job=job,
                job_run_id=job_run_id,
                results_count=results_count,
                errors=errors,
            )

        except InterruptedError:
            transition_running_run(db, JobRun, job_run_id, JobStatus.CANCELLED)
            publish_job_log(job_run_id, "Job run cancelled")
            clear_run_cancel_state(settings.redis_url, "job", job_run_id)
            return {"job_run_id": job_run_id, "status": JobStatus.CANCELLED.value}

        except Exception as exc:
            if is_transient_error(exc):
                # Hand the run back to PENDING so the autoretry's fresh task id
                # can claim it again; then let Celery autoretry see the error.
                release_running_run_for_retry(db, JobRun, job_run_id)
                reraise_if_transient(exc)
                raise
            # Let Celery autoretry see transient infra errors; do not convert to a
            # successful task return with FAILED status.
            publish_job_log(job_run_id, f"Job failed: {exc}", level="error")
            transition_running_run(
                db, JobRun, job_run_id, JobStatus.FAILED, error_message=str(exc)
            )
            job_run = db.get(JobRun, job_run_id)
            emit_run_notification(
                settings,
                run_kind="job",
                run_id=job_run_id,
                job_id=job.id,
                job_name=job.name,
                status=job_run.status,
                error_message=job_run.error_message,
                owner_sub=job.owner_sub,
            )
            clear_run_cancel_state(settings.redis_url, "job", job_run_id)
            return {"job_run_id": job_run_id, "status": "failed", "error": str(exc)}
        finally:
            active_run_cm.__exit__(None, None, None)


@celery_app.task(name="app.tasks.compliance.run_scheduled_jobs")
def run_scheduled_jobs() -> dict:
    lock_key = "beat:schedule_lock:compliance"
    lock_client, lock_token = acquire_beat_lock(
        settings.redis_url,
        lock_key,
        ttl_seconds=settings.beat_lock_ttl_seconds,
    )
    if lock_token is None:
        return {"skipped": True, "reason": "lock_not_acquired"}

    try:
        return _run_scheduled_jobs_locked()
    finally:
        release_beat_lock(lock_client, lock_key, lock_token)


def _run_scheduled_jobs_locked() -> dict:
    from croniter import croniter

    now = datetime.now(UTC)
    triggered: list[int] = []

    with SessionLocal() as db:
        jobs = db.execute(
            select(Job).where(
                Job.is_active.is_(True),
                Job.is_scheduled.is_(True),
                Job.cron_expression.isnot(None),
            )
        ).scalars().all()

        for job in jobs:
            try:
                cron = croniter(job.cron_expression, now)
                prev_run = cron.get_prev(datetime)
            except (ValueError, KeyError) as exc:
                logger.warning(
                    "Skipping scheduled compliance job id=%s: invalid cron %r: %s",
                    job.id,
                    job.cron_expression,
                    exc,
                )
                continue

            if job.last_scheduled_at and prev_run <= job.last_scheduled_at.replace(tzinfo=UTC):
                continue

            profile_ids = [row.profile_id for row in job.job_profiles] or (
                [job.profile_id] if job.profile_id else []
            )
            if not profile_ids and job.playbook_id:
                profile_ids = [None]
            # Execution zones (§3.3.1): zoned targets become relay runs; the
            # central worker only gets a run when unzoned hosts remain.
            central_host_ids: list[int] | None = None
            zone_groups: dict[str, list[int]] = {}
            if profile_ids and job.scope != JobScope.NETWORK:
                try:
                    target_ids = resolve_job_targets(
                        db,
                        job.id,
                        job.dynamic_filter,
                        owner_sub=job.owner_sub,
                        enforce_owner_scope=job.enforce_host_owner_scope,
                    )
                    zone_rows = (
                        db.execute(select(Host.id, Host.zone).where(Host.id.in_(target_ids))).all()
                        if target_ids
                        else []
                    )
                    host_zones = {
                        int(host_id): (zone or "").strip() or None for host_id, zone in zone_rows
                    }
                    from secaudit_core.zones import split_plan

                    central_host_ids, zone_groups = split_plan(host_zones)
                except Exception:
                    logger.exception("zone planning failed for job %s; running centrally", job.id)
                    central_host_ids, zone_groups = None, {}

            for profile_id in profile_ids or [None]:
                primary = profile_id in (None, job.profile_id)
                # Central run: only when there are unzoned hosts (or planning failed).
                if central_host_ids or not zone_groups:
                    job_run = JobRun(
                        job_id=job.id,
                        status=JobStatus.PENDING,
                        profile_id=None if profile_id in (None, job.profile_id) else profile_id,
                        host_ids=central_host_ids if zone_groups else None,
                        is_partial=bool(zone_groups),
                        subset_kind="central" if zone_groups else None,
                    )
                    db.add(job_run)
                    db.flush()
                    enqueue_outbox_row(
                        db,
                        task_name="app.tasks.run_compliance_job",
                        args=[job_run.id],
                        queue="compliance",
                        callback_kind="job_run",
                        callback_ref_id=job_run.id,
                        correlation={"source": "schedule", "run_kind": "job", "run_id": job_run.id},
                    )
                    triggered.append(job_run.id)
                for zone, zone_host_ids in zone_groups.items():
                    zone_run = JobRun(
                        job_id=job.id,
                        status=JobStatus.PENDING,
                        profile_id=None if profile_id in (None, job.profile_id) else profile_id,
                        host_ids=zone_host_ids,
                        is_partial=True,
                        subset_kind="zone",
                        zone=zone,
                    )
                    db.add(zone_run)
                    db.flush()
                    triggered.append(zone_run.id)

            job.last_scheduled_at = now

        db.commit()

    return {"triggered_runs": triggered, "count": len(triggered)}
