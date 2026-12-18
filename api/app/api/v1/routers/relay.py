"""Relay API (R&D §3.3.1): zone workers pull self-contained jobs over mTLS and
push JSONL results. The relay has no database or Redis access.

Auth: ``X-Relay-Token`` must match ``RELAY_API_TOKEN``. When terminated at an
mTLS-terminating proxy, the proxy validates the client certificate and injects
the verified identity header; the token stays the application-level check.
"""

import base64
import io
import secrets as secrets_module
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from secaudit_core.credential_auth import decrypt_credential_key_passphrase
from secaudit_core.enums import CheckStatus, ExecutionType, JobStatus, ScriptKind
from secaudit_core.models import (
    CheckResult,
    CheckScript,
    InterpreterRule,
    Playbook,
    Profile,
    Rule,
)
from secaudit_core.oscap import resolve_oval_path, resolve_scap_benchmark_path
from secaudit_core.script_selection import select_active_scripts
from secaudit_core.secrets import decrypt_secret

from app.core.config import settings
from app.core.database import get_db
from app.models import Credential, Job, JobRun
from app.schemas.relay import (
    RelayAck,
    RelayJobPayload,
    RelayPullRequest,
    RelayResultsRequest,
    RelayScapPayload,
    RelayScriptPayload,
)
from app.services.zones import mark_pending_zone_run, resolve_run_hosts

router = APIRouter()


def require_relay(request: Request) -> None:
    token = settings.relay_api_token
    if not token:
        raise HTTPException(status_code=503, detail="Relay support is not configured")
    provided = request.headers.get("x-relay-token", "")
    if not secrets_module.compare_digest(provided, token):
        raise HTTPException(status_code=401, detail="Invalid relay token")


def _zip_package_b64(package_dir: Path) -> str:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(package_dir.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(package_dir).as_posix())
    return base64.b64encode(buffer.getvalue()).decode("ascii")


async def _build_job_payload(db: AsyncSession, run: JobRun) -> RelayJobPayload:
    job = await db.get(Job, run.job_id)
    if job is None:
        raise HTTPException(status_code=409, detail="Run has no job to execute")

    # Ansible playbook jobs carry the playbook instead of a profile package.
    if job.playbook_id:
        playbook = await db.get(Playbook, job.playbook_id)
        if playbook is None:
            raise HTTPException(status_code=409, detail="Run has no playbook to execute")
        payload = RelayJobPayload(
            run_id=run.id,
            job_id=job.id,
            job_name=job.name,
            zone=run.zone,
            check_mode=bool(run.check_mode),
            execution_type=ExecutionType.ANSIBLE.value
            if job.execution_type is None
            else job.execution_type.value,
            profile_name=playbook.name,
            playbook={"content": playbook.content, "sidecars": {}},
        )
        if playbook.profile_id:
            sidecar_profile = await db.get(Profile, playbook.profile_id)
            if sidecar_profile and sidecar_profile.package_path:
                sidecar_dir = Path(sidecar_profile.package_path)
                if sidecar_dir.is_dir():
                    payload.package_name = sidecar_dir.name
                    payload.package_zip_b64 = _zip_package_b64(sidecar_dir)
        payload.hosts = await _relay_hosts(db, run)
        return payload

    profile = await db.get(Profile, run.profile_id or job.profile_id)
    if profile is None:
        raise HTTPException(status_code=409, detail="Run has no job/profile to execute")

    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)
    if not package_dir.is_dir():
        raise HTTPException(status_code=409, detail="Profile package directory not found")

    scap_payload = None
    scripts: list[CheckScript] = []
    if profile.source_format in ("xccdf", "oval"):
        benchmark = (
            resolve_oval_path(package_dir)
            if profile.source_format == "oval"
            else resolve_scap_benchmark_path(package_dir)
        )
        if benchmark is None:
            raise HTTPException(status_code=409, detail="SCAP content not found in the package")
        rule_rows = (
            await db.execute(
                select(Rule.tech_name, Rule.scap_rule_id, Rule.title).where(
                    Rule.profile_id == profile.id
                )
            )
        ).all()
        scap_payload = RelayScapPayload(
            mode=profile.source_format,
            benchmark_file=benchmark.name,
            scap_profile_id=getattr(profile, "scap_profile_id", None),
            rules_payload=[
                {"tech_name": tech, "scap_rule_id": scap_id, "title": title}
                for tech, scap_id, title in rule_rows
            ],
        )
    else:
        scripts = list(
            (
                await db.execute(
                    select(CheckScript).where(
                        CheckScript.profile_id == profile.id,
                        CheckScript.script_kind == ScriptKind.AUDIT,
                    )
                )
            ).scalars().all()
        )
        if job.execution_type is not None:
            filtered = [s for s in scripts if s.execution_type == job.execution_type]
            if filtered:
                scripts = filtered
        scripts = select_active_scripts(scripts)

    interpreter_rules: dict[str, list[dict]] = {}
    if scripts:
        rows = (
            await db.execute(
                select(InterpreterRule).where(
                    InterpreterRule.check_script_id.in_([s.id for s in scripts])
                )
            )
        ).scalars().all()
        by_script = {s.id: s.script_file for s in scripts}
        for rule in rows:
            interpreter_rules.setdefault(by_script.get(rule.check_script_id, ""), []).append(
                {
                    "tech_name": rule.tech_name,
                    "regex": rule.regex,
                    "extraction_type": rule.extraction_type,
                }
            )

    host_payloads = await _relay_hosts(db, run)

    package_name = profile.package_path.rsplit("/", 1)[-1] if profile.package_path else None
    return RelayJobPayload(
        run_id=run.id,
        job_id=job.id,
        job_name=job.name,
        zone=run.zone,
        check_mode=bool(run.check_mode),
        execution_type=(job.execution_type.value if job.execution_type else None),
        profile_name=profile.profile_name,
        package_name=package_name,
        package_zip_b64=_zip_package_b64(package_dir),
        scripts=[
            RelayScriptPayload(
                name=s.name,
                script_file=s.script_file,
                execution_type=s.execution_type.value,
            )
            for s in scripts
        ],
        interpreter_rules=interpreter_rules,
        hosts=host_payloads,
        scap=scap_payload,
        transport={
            "winrm_allow_http": settings.winrm_allow_http,
            "winrm_cert_validation": settings.winrm_server_cert_validation_effective,
        },
    )


async def _relay_hosts(db: AsyncSession, run: JobRun) -> list[dict]:
    hosts = await resolve_run_hosts(db, run)
    host_payloads = []
    for host in hosts:
        secret = None
        key_passphrase = None
        username = None
        credential_type = None
        skip_become = False
        become_method = None
        become_username = None
        become_password = None
        if host.credential_id:
            cred = await db.get(Credential, host.credential_id)
            if cred is not None:
                secret = decrypt_secret(cred.encrypted_secret, settings)
                credential_type = cred.credential_type.value
                username = cred.username
                skip_become = bool(cred.skip_become)
                become_method = cred.become_method
                become_username = cred.become_username
                if cred.encrypted_become_secret:
                    become_password = decrypt_secret(cred.encrypted_become_secret, settings)
                if cred.credential_type.value == "ssh_key":
                    key_passphrase = decrypt_credential_key_passphrase(cred, settings)
        host_payloads.append(
            {
                "id": host.id,
                "name": host.name,
                "hostname": host.hostname,
                "port": host.port,
                "os_type": host.os_type,
                "username": username,
                "credential_type": credential_type,
                "secret": secret,
                "key_passphrase": key_passphrase,
                "skip_become": skip_become,
                "become_method": become_method,
                "become_username": become_username,
                "become_password": become_password,
            }
        )
    return host_payloads


@router.post("/pull", response_model=RelayJobPayload | None)
async def relay_pull(
    data: RelayPullRequest,
    _: None = Depends(require_relay),
    db: AsyncSession = Depends(get_db),
) -> RelayJobPayload | None:
    run = await mark_pending_zone_run(db, data.zone)
    if run is None:
        return None
    return await _build_job_payload(db, run)


@router.post("/results", response_model=RelayAck)
async def relay_results(
    data: RelayResultsRequest,
    _: None = Depends(require_relay),
    db: AsyncSession = Depends(get_db),
) -> RelayAck:
    run = await db.get(JobRun, data.run_id)
    if run is None or run.zone != data.zone:
        raise HTTPException(status_code=404, detail="Zone run not found")
    if run.status not in (JobStatus.RUNNING, JobStatus.PENDING):
        raise HTTPException(status_code=409, detail="Run already finished")

    accepted = 0
    for item in data.results:
        try:
            status = CheckStatus(item.status)
        except ValueError:
            status = CheckStatus.ERROR
        stmt = (
            insert(CheckResult)
            .values(
                job_run_id=run.id,
                host_id=item.host_id,
                rule_tech_name=item.rule_tech_name[:256],
                status=status,
                message=item.message,
                raw_output=item.raw_output,
            )
            .on_conflict_do_update(
                constraint="uq_check_result_run_host_rule",
                set_={
                    "status": status,
                    "message": item.message,
                    "raw_output": item.raw_output,
                    "created_at": func.now(),
                },
            )
        )
        await db.execute(stmt)
        accepted += 1
    for host_error in data.host_errors:
        await db.execute(
            insert(CheckResult)
            .values(
                job_run_id=run.id,
                host_id=host_error.host_id,
                rule_tech_name="EXEC_ERROR",
                status=CheckStatus.ERROR,
                message=host_error.message[:2000],
            )
            .on_conflict_do_update(
                constraint="uq_check_result_run_host_rule",
                set_={"status": CheckStatus.ERROR, "message": host_error.message[:2000]},
            )
        )
        accepted += 1

    if not data.finished:
        await db.commit()
        return RelayAck(run_id=run.id, accepted_results=accepted, status=run.status.value)

    by_status = dict(
        (
            await db.execute(
                select(CheckResult.status, func.count())
                .where(CheckResult.job_run_id == run.id)
                .group_by(CheckResult.status)
            )
        ).all()
    )
    errors = [err.message for err in data.host_errors if err.message]
    if data.error:
        errors.append(data.error)
    check_total = sum(
        by_status.get(status, 0)
        for status in (CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.SKIP, CheckStatus.ERROR)
    )
    if check_total == 0:
        final_status = JobStatus.FAILED
        error_message = "; ".join(errors)[:2000] or "No results produced"
    elif by_status.get(CheckStatus.ERROR, 0) > 0 or errors:
        final_status = JobStatus.FAILED
        error_message = "; ".join(errors)[:2000] or "One or more checks failed with errors"
    else:
        final_status = JobStatus.COMPLETED
        error_message = None
    await db.execute(
        update(JobRun)
        .where(JobRun.id == run.id)
        .values(
            pass_count=by_status.get(CheckStatus.PASS, 0),
            fail_count=by_status.get(CheckStatus.FAIL, 0),
            skip_count=by_status.get(CheckStatus.SKIP, 0),
            error_count=by_status.get(CheckStatus.ERROR, 0),
            check_count=check_total,
            status=final_status,
            finished_at=datetime.now(UTC),
            error_message=error_message,
        )
    )
    await db.commit()
    return RelayAck(run_id=run.id, accepted_results=accepted, status=final_status.value)
