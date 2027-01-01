from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from secaudit_core.celery_dispatch import revoke_task
from secaudit_core.hosts import host_is_runnable
from secaudit_core.package_paths import resolve_script_under_package
from secaudit_core.profile_packages import package_supports_check_mode
from secaudit_core.run_cancel import set_run_cancel_flag
from secaudit_core.canary import next_wave_hosts, split_canary_waves
from secaudit_core.script_subset import script_file_isolates_rules

from app.services.dispatch import (
    cancel_active_run,
    commit_and_try_dispatch,
    correlation_from_request,
    enqueue_run_dispatch,
)

from app.core.auth import AuthUser, require_roles
from app.core.roles import require_remediation
from app.core.config import settings
from app.core.database import get_db
from app.models import (
    CheckScript,
    ExecutionType,
    Host,
    Job,
    JobRun,
    JobStatus,
    JobScope,
    Profile,
    RemediationBackupArtifact,
    RemediationJob,
    RemediationJobHost,
    RemediationJobProfile,
    RemediationRun,
    ScriptKind,
    UserRole,
)
from app.pagination import paginate_scalars, pagination_params
from app.schemas import (
    PaginatedResponse,
    RemediationApprovalDecision,
    RemediationFromRunRequest,
    RemediationFromRunResponse,
    RemediationImpactRead,
    RemediationJobCreate,
    RemediationJobRead,
    RemediationJobUpdate,
    RemediationRunDetail,
    RemediationRunRead,
    RemediationRunStartRequest,
    RemediationWorkflowRead,
    RemediationWorkflowReauditUpdate,
)
from app.services.remediation_gates import assert_remediation_allowed, load_job_hosts
from app.services.remediation_approvals import build_impact, has_pending_request, request_approval
from app.services.waivers import actor_name
from secaudit_core.remediation_approval import (
    APPROVAL_APPROVED,
    APPROVAL_PENDING,
    APPROVAL_REJECTED,
    approval_required,
    remediation_needs_approval,
)
from secaudit_core.remediation_backup import load_backup_bytes
from app.services.audit_log import log_audit_event
from app.services.job_webhooks import apply_webhook_fields, webhook_read_fields
from app.services.object_rbac import (
    apply_owner_scope,
    assert_can_access,
    assert_hosts_accessible,
    assign_host_target_scope,
    assign_owner,
)
from app.services.network_jobs import validate_job_scope
from app.services.remediation_workflow import build_remediation_suggestion

router = APIRouter()


def _revoke_celery_task(task_id: str, *, terminate: bool = False) -> None:
    # run celery_task_id holds comma-separated ids (run task + chord shards).
    for single_id in [tid for tid in task_id.split(",") if tid]:
        revoke_task(single_id, broker_url=settings.celery_broker_url, terminate=terminate)


def _ordered_profile_ids(profile_id: int | None, profile_ids: list[int] | None) -> list[int]:
    source = profile_ids if profile_ids is not None else ([profile_id] if profile_id else [])
    ordered: list[int] = []
    for pid in source:
        if pid not in ordered:
            ordered.append(pid)
    return ordered


def _loaded_profile_ids(job: RemediationJob) -> list[int]:
    rows = job.__dict__.get("profiles") or []
    ids = [row.profile_id for row in rows]
    if ids:
        return ids
    return [job.profile_id] if job.profile_id else []


async def _replace_remediation_profiles(
    db: AsyncSession, job: RemediationJob, profile_ids: list[int]
) -> None:
    await db.execute(delete(RemediationJobProfile).where(RemediationJobProfile.job_id == job.id))
    for index, profile_id in enumerate(profile_ids):
        db.add(
            RemediationJobProfile(
                job_id=job.id,
                profile_id=profile_id,
                remediation_script_id=job.remediation_script_id if index == 0 else None,
                position=index,
            )
        )


def _remediation_job_to_read(job: RemediationJob) -> RemediationJobRead:
    return RemediationJobRead(
        id=job.id,
        name=job.name,
        profile_id=job.profile_id,
        profile_ids=_loaded_profile_ids(job),
        remediation_script_id=job.remediation_script_id,
        execution_type=job.execution_type,
        scope=job.scope,
        dynamic_filter=job.dynamic_filter,
        cron_expression=job.cron_expression,
        is_scheduled=job.is_scheduled,
        is_active=job.is_active,
        created_at=job.created_at,
        owner_sub=job.owner_sub,
        host_ids=[jh.host_id for jh in job.job_hosts],
        source_run_id=job.source_run_id,
        rule_tech_names=job.rule_tech_names,
        check_mode=bool(job.check_mode),
        auto_recheck_failed=bool(job.auto_recheck_failed),
        canary_enabled=bool(job.canary_enabled),
        canary_environment=job.canary_environment,
        canary_percent=job.canary_percent or 10,
        canary_stop_percent=job.canary_stop_percent if job.canary_stop_percent is not None else 10,
        **webhook_read_fields(job),
    )


async def _canary_host_rows(db: AsyncSession, job: RemediationJob) -> list[tuple[int, str | None]]:
    explicit = list(
        (
            await db.execute(
                select(RemediationJobHost.host_id).where(RemediationJobHost.remediation_job_id == job.id)
            )
        ).scalars().all()
    )
    stmt = select(Host.id, Host.environment).where(host_is_runnable())
    if explicit:
        stmt = stmt.where(Host.id.in_(explicit))
    else:
        filt = job.dynamic_filter or {}
        site = (filt.get("site") or "").strip()
        environment = (filt.get("environment") or "").strip()
        criticality = (filt.get("criticality") or "").strip().lower()
        if site:
            stmt = stmt.where(Host.site == site)
        if environment:
            stmt = stmt.where(Host.environment == environment)
        if criticality:
            stmt = stmt.where(Host.criticality == criticality)
    rows = (await db.execute(stmt)).all()
    return [(int(host_id), env) for host_id, env in rows]


async def _attach_canary_wave(db: AsyncSession, job: RemediationJob, run: RemediationRun) -> None:
    """Pin wave 1 onto the run. Extra profiles get the same hosts and do not advance."""
    if not job.canary_enabled:
        return
    plan = split_canary_waves(
        await _canary_host_rows(db, job),
        environment=job.canary_environment,
        second_percent=job.canary_percent or 10,
    )
    if not plan:
        raise HTTPException(status_code=400, detail="No hosts in the first canary wave")
    run.host_ids = plan[0]
    if run.profile_id is None:
        run.wave_index = 1
        run.wave_count = len(plan)
        run.wave_plan = plan


async def _validate_remediation_script(
    db: AsyncSession,
    profile_id: int,
    remediation_script_id: int | None,
) -> None:
    if remediation_script_id is None:
        return
    script = await db.get(CheckScript, remediation_script_id)
    if not script or script.profile_id != profile_id or script.script_kind != ScriptKind.REMEDIATION:
        raise HTTPException(status_code=400, detail="Invalid remediation script for profile")


async def _assert_remediation_check_mode_allowed(
    db: AsyncSession,
    *,
    profile_id: int,
    execution_type,
    check_mode: bool,
) -> None:
    if not check_mode:
        return
    profile = await db.get(Profile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)
    if not package_supports_check_mode(package_dir, execution_type):
        raise HTTPException(
            status_code=400,
            detail=(
                "check_mode is not supported for this package/execution type; "
                "set supports_check_mode in description.json (Ansible always allowed)"
            ),
        )


async def _assert_remediation_rule_scope_allowed(
    db: AsyncSession,
    *,
    profile_id: int,
    execution_type,
    script_id: int | None,
    rule_tech_names: list[str],
) -> None:
    """A selected-rules run needs a script that gates every rule; Ansible limits with --tags."""
    if not rule_tech_names or script_id is None or execution_type == ExecutionType.ANSIBLE:
        return
    profile = await db.get(Profile, profile_id)
    script = await db.get(CheckScript, script_id)
    if not profile or not script:
        return
    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)
    try:
        isolated = script_file_isolates_rules(
            resolve_script_under_package(package_dir, script.script_file), rule_tech_names
        )
    except (OSError, ValueError):
        # Unreadable or unsafe path: the worker fails the run before touching a host.
        return
    if not isolated:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Remediation script '{script.name}' would apply every rule instead of the selected "
                "ones. Add per-rule gates or rule units to the package, or run the remediation "
                "without rule selection."
            ),
        )


@router.get("", response_model=list[RemediationJobRead])
async def list_remediation_jobs(
    scope: JobScope | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
) -> list[RemediationJobRead]:
    stmt = (
        select(RemediationJob)
        .options(selectinload(RemediationJob.job_hosts), selectinload(RemediationJob.profiles))
        .order_by(RemediationJob.created_at.desc())
    )
    if scope is not None:
        stmt = stmt.where(RemediationJob.scope == scope)
    stmt = apply_owner_scope(stmt, RemediationJob.owner_sub, user)
    result = await db.execute(stmt)
    return [_remediation_job_to_read(job) for job in result.scalars().all()]


@router.post("", response_model=RemediationJobRead, status_code=201)
async def create_remediation_job(
    data: RemediationJobCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationJobRead:
    profile_ids = _ordered_profile_ids(data.profile_id, data.profile_ids)
    if not profile_ids:
        raise HTTPException(status_code=400, detail="profile_id is required")
    data = data.model_copy(update={"profile_id": profile_ids[0]})
    profile = await db.get(Profile, data.profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")

    await _validate_remediation_script(db, data.profile_id, data.remediation_script_id)
    await validate_job_scope(
        db,
        scope=data.scope,
        profile_id=data.profile_id,
        host_ids=data.host_ids,
    )
    job = RemediationJob(
        **data.model_dump(
            exclude={"host_ids", "profile_ids", "webhook_url", "webhook_enabled", "webhook_events"}
        )
    )
    apply_webhook_fields(
        job,
        settings=settings,
        webhook_enabled=data.webhook_enabled,
        webhook_events=data.webhook_events,
        webhook_url=data.webhook_url,
    )
    assign_owner(job, user)
    assign_host_target_scope(job, user)
    db.add(job)
    await db.flush()

    await assert_hosts_accessible(db, user, data.host_ids)
    for host_id in data.host_ids:
        db.add(RemediationJobHost(remediation_job_id=job.id, host_id=host_id))
    await _replace_remediation_profiles(db, job, profile_ids)

    await db.flush()
    result = await db.execute(
        select(RemediationJob)
        .options(selectinload(RemediationJob.job_hosts), selectinload(RemediationJob.profiles))
        .where(RemediationJob.id == job.id)
    )
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.create",
        resource_type="remediation",
        resource_id=job.id,
        resource_name=job.name,
    )
    return _remediation_job_to_read(result.scalar_one())


@router.post("/from-run", response_model=RemediationFromRunResponse, status_code=201)
async def create_remediation_from_run(
    data: RemediationFromRunRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationFromRunResponse:
    suggestion = await build_remediation_suggestion(db, user, data.source_run_id)
    if suggestion["failed_count"] == 0:
        raise HTTPException(status_code=400, detail="No failed checks to remediate")
    if not suggestion["host_ids"]:
        raise HTTPException(status_code=400, detail="No target hosts for remediation")

    selected_rules = [
        str(name).strip()
        for name in (data.rule_tech_names or [])
        if str(name).strip()
    ]
    failed_checks = suggestion["failed_checks"]
    if selected_rules:
        allowed = set(selected_rules)
        failed_checks = [item for item in failed_checks if item["rule_tech_name"] in allowed]
        if not failed_checks:
            raise HTTPException(status_code=400, detail="Selected rules have no failed checks")
        selected_rules = sorted({item["rule_tech_name"] for item in failed_checks})
    else:
        selected_rules = sorted({item["rule_tech_name"] for item in failed_checks})
    host_ids = sorted({int(item["host_id"]) for item in failed_checks})

    script_id = data.remediation_script_id or suggestion["default_remediation_script_id"]
    await _validate_remediation_script(db, suggestion["profile_id"], script_id)
    await _assert_remediation_check_mode_allowed(
        db,
        profile_id=suggestion["profile_id"],
        execution_type=suggestion["default_execution_type"],
        check_mode=bool(data.check_mode),
    )
    await _assert_remediation_rule_scope_allowed(
        db,
        profile_id=suggestion["profile_id"],
        execution_type=suggestion["default_execution_type"],
        script_id=script_id,
        rule_tech_names=selected_rules,
    )

    baseline_run_id: int | None = None
    if data.set_baseline:
        audit_job = await db.get(Job, suggestion["source_job_id"])
        if audit_job:
            audit_job.baseline_run_id = data.source_run_id
            baseline_run_id = data.source_run_id

    source_job = await db.get(Job, suggestion["source_job_id"])
    remediation_scope = source_job.scope if source_job else JobScope.STANDARD
    await validate_job_scope(
        db,
        scope=remediation_scope,
        profile_id=suggestion["profile_id"],
        host_ids=host_ids,
    )

    job = RemediationJob(
        source_run_id=data.source_run_id,
        name=data.name or suggestion["suggested_name"],
        profile_id=suggestion["profile_id"],
        remediation_script_id=script_id,
        execution_type=suggestion["default_execution_type"],
        scope=remediation_scope,
        is_active=True,
        rule_tech_names=selected_rules,
        check_mode=bool(data.check_mode),
        auto_recheck_failed=bool(data.auto_recheck_failed),
    )
    assign_owner(job, user)
    assign_host_target_scope(job, user)
    db.add(job)
    await db.flush()

    await assert_hosts_accessible(db, user, host_ids)
    for host_id in host_ids:
        db.add(RemediationJobHost(remediation_job_id=job.id, host_id=host_id))

    remediation_run_id: int | None = None
    approval_pending = False
    if data.run_remediation:
        needs_approval = await assert_remediation_allowed(db, job, change_ticket=data.change_ticket)
        remediation_run = RemediationRun(
            remediation_job_id=job.id,
            status=JobStatus.PENDING,
            change_ticket=(data.change_ticket or "").strip() or None,
        )
        db.add(remediation_run)
        await db.flush()
        await _attach_canary_wave(db, job, remediation_run)

        if needs_approval:
            await request_approval(db, request, user, job, remediation_run, change_ticket=data.change_ticket)
            approval_pending = True
        else:
            from app.services.run_start import start_remediation_run

            remediation_run = await start_remediation_run(
                db,
                request,
                user,
                job,
                remediation_run,
                audit_action="remediation.run",
                audit_metadata={"source_run_id": data.source_run_id, "from_run": True},
            )
        remediation_run_id = remediation_run.id
    else:
        await db.flush()

    await log_audit_event(
        db,
        request,
        user,
        action="remediation.from_run",
        resource_type="remediation",
        resource_id=job.id,
        resource_name=job.name,
        metadata={
            "source_run_id": data.source_run_id,
            "source_job_id": suggestion["source_job_id"],
            "remediation_run_id": remediation_run_id,
            "rule_tech_names": selected_rules,
            "check_mode": bool(data.check_mode),
            "auto_recheck_failed": bool(data.auto_recheck_failed),
            "approval_pending": approval_pending,
        },
    )
    await db.commit()

    return RemediationFromRunResponse(
        remediation_job_id=job.id,
        remediation_run_id=remediation_run_id,
        baseline_run_id=baseline_run_id,
        source_run_id=data.source_run_id,
        source_job_id=suggestion["source_job_id"],
        approval_pending=approval_pending,
    )


_TERMINAL_RUN_STATUSES = (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED)


async def _latest_workflow_job(
    db: AsyncSession, user: AuthUser, source_run_id: int
) -> RemediationJob:
    stmt = (
        select(RemediationJob)
        .where(RemediationJob.source_run_id == source_run_id)
        .order_by(RemediationJob.id.desc())
        .limit(1)
    )
    job = (await db.execute(apply_owner_scope(stmt, RemediationJob.owner_sub, user))).scalar_one_or_none()
    if job:
        return job
    # Allow lookup when the operator opens the re-audit run itself.
    reaudit_stmt = (
        select(RemediationJob)
        .where(RemediationJob.workflow_reaudit_run_id == source_run_id)
        .order_by(RemediationJob.id.desc())
        .limit(1)
    )
    job = (
        await db.execute(apply_owner_scope(reaudit_stmt, RemediationJob.owner_sub, user))
    ).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Remediation workflow not found")
    return job


async def _workflow_read(db: AsyncSession, job: RemediationJob) -> RemediationWorkflowRead:
    source_run = await db.get(JobRun, job.source_run_id) if job.source_run_id else None
    remediation_run_id = (
        await db.execute(
            select(RemediationRun.id)
            .where(RemediationRun.remediation_job_id == job.id)
            .order_by(RemediationRun.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    reaudit_run = (
        await db.get(JobRun, job.workflow_reaudit_run_id) if job.workflow_reaudit_run_id else None
    )
    return RemediationWorkflowRead(
        source_run_id=job.source_run_id,
        source_job_id=source_run.job_id if source_run else None,
        remediation_job_id=job.id,
        remediation_run_id=remediation_run_id,
        reaudit_run_id=job.workflow_reaudit_run_id,
        reaudit_completed=reaudit_run is not None and reaudit_run.status in _TERMINAL_RUN_STATUSES,
        check_mode=bool(job.check_mode),
        auto_recheck_failed=bool(job.auto_recheck_failed),
    )


@router.get("/workflow/{source_run_id}", response_model=RemediationWorkflowRead)
async def get_remediation_workflow(
    source_run_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
) -> RemediationWorkflowRead:
    return await _workflow_read(db, await _latest_workflow_job(db, user, source_run_id))


@router.patch("/workflow/{source_run_id}/reaudit", response_model=RemediationWorkflowRead)
async def set_remediation_workflow_reaudit(
    source_run_id: int,
    request: Request,
    data: RemediationWorkflowReauditUpdate,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationWorkflowRead:
    job = await _latest_workflow_job(db, user, source_run_id)
    if not await db.get(JobRun, data.reaudit_run_id):
        raise HTTPException(status_code=404, detail="Re-audit run not found")
    job.workflow_reaudit_run_id = data.reaudit_run_id
    await db.commit()
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.workflow_reaudit_set",
        resource_type="remediation_job",
        resource_id=job.id,
        metadata={"source_run_id": source_run_id, "reaudit_run_id": data.reaudit_run_id},
    )
    return await _workflow_read(db, job)


@router.patch("/{job_id}", response_model=RemediationJobRead)
async def update_remediation_job(
    job_id: int,
    data: RemediationJobUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationJobRead:
    result = await db.execute(
        select(RemediationJob)
        .options(selectinload(RemediationJob.job_hosts), selectinload(RemediationJob.profiles))
        .where(RemediationJob.id == job_id)
    )
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    assert_can_access(user, job.owner_sub, detail="Remediation job not found")

    updates = data.model_dump(exclude_unset=True)
    host_ids = updates.pop("host_ids", None)
    profile_ids = updates.pop("profile_ids", None)
    if profile_ids is not None:
        ordered = _ordered_profile_ids(None, profile_ids)
        if not ordered:
            raise HTTPException(status_code=400, detail="profile_id is required")
        updates["profile_id"] = ordered[0]
    webhook_url = updates.pop("webhook_url", None)
    clear_webhook_url = updates.pop("clear_webhook_url", None)
    webhook_enabled = updates.pop("webhook_enabled", None)
    webhook_events = updates.pop("webhook_events", None)
    profile_id = updates.get("profile_id", job.profile_id)
    remediation_script_id = updates.get("remediation_script_id", job.remediation_script_id)

    if "profile_id" in updates or "remediation_script_id" in updates:
        await _validate_remediation_script(db, profile_id, remediation_script_id)

    merged_scope = updates.get("scope", job.scope)
    merged_host_ids = host_ids if host_ids is not None else [jh.host_id for jh in job.job_hosts]
    await validate_job_scope(
        db,
        scope=merged_scope,
        profile_id=profile_id,
        host_ids=merged_host_ids,
    )

    for field, value in updates.items():
        setattr(job, field, value)

    apply_webhook_fields(
        job,
        settings=settings,
        webhook_enabled=webhook_enabled,
        webhook_events=webhook_events,
        webhook_url=webhook_url,
        clear_webhook_url=clear_webhook_url,
    )

    if profile_ids is not None or "profile_id" in data.model_fields_set:
        next_ids = _ordered_profile_ids(job.profile_id, profile_ids)
    elif "remediation_script_id" in data.model_fields_set:
        next_ids = _loaded_profile_ids(job)
    else:
        next_ids = None
    if next_ids is not None:
        await _replace_remediation_profiles(db, job, next_ids)

    if host_ids is not None:
        await assert_hosts_accessible(db, user, host_ids)
        for jh in list(job.job_hosts):
            await db.delete(jh)
        for host_id in host_ids:
            db.add(RemediationJobHost(remediation_job_id=job.id, host_id=host_id))

    await db.flush()
    result = await db.execute(
        select(RemediationJob)
        .options(selectinload(RemediationJob.job_hosts), selectinload(RemediationJob.profiles))
        .where(RemediationJob.id == job.id)
    )
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.update",
        resource_type="remediation",
        resource_id=job.id,
        resource_name=job.name,
    )
    return _remediation_job_to_read(result.scalar_one())


@router.get("/runs", response_model=PaginatedResponse[RemediationRunRead])
async def list_remediation_runs(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
    page: tuple[int, int] = Depends(pagination_params),
) -> PaginatedResponse[RemediationRunRead]:
    offset, limit = page
    stmt = (
        select(RemediationRun)
        .options(selectinload(RemediationRun.approvals))
        .join(RemediationJob, RemediationJob.id == RemediationRun.remediation_job_id)
    )
    stmt = apply_owner_scope(stmt, RemediationJob.owner_sub, user)
    stmt = stmt.order_by(RemediationRun.created_at.desc())
    runs, total = await paginate_scalars(db, stmt, offset=offset, limit=limit)
    return PaginatedResponse(
        items=[RemediationRunRead.model_validate(run) for run in runs],
        total=total,
        offset=offset,
        limit=limit,
    )


@router.post("/{job_id}/run", response_model=RemediationRunRead, status_code=201)
async def run_remediation_job(
    job_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
    body: RemediationRunStartRequest | None = None,
) -> RemediationRunRead:
    result = await db.execute(select(RemediationJob).where(RemediationJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    assert_can_access(user, job.owner_sub, detail="Remediation job not found")
    await _assert_remediation_check_mode_allowed(
        db,
        profile_id=job.profile_id,
        execution_type=job.execution_type,
        check_mode=bool(job.check_mode),
    )
    ticket = (body.change_ticket if body else None) or None
    needs_approval = await assert_remediation_allowed(db, job, change_ticket=ticket)
    if needs_approval and await has_pending_request(db, job.id):
        raise HTTPException(
            status_code=409, detail="Remediation job already has a pending approval request"
        )

    remediation_run = RemediationRun(
        remediation_job_id=job.id,
        status=JobStatus.PENDING,
        change_ticket=(ticket or "").strip() or None,
    )
    db.add(remediation_run)
    await db.flush()
    await _attach_canary_wave(db, job, remediation_run)

    if needs_approval:
        # Stays PENDING until another admin approves it through the approval endpoint.
        approval = await request_approval(db, request, user, job, remediation_run, change_ticket=ticket)
        return RemediationRunRead.model_validate(remediation_run).model_copy(update={"approval": approval})

    from app.services.run_start import start_remediation_run

    remediation_run = await start_remediation_run(db, request, user, job, remediation_run, audit_action="remediation.run")
    extra = (
        await db.execute(
            select(RemediationJobProfile.profile_id)
            .where(
                RemediationJobProfile.job_id == job.id,
                RemediationJobProfile.profile_id != job.profile_id,
            )
            .order_by(RemediationJobProfile.position)
        )
    ).scalars().all()
    # shortcut: approval covers the first profile; extra profiles start only when approval is not required
    for profile_id in extra:
        extra_run = RemediationRun(
            remediation_job_id=job.id,
            status=JobStatus.PENDING,
            change_ticket=(ticket or "").strip() or None,
            profile_id=profile_id,
            host_ids=remediation_run.host_ids,
        )
        db.add(extra_run)
        await db.flush()
        await start_remediation_run(db, request, user, job, extra_run)
    return RemediationRunRead.model_validate(remediation_run)


@router.get("/{job_id}/impact", response_model=RemediationImpactRead)
async def get_remediation_impact(
    job_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
) -> RemediationImpactRead:
    job = await db.get(RemediationJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    assert_can_access(user, job.owner_sub, detail="Remediation job not found")
    return await build_impact(db, job)


async def _load_run_detail(db: AsyncSession, run_id: int) -> RemediationRun | None:
    """Run with results, artifacts, and approvals loaded (async sessions cannot lazy-load)."""
    result = await db.execute(
        select(RemediationRun)
        .options(
            selectinload(RemediationRun.results),
            selectinload(RemediationRun.backup_artifacts),
            selectinload(RemediationRun.approvals),
        )
        .where(RemediationRun.id == run_id)
    )
    return result.scalar_one_or_none()


@router.get("/runs/{run_id}", response_model=RemediationRunDetail)
async def get_remediation_run(
    run_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
) -> RemediationRunDetail:
    remediation_run = await _load_run_detail(db, run_id)
    if not remediation_run:
        raise HTTPException(status_code=404, detail="Remediation run not found")
    job = await db.get(RemediationJob, remediation_run.remediation_job_id)
    assert_can_access(user, job.owner_sub if job else None, detail="Remediation run not found")
    detail = RemediationRunDetail.model_validate(remediation_run)
    if (
        remediation_run.wave_index
        and remediation_run.wave_count
        and remediation_run.wave_index < remediation_run.wave_count
    ):
        nxt = (
            await db.execute(
                select(RemediationRun.id)
                .where(
                    RemediationRun.remediation_job_id == remediation_run.remediation_job_id,
                    RemediationRun.wave_index == remediation_run.wave_index + 1,
                    RemediationRun.id > remediation_run.id,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        detail = detail.model_copy(update={"canary_next_started": nxt is not None})
    return detail


@router.post("/runs/{run_id}/canary-continue", response_model=RemediationRunRead, status_code=201)
async def continue_canary_wave(
    run_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationRunRead:
    remediation_run = await _load_run_detail(db, run_id)
    if not remediation_run:
        raise HTTPException(status_code=404, detail="Remediation run not found")
    job = await db.get(RemediationJob, remediation_run.remediation_job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    assert_can_access(user, job.owner_sub, detail="Remediation run not found")
    if not remediation_run.canary_stopped:
        raise HTTPException(status_code=409, detail="Canary wave is not stopped")
    host_ids = next_wave_hosts(remediation_run.wave_plan, remediation_run.wave_index)
    if not host_ids:
        raise HTTPException(status_code=409, detail="Canary launch has no next wave")
    existing = (
        await db.execute(
            select(RemediationRun.id)
            .where(
                RemediationRun.remediation_job_id == job.id,
                RemediationRun.wave_index == (remediation_run.wave_index or 0) + 1,
                RemediationRun.id > remediation_run.id,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Next canary wave already started")
    nxt = RemediationRun(
        remediation_job_id=job.id,
        status=JobStatus.PENDING,
        change_ticket=remediation_run.change_ticket,
        host_ids=host_ids,
        wave_index=(remediation_run.wave_index or 0) + 1,
        wave_count=remediation_run.wave_count,
        wave_plan=remediation_run.wave_plan,
    )
    db.add(nxt)
    await db.flush()
    needs_approval = await assert_remediation_allowed(db, job, change_ticket=remediation_run.change_ticket)
    if needs_approval:
        approval = await request_approval(
            db, request, user, job, nxt, change_ticket=remediation_run.change_ticket
        )
        return RemediationRunRead.model_validate(nxt).model_copy(update={"approval": approval})
    from app.services.run_start import start_remediation_run

    nxt = await start_remediation_run(
        db,
        request,
        user,
        job,
        nxt,
        audit_action="remediation.canary_continue",
        audit_metadata={"source_run_id": remediation_run.id, "wave": nxt.wave_index},
    )
    return RemediationRunRead.model_validate(nxt)


@router.post("/runs/{run_id}/approval", response_model=RemediationRunDetail)
async def decide_remediation_approval(
    run_id: int,
    data: RemediationApprovalDecision,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationRunDetail:
    # Row lock: two admins deciding at once must not dispatch the run twice.
    result = await db.execute(
        select(RemediationRun)
        .options(selectinload(RemediationRun.approvals))
        .where(RemediationRun.id == run_id)
        .with_for_update()
    )
    remediation_run = result.scalar_one_or_none()
    if not remediation_run:
        raise HTTPException(status_code=404, detail="Remediation run not found")
    job = await db.get(RemediationJob, remediation_run.remediation_job_id)
    assert_can_access(user, job.owner_sub if job else None, detail="Remediation run not found")
    approval = remediation_run.approval
    if not approval or approval.status != APPROVAL_PENDING:
        raise HTTPException(status_code=409, detail="No pending approval request for this run")
    # One-administrator mode (System settings) lets the requester release their own request.
    if data.approve and approval.requested_by == actor_name(user) and approval_required(settings):
        raise HTTPException(
            status_code=400, detail="Requester cannot approve their own remediation request"
        )

    ticket = (data.change_ticket or "").strip() or remediation_run.change_ticket
    if data.approve and approval.kind == "run":
        # Validate before touching anything: a refusal leaves the request pending.
        if not job:
            raise HTTPException(status_code=404, detail="Remediation job not found")
        if remediation_run.status != JobStatus.PENDING:
            raise HTTPException(status_code=409, detail="Run is not pending")
        # The request may be hours old: the window and ticket gates apply again.
        await assert_remediation_allowed(db, job, change_ticket=ticket)

    now = datetime.now(UTC)
    approval.status = APPROVAL_APPROVED if data.approve else APPROVAL_REJECTED
    approval.decided_by = actor_name(user)
    approval.decided_at = now
    if not data.approve:
        if approval.kind == "run":
            remediation_run.status = JobStatus.CANCELLED
            remediation_run.finished_at = now
            remediation_run.error_message = "Approval rejected"
    elif approval.kind == "rollback":
        outbox = await enqueue_run_dispatch(
            db,
            task_name="app.tasks.run_remediation_rollback",
            args=[remediation_run.id, approval.host_id],
            queue="remediation",
            callback_kind="remediation_rollback",
            callback_ref_id=remediation_run.id,
            correlation=correlation_from_request(
                request, run_kind="remediation_rollback", run_id=remediation_run.id
            ),
        )
        await commit_and_try_dispatch(db, outbox_id=outbox.id)
    else:
        from app.services.run_start import start_remediation_run

        remediation_run.change_ticket = ticket
        remediation_run = await start_remediation_run(
            db, request, user, job, remediation_run, audit_metadata={"approval_id": approval.id}
        )

    await log_audit_event(
        db,
        request,
        user,
        action="remediation.approval_approved" if data.approve else "remediation.approval_rejected",
        resource_type="remediation_run",
        resource_id=remediation_run.id,
        resource_name=job.name if job else None,
        metadata={"kind": approval.kind, "host_id": approval.host_id, "requested_by": approval.requested_by},
    )
    return RemediationRunDetail.model_validate(await _load_run_detail(db, run_id))


@router.post("/runs/{run_id}/rollback", response_model=RemediationRunDetail)
async def rollback_remediation_run(
    run_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
    host_id: int | None = Query(default=None),
) -> RemediationRunDetail:
    result = await db.execute(
        select(RemediationRun)
        .options(selectinload(RemediationRun.backup_artifacts), selectinload(RemediationRun.approvals))
        .where(RemediationRun.id == run_id)
    )
    remediation_run = result.scalar_one_or_none()
    if not remediation_run:
        raise HTTPException(status_code=404, detail="Remediation run not found")
    job = await db.get(RemediationJob, remediation_run.remediation_job_id)
    assert_can_access(user, job.owner_sub if job else None, detail="Remediation run not found")
    if job and job.scope == JobScope.NETWORK:
        raise HTTPException(status_code=422, detail="Network snapshot download only; device rollback is not available")
    # backup_status=ok means a restore script exists; catalog restore scripts read
    # their journal from the host itself, so stored artifacts are optional.
    if remediation_run.backup_status != "ok":
        raise HTTPException(status_code=409, detail="No restore script available for rollback")
    if remediation_run.status not in (JobStatus.COMPLETED, JobStatus.FAILED):
        raise HTTPException(status_code=409, detail="Rollback is only available after the run finishes")

    if job and remediation_needs_approval(job, await load_job_hosts(db, job), settings):
        # Rolling back is a change too: it waits for a second admin like the run did.
        if any(item.kind == "rollback" and item.status == APPROVAL_PENDING for item in remediation_run.approvals):
            raise HTTPException(status_code=409, detail="Rollback approval request is already pending")
        await request_approval(
            db,
            request,
            user,
            job,
            remediation_run,
            kind="rollback",
            change_ticket=remediation_run.change_ticket,
            host_id=host_id,
        )
        return RemediationRunDetail.model_validate(await _load_run_detail(db, run_id))

    outbox = await enqueue_run_dispatch(
        db,
        task_name="app.tasks.run_remediation_rollback",
        args=[remediation_run.id, host_id],
        queue="remediation",
        callback_kind="remediation_rollback",
        callback_ref_id=remediation_run.id,
        correlation=correlation_from_request(
            request, run_kind="remediation_rollback", run_id=remediation_run.id
        ),
    )
    await commit_and_try_dispatch(db, outbox_id=outbox.id)
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.rollback",
        resource_type="remediation_run",
        resource_id=remediation_run.id,
        metadata={"host_id": host_id},
    )
    await db.refresh(remediation_run)
    return RemediationRunDetail.model_validate(await _load_run_detail(db, run_id))


@router.get("/runs/{run_id}/backups/{artifact_id}/download")
async def download_backup_artifact(
    run_id: int,
    artifact_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
) -> Response:
    artifact = await db.get(RemediationBackupArtifact, artifact_id)
    if artifact is None or artifact.remediation_run_id != run_id:
        raise HTTPException(status_code=404, detail="Backup artifact not found")
    run = await db.get(RemediationRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Remediation run not found")
    job = await db.get(RemediationJob, run.remediation_job_id)
    assert_can_access(user, job.owner_sub if job else None, detail="Remediation run not found")
    try:
        payload = load_backup_bytes(
            encrypted_blob=artifact.encrypted_blob,
            storage_ref=artifact.storage_ref,
            settings=settings,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Could not decrypt backup") from exc
    filename = f"remediation-{run_id}-host-{artifact.host_id}-{artifact.kind}.txt"
    return Response(
        content=payload,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/runs/{run_id}/stop", response_model=RemediationRunRead)
async def stop_remediation_run(
    run_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RemediationRunRead:
    result = await db.execute(
        select(RemediationRun)
        .options(selectinload(RemediationRun.approvals))
        .where(RemediationRun.id == run_id)
    )
    remediation_run = result.scalar_one_or_none()
    if not remediation_run:
        raise HTTPException(status_code=404, detail="Remediation run not found")

    job = await db.get(RemediationJob, remediation_run.remediation_job_id)
    assert_can_access(user, job.owner_sub if job else None, detail="Remediation run not found")

    approval = remediation_run.approval
    if approval and approval.kind == "run" and approval.status == APPROVAL_PENDING:
        # Stopping a waiting run withdraws its request.
        approval.status = APPROVAL_REJECTED
        approval.decided_by = actor_name(user)
        approval.decided_at = datetime.now(UTC)

    set_run_cancel_flag(settings.redis_url, "remediation", run_id)
    await db.refresh(remediation_run)

    if remediation_run.status == JobStatus.CANCELLED:
        return RemediationRunRead.model_validate(remediation_run)

    if remediation_run.status not in (JobStatus.PENDING, JobStatus.RUNNING):
        raise HTTPException(
            status_code=409, detail=f"Cannot stop run in status '{remediation_run.status.value}'"
        )

    if not await cancel_active_run(db, RemediationRun, run_id):
        await db.refresh(remediation_run)
        if remediation_run.status == JobStatus.CANCELLED:
            return RemediationRunRead.model_validate(remediation_run)
        raise HTTPException(
            status_code=409,
            detail=f"Cannot stop run in status '{remediation_run.status.value}'",
        )
    await db.commit()
    await db.refresh(remediation_run)
    if remediation_run.celery_task_id:
        _revoke_celery_task(remediation_run.celery_task_id, terminate=False)
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.stop",
        resource_type="remediation",
        resource_id=remediation_run.remediation_job_id,
        metadata={"run_id": remediation_run.id},
    )
    return RemediationRunRead.model_validate(remediation_run)


@router.delete("/runs/{run_id}", status_code=204)
async def delete_remediation_run(
    run_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> None:
    result = await db.execute(
        select(RemediationRun)
        .options(selectinload(RemediationRun.results))
        .where(RemediationRun.id == run_id)
    )
    remediation_run = result.scalar_one_or_none()
    if not remediation_run:
        raise HTTPException(status_code=404, detail="Remediation run not found")

    job = await db.get(RemediationJob, remediation_run.remediation_job_id)
    assert_can_access(user, job.owner_sub if job else None, detail="Remediation run not found")

    if remediation_run.status in (JobStatus.PENDING, JobStatus.RUNNING):
        if remediation_run.celery_task_id:
            _revoke_celery_task(remediation_run.celery_task_id)
        raise HTTPException(status_code=409, detail="Stop the run before deleting it")

    # Rows cascade with the run; encrypted backup files would otherwise stay on disk.
    backup_refs = (
        (
            await db.execute(
                select(RemediationBackupArtifact.storage_ref).where(
                    RemediationBackupArtifact.remediation_run_id == run_id,
                    RemediationBackupArtifact.storage_ref.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )
    for item in list(remediation_run.results):
        await db.delete(item)
    await db.delete(remediation_run)
    from secaudit_core.retention import unlink_files

    unlink_files(backup_refs)
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.run_delete",
        resource_type="remediation_run",
        resource_id=run_id,
        metadata={"remediation_job_id": remediation_run.remediation_job_id},
    )


@router.delete("/{job_id}", status_code=204)
async def delete_remediation_job(
    job_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> None:
    result = await db.execute(
        select(RemediationJob)
        .options(
            selectinload(RemediationJob.runs).selectinload(RemediationRun.results),
            selectinload(RemediationJob.job_hosts), selectinload(RemediationJob.profiles),
        )
        .where(RemediationJob.id == job_id)
    )
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    assert_can_access(user, job.owner_sub, detail="Remediation job not found")

    for remediation_run in list(job.runs):
        if remediation_run.status in (JobStatus.PENDING, JobStatus.RUNNING):
            raise HTTPException(
                status_code=409, detail="Stop all active runs before deleting the remediation job"
            )

    # Rows cascade with the runs; encrypted backup files would otherwise stay on disk.
    backup_refs = (
        (
            await db.execute(
                select(RemediationBackupArtifact.storage_ref).where(
                    RemediationBackupArtifact.remediation_run_id.in_(
                        [run.id for run in job.runs]
                    ),
                    RemediationBackupArtifact.storage_ref.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )
    for remediation_run in list(job.runs):
        for item in list(remediation_run.results):
            await db.delete(item)
        await db.delete(remediation_run)
    from secaudit_core.retention import unlink_files

    unlink_files(backup_refs)

    for jh in list(job.job_hosts):
        await db.delete(jh)

    job_name = job.name
    await db.delete(job)
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.delete",
        resource_type="remediation",
        resource_id=job_id,
        resource_name=job_name,
    )
