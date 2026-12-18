from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer, selectinload
from sqlalchemy.orm.attributes import set_committed_value

from app.services.dispatch import (
    cancel_active_run,
    commit_and_try_dispatch,
    correlation_from_request,
    enqueue_run_dispatch,
)

from secaudit_core.celery_dispatch import revoke_task
from secaudit_core.notifications import enqueue_run_notification, events_for_terminal_status
from secaudit_core.run_cancel import set_run_cancel_flag

from app.core.auth import AuthUser
from app.core.roles import require_admin, require_jobs_run, require_reports
from app.core.config import settings
from app.core.database import get_db
from app.models import (
    CheckResult,
    Host,
    Job,
    JobHost,
    JobProfile,
    JobRun,
    JobRunHost,
    JobScope,
    JobStatus,
    Profile,
    ProfileVersion,
    RemediationRisk,
    ReportArtifact,
    Rule,
)
from app.pagination import paginate_scalars, pagination_params
from app.schemas import (
    CheckResultRead,
    CveRefRead,
    JobCreate,
    JobPreflightStatus,
    JobRead,
    JobRunDetail,
    JobRunHostRead,
    JobRunRead,
    JobRunRerunRequest,
    JobRunRerunTargets,
    JobUpdate,
    PaginatedResponse,
)
from app.services.cve_feed import load_feed_entries, references_for_check
from app.services.audit_log import log_audit_event
from app.services.job_run_subset import create_subset_run, load_source_run, preview_rerun_targets
from app.services.job_webhooks import apply_webhook_fields, webhook_read_fields
from app.services.network_jobs import validate_job_scope
from app.services.demo_exec_targets import assert_demo_exec_job
from app.services.preflight import enqueue_job_preflight, read_job_preflight
from app.services.object_rbac import (
    apply_job_scope,
    apply_owner_scope,
    assert_hosts_accessible,
    assert_job_access,
    assert_job_run_access,
    assign_host_target_scope,
    assign_owner,
)

router = APIRouter()


async def _validate_auto_enforce_rules(
    db: AsyncSession, *, profile_id: int | None, rules: list[str]
) -> list[str]:
    """Auto-enforce only accepts rules of this profile marked remediation_risk=safe."""
    cleaned = sorted({str(name).strip() for name in rules if str(name).strip()})
    if not profile_id or not cleaned:
        raise HTTPException(
            status_code=400,
            detail="auto_enforce_rules must list rules of the job profile",
        )
    safe = set(
        (
            await db.execute(
                select(Rule.tech_name).where(
                    Rule.profile_id == profile_id,
                    Rule.tech_name.in_(cleaned),
                    Rule.remediation_risk == RemediationRisk.SAFE.value,
                )
            )
        )
        .scalars()
        .all()
    )
    unknown = [name for name in cleaned if name not in safe]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=(
                "Auto-enforce rules must exist on the profile and be marked "
                f"remediation_risk=safe: {', '.join(unknown)}"
            ),
        )
    return cleaned


def _revoke_celery_task(task_id: str, *, terminate: bool = False) -> None:
    # job_runs.celery_task_id holds comma-separated ids (run task + chord shards).
    for single_id in [tid for tid in task_id.split(",") if tid]:
        revoke_task(single_id, broker_url=settings.celery_broker_url, terminate=terminate)


async def _validate_profile_version(
    db: AsyncSession, profile_id: int | None, version_id: int | None
) -> None:
    if version_id is None:
        return
    if profile_id is None:
        raise HTTPException(status_code=400, detail="profile_version_id requires profile_id")
    version = await db.get(ProfileVersion, version_id)
    if version is None or version.profile_id != profile_id:
        raise HTTPException(status_code=400, detail="Profile version does not belong to the profile")


def _ordered_profile_ids(
    profile_id: int | None, profile_ids: list[int] | None, playbook_id: int | None
) -> list[int]:
    if playbook_id:
        return []
    if profile_ids is not None:
        ordered: list[int] = []
        for pid in profile_ids:
            if pid not in ordered:
                ordered.append(pid)
        return ordered
    return [profile_id] if profile_id else []


def _loaded_profile_ids(job: Job) -> list[int]:
    rows = job.__dict__.get("job_profiles") or []
    ids = [row.profile_id for row in rows]
    if ids:
        return ids
    return [job.profile_id] if job.profile_id else []


async def _replace_job_profiles(db: AsyncSession, job: Job, profile_ids: list[int]) -> None:
    await db.execute(delete(JobProfile).where(JobProfile.job_id == job.id))
    for index, profile_id in enumerate(profile_ids):
        db.add(
            JobProfile(
                job_id=job.id,
                profile_id=profile_id,
                profile_version_id=job.profile_version_id if index == 0 else None,
                position=index,
            )
        )


def _job_to_read(job: Job) -> JobRead:
    return JobRead(
        id=job.id,
        name=job.name,
        profile_id=job.profile_id,
        profile_ids=_loaded_profile_ids(job),
        profile_version_id=job.profile_version_id,
        playbook_id=job.playbook_id,
        execution_type=job.execution_type,
        dynamic_filter=job.dynamic_filter,
        scope=job.scope,
        network_check_mode=job.network_check_mode,
        cron_expression=job.cron_expression,
        is_scheduled=job.is_scheduled,
        is_active=job.is_active,
        auto_enforce_enabled=bool(job.auto_enforce_enabled),
        auto_enforce_rules=list(job.auto_enforce_rules or []),
        created_at=job.created_at,
        owner_sub=job.owner_sub,
        host_ids=[jh.host_id for jh in job.job_hosts],
        **webhook_read_fields(job),
    )


@router.get("", response_model=list[JobRead])
async def list_jobs(
    scope: JobScope | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
) -> list[JobRead]:
    stmt = select(Job).options(selectinload(Job.job_hosts), selectinload(Job.job_profiles)).order_by(Job.created_at.desc())
    if scope is not None:
        stmt = stmt.where(Job.scope == scope)
    stmt = apply_job_scope(apply_owner_scope(stmt, Job.owner_sub, user), user)
    result = await db.execute(stmt)
    return [_job_to_read(j) for j in result.scalars().all()]


@router.post("", response_model=JobRead, status_code=201)
async def create_job(
    data: JobCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobRead:
    profile_ids = _ordered_profile_ids(data.profile_id, data.profile_ids, data.playbook_id)
    if profile_ids:
        data = data.model_copy(update={"profile_id": profile_ids[0]})
    if not data.profile_id and not data.playbook_id:
        raise HTTPException(status_code=400, detail="profile_id or playbook_id is required")
    await _validate_profile_version(db, data.profile_id, data.profile_version_id)
    if data.auto_enforce_enabled:
        if data.scope != JobScope.STANDARD:
            raise HTTPException(
                status_code=400, detail="auto_enforce is only available for standard-scope jobs"
            )
        data = data.model_copy(
            update={
                "auto_enforce_rules": await _validate_auto_enforce_rules(
                    db, profile_id=data.profile_id, rules=data.auto_enforce_rules
                )
            }
        )
    network_check_mode = await validate_job_scope(
        db,
        scope=data.scope,
        profile_id=data.profile_id,
        host_ids=data.host_ids,
        network_check_mode=data.network_check_mode,
    )
    job = Job(
        **data.model_dump(
            exclude={
                "host_ids",
                "profile_ids",
                "webhook_url",
                "webhook_enabled",
                "webhook_events",
                "network_check_mode",
            }
        ),
        network_check_mode=network_check_mode,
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
        db.add(JobHost(job_id=job.id, host_id=host_id))
    await _replace_job_profiles(db, job, profile_ids)

    await db.flush()
    result = await db.execute(select(Job).options(selectinload(Job.job_hosts), selectinload(Job.job_profiles)).where(Job.id == job.id))
    await log_audit_event(
        db,
        request,
        user,
        action="job.create",
        resource_type="job",
        resource_id=job.id,
        resource_name=job.name,
    )
    return _job_to_read(result.scalar_one())


@router.patch("/{job_id}", response_model=JobRead)
async def update_job(
    job_id: int,
    data: JobUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobRead:
    result = await db.execute(
        select(Job).options(selectinload(Job.job_hosts), selectinload(Job.job_profiles)).where(Job.id == job_id)
    )
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await assert_job_access(db, user, job.id)

    updates = data.model_dump(exclude_unset=True)
    host_ids = updates.pop("host_ids", None)
    profile_ids = updates.pop("profile_ids", None)
    webhook_url = updates.pop("webhook_url", None)
    clear_webhook_url = updates.pop("clear_webhook_url", None)
    webhook_enabled = updates.pop("webhook_enabled", None)
    webhook_events = updates.pop("webhook_events", None)
    network_check_mode = updates.pop("network_check_mode", None)

    merged_playbook_id = updates.get("playbook_id", job.playbook_id)
    if profile_ids is not None:
        ordered = _ordered_profile_ids(None, profile_ids, merged_playbook_id)
        if ordered:
            updates["profile_id"] = ordered[0]
        elif not merged_playbook_id:
            raise HTTPException(status_code=400, detail="profile_id or playbook_id is required")
        else:
            updates["profile_id"] = None
    merged_scope = updates.get("scope", job.scope)
    merged_profile_id = updates.get("profile_id", job.profile_id)
    profile_changed = "profile_id" in updates and updates["profile_id"] != job.profile_id
    merged_profile_version_id = updates.pop(
        "profile_version_id", None if profile_changed else job.profile_version_id
    )
    await _validate_profile_version(db, merged_profile_id, merged_profile_version_id)
    merged_host_ids = host_ids if host_ids is not None else [jh.host_id for jh in job.job_hosts]
    resolved_network_mode = await validate_job_scope(
        db,
        scope=merged_scope,
        profile_id=merged_profile_id,
        host_ids=merged_host_ids,
        network_check_mode=network_check_mode if network_check_mode is not None else job.network_check_mode,
    )
    job.network_check_mode = resolved_network_mode

    if "auto_enforce_enabled" in updates or "auto_enforce_rules" in updates:
        merged_enforce_enabled = updates.get("auto_enforce_enabled", job.auto_enforce_enabled)
        if merged_enforce_enabled:
            if merged_scope != JobScope.STANDARD:
                raise HTTPException(
                    status_code=400, detail="auto_enforce is only available for standard-scope jobs"
                )
            updates["auto_enforce_rules"] = await _validate_auto_enforce_rules(
                db,
                profile_id=merged_profile_id,
                rules=updates.get("auto_enforce_rules", job.auto_enforce_rules or []),
            )

    for field, value in updates.items():
        setattr(job, field, value)
    job.profile_version_id = merged_profile_version_id

    apply_webhook_fields(
        job,
        settings=settings,
        webhook_enabled=webhook_enabled,
        webhook_events=webhook_events,
        webhook_url=webhook_url,
        clear_webhook_url=clear_webhook_url,
    )

    if not job.profile_id and not job.playbook_id:
        raise HTTPException(status_code=400, detail="profile_id or playbook_id is required")
    if profile_ids is not None or "profile_id" in data.model_fields_set or "playbook_id" in data.model_fields_set:
        await _replace_job_profiles(
            db, job, _ordered_profile_ids(job.profile_id, profile_ids, job.playbook_id)
        )
    if host_ids is not None:
        await assert_hosts_accessible(db, user, host_ids)
        for jh in list(job.job_hosts):
            await db.delete(jh)
        for host_id in host_ids:
            db.add(JobHost(job_id=job.id, host_id=host_id))

    await db.flush()
    result = await db.execute(select(Job).options(selectinload(Job.job_hosts), selectinload(Job.job_profiles)).where(Job.id == job.id))
    await log_audit_event(
        db,
        request,
        user,
        action="job.update",
        resource_type="job",
        resource_id=job.id,
        resource_name=job.name,
    )
    return _job_to_read(result.scalar_one())


@router.get("/runs", response_model=PaginatedResponse[JobRunRead])
async def list_job_runs(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
    page: tuple[int, int] = Depends(pagination_params),
    job_id: int | None = None,
    subset_kind: str | None = None,
) -> PaginatedResponse[JobRunRead]:
    offset, limit = page
    stmt = select(JobRun).join(Job, Job.id == JobRun.job_id)
    stmt = apply_job_scope(apply_owner_scope(stmt, Job.owner_sub, user), user)
    if job_id is not None:
        stmt = stmt.where(JobRun.job_id == job_id)
    if subset_kind:
        stmt = stmt.where(JobRun.subset_kind == subset_kind)
    stmt = stmt.order_by(JobRun.created_at.desc())
    runs, total = await paginate_scalars(db, stmt, offset=offset, limit=limit)
    return PaginatedResponse(
        items=[JobRunRead.model_validate(r) for r in runs],
        total=total,
        offset=offset,
        limit=limit,
    )


@router.post("/{job_id}/preflight", response_model=JobPreflightStatus, status_code=202)
async def preflight_job(
    job_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobPreflightStatus:
    """Queue a probe of every host on the job. Poll GET /jobs/preflight/{task_id}."""
    result = await db.execute(select(Job).where(Job.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await assert_job_access(db, user, job.id)
    await assert_demo_exec_job(db, job)
    task_id = enqueue_job_preflight(job.id)
    return JobPreflightStatus(task_id=task_id, status="pending")


@router.get("/preflight/{task_id}", response_model=JobPreflightStatus)
async def preflight_job_status(
    task_id: str,
    _user: AuthUser = Depends(require_jobs_run),
) -> JobPreflightStatus:
    return JobPreflightStatus(**read_job_preflight(task_id))


@router.post("/{job_id}/run", response_model=JobRunRead, status_code=201)
async def run_job(
    job_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobRunRead:
    result = await db.execute(select(Job).where(Job.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await assert_job_access(db, user, job.id)
    from app.services.run_start import start_job_run

    job_run = await start_job_run(db, request, user, job)
    extra = (
        await db.execute(
            select(JobProfile.profile_id)
            .where(JobProfile.job_id == job.id, JobProfile.profile_id != job.profile_id)
            .order_by(JobProfile.position)
        )
    ).scalars().all()
    for profile_id in extra:
        await start_job_run(db, request, user, job, profile_id=profile_id)
    return JobRunRead.model_validate(job_run)


@router.get("/runs/{run_id}/rerun-targets", response_model=JobRunRerunTargets)
async def get_job_run_rerun_targets(
    run_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobRunRerunTargets:
    return JobRunRerunTargets.model_validate(await preview_rerun_targets(db, user, run_id))


@router.get("/runs/{run_id}/hosts", response_model=list[JobRunHostRead])
async def list_job_run_hosts(
    run_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
) -> list[JobRunHostRead]:
    run = await db.get(JobRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Job run not found")
    await assert_job_access(db, user, run.job_id)
    rows = (
        await db.execute(
            select(JobRunHost, Host.name)
            .join(Host, Host.id == JobRunHost.host_id)
            .where(JobRunHost.job_run_id == run_id)
            .order_by(Host.name)
        )
    ).all()
    return [
        JobRunHostRead(host_id=host_row.host_id, host_name=name, status=host_row.status)
        for host_row, name in rows
    ]


@router.post("/runs/{run_id}/rerun", response_model=JobRunRead, status_code=201)
async def rerun_job_run(
    run_id: int,
    data: JobRunRerunRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobRunRead:
    source, job = await load_source_run(db, user, run_id)
    job_run = await create_subset_run(
        db,
        job=job,
        source=source,
        subset=data.subset,
        host_ids=data.host_ids,
    )
    db.add(job_run)
    await db.flush()
    if job_run.host_ids:
        from app.services.demo_exec_targets import assert_demo_exec_host_ids

        await assert_demo_exec_host_ids(db, [int(host_id) for host_id in job_run.host_ids])
    else:
        await assert_demo_exec_job(db, job)

    # Execution zones (§3.3.1): zoned subset targets split off into relay runs.
    from app.services.zones import apply_zone_split

    dispatch_central = await apply_zone_split(db, job, job_run, host_ids=job_run.host_ids)

    if not dispatch_central:
        await log_audit_event(
            db,
            request,
            user,
            action="job.rerun",
            resource_type="job",
            resource_id=job.id,
            resource_name=job.name,
            metadata={"run_id": job_run.id, "zone_runs": True},
        )
        return JobRunRead.model_validate(job_run)

    outbox = await enqueue_run_dispatch(
        db,
        task_name="app.tasks.run_compliance_job",
        args=[job_run.id],
        queue="compliance",
        callback_kind="job_run",
        callback_ref_id=job_run.id,
        correlation=correlation_from_request(request, run_kind="job", run_id=job_run.id),
    )
    await commit_and_try_dispatch(db, outbox_id=outbox.id, pending_entity=job_run)

    if job_run.status == JobStatus.FAILED:
        exc = RuntimeError(job_run.error_message or "Failed to dispatch Celery task")
        await log_audit_event(
            db,
            request,
            user,
            action="job.rerun",
            resource_type="job",
            resource_id=job.id,
            resource_name=job.name,
            outcome="failed",
            metadata={
                "run_id": job_run.id,
                "source_run_id": source.id,
                "subset": data.subset,
                "is_partial": job_run.is_partial,
                "host_ids": job_run.host_ids,
                "error": str(exc),
            },
        )
        await db.commit()
        enqueue_run_notification(
            broker_url=settings.celery_broker_url,
            settings=settings,
            trigger_events=events_for_terminal_status(JobStatus.FAILED, source="dispatch"),
            run_kind="job",
            run_id=job_run.id,
            job_id=job.id,
            job_name=job.name,
            status=JobStatus.FAILED.value,
            error_message=str(exc),
            owner_sub=job.owner_sub,
        )
        await db.refresh(job_run)
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    await db.flush()
    await db.refresh(job_run)
    await log_audit_event(
        db,
        request,
        user,
        action="job.rerun",
        resource_type="job",
        resource_id=job.id,
        resource_name=job.name,
        metadata={
            "run_id": job_run.id,
            "source_run_id": source.id,
            "subset": data.subset,
            "is_partial": job_run.is_partial,
            "host_ids": job_run.host_ids,
        },
    )
    return JobRunRead.model_validate(job_run)


@router.get("/runs/{run_id}", response_model=JobRunDetail)
async def get_job_run(
    run_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
    include_raw: bool = Query(
        default=False,
        description="Include check raw_output blobs (large). Default omits them.",
    ),
) -> JobRunDetail:
    from app.models import CheckResult
    from app.services.reports import resolve_run_waived_map

    check_load = selectinload(JobRun.check_results)
    if not include_raw:
        check_load = check_load.options(defer(CheckResult.raw_output))

    result = await db.execute(
        select(JobRun)
        .options(check_load, selectinload(JobRun.job))
        .where(JobRun.id == run_id)
    )
    job_run = result.scalar_one_or_none()
    if not job_run:
        raise HTTPException(status_code=404, detail="Job run not found")
    await assert_job_run_access(db, user, run_id)

    if not include_raw:
        for check in job_run.check_results or []:
            # Prevent deferred column lazy-load during pydantic validation.
            set_committed_value(check, "raw_output", None)

    profile_id = job_run.job.profile_id if job_run.job else None
    waived_map = await resolve_run_waived_map(
        db,
        checks=list(job_run.check_results or []),
        profile_id=profile_id,
        job_id=job_run.job_id,
    )

    host_ids = {check.host_id for check in job_run.check_results}
    hosts_by_id: dict[int, Host] = {}
    if host_ids:
        hosts_result = await db.execute(select(Host).where(Host.id.in_(host_ids)))
        hosts_by_id = {host.id: host for host in hosts_result.scalars().all()}

    feed_entries = await load_feed_entries(db)
    profile_name = None
    if feed_entries and job_run.job and job_run.job.profile_id is not None:
        profile = await db.get(Profile, job_run.job.profile_id)
        profile_name = profile.profile_name if profile is not None else None

    check_results = []
    for check in job_run.check_results:
        host = hosts_by_id.get(check.host_id)
        host_name = None
        if host is not None:
            host_name = (host.name or "").strip() or (host.hostname or "").strip() or None
        payload = CheckResultRead.model_validate(check).model_copy(update={"host_name": host_name})
        waiver = waived_map.get(check.id)
        if waiver is not None:
            payload = payload.model_copy(update={"is_waived": True, "waiver_id": waiver.id})
        status_value = check.status.value if hasattr(check.status, "value") else str(check.status)
        cve_refs = references_for_check(
            feed_entries,
            status=status_value,
            rule_tech_name=check.rule_tech_name,
            profile_name=profile_name,
        )
        if cve_refs:
            payload = payload.model_copy(
                update={
                    "cve_refs": [
                        CveRefRead(cve_id=ref.cve_id, summary=ref.summary, matched_by=ref.matched_by)
                        for ref in cve_refs
                    ]
                }
            )
        check_results.append(payload)

    base = JobRunRead.model_validate(job_run)
    return JobRunDetail(**base.model_dump(), check_results=check_results)


@router.post("/runs/{run_id}/stop", response_model=JobRunRead)
async def stop_job_run(
    run_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> JobRunRead:
    result = await db.execute(select(JobRun).where(JobRun.id == run_id))
    job_run = result.scalar_one_or_none()
    if not job_run:
        raise HTTPException(status_code=404, detail="Job run not found")

    await assert_job_run_access(db, user, run_id)

    # Flag first: worker ansible watcher polls Redis and killpg in its PID ns.
    # API-side os.kill is a no-op across Docker PID namespaces.
    set_run_cancel_flag(settings.redis_url, "job", run_id)
    await db.refresh(job_run)

    if job_run.status == JobStatus.CANCELLED:
        return JobRunRead.model_validate(job_run)

    if job_run.status not in (JobStatus.PENDING, JobStatus.RUNNING):
        raise HTTPException(status_code=409, detail=f"Cannot stop run in status '{job_run.status.value}'")

    if not await cancel_active_run(db, JobRun, run_id):
        await db.refresh(job_run)
        if job_run.status == JobStatus.CANCELLED:
            return JobRunRead.model_validate(job_run)
        raise HTTPException(
            status_code=409,
            detail=f"Cannot stop run in status '{job_run.status.value}'",
        )
    await db.commit()
    await db.refresh(job_run)
    if job_run.celery_task_id:
        _revoke_celery_task(job_run.celery_task_id, terminate=False)
    await log_audit_event(
        db,
        request,
        user,
        action="job.stop",
        resource_type="job",
        resource_id=job_run.job_id,
        metadata={"run_id": job_run.id},
    )
    return JobRunRead.model_validate(job_run)


@router.delete("/runs/{run_id}", status_code=204)
async def delete_job_run(
    run_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_admin),
) -> None:
    result = await db.execute(select(JobRun).where(JobRun.id == run_id))
    job_run = result.scalar_one_or_none()
    if not job_run:
        raise HTTPException(status_code=404, detail="Job run not found")

    await assert_job_run_access(db, user, run_id)

    if job_run.status in (JobStatus.PENDING, JobStatus.RUNNING):
        if job_run.celery_task_id:
            _revoke_celery_task(job_run.celery_task_id)
        raise HTTPException(status_code=409, detail="Stop the run before deleting it")

    job_id = job_run.job_id
    # Rows cascade with the run; their ZIP files would otherwise stay on disk.
    artifact_paths = (
        (
            await db.execute(
                select(ReportArtifact.file_path).where(
                    ReportArtifact.job_run_id == run_id,
                    ReportArtifact.file_path.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )
    await db.execute(delete(CheckResult).where(CheckResult.job_run_id == run_id))
    await db.delete(job_run)
    from secaudit_core.retention import unlink_files

    unlink_files(artifact_paths)
    await log_audit_event(
        db,
        request,
        user,
        action="job.run_delete",
        resource_type="job_run",
        resource_id=run_id,
        metadata={"job_id": job_id},
    )


@router.delete("/{job_id}", status_code=204)
async def delete_job(
    job_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_jobs_run),
) -> None:
    result = await db.execute(
        select(Job)
        .options(
            selectinload(Job.runs).selectinload(JobRun.check_results),
            selectinload(Job.job_hosts), selectinload(Job.job_profiles),
        )
        .where(Job.id == job_id)
    )
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await assert_job_access(db, user, job.id)

    for job_run in list(job.runs):
        if job_run.status in (JobStatus.PENDING, JobStatus.RUNNING):
            raise HTTPException(status_code=409, detail="Stop all active runs before deleting the job")
        for check in list(job_run.check_results):
            await db.delete(check)
        await db.delete(job_run)

    for jh in list(job.job_hosts):
        await db.delete(jh)

    job_name = job.name
    await db.delete(job)
    await log_audit_event(
        db,
        request,
        user,
        action="job.delete",
        resource_type="job",
        resource_id=job_id,
        resource_name=job_name,
    )
