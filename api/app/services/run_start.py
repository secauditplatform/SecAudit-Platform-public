"""Shared start_run dispatch for jobs, remediations, and job templates."""

from __future__ import annotations

from fastapi import HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser
from app.core.config import settings
from app.models import Job, JobRun, JobStatus, RemediationJob, RemediationRun
from app.services.audit_log import log_audit_event
from app.services.demo_exec_targets import assert_demo_exec_job, assert_demo_exec_remediation_job
from app.services.dispatch import (
    commit_and_try_dispatch,
    correlation_from_request,
    enqueue_run_dispatch,
)
from secaudit_core.notifications import enqueue_run_notification, events_for_terminal_status


async def start_job_run(
    db: AsyncSession,
    request: Request,
    user: AuthUser,
    job: Job,
    *,
    audit_action: str = "job.run",
    audit_metadata: dict | None = None,
    profile_id: int | None = None,
    idempotency_key: str | None = None,
) -> JobRun:
    """Create a compliance JobRun with demo-guard and shared outbox dispatch."""
    await assert_demo_exec_job(db, job)

    job_run = JobRun(
        job_id=job.id,
        status=JobStatus.PENDING,
        profile_id=None if profile_id in (None, job.profile_id) else profile_id,
        idempotency_key=idempotency_key,
    )
    db.add(job_run)
    await db.flush()

    # Execution zones (§3.3.1): zoned targets split off into relay runs and the
    # central worker is skipped when nothing unzoned remains.
    from app.services.zones import apply_zone_split

    dispatch_central = await apply_zone_split(db, job, job_run)

    if dispatch_central:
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

    meta = {"run_id": job_run.id, **(audit_metadata or {})}
    if job_run.status == JobStatus.FAILED:
        exc = RuntimeError(job_run.error_message or "Failed to dispatch Celery task")
        await log_audit_event(
            db,
            request,
            user,
            action=audit_action,
            resource_type="job",
            resource_id=job.id,
            resource_name=job.name,
            outcome="failed",
            metadata={**meta, "error": str(exc)},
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
        action=audit_action,
        resource_type="job",
        resource_id=job.id,
        resource_name=job.name,
        metadata=meta,
    )
    return job_run


async def start_remediation_run(
    db: AsyncSession,
    request: Request,
    user: AuthUser,
    job: RemediationJob,
    remediation_run: RemediationRun,
    *,
    audit_action: str = "remediation.run",
    audit_metadata: dict | None = None,
) -> RemediationRun:
    """Dispatch an already-created remediation run with shared failure handling."""
    await assert_demo_exec_remediation_job(db, job)
    outbox = await enqueue_run_dispatch(
        db,
        task_name="app.tasks.run_remediation_job",
        args=[remediation_run.id],
        queue="remediation",
        callback_kind="remediation_run",
        callback_ref_id=remediation_run.id,
        correlation=correlation_from_request(
            request, run_kind="remediation", run_id=remediation_run.id
        ),
    )
    await commit_and_try_dispatch(db, outbox_id=outbox.id, pending_entity=remediation_run)

    meta = {"run_id": remediation_run.id, **(audit_metadata or {})}
    if remediation_run.status == JobStatus.FAILED:
        exc = RuntimeError(remediation_run.error_message or "Failed to dispatch Celery task")
        await log_audit_event(
            db,
            request,
            user,
            action=audit_action,
            resource_type="remediation",
            resource_id=job.id,
            resource_name=job.name,
            outcome="failed",
            metadata={**meta, "error": str(exc)},
        )
        await db.commit()
        enqueue_run_notification(
            broker_url=settings.celery_broker_url,
            settings=settings,
            trigger_events=events_for_terminal_status(JobStatus.FAILED, source="dispatch"),
            run_kind="remediation",
            run_id=remediation_run.id,
            job_id=job.id,
            job_name=job.name,
            status=JobStatus.FAILED.value,
            error_message=str(exc),
            owner_sub=job.owner_sub,
        )
        await db.refresh(remediation_run)
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    await db.flush()
    await db.refresh(remediation_run)
    await log_audit_event(
        db,
        request,
        user,
        action=audit_action,
        resource_type="remediation",
        resource_id=job.id,
        resource_name=job.name,
        metadata=meta,
    )
    return remediation_run
