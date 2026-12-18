from secaudit_core.enums import JobStatus
from secaudit_core.inbox import record_run_inbox
from secaudit_core.notifications import enqueue_run_notification, events_for_terminal_status
from secaudit_core.settings import SecAuditSettings


def emit_run_notification(
    settings: SecAuditSettings,
    *,
    run_kind: str,
    run_id: int,
    job_id: int | None,
    job_name: str,
    status: JobStatus | str,
    error_message: str | None = None,
    owner_sub: str | None = None,
    source: str = "finished",
) -> None:
    status_value = status.value if isinstance(status, JobStatus) else str(status)
    trigger_events = events_for_terminal_status(status_value, source=source)
    if trigger_events and run_kind in ("job", "remediation"):
        from app.tasks.compliance import SessionLocal

        with SessionLocal() as db:
            record_run_inbox(
                db,
                trigger_events=trigger_events,
                run_id=run_id,
                job_name=job_name,
                run_kind=run_kind,
            )
            db.commit()
    enqueue_run_notification(
        broker_url=settings.celery_broker_url,
        settings=settings,
        trigger_events=trigger_events,
        run_kind=run_kind,
        run_id=run_id,
        job_id=job_id,
        job_name=job_name,
        status=status_value,
        error_message=error_message,
        owner_sub=owner_sub,
    )
