"""In-app copies of run_completed, run_failed, and waiver_expiring.

shortcut: one inbox for every signed-in user, not filtered by site scope.
"""

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secaudit_core.enums import NotificationEventType
from secaudit_core.models import InboxNotification

_INBOX_EVENTS = {
    NotificationEventType.RUN_COMPLETED.value,
    NotificationEventType.RUN_FAILED.value,
    NotificationEventType.WAIVER_EXPIRING.value,
}


def record_run_inbox(
    db: Session,
    *,
    trigger_events: list[str],
    run_id: int,
    job_name: str,
    run_kind: str = "job",
) -> None:
    event = next((item for item in trigger_events if item in _INBOX_EVENTS), None)
    if event is None:
        return
    href = f"/reports?run={run_id}" if run_kind == "job" else f"/remediation?run={run_id}"
    _insert(
        db,
        event_type=event,
        dedupe_key=f"{run_kind}:{run_id}:{event}",
        job_name=job_name,
        run_id=run_id,
        href=href,
    )


def record_waiver_inbox(
    db: Session,
    *,
    waiver_id: int,
    rule_name: str,
    days_left: int,
    expires_on: str,
) -> None:
    _insert(
        db,
        event_type=NotificationEventType.WAIVER_EXPIRING.value,
        dedupe_key=f"waiver:{waiver_id}:{expires_on}",
        waiver_id=waiver_id,
        rule_name=rule_name,
        days_left=days_left,
        href="/waivers",
    )


def _insert(db: Session, **fields: object) -> None:
    try:
        with db.begin_nested():
            db.add(InboxNotification(**fields))
    except IntegrityError:
        return
