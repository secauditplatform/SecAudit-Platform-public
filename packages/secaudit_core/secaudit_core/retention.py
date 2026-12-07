"""Retention sweep for tables the job-run purge never covers.

One pass, one audit event. Days are per-table settings; 0 disables that table's
retention. Bounded batches keep each transaction small — the beat task runs
hourly and catches up.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from secaudit_core.enums import JobStatus, OutboxStatus
from secaudit_core.models import (
    AagArtifact,
    AagCallLog,
    AuditLog,
    InventoryScanResult,
    NotificationDelivery,
    RemediationBackupArtifact,
    RemediationResult,
    RemediationRun,
    ReportArtifact,
    TaskDeadLetter,
    TaskOutbox,
)
from secaudit_core.settings import SecAuditSettings

logger = logging.getLogger(__name__)

BATCH_SIZE = 500
TERMINAL_RUN_STATUSES = (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED)


def _cutoff(days: int) -> datetime | None:
    days = int(days)
    if days <= 0:
        return None
    return datetime.now(UTC) - timedelta(days=days)


def unlink_files(paths) -> int:
    """Best-effort unlink of artifact files on disk (report ZIPs, encrypted backups)."""
    removed = 0
    for path in paths:
        if not path:
            continue
        try:
            Path(path).unlink(missing_ok=True)
            removed += 1
        except OSError:
            logger.warning("Retention could not delete artifact file %s", path, exc_info=True)
    return removed


def _ids(db: Session, stmt) -> list[int]:
    return [int(row_id) for (row_id,) in db.execute(stmt)]


def _sweep_task_outbox(db: Session, cutoff: datetime) -> int:
    stmt = (
        select(TaskOutbox.id)
        .where(
            TaskOutbox.status == OutboxStatus.SENT,
            func.coalesce(TaskOutbox.sent_at, TaskOutbox.created_at) < cutoff,
        )
        .limit(BATCH_SIZE)
    )
    ids = _ids(db, stmt)
    if ids:
        db.execute(delete(TaskOutbox).where(TaskOutbox.id.in_(ids)))
    return len(ids)


def _sweep_dead_letters(db: Session, cutoff: datetime) -> int:
    ids = _ids(
        db,
        select(TaskDeadLetter.id)
        .where(TaskDeadLetter.created_at < cutoff)
        .limit(BATCH_SIZE),
    )
    if ids:
        db.execute(delete(TaskDeadLetter).where(TaskDeadLetter.id.in_(ids)))
    return len(ids)


def _sweep_audit_logs(db: Session, cutoff: datetime) -> int:
    ids = _ids(db, select(AuditLog.id).where(AuditLog.created_at < cutoff).limit(BATCH_SIZE))
    if ids:
        db.execute(delete(AuditLog).where(AuditLog.id.in_(ids)))
    return len(ids)


def _sweep_remediation_data(db: Session, cutoff: datetime) -> dict[str, int]:
    """Drop results and backup artifacts (with files) of old terminal runs.

    The run row itself stays — it is the audit record of what was changed.
    """
    run_ids = _ids(
        db,
        select(RemediationRun.id)
        .where(
            RemediationRun.status.in_(TERMINAL_RUN_STATUSES),
            RemediationRun.created_at < cutoff,
        )
        .limit(BATCH_SIZE),
    )
    if not run_ids:
        return {"results": 0, "backup_artifacts": 0, "files": 0}

    result_ids = _ids(
        db,
        select(RemediationResult.id)
        .where(RemediationResult.remediation_run_id.in_(run_ids))
        .limit(BATCH_SIZE * 10),
    )
    artifact_ids = _ids(
        db,
        select(RemediationBackupArtifact.id)
        .where(RemediationBackupArtifact.remediation_run_id.in_(run_ids))
        .limit(BATCH_SIZE * 10),
    )
    refs = list(
        db.execute(
            select(RemediationBackupArtifact.storage_ref).where(
                RemediationBackupArtifact.id.in_(artifact_ids),
                RemediationBackupArtifact.storage_ref.is_not(None),
            )
        ).scalars()
    )
    files_removed = unlink_files(refs)
    if artifact_ids:
        db.execute(
            delete(RemediationBackupArtifact).where(RemediationBackupArtifact.id.in_(artifact_ids))
        )
    if result_ids:
        db.execute(delete(RemediationResult).where(RemediationResult.id.in_(result_ids)))
    return {
        "results": len(result_ids),
        "backup_artifacts": len(artifact_ids),
        "files": files_removed,
    }


def _sweep_report_artifacts(db: Session, cutoff: datetime) -> dict[str, int]:
    """Old report packs: unlink the ZIP, then the row."""
    rows = list(
        db.execute(
            select(ReportArtifact.id, ReportArtifact.file_path).where(
                ReportArtifact.created_at < cutoff
            ).limit(BATCH_SIZE)
        )
    )
    if not rows:
        return {"artifacts": 0, "files": 0}
    files_removed = unlink_files(path for _, path in rows)
    db.execute(delete(ReportArtifact).where(ReportArtifact.id.in_([row_id for row_id, _ in rows])))
    return {"artifacts": len(rows), "files": files_removed}


def delete_report_artifacts_for_runs(db: Session, job_run_ids: list[int]) -> dict[str, int]:
    """Remove artifact rows and ZIP files for whole runs (used by the job-run purge)."""
    if not job_run_ids:
        return {"artifacts": 0, "files": 0}
    rows = list(
        db.execute(
            select(ReportArtifact.id, ReportArtifact.file_path).where(
                ReportArtifact.job_run_id.in_(job_run_ids)
            )
        )
    )
    if not rows:
        return {"artifacts": 0, "files": 0}
    files_removed = unlink_files(path for _, path in rows)
    db.execute(delete(ReportArtifact).where(ReportArtifact.id.in_([row_id for row_id, _ in rows])))
    return {"artifacts": len(rows), "files": files_removed}


def _sweep_inventory_scan_results(db: Session, cutoff: datetime) -> int:
    ids = _ids(
        db,
        select(InventoryScanResult.id)
        .where(InventoryScanResult.created_at < cutoff)
        .limit(BATCH_SIZE),
    )
    if ids:
        db.execute(delete(InventoryScanResult).where(InventoryScanResult.id.in_(ids)))
    return len(ids)


def _sweep_notification_deliveries(db: Session, cutoff: datetime) -> int:
    ids = _ids(
        db,
        select(NotificationDelivery.id)
        .where(NotificationDelivery.created_at < cutoff)
        .limit(BATCH_SIZE),
    )
    if ids:
        db.execute(delete(NotificationDelivery).where(NotificationDelivery.id.in_(ids)))
    return len(ids)


def _sweep_aag(db: Session, cutoff: datetime) -> dict[str, int]:
    artifact_ids = _ids(
        db,
        select(AagArtifact.id).where(AagArtifact.created_at < cutoff).limit(BATCH_SIZE),
    )
    if artifact_ids:
        db.execute(delete(AagArtifact).where(AagArtifact.id.in_(artifact_ids)))
    call_log_ids = _ids(
        db,
        select(AagCallLog.id).where(AagCallLog.created_at < cutoff).limit(BATCH_SIZE),
    )
    if call_log_ids:
        db.execute(delete(AagCallLog).where(AagCallLog.id.in_(call_log_ids)))
    return {"artifacts": len(artifact_ids), "call_logs": len(call_log_ids)}


def sweep_retention(db: Session, settings: SecAuditSettings) -> dict:
    """One retention pass over every table without its own sweep."""
    counts: dict[str, int] = {}
    skipped: list[str] = []

    outbox_cutoff = _cutoff(settings.task_outbox_retention_days)
    if outbox_cutoff is None:
        skipped.append("task_outbox")
    else:
        counts["task_outbox"] = _sweep_task_outbox(db, outbox_cutoff)

    dead_letter_cutoff = _cutoff(settings.task_dead_letter_retention_days)
    if dead_letter_cutoff is None:
        skipped.append("task_dead_letters")
    else:
        counts["task_dead_letters"] = _sweep_dead_letters(db, dead_letter_cutoff)

    audit_cutoff = _cutoff(settings.audit_log_retention_days)
    if audit_cutoff is None:
        skipped.append("audit_logs")
    else:
        counts["audit_logs"] = _sweep_audit_logs(db, audit_cutoff)

    remediation_cutoff = _cutoff(settings.remediation_artifact_retention_days)
    if remediation_cutoff is None:
        skipped.append("remediation_results")
    else:
        remediation_counts = _sweep_remediation_data(db, remediation_cutoff)
        counts["remediation_results"] = remediation_counts["results"]
        counts["remediation_backup_artifacts"] = remediation_counts["backup_artifacts"]
        counts["remediation_backup_files"] = remediation_counts["files"]

    report_cutoff = _cutoff(settings.report_artifact_retention_days)
    if report_cutoff is None:
        skipped.append("report_artifacts")
    else:
        report_counts = _sweep_report_artifacts(db, report_cutoff)
        counts["report_artifacts"] = report_counts["artifacts"]
        counts["report_artifact_files"] = report_counts["files"]

    scan_result_cutoff = _cutoff(settings.inventory_scan_result_retention_days)
    if scan_result_cutoff is None:
        skipped.append("inventory_scan_results")
    else:
        counts["inventory_scan_results"] = _sweep_inventory_scan_results(db, scan_result_cutoff)

    delivery_cutoff = _cutoff(settings.notification_delivery_retention_days)
    if delivery_cutoff is None:
        skipped.append("notification_deliveries")
    else:
        counts["notification_deliveries"] = _sweep_notification_deliveries(db, delivery_cutoff)

    aag_cutoff = _cutoff(settings.aag_retention_days)
    if aag_cutoff is None:
        skipped.append("aag")
    else:
        aag_counts = _sweep_aag(db, aag_cutoff)
        counts["aag_artifacts"] = aag_counts["artifacts"]
        counts["aag_call_logs"] = aag_counts["call_logs"]

    if not counts or sum(counts.values()) == 0:
        # Nothing purged this pass — no commit, no audit noise.
        return {"purged": counts, "skipped_tables": skipped}

    db.add(
        AuditLog(
            actor_username="system:maintenance",
            actor_roles=["system"],
            action="retention.sweep",
            resource_type="system",
            resource_id=None,
            resource_name=f"purged {sum(counts.values())} row(s)/file(s)",
            outcome="success",
            metadata_json={"purged": counts, "skipped_tables": skipped},
        )
    )
    db.commit()
    return {"purged": counts, "skipped_tables": skipped}
