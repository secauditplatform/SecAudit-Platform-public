"""Opt-in auto-enforce: targeted remediation after a scheduled audit run (R&D §3.2.3).

Called from the compliance finalize path. For every FAIL of a rule the job opted
into — only while that rule is still marked ``remediation_risk=safe`` — this
creates a rule-scoped remediation job for the failing hosts that have no active
waiver and are inside a maintenance window, then starts it. Prod jobs file an
approval request instead of running, so four-eyes is never bypassed. The
``auto_recheck_failed`` flag on the created job performs the re-audit.
"""

from __future__ import annotations

import json
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.celery_app import settings
from secaudit_core.enums import (
    CheckStatus,
    ExecutionType,
    JobScope,
    JobStatus,
    NotificationChannelType,
    OutboxStatus,
    RemediationRisk,
)
from secaudit_core.hosts import load_active_hosts
from secaudit_core.maintenance_windows import matching_windows, window_allows_now
from secaudit_core.models import (
    AuditLog,
    CheckResult,
    CheckScript,
    Job,
    JobRun,
    MaintenanceWindow,
    NotificationChannel,
    RemediationApproval,
    RemediationJob,
    RemediationJobHost,
    RemediationRun,
    Rule,
    ScriptKind,
    TaskOutbox,
)
from secaudit_core.remediation_approval import remediation_needs_approval
from secaudit_core.siem_export import (
    audit_log_to_dict,
    audit_trigger_events,
    build_audit_siem_payload,
)
from secaudit_core.task_outbox import deterministic_task_id, enqueue_outbox_row
from secaudit_core.waivers import find_matching_waiver, load_active_waivers_sync

logger = logging.getLogger(__name__)


def auto_enforce_from_run(db: Session, *, job: Job, job_run: JobRun) -> list[int]:
    """Enforce opted-in safe rules for a completed planned run. Returns job ids."""
    if not job.auto_enforce_enabled or not job.auto_enforce_rules:
        return []
    # Only full scheduled runs: partial rechecks (including the ones our own
    # remediation triggers) must not re-trigger enforcement and loop forever.
    if job_run.is_partial or job_run.check_mode or not job.is_scheduled:
        return []
    if job.scope != JobScope.STANDARD or not job.profile_id:
        return []
    wanted = sorted({str(name).strip() for name in job.auto_enforce_rules if str(name).strip()})
    if not wanted:
        return []

    # Finalize can be retried by celery: one enforcement per (source run, rule).
    already = {
        (row or [None])[0]
        for row in db.execute(
            select(RemediationJob.rule_tech_names).where(RemediationJob.source_run_id == job_run.id)
        )
        .scalars()
        .all()
    }
    wanted = [rule for rule in wanted if rule not in already]
    if not wanted:
        return []

    fail_rows = db.execute(
        select(CheckResult.host_id, CheckResult.rule_tech_name).where(
            CheckResult.job_run_id == job_run.id,
            CheckResult.rule_tech_name.in_(wanted),
            CheckResult.status == CheckStatus.FAIL,
        )
    ).all()
    if not fail_rows:
        return []

    safe_rules = set(
        db.execute(
            select(Rule.tech_name).where(
                Rule.profile_id == job.profile_id,
                Rule.tech_name.in_({rule for _host_id, rule in fail_rows}),
                Rule.remediation_risk == RemediationRisk.SAFE.value,
            )
        ).scalars().all()
    )
    if not safe_rules:
        return []

    hosts = load_active_hosts(db, sorted({int(host_id) for host_id, _rule in fail_rows}))
    if not hosts:
        return []
    hosts_by_id = {host.id: host for host in hosts}
    waivers = load_active_waivers_sync(db, profile_id=job.profile_id, job_id=job.id)
    windows = list(
        db.execute(select(MaintenanceWindow).where(MaintenanceWindow.enabled.is_(True)))
        .scalars()
        .all()
    )

    by_rule: dict[str, list[int]] = {}
    for host_id, rule in fail_rows:
        if rule not in safe_rules:
            continue
        host = hosts_by_id.get(int(host_id))
        if host is None:
            continue
        if (
            find_matching_waiver(
                waivers,
                profile_id=job.profile_id,
                rule_tech_name=rule,
                host_id=host.id,
                job_id=job.id,
                hosts=hosts_by_id,
            )
            is not None
        ):
            continue
        applicable = matching_windows(windows, site=host.site, environment=host.environment)
        if applicable and not any(window_allows_now(window) for window in applicable):
            # Outside the window: left broken for now, the next scheduled run retries.
            continue
        by_rule.setdefault(rule, []).append(host.id)
    if not by_rule:
        return []

    scripts = list(
        db.execute(
            select(CheckScript)
            .where(
                CheckScript.profile_id == job.profile_id,
                CheckScript.script_kind == ScriptKind.REMEDIATION,
            )
            .order_by(CheckScript.name)
        )
        .scalars()
        .all()
    )
    default_script = next((script for script in scripts if script.is_primary), scripts[0] if scripts else None)

    created: list[int] = []
    for rule, host_ids in sorted(by_rule.items()):
        enforce_job = RemediationJob(
            name=f"Auto-enforce — {job.name} ({rule}) run #{job_run.id}"[:256],
            profile_id=job.profile_id,
            remediation_script_id=default_script.id if default_script else None,
            execution_type=(
                job.execution_type
                or (default_script.execution_type if default_script else None)
                or ExecutionType.SSH
            ),
            scope=job.scope,
            source_run_id=job_run.id,
            rule_tech_names=[rule],
            # The re-audit after remediation is part of the §3.2.3 contract.
            auto_recheck_failed=True,
            owner_sub=job.owner_sub,
            enforce_host_owner_scope=job.enforce_host_owner_scope,
        )
        db.add(enforce_job)
        db.flush()
        for host_id in host_ids:
            db.add(RemediationJobHost(remediation_job_id=enforce_job.id, host_id=host_id))
        run = RemediationRun(remediation_job_id=enforce_job.id, status=JobStatus.PENDING)
        db.add(run)
        db.flush()
        pending = remediation_needs_approval(enforce_job, [hosts_by_id[h] for h in host_ids], settings)
        if pending:
            # Prod keeps four-eyes: the platform files the request, nobody auto-approves.
            db.add(RemediationApproval(remediation_run_id=run.id, requested_by="auto-enforce"))
        else:
            enqueue_outbox_row(
                db,
                task_name="app.tasks.run_remediation_job",
                args=[run.id],
                queue="remediation",
                callback_kind="remediation_run",
                callback_ref_id=run.id,
                correlation={
                    "source": "auto_enforce",
                    "run_kind": "remediation",
                    "run_id": run.id,
                },
            )
        _log_auto_enforce_event(
            db,
            job=job,
            job_run=job_run,
            enforce_job=enforce_job,
            run=run,
            rule=rule,
            host_ids=host_ids,
            approval_pending=pending,
        )
        created.append(enforce_job.id)
    return created


def _log_auto_enforce_event(
    db: Session,
    *,
    job: Job,
    job_run: JobRun,
    enforce_job: RemediationJob,
    run: RemediationRun,
    rule: str,
    host_ids: list[int],
    approval_pending: bool,
) -> None:
    """Audit Log row + SIEM outbox intent, mirroring the API audit helper without a request."""
    event = AuditLog(
        actor_username="system",
        action="remediation.auto_enforce",
        resource_type="remediation",
        resource_id=str(enforce_job.id),
        resource_name=enforce_job.name,
        outcome="success",
        metadata_json={
            "auth_mode": "system",
            "source_job_id": job.id,
            "source_run_id": job_run.id,
            "remediation_run_id": run.id,
            "rule": rule,
            "host_ids": host_ids,
            "approval_pending": approval_pending,
        },
    )
    db.add(event)
    db.flush()
    triggers = set(audit_trigger_events(event.outcome))
    channels = (
        db.execute(
            select(NotificationChannel).where(
                NotificationChannel.is_active.is_(True),
                NotificationChannel.channel_type == NotificationChannelType.SIEM,
                NotificationChannel.owner_sub.is_(None),
            )
        )
        .scalars()
        .all()
    )
    if settings.notifications_enabled and any(
        triggers.intersection(channel.events or []) for channel in channels
    ):
        payload = build_audit_siem_payload(audit_event=audit_log_to_dict(event))
        outbox = TaskOutbox(
            task_name="app.tasks.maintenance.send_notification",
            args_json=json.dumps([payload]),
            kwargs_json="{}",
            queue="maintenance",
            status=OutboxStatus.PENDING,
            callback_kind="audit_log",
            callback_ref_id=event.id,
        )
        db.add(outbox)
        db.flush()
        outbox.celery_task_id = deterministic_task_id(outbox.id)
