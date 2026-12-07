"""Four-eyes requests on remediation runs and the launch impact preview."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser
from app.core.config import settings
from app.models import (
    CheckResult,
    CheckStatus,
    JobStatus,
    RemediationApproval,
    RemediationJob,
    RemediationRisk,
    RemediationRun,
    Rule,
)
from app.schemas import RemediationApprovalRead, RemediationImpactRead
from app.services.audit_log import log_audit_event
from app.services.remediation_gates import load_job_hosts
from app.services.waivers import actor_name
from secaudit_core.remediation_approval import (
    pending_approval_exists,
    remediation_needs_approval,
)


async def request_approval(
    db: AsyncSession,
    request: Request,
    user: AuthUser,
    job: RemediationJob,
    remediation_run: RemediationRun,
    *,
    change_ticket: str | None,
    kind: str = "run",
    host_id: int | None = None,
) -> RemediationApprovalRead:
    """Record who asked for the change; another admin releases it through the approval endpoint."""
    approval = RemediationApproval(
        remediation_run_id=remediation_run.id,
        kind=kind,
        host_id=host_id,
        requested_by=actor_name(user),
        change_ticket=(change_ticket or "").strip() or None,
    )
    db.add(approval)
    await db.flush()
    await db.refresh(approval)
    # The row was linked by id: a run whose approvals are already loaded in this session
    # would answer with its previous decision.
    approvals = remediation_run.__dict__.get("approvals")
    if approvals is not None:
        approvals.append(approval)
    await log_audit_event(
        db,
        request,
        user,
        action="remediation.approval_requested",
        resource_type="remediation_run",
        resource_id=remediation_run.id,
        resource_name=job.name,
        metadata={"kind": kind, "host_id": host_id, "change_ticket": approval.change_ticket},
    )
    await db.commit()
    return RemediationApprovalRead.model_validate(approval)


async def has_pending_request(db: AsyncSession, remediation_job_id: int) -> bool:
    stmt = (
        select(RemediationRun.id)
        .where(
            RemediationRun.remediation_job_id == remediation_job_id,
            RemediationRun.status == JobStatus.PENDING,
            pending_approval_exists(),
        )
        .limit(1)
    )
    return (await db.execute(stmt)).scalar_one_or_none() is not None


async def build_impact(db: AsyncSession, job: RemediationJob) -> RemediationImpactRead:
    """What the run will touch: hosts and fix steps by rule risk."""
    hosts = await load_job_hosts(db, job)
    rules = select(Rule.tech_name, Rule.remediation_risk).where(Rule.profile_id == job.profile_id)
    if job.rule_tech_names:
        rules = rules.where(Rule.tech_name.in_(job.rule_tech_names))
    risk_by_rule = {tech_name: risk for tech_name, risk in (await db.execute(rules)).all()}
    counts = {risk.value: 0 for risk in RemediationRisk}
    steps = len(hosts) * len(risk_by_rule)
    if job.source_run_id:
        # A job born from a run only fixes what failed there: one step per host and failed rule.
        failed = (
            await db.execute(
                select(CheckResult.rule_tech_name, func.count())
                .where(
                    CheckResult.job_run_id == job.source_run_id,
                    CheckResult.host_id.in_([host.id for host in hosts]),
                    CheckResult.status.in_((CheckStatus.FAIL, CheckStatus.ERROR)),
                )
                .group_by(CheckResult.rule_tech_name)
            )
        ).all()
        steps = sum(count for _, count in failed)
        for rule_name, count in failed:
            risk = risk_by_rule.get(rule_name)
            if risk in counts:
                counts[risk] += count
    else:
        for risk in risk_by_rule.values():
            if risk in counts:
                counts[risk] += len(hosts)
    return RemediationImpactRead(
        hosts=len(hosts),
        **counts,
        unknown=steps - sum(counts.values()),
        requires_approval=remediation_needs_approval(job, hosts, settings),
    )
