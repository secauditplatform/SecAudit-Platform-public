"""Finding campaigns: scope progress and canary remediation for one rule (R&D §3.2.4)."""

from __future__ import annotations

from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from secaudit_core.canary import split_canary_waves
from secaudit_core.hosts import host_is_runnable
from secaudit_core.package_paths import resolve_script_under_package
from secaudit_core.script_subset import script_file_isolates_rules
from secaudit_core.waivers import find_matching_waiver, load_active_waivers

from app.core.auth import AuthUser
from app.core.config import settings
from app.models import (
    CategoryType,
    CheckResult,
    CheckScript,
    CheckStatus,
    ExecutionType,
    Host,
    HostTag,
    HostTagLink,
    Job,
    JobRun,
    JobScope,
    JobStatus,
    Profile,
    RemediationJob,
    RemediationJobHost,
    RemediationRun,
    ScriptKind,
)
from app.schemas.campaigns import CampaignProgressRead
from app.services.object_rbac import assign_owner
from app.services.remediation_gates import assert_remediation_allowed


async def hosts_in_scope(
    db: AsyncSession, *, site: str | None, environment: str | None, tags: list[str] | None
) -> list[Host]:
    stmt = select(Host).where(host_is_runnable())
    if (site or "").strip():
        stmt = stmt.where(Host.site == site.strip())
    if (environment or "").strip():
        stmt = stmt.where(Host.environment == environment.strip())
    cleaned_tags = [str(tag).strip() for tag in (tags or []) if str(tag).strip()]
    if cleaned_tags:
        stmt = (
            stmt.join(HostTagLink, HostTagLink.host_id == Host.id)
            .join(HostTag, HostTag.id == HostTagLink.tag_id)
            .where(HostTag.name.in_(cleaned_tags))
            .distinct()
        )
    return list((await db.execute(stmt)).scalars().unique().all())


async def campaign_progress(
    db: AsyncSession, campaign, *, with_fail_hosts: bool = False
) -> CampaignProgressRead | dict:
    """Latest result of the rule per host in scope, across runs auditing this profile."""
    hosts = await hosts_in_scope(
        db,
        site=campaign.scope_site,
        environment=campaign.scope_environment,
        tags=campaign.scope_tags,
    )
    host_ids = [host.id for host in hosts]
    if not host_ids:
        empty = CampaignProgressRead(hosts_total=0, fail=0, pass_count=0, waived=0)
        if with_fail_hosts:
            return {"progress": empty, "fail_host_ids": []}
        return empty

    # A run audits the profile either directly (multi-profile jobs) or through its job.
    profile_run = or_(
        JobRun.profile_id == campaign.profile_id,
        JobRun.job_id.in_(select(Job.id).where(Job.profile_id == campaign.profile_id)),
    )
    latest = (
        select(CheckResult.host_id, func.max(CheckResult.id).label("result_id"))
        .join(JobRun, JobRun.id == CheckResult.job_run_id)
        .where(
            CheckResult.rule_tech_name == campaign.rule_tech_name,
            CheckResult.host_id.in_(host_ids),
            profile_run,
        )
        .group_by(CheckResult.host_id)
        .subquery()
    )
    rows = (
        await db.execute(
            select(CheckResult.host_id, CheckResult.status).join(
                latest, latest.c.result_id == CheckResult.id
            )
        )
    ).all()
    statuses = {int(host_id): status for host_id, status in rows}

    fail_ids = [host_id for host_id, status in statuses.items() if status == CheckStatus.FAIL]
    waived_ids: set[int] = set()
    if fail_ids:
        waivers = await load_active_waivers(db, profile_id=campaign.profile_id)
        hosts_by_id = {host.id: host for host in hosts}
        waived_ids = {
            host_id
            for host_id in fail_ids
            if find_matching_waiver(
                waivers,
                profile_id=campaign.profile_id,
                rule_tech_name=campaign.rule_tech_name,
                host_id=host_id,
                job_id=None,
                hosts=hosts_by_id,
            )
            is not None
        }
    progress = CampaignProgressRead(
        hosts_total=len(host_ids),
        fail=len(fail_ids) - len(waived_ids),
        pass_count=sum(1 for status in statuses.values() if status == CheckStatus.PASS),
        waived=len(waived_ids),
    )
    if not with_fail_hosts:
        return progress
    return {"progress": progress, "fail_host_ids": sorted(set(fail_ids) - waived_ids)}


def _campaign_scope_from_profile(profile: Profile) -> JobScope:
    category_type = profile.category.category_type if profile.category else None
    return JobScope.NETWORK if category_type == CategoryType.NETWORK else JobScope.STANDARD


async def create_campaign_remediation(
    db: AsyncSession,
    request,
    user: AuthUser,
    campaign,
    *,
    change_ticket: str | None,
) -> dict:
    """Canary remediation for the campaign rule over the still-failing hosts in scope."""
    data = await campaign_progress(db, campaign, with_fail_hosts=True)
    fail_host_ids = data["fail_host_ids"]
    if not fail_host_ids:
        raise HTTPException(status_code=409, detail="No failing hosts left in the campaign scope")

    profile = await db.get(Profile, campaign.profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    scope = _campaign_scope_from_profile(profile)
    if scope != JobScope.STANDARD:
        raise HTTPException(
            status_code=400, detail="Campaign remediation is only available for standard profiles"
        )

    scripts = list(
        (
            await db.execute(
                select(CheckScript)
                .where(
                    CheckScript.profile_id == campaign.profile_id,
                    CheckScript.script_kind == ScriptKind.REMEDIATION,
                )
                .order_by(CheckScript.name)
            )
        )
        .scalars()
        .all()
    )
    script = next((item for item in scripts if item.is_primary), scripts[0] if scripts else None)
    if script is None:
        raise HTTPException(status_code=400, detail="Profile has no remediation scripts")

    # Same gate as /remediations/from-run: a selected-rules run needs a gated script.
    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)
    try:
        isolated = script_file_isolates_rules(
            resolve_script_under_package(package_dir, script.script_file),
            [campaign.rule_tech_name],
        )
    except (OSError, ValueError):
        isolated = True  # The worker refuses unsafe paths before touching a host.
    if not isolated:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Remediation script '{script.name}' would apply every rule instead of "
                f"'{campaign.rule_tech_name}'. Add per-rule gates to the package first."
            ),
        )

    job = RemediationJob(
        name=f"Campaign — {campaign.rule_tech_name} (#{campaign.id})"[:256],
        profile_id=campaign.profile_id,
        remediation_script_id=script.id,
        execution_type=script.execution_type or ExecutionType.SSH,
        scope=scope,
        rule_tech_names=[campaign.rule_tech_name],
        canary_enabled=True,
        auto_recheck_failed=True,
    )
    assign_owner(job, user)
    db.add(job)
    await db.flush()
    for host_id in fail_host_ids:
        db.add(RemediationJobHost(remediation_job_id=job.id, host_id=host_id))

    needs_approval = await assert_remediation_allowed(db, job, change_ticket=change_ticket)
    run = RemediationRun(
        remediation_job_id=job.id,
        status=JobStatus.PENDING,
        change_ticket=(change_ticket or "").strip() or None,
    )
    db.add(run)
    await db.flush()

    # Wave 1 pin, same contract as /remediations/from-run (environment empty = one host).
    rows = (
        await db.execute(select(Host.id, Host.environment).where(Host.id.in_(fail_host_ids)))
    ).all()
    plan = split_canary_waves(
        [(int(host_id), environment) for host_id, environment in rows],
        environment=job.canary_environment,
        second_percent=job.canary_percent or 10,
    )
    if not plan:
        raise HTTPException(status_code=400, detail="No hosts in the first canary wave")
    run.host_ids = plan[0]
    run.wave_index = 1
    run.wave_count = len(plan)
    run.wave_plan = plan

    if needs_approval:
        from app.services.remediation_approvals import request_approval

        await request_approval(db, request, user, job, run, change_ticket=change_ticket)
        return {"remediation_job_id": job.id, "remediation_run_id": run.id, "approval_pending": True}

    from app.services.run_start import start_remediation_run

    run = await start_remediation_run(
        db,
        request,
        user,
        job,
        run,
        audit_action="campaign.remediate",
        audit_metadata={"campaign_id": campaign.id, "rule": campaign.rule_tech_name},
    )
    return {"remediation_job_id": job.id, "remediation_run_id": run.id, "approval_pending": False}
