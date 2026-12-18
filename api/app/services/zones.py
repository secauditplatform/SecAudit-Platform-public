"""Execution zones (R&D §3.3.1): split job runs so zoned hosts never run centrally.

A zone is a label on ``hosts.zone``. ``apply_zone_split`` rewrites a freshly
created PENDING run: central hosts stay on the main run (dispatched as usual),
every zone gets its own pending child run for the relay to claim over mTLS.
When no central hosts remain, the first zone is promoted onto the main run so
the operator still sees one primary run per launch.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from secaudit_core.enums import JobScope, JobStatus
from secaudit_core.models import Host, HostTag, HostTagLink, Job, JobHost, JobRun
from secaudit_core.zones import ZONE_SUBSET_KIND, split_plan

from app.models import Credential


async def resolve_job_host_ids(
    db: AsyncSession, job: Job, host_ids: list[int] | None = None
) -> list[int]:
    """Explicit targets when given, otherwise the job's explicit or filter targets."""
    if host_ids:
        return sorted({int(host_id) for host_id in host_ids})
    explicit = (
        await db.execute(select(JobHost.host_id).where(JobHost.job_id == job.id))
    ).scalars().all()
    if explicit:
        return sorted({int(host_id) for host_id in explicit})
    dynamic = job.dynamic_filter or {}
    if not dynamic:
        return []
    stmt = select(Host.id).where(Host.is_active.is_(True), Host.is_ephemeral.is_(False))
    if job.enforce_host_owner_scope:
        if not job.owner_sub:
            return []
        stmt = stmt.where(Host.owner_sub == job.owner_sub)
    if dynamic.get("active_only", True):
        stmt = stmt.where(Host.is_active.is_(True))
    site = (dynamic.get("site") or "").strip()
    if site:
        stmt = stmt.where(Host.site == site)
    environment = (dynamic.get("environment") or "").strip()
    if environment:
        stmt = stmt.where(Host.environment == environment)
    os_type = (dynamic.get("os_type") or "").strip()
    if os_type:
        stmt = stmt.where(Host.os_type == os_type)
    tags = [str(tag).strip() for tag in dynamic.get("tags", []) if str(tag).strip()]
    if tags:
        stmt = (
            stmt.join(HostTagLink, HostTagLink.host_id == Host.id)
            .join(HostTag, HostTag.id == HostTagLink.tag_id)
            .where(HostTag.name.in_(tags))
            .distinct()
        )
    return sorted({int(row[0]) for row in (await db.execute(stmt)).all()})


async def host_zones_for(db: AsyncSession, host_ids: list[int]) -> dict[int, str | None]:
    if not host_ids:
        return {}
    rows = (
        await db.execute(select(Host.id, Host.zone).where(Host.id.in_(host_ids)))
    ).all()
    zones = {int(host_id): (zone or "").strip() or None for host_id, zone in rows}
    # Targets the DB no longer knows about behave as central hosts.
    zones.update({int(host_id): None for host_id in host_ids if host_id not in zones})
    return zones


async def apply_zone_split(
    db: AsyncSession, job: Job, main_run: JobRun, host_ids: list[int] | None = None
) -> bool:
    """Rewrite ``main_run`` for zones. Returns True when the central worker
    must still be dispatched for it."""
    if job.scope == JobScope.NETWORK:
        return True  # Network devices have no relays yet.
    target_ids = await resolve_job_host_ids(db, job, host_ids)
    host_zones = await host_zones_for(db, target_ids)
    central_ids, zone_map = split_plan(host_zones)
    if not zone_map:
        return True

    main_run.is_partial = True
    main_run.subset_kind = "central" if central_ids else ZONE_SUBSET_KIND
    if central_ids:
        main_run.host_ids = central_ids
    else:
        # No central hosts: promote the first zone onto the main run so the
        # operator sees one primary run; the rest stay relay children.
        first_zone = next(iter(zone_map))
        main_run.zone = first_zone
        main_run.host_ids = zone_map.pop(first_zone)

    for zone, zone_host_ids in zone_map.items():
        db.add(
            JobRun(
                job_id=main_run.job_id,
                status=JobStatus.PENDING,
                profile_id=main_run.profile_id,
                check_mode=main_run.check_mode,
                host_ids=zone_host_ids,
                is_partial=True,
                subset_kind=ZONE_SUBSET_KIND,
                zone=zone,
                source_run_id=main_run.id,
            )
        )
    await db.flush()
    # Central dispatch only when unzoned hosts remain on the main run. A promoted
    # zone run and its children wait for the relay instead.
    return bool(central_ids)


async def resolve_run_hosts(db: AsyncSession, run: JobRun) -> list[Host]:
    """Hosts a relay run covers: the pinned subset, else the job's live targets."""
    if run.host_ids:
        stmt = select(Host).where(Host.id.in_([int(h) for h in run.host_ids]))
    else:
        job = await db.get(Job, run.job_id)
        if job is None:
            return []
        target_ids = await resolve_job_host_ids(db, job)
        if not target_ids:
            return []
        stmt = select(Host).where(Host.id.in_(target_ids))
    if run.zone:
        stmt = stmt.where(Host.zone == run.zone)
    stmt = stmt.where(Host.is_active.is_(True)).order_by(Host.id)
    return list((await db.execute(stmt)).scalars().all())


async def mark_pending_zone_run(db: AsyncSession, zone: str) -> JobRun | None:
    """Atomically claim the oldest pending run of the zone for this relay pull."""
    run_id = (
        await db.execute(
            select(JobRun.id)
            .where(JobRun.zone == zone, JobRun.status == JobStatus.PENDING)
            .order_by(JobRun.id)
            .limit(1)
        )
    ).scalar_one_or_none()
    if run_id is None:
        return None
    result = await db.execute(
        update(JobRun)
        .where(JobRun.id == run_id, JobRun.status == JobStatus.PENDING)
        .values(status=JobStatus.RUNNING, started_at=datetime.now(UTC))
    )
    if result.rowcount == 0:
        return None  # Lost the race with another relay.
    await db.commit()
    return await db.get(JobRun, run_id)
