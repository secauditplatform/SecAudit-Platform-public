"""Shared host resolution for compliance and remediation jobs."""

from sqlalchemy import and_, distinct, or_, select
from sqlalchemy.orm import Session, joinedload, selectinload

from secaudit_core.models import Host, HostCredentialLink, HostTag, HostTagLink, JobHost, RemediationJobHost

POWERED_OFF = "powered_off"


def host_is_runnable():
    """Active hosts that a hypervisor has not marked powered off."""
    return and_(
        Host.is_active.is_(True),
        or_(Host.power_state.is_(None), Host.power_state != POWERED_OFF),
    )


def resolve_job_host_ids(db: Session, job_id: int) -> list[int]:
    """Resolve host IDs for a compliance job from explicit assignments only."""
    explicit = list(
        db.execute(select(JobHost.host_id).where(JobHost.job_id == job_id)).scalars().all()
    )
    return explicit


def resolve_filter_host_ids(
    db: Session,
    dynamic_filter: dict | None,
    *,
    owner_sub: str | None,
    enforce_owner_scope: bool,
) -> list[int]:
    """Resolve a dynamic filter within its persisted job authorization scope.

    Scoped jobs must have an owner and can select only that owner's hosts.
    Privileged jobs are intentionally unscoped and may also select ownerless
    shared hosts.
    """
    if not dynamic_filter:
        return []
    stmt = select(distinct(Host.id)).where(Host.is_ephemeral.is_(False))
    if enforce_owner_scope:
        if owner_sub is None:
            return []
        stmt = stmt.where(Host.owner_sub == owner_sub)
    if dynamic_filter.get("active_only", True):
        stmt = stmt.where(host_is_runnable())
    search = (dynamic_filter.get("search") or "").strip()
    if search:
        q = f"%{search}%"
        stmt = stmt.where((Host.name.ilike(q)) | (Host.hostname.ilike(q)))
    tags = [t.strip() for t in dynamic_filter.get("tags", []) if str(t).strip()]
    if tags:
        stmt = stmt.join(HostTagLink, HostTagLink.host_id == Host.id).join(HostTag, HostTag.id == HostTagLink.tag_id)
        stmt = stmt.where(HostTag.name.in_(tags))
    os_type = (dynamic_filter.get("os_type") or "").strip()
    if os_type:
        stmt = stmt.where(Host.os_type == os_type)
    site = (dynamic_filter.get("site") or "").strip()
    if site:
        stmt = stmt.where(Host.site == site)
    environment = (dynamic_filter.get("environment") or "").strip()
    if environment:
        stmt = stmt.where(Host.environment == environment)
    criticality = (dynamic_filter.get("criticality") or "").strip().lower()
    if criticality:
        stmt = stmt.where(Host.criticality == criticality)
    return list(db.execute(stmt).scalars().all())


def resolve_remediation_host_ids(
    db: Session,
    remediation_job_id: int,
    dynamic_filter: dict | None = None,
    *,
    owner_sub: str | None,
    enforce_owner_scope: bool,
) -> list[int]:
    explicit = list(
        db.execute(
            select(RemediationJobHost.host_id).where(
                RemediationJobHost.remediation_job_id == remediation_job_id
            )
        ).scalars().all()
    )
    if explicit:
        return explicit
    return resolve_filter_host_ids(
        db,
        dynamic_filter,
        owner_sub=owner_sub,
        enforce_owner_scope=enforce_owner_scope,
    )


def resolve_job_targets(
    db: Session,
    job_id: int,
    dynamic_filter: dict | None,
    *,
    owner_sub: str | None,
    enforce_owner_scope: bool,
) -> list[int]:
    explicit = resolve_job_host_ids(db, job_id=job_id)
    if explicit:
        return explicit
    return resolve_filter_host_ids(
        db,
        dynamic_filter,
        owner_sub=owner_sub,
        enforce_owner_scope=enforce_owner_scope,
    )


def load_active_hosts(db: Session, host_ids: list[int]) -> list[Host]:
    if not host_ids:
        return []
    query = (
        select(Host)
        .options(
            joinedload(Host.credential),
            selectinload(Host.credential_links).joinedload(HostCredentialLink.credential),
        )
        .where(host_is_runnable(), Host.id.in_(host_ids))
    )
    return list(db.execute(query).scalars().unique().all())
