from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from sqlalchemy import and_, delete, distinct, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from secaudit_core.waivers import find_matching_waiver, load_active_waivers, revoked_fk_clear

from app.core.auth import AuthUser, require_roles
from app.core.roles import require_reports
from app.core.blocking import run_blocking
from app.core.config import settings
from app.core.database import get_db
from app.models import (
    CheckResult,
    ComplianceWaiver,
    Credential,
    Host,
    HostCredentialLink,
    HostTag,
    HostTagLink,
    InventoryScanResult,
    Job,
    JobHost,
    JobRun,
    Playbook,
    Profile,
    JobStatus,
    JobTemplateHost,
    RemediationJob,
    RemediationJobHost,
    RemediationResult,
    RemediationRun,
    UserRole,
)
from app.pagination import paginate_scalars, pagination_params

# Same os_type set as PlaybookService platform matching.
_UNIX_OS_TYPES = (
    "unix",
    "freebsd",
    "openbsd",
    "netbsd",
    "dragonfly",
    "solaris",
    "illumos",
    "hpux",
    "hp-ux",
    "sunos",
    "aix",
    "macos",
    "darwin",
)
from app.schemas import (
    HostBulkClassifyRequest,
    HostBulkClassifyResponse,
    HostBulkClassifySkip,
    HostBulkDeleteConflict,
    HostBulkDeleteRequest,
    HostBulkDeleteResponse,
    HostCreate,
    HostCredentialLinkRequest,
    HostCsvImportResult,
    HostCsvRejectedRow,
    HostTagAssignRequest,
    HostTagRead,
    HostHistoryRead,
    HostHistoryPoint,
    HostHistoryProfile,
    HostHistoryRun,
    HostRead,
    HostLinkedCredentialRead,
    HostsSummary,
    HostSshFingerprintScanResponse,
    HostUpdate,
    PaginatedResponse,
    PreflightProbeResponse,
)
from app.services.audit_log import log_audit_event
from app.services.host_credentials import (
    link_host_credential,
    replace_host_credentials,
    unlink_host_credential,
)
from app.services.object_rbac import (
    apply_host_scope,
    apply_owner_scope,
    assert_credential_attachable,
    assert_host_visible,
    assign_owner,
    operator_scope,
)
from secaudit_core.host_csv_import import (
    CsvHostRecord,
    CsvImportError,
    CsvImportPlan,
    plan_host_csv,
)

router = APIRouter()

_SSH_FINGERPRINT_OS_TYPES = frozenset(
    {
        "linux",
        "unix",
        "freebsd",
        "openbsd",
        "netbsd",
        "dragonfly",
        "solaris",
        "illumos",
        "aix",
        "hpux",
        "hp-ux",
        "sunos",
        "macos",
        "darwin",
    }
)

_HOST_LOAD_OPTIONS = (
    selectinload(Host.tags).selectinload(HostTagLink.tag),
    selectinload(Host.credential_links).selectinload(HostCredentialLink.credential),
    selectinload(Host.credential),
)

_HOST_NOT_FOUND = "Host not found"
_HOST_ACTIVE_RUN = "Host is included in an active run and cannot be deleted"
_HOST_DELETE_FAILED = "Host could not be deleted due to related data"


async def _host_has_active_runs(db: AsyncSession, host_id: int) -> bool:
    job_active = await db.execute(
        select(JobRun.id)
        .join(Job, JobRun.job_id == Job.id)
        .join(JobHost, JobHost.job_id == Job.id)
        .where(
            JobHost.host_id == host_id,
            JobRun.status.in_([JobStatus.PENDING, JobStatus.RUNNING]),
        )
        .limit(1)
    )
    if job_active.scalar_one_or_none():
        return True

    remediation_active = await db.execute(
        select(RemediationRun.id)
        .join(RemediationJob, RemediationRun.remediation_job_id == RemediationJob.id)
        .join(RemediationJobHost, RemediationJobHost.remediation_job_id == RemediationJob.id)
        .where(
            RemediationJobHost.host_id == host_id,
            RemediationRun.status.in_([JobStatus.PENDING, JobStatus.RUNNING]),
        )
        .limit(1)
    )
    return remediation_active.scalar_one_or_none() is not None


async def _cleanup_host_references(db: AsyncSession, host_id: int) -> None:
    await db.execute(delete(CheckResult).where(CheckResult.host_id == host_id))
    await db.execute(delete(RemediationResult).where(RemediationResult.host_id == host_id))
    await db.execute(delete(JobHost).where(JobHost.host_id == host_id))
    await db.execute(delete(RemediationJobHost).where(RemediationJobHost.host_id == host_id))
    await db.execute(delete(JobTemplateHost).where(JobTemplateHost.host_id == host_id))
    await db.execute(delete(HostTagLink).where(HostTagLink.host_id == host_id))

    await db.execute(
        update(ComplianceWaiver)
        .where(ComplianceWaiver.host_id == host_id)
        .values(**revoked_fk_clear(host_id=None))
    )

    scan_results = await db.execute(
        select(InventoryScanResult).where(InventoryScanResult.host_id == host_id)
    )
    for result in scan_results.scalars().all():
        result.host_id = None


async def _delete_host_if_allowed(host_id: int, db: AsyncSession, user: AuthUser) -> str | None:
    """Delete host when allowed. Returns error detail or None on success."""
    host = await db.get(Host, host_id)
    if not host:
        return _HOST_NOT_FOUND

    try:
        await assert_host_visible(db, user, host, detail=_HOST_NOT_FOUND)
    except HTTPException:
        return _HOST_NOT_FOUND

    if await _host_has_active_runs(db, host_id):
        return _HOST_ACTIVE_RUN

    await _cleanup_host_references(db, host_id)
    await db.delete(host)
    await db.flush()
    return None


def _host_to_read(host: Host) -> HostRead:
    if host.credential_links:
        ordered_links = sorted(host.credential_links, key=lambda item: item.sort_order)
        credential_ids = [link.credential_id for link in ordered_links]
        linked_credentials = [
            HostLinkedCredentialRead(
                id=link.credential.id,
                name=link.credential.name,
                credential_type=link.credential.credential_type,
                username=link.credential.username,
            )
            for link in ordered_links
            if link.credential is not None
        ]
    elif host.credential_id is not None and host.credential is not None:
        credential_ids = [host.credential_id]
        linked_credentials = [
            HostLinkedCredentialRead(
                id=host.credential.id,
                name=host.credential.name,
                credential_type=host.credential.credential_type,
                username=host.credential.username,
            )
        ]
    else:
        credential_ids = []
        linked_credentials = []

    return HostRead(
        id=host.id,
        name=host.name,
        hostname=host.hostname,
        port=host.port,
        os_type=host.os_type,
        site=host.site,
        environment=host.environment,
        criticality=host.criticality,
        network_vendor=host.network_vendor,
        network_transport=host.network_transport,
        os_family=host.os_family,
        credential_id=host.credential_id,
        credential_ids=credential_ids,
        linked_credentials=linked_credentials,
        is_active=host.is_active,
        power_state=host.power_state,
        created_at=host.created_at,
        owner_sub=host.owner_sub,
        ssh_host_key_fingerprint=host.ssh_host_key_fingerprint,
        tags=sorted(link.tag.name for link in host.tags if link.tag),
    )


async def _load_host(db: AsyncSession, host_id: int) -> Host | None:
    result = await db.execute(
        select(Host).options(*_HOST_LOAD_OPTIONS).where(Host.id == host_id)
    )
    return result.scalar_one_or_none()


def _apply_platform(stmt, platform: str | None):
    if platform not in {"linux", "windows", "unix", "network"}:
        return stmt
    host_os = func.lower(func.coalesce(Host.os_type, "linux"))
    if platform == "network":
        return stmt.where(host_os == "network")
    if platform == "windows":
        return stmt.where(host_os == "windows")
    if platform == "unix":
        return stmt.where(host_os.in_(_UNIX_OS_TYPES))
    return stmt.where(
        and_(host_os != "network", host_os != "windows", host_os.notin_(_UNIX_OS_TYPES))
    )


def _hosts_base_stmt(
    user: AuthUser,
    *,
    tag: list[str] | None = None,
    active_only: bool = False,
    is_active: bool | None = None,
    search: str | None = None,
    os_type: str | None = None,
    platform: str | None = None,
    site: str | None = None,
    environment: str | None = None,
    criticality: str | None = None,
):
    stmt = select(Host)
    stmt = apply_host_scope(apply_owner_scope(stmt, Host.owner_sub, user), user)
    stmt = stmt.where(Host.is_ephemeral.is_(False))
    if is_active is not None:
        stmt = stmt.where(Host.is_active.is_(is_active))
    elif active_only:
        stmt = stmt.where(Host.is_active.is_(True))
    if search:
        q = f"%{search.strip()}%"
        stmt = stmt.where(
            (Host.name.ilike(q))
            | (Host.hostname.ilike(q))
            | (Host.site.ilike(q))
            | (Host.environment.ilike(q))
        )
    if os_type and os_type.strip():
        stmt = stmt.where(Host.os_type == os_type.strip())
    stmt = _apply_platform(stmt, platform)
    if site and site.strip():
        stmt = stmt.where(Host.site == site.strip())
    if environment and environment.strip():
        stmt = stmt.where(Host.environment == environment.strip())
    if criticality and criticality.strip():
        stmt = stmt.where(Host.criticality == criticality.strip().lower())
    if tag:
        tag_stmt = (
            select(distinct(HostTagLink.host_id))
            .join(HostTag, HostTag.id == HostTagLink.tag_id)
            .where(HostTag.name.in_(tag))
        )
        stmt = stmt.where(Host.id.in_(tag_stmt))
    return stmt


@router.get("/summary", response_model=HostsSummary)
async def hosts_summary(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
) -> HostsSummary:
    """Lightweight inventory counters for dashboards (no host rows)."""
    total = int(
        (
            await db.execute(
                apply_host_scope(
                    apply_owner_scope(
                        select(func.count()).select_from(Host).where(Host.is_ephemeral.is_(False)),
                        Host.owner_sub,
                        user,
                    ),
                    user,
                )
            )
        ).scalar_one()
    )
    active = int(
        (
            await db.execute(
                apply_host_scope(
                    apply_owner_scope(
                        select(func.count())
                        .select_from(Host)
                        .where(Host.is_ephemeral.is_(False), Host.is_active.is_(True)),
                        Host.owner_sub,
                        user,
                    ),
                    user,
                )
            )
        ).scalar_one()
    )
    return HostsSummary(total=total, active=active, inactive=total - active)


@router.get("", response_model=PaginatedResponse[HostRead])
async def list_hosts(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
    page: tuple[int, int] = Depends(pagination_params),
    tag: list[str] = Query(default=[]),
    active_only: bool = Query(default=False),
    is_active: bool | None = Query(default=None),
    search: str | None = Query(default=None),
    os_type: str | None = Query(default=None),
    platform: str | None = Query(default=None),
    site: str | None = Query(default=None),
    environment: str | None = Query(default=None),
    criticality: str | None = Query(default=None),
    ids: list[str] = Query(default=[]),  # repeated (?ids=1&ids=2) or comma-separated (?ids=1,2)
) -> PaginatedResponse[HostRead]:
    offset, limit = page
    try:
        id_list = [int(part) for raw in ids for part in raw.split(",") if part.strip()][:500]
    except ValueError:
        raise HTTPException(status_code=422, detail="ids must be integers") from None
    stmt = _hosts_base_stmt(
        user,
        tag=tag,
        active_only=active_only,
        is_active=is_active,
        search=search,
        os_type=os_type,
        platform=platform,
        site=site,
        environment=environment,
        criticality=criticality,
    ).options(*_HOST_LOAD_OPTIONS)
    if id_list:
        # Owner scope stays in _hosts_base_stmt; ids only narrows. Page covers the whole set.
        stmt = stmt.where(Host.id.in_(id_list))
        offset, limit = 0, len(id_list)
    stmt = stmt.order_by(Host.name)
    hosts, total = await paginate_scalars(db, stmt, offset=offset, limit=limit)
    return PaginatedResponse(
        items=[_host_to_read(h) for h in hosts],
        total=total,
        offset=offset,
        limit=limit,
    )


_CSV_MAX_BYTES = 1_000_000


async def _load_csv_inventory(db: AsyncSession, user: AuthUser) -> tuple[list[CsvHostRecord], dict[str, int]]:
    """Hosts this import may match: own rows and ownerless rows, plus nmap aliases."""
    csv_stmt = select(Host).options(selectinload(Host.tags).selectinload(HostTagLink.tag)).where(
        Host.is_ephemeral.is_(False)
    )
    if operator_scope(user) is None:
        csv_stmt = csv_stmt.where(or_(Host.owner_sub == user.sub, Host.owner_sub.is_(None)))
    else:
        csv_stmt = apply_host_scope(csv_stmt, user)
    result = await db.execute(csv_stmt)
    hosts = list(result.scalars().all())
    records = [
        CsvHostRecord(
            id=host.id,
            name=host.name,
            hostname=host.hostname,
            port=host.port,
            os_type=host.os_type,
            site=host.site,
            environment=host.environment,
            criticality=host.criticality,
            tags=tuple(sorted(link.tag.name for link in host.tags if link.tag is not None)),
        )
        for host in hosts
    ]
    visible = {host.id for host in hosts}
    alias_rows = await db.execute(
        select(InventoryScanResult.resolved_hostname, InventoryScanResult.host_id).where(
            InventoryScanResult.host_id.is_not(None),
            InventoryScanResult.resolved_hostname.is_not(None),
        )
    )
    aliases: dict[str, int] = {}
    for resolved, host_id in alias_rows.all():
        if host_id in visible and resolved:
            aliases.setdefault(str(resolved).strip().lower(), int(host_id))
    return records, aliases


async def _replace_host_tags(db: AsyncSession, host_id: int, names: tuple[str, ...] | list[str]) -> None:
    await db.execute(delete(HostTagLink).where(HostTagLink.host_id == host_id))
    for name in names:
        cleaned = name.strip()
        if not cleaned:
            continue
        tag_result = await db.execute(select(HostTag).where(HostTag.name == cleaned))
        tag = tag_result.scalar_one_or_none()
        if tag is None:
            tag = HostTag(name=cleaned)
            db.add(tag)
            await db.flush()
        db.add(HostTagLink(host_id=host_id, tag_id=tag.id))


async def _apply_csv_plan(db: AsyncSession, plan: CsvImportPlan, user: AuthUser) -> None:
    """Write the plan. Credentials stay untouched and no scan is queued."""
    for item in plan.creates:
        host = Host(
            name=item.name,
            hostname=item.hostname,
            port=item.port,
            os_type=item.os_type,
            site=item.site,
            environment=item.environment,
            criticality=item.criticality,
            is_active=True,
            is_ephemeral=False,
        )
        assign_owner(host, user)
        db.add(host)
        await db.flush()
        if item.tags:
            await _replace_host_tags(db, host.id, item.tags)

    if not plan.updates:
        return
    rows = await db.execute(select(Host).where(Host.id.in_([item.host_id for item in plan.updates])))
    by_id = {host.id: host for host in rows.scalars().all()}
    for item in plan.updates:
        host = by_id.get(item.host_id)
        if host is None or host.is_ephemeral or host.owner_sub not in (None, user.sub):
            continue
        if item.name is not None:
            host.name = item.name
        if item.hostname is not None:
            host.hostname = item.hostname
        if item.port is not None:
            host.port = item.port
        if item.os_type is not None:
            host.os_type = item.os_type
        if item.site is not None:
            host.site = item.site
        if item.environment is not None:
            host.environment = item.environment
        if item.criticality is not None:
            host.criticality = item.criticality
        if host.owner_sub is None:
            host.owner_sub = user.sub
        if item.tags is not None:
            await _replace_host_tags(db, host.id, item.tags)
    await db.flush()


def _csv_result(plan: CsvImportPlan, *, apply: bool) -> HostCsvImportResult:
    return HostCsvImportResult(
        apply=apply,
        created=len(plan.creates),
        updated=len(plan.updates),
        unchanged=plan.unchanged,
        truncated=plan.truncated,
        rejected=[HostCsvRejectedRow(row=item.row, reason=item.reason) for item in plan.rejected],
    )


@router.post("/import/csv", response_model=HostCsvImportResult)
async def import_hosts_csv(
    request: Request,
    apply: bool = Query(False),
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostCsvImportResult:
    raw = await file.read(_CSV_MAX_BYTES + 1)
    if len(raw) > _CSV_MAX_BYTES:
        raise HTTPException(status_code=400, detail="CSV is too large")
    try:
        known, aliases = await _load_csv_inventory(db, user)
        plan = plan_host_csv(raw, known, aliases=aliases)
    except CsvImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if apply and (plan.creates or plan.updates):
        await _apply_csv_plan(db, plan, user)
        await log_audit_event(
            db,
            request,
            user,
            action="host.csv_import",
            resource_type="host",
            metadata={
                "created": len(plan.creates),
                "updated": len(plan.updates),
                "rejected": len(plan.rejected),
            },
        )
    return _csv_result(plan, apply=apply)


@router.post("", response_model=HostRead, status_code=201)
async def create_host(
    data: HostCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostRead:
    if data.credential_id is not None:
        credential = await db.get(Credential, data.credential_id)
        if not credential:
            raise HTTPException(status_code=404, detail="Credential not found")
        assert_credential_attachable(user, credential.owner_sub)

    payload = data.model_dump(exclude={"credential_ids"})
    host = Host(**payload)
    assign_owner(host, user)
    from app.services.host_zone_keys import pin_host_key_for_zone

    await pin_host_key_for_zone(host)
    db.add(host)
    await db.flush()
    credential_ids = data.credential_ids or (
        [data.credential_id] if data.credential_id is not None else []
    )
    if credential_ids:
        await replace_host_credentials(db, host, user, credential_ids)
    result = await db.execute(
        select(Host).options(*_HOST_LOAD_OPTIONS).where(Host.id == host.id)
    )
    await log_audit_event(
        db,
        request,
        user,
        action="host.create",
        resource_type="host",
        resource_id=host.id,
        resource_name=host.name,
    )
    return _host_to_read(result.scalar_one())


@router.post("/bulk-delete", response_model=HostBulkDeleteResponse)
async def bulk_delete_hosts(
    data: HostBulkDeleteRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostBulkDeleteResponse:
    deleted: list[int] = []
    conflicts: list[HostBulkDeleteConflict] = []

    for host_id in dict.fromkeys(data.host_ids):
        try:
            async with db.begin_nested():
                error = await _delete_host_if_allowed(host_id, db, user)
                if error:
                    conflicts.append(HostBulkDeleteConflict(host_id=host_id, detail=error))
                else:
                    deleted.append(host_id)
        except IntegrityError:
            conflicts.append(
                HostBulkDeleteConflict(host_id=host_id, detail=_HOST_DELETE_FAILED)
            )

    if deleted or conflicts:
        await log_audit_event(
            db,
            request,
            user,
            action="host.bulk_delete",
            resource_type="host",
            outcome="failed" if conflicts and not deleted else "success",
            metadata={"deleted_count": len(deleted), "conflict_count": len(conflicts)},
        )

    return HostBulkDeleteResponse(deleted=deleted, conflicts=conflicts)


def _bulk_classify_changes(data: HostBulkClassifyRequest) -> dict[str, str]:
    """Only fields the client sent with a non-blank value. Blank keeps the stored value."""
    raw = data.model_dump(exclude_unset=True)
    raw.pop("host_ids", None)
    return {key: value for key, value in raw.items() if isinstance(value, str) and value}


@router.post("/bulk-classify", response_model=HostBulkClassifyResponse)
async def bulk_classify_hosts(
    data: HostBulkClassifyRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostBulkClassifyResponse:
    changes = _bulk_classify_changes(data)
    if not changes:
        raise HTTPException(status_code=400, detail="No fields to update")

    ids = list(dict.fromkeys(data.host_ids))
    rows = await db.execute(select(Host).where(Host.id.in_(ids)))
    by_id = {host.id: host for host in rows.scalars().all()}
    updated: list[int] = []
    skipped: list[HostBulkClassifySkip] = []

    for host_id in ids:
        host = by_id.get(host_id)
        if host is None:
            skipped.append(HostBulkClassifySkip(host_id=host_id, detail="Host not found"))
            continue
        try:
            await assert_host_visible(db, user, host)
        except HTTPException as exc:
            skipped.append(HostBulkClassifySkip(host_id=host_id, detail=str(exc.detail)))
            continue
        for field, value in changes.items():
            setattr(host, field, value)
        updated.append(host_id)

    if updated:
        await db.flush()
    if updated or skipped:
        await log_audit_event(
            db,
            request,
            user,
            action="host.bulk_classify",
            resource_type="host",
            outcome="failed" if skipped and not updated else "success",
            metadata={
                "updated_count": len(updated),
                "skipped_count": len(skipped),
                "fields": sorted(changes),
            },
        )

    return HostBulkClassifyResponse(updated=updated, skipped=skipped)


@router.get("/tags", response_model=list[HostTagRead])
async def list_host_tags(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
) -> list[HostTagRead]:
    stmt = (
        select(HostTag)
        .join(HostTagLink, HostTagLink.tag_id == HostTag.id)
        .join(Host, Host.id == HostTagLink.host_id)
    )
    stmt = apply_host_scope(apply_owner_scope(stmt, Host.owner_sub, user), user)
    stmt = stmt.distinct().order_by(HostTag.name)
    result = await db.execute(stmt)
    return [HostTagRead.model_validate(tag) for tag in result.scalars().all()]


# shortcut: last 50 runs and 100 points of one rule; raise if a host card must show the full history
_HISTORY_RUN_LIMIT = 50
_HISTORY_POINT_LIMIT = 100


def _status_text(value: object) -> str:
    return str(getattr(value, "value", value))


def _effective_profile():
    # A compliance playbook keeps the profile on the playbook, not on the job row.
    return func.coalesce(JobRun.profile_id, Job.profile_id, Playbook.profile_id)


@router.get("/{host_id}/history", response_model=HostHistoryRead)
async def host_history(
    host_id: int,
    profile_id: int | None = Query(default=None),
    rule: str | None = Query(default=None, max_length=256),
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
) -> HostHistoryRead:
    host = await _load_host(db, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)
    rule_name = (rule or "").strip() or None

    profile_rows = await db.execute(
        select(_effective_profile(), Profile.profile_name)
        .select_from(CheckResult)
        .join(JobRun, JobRun.id == CheckResult.job_run_id)
        .join(Job, Job.id == JobRun.job_id).outerjoin(Playbook, Playbook.id == Job.playbook_id)
        .outerjoin(Profile, Profile.id == _effective_profile())
        .where(CheckResult.host_id == host_id)
        .distinct()
        .order_by(Profile.profile_name)
    )
    profiles = [
        HostHistoryProfile(id=int(row[0]), name=row[1] or str(row[0]))
        for row in profile_rows.all()
        if row[0] is not None
    ]

    rules_stmt = (
        select(CheckResult.rule_tech_name)
        .join(JobRun, JobRun.id == CheckResult.job_run_id)
        .join(Job, Job.id == JobRun.job_id).outerjoin(Playbook, Playbook.id == Job.playbook_id)
        .where(CheckResult.host_id == host_id)
        .distinct()
        .order_by(CheckResult.rule_tech_name)
    )
    if profile_id is not None:
        rules_stmt = rules_stmt.where(_effective_profile() == profile_id)
    rule_rows = await db.execute(rules_stmt)
    rules = [name for name in rule_rows.scalars().all() if name]

    at = func.coalesce(JobRun.finished_at, JobRun.started_at, JobRun.created_at)
    runs_stmt = (
        select(
            JobRun.id,
            JobRun.job_id,
            Job.name,
            Job.scope,
            Job.execution_type,
            _effective_profile(),
            Profile.profile_name,
            JobRun.status,
            at,
        )
        .join(Job, Job.id == JobRun.job_id).outerjoin(Playbook, Playbook.id == Job.playbook_id)
        .outerjoin(Profile, Profile.id == _effective_profile())
        .where(
            JobRun.id.in_(select(CheckResult.job_run_id).where(CheckResult.host_id == host_id))
        )
        .order_by(at.desc())
        .limit(_HISTORY_RUN_LIMIT)
    )
    if profile_id is not None:
        runs_stmt = runs_stmt.where(_effective_profile() == profile_id)
    run_rows = [row for row in (await db.execute(runs_stmt)).all() if row[8] is not None]
    counts: dict[int, dict[str, int]] = {}
    if run_rows:
        counted = await db.execute(
            select(CheckResult.job_run_id, CheckResult.status, func.count())
            .where(
                CheckResult.host_id == host_id,
                CheckResult.job_run_id.in_([row[0] for row in run_rows]),
            )
            .group_by(CheckResult.job_run_id, CheckResult.status)
        )
        for run_id, status, count in counted.all():
            bucket = counts.setdefault(int(run_id), {})
            bucket[_status_text(status)] = int(count)
    runs = []
    for row in run_rows:
        scope = _status_text(row[3])
        execution = _status_text(row[4]) if row[4] is not None else ""
        runs.append(
            HostHistoryRun(
                id=row[0],
                job_id=row[1],
                job_name=row[2],
                job_scope=scope,
                job_platform="network" if scope == "network" else "windows" if execution == "winrm" else "linux",
                profile_id=row[5],
                profile_name=row[6],
                status=_status_text(row[7]),
                at=row[8],
                pass_count=counts.get(row[0], {}).get("pass", 0),
                fail_count=counts.get(row[0], {}).get("fail", 0),
            )
        )

    timeline: list[HostHistoryPoint] = []
    if rule_name:
        points_stmt = (
            select(
                CheckResult.created_at,
                CheckResult.status,
                CheckResult.job_run_id,
                JobRun.job_id,
                _effective_profile(),
            )
            .join(JobRun, JobRun.id == CheckResult.job_run_id)
            .join(Job, Job.id == JobRun.job_id).outerjoin(Playbook, Playbook.id == Job.playbook_id)
            .where(CheckResult.host_id == host_id, CheckResult.rule_tech_name == rule_name)
            .order_by(CheckResult.created_at.desc())
            .limit(_HISTORY_POINT_LIMIT)
        )
        if profile_id is not None:
            points_stmt = points_stmt.where(_effective_profile() == profile_id)
        point_rows = await db.execute(points_stmt)
        waivers = await load_active_waivers(db, host_id=host_id)
        hosts = {host.id: host}
        for created_at, status, run_id, job_id, point_profile in point_rows.all():
            if created_at is None or point_profile is None:
                continue
            waiver = find_matching_waiver(
                waivers,
                profile_id=int(point_profile),
                rule_tech_name=rule_name,
                host_id=host_id,
                job_id=job_id,
                hosts=hosts,
            )
            timeline.append(
                HostHistoryPoint(
                    at=created_at,
                    job_run_id=run_id,
                    status=_status_text(status),
                    waived=waiver is not None,
                )
            )

    return HostHistoryRead(profiles=profiles, rules=rules, runs=runs, timeline=timeline)


@router.get("/{host_id}", response_model=HostRead)
async def get_host(
    host_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_reports),
) -> HostRead:
    host = await _load_host(db, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)
    return _host_to_read(host)


@router.patch("/{host_id}", response_model=HostRead)
async def update_host(
    host_id: int,
    data: HostUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostRead:
    host = await _load_host(db, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)

    updates = data.model_dump(exclude_unset=True)
    clear_ssh = updates.pop("clear_ssh_host_key", False)
    credential_ids = updates.pop("credential_ids", None)
    if clear_ssh:
        host.ssh_host_key_fingerprint = None
        host.ssh_known_hosts_entry = None
    updates.pop("ssh_host_key_fingerprint", None)

    if credential_ids is not None:
        await replace_host_credentials(db, host, user, credential_ids)
    elif "credential_id" in updates:
        credential_id = updates.pop("credential_id")
        if credential_id is None:
            await replace_host_credentials(db, host, user, [])
        else:
            await replace_host_credentials(db, host, user, [credential_id])

    new_hostname = updates.get("hostname")
    if (
        isinstance(new_hostname, str)
        and new_hostname.strip()
        and new_hostname.strip() != (host.hostname or "").strip()
        and host.ssh_known_hosts_entry
        and not clear_ssh
    ):
        from secaudit_core.ssh_fingerprint import retarget_known_hosts_entry

        host.ssh_known_hosts_entry = retarget_known_hosts_entry(
            host.ssh_known_hosts_entry, new_hostname.strip()
        )

    for field, value in updates.items():
        setattr(host, field, value)

    from app.services.host_zone_keys import pin_host_key_for_zone

    await pin_host_key_for_zone(host)

    await db.flush()
    host = await _load_host(db, host.id)
    assert host is not None
    await log_audit_event(
        db,
        request,
        user,
        action="host.update",
        resource_type="host",
        resource_id=host.id,
        resource_name=host.name,
    )
    return _host_to_read(host)


@router.post("/{host_id}/credentials", response_model=HostRead)
async def link_credential_to_host(
    host_id: int,
    data: HostCredentialLinkRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostRead:
    host = await _load_host(db, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)
    await link_host_credential(db, host, user, data.credential_id)
    await db.flush()
    host = await _load_host(db, host.id)
    assert host is not None
    await log_audit_event(
        db,
        request,
        user,
        action="host.credential.link",
        resource_type="host",
        resource_id=host.id,
        resource_name=host.name,
    )
    return _host_to_read(host)


@router.delete("/{host_id}/credentials/{credential_id}", response_model=HostRead)
async def unlink_credential_from_host(
    host_id: int,
    credential_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostRead:
    host = await _load_host(db, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)
    await unlink_host_credential(db, host, user, credential_id)
    await db.flush()
    host = await _load_host(db, host.id)
    assert host is not None
    await log_audit_event(
        db,
        request,
        user,
        action="host.credential.unlink",
        resource_type="host",
        resource_id=host.id,
        resource_name=host.name,
    )
    return _host_to_read(host)


@router.post("/{host_id}/preflight", response_model=PreflightProbeResponse)
async def preflight_host(
    host_id: int,
    request: Request,
    credential_id: int | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> PreflightProbeResponse:
    """TCP + auth (+ sudo/python3/oscap on UNIX) probe for a host."""
    from app.services.preflight import dispatch_host_probe

    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)
    if credential_id is not None:
        from app.models import Credential

        cred = await db.get(Credential, credential_id)
        if not cred:
            raise HTTPException(status_code=404, detail="Credential not found")
        assert_credential_attachable(user, cred.owner_sub)

    payload = await dispatch_host_probe(host_id, credential_id)
    await log_audit_event(
        db,
        request,
        user,
        action="host.preflight",
        resource_type="host",
        resource_id=host.id,
        resource_name=host.name,
        metadata={"ok": payload.get("ok"), "credential_id": payload.get("credential_id")},
    )
    return PreflightProbeResponse.model_validate(payload)


@router.post("/{host_id}/scan-ssh-fingerprint", response_model=HostSshFingerprintScanResponse)
async def scan_host_ssh_fingerprint(
    host_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostSshFingerprintScanResponse:
    from secaudit_core.ssh_fingerprint import scan_ssh_host_key

    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)

    os_type = (host.os_type or "linux").strip().lower()
    if os_type not in _SSH_FINGERPRINT_OS_TYPES:
        raise HTTPException(
            status_code=400,
            detail="SSH fingerprint scan is only available for Linux and UNIX hosts",
        )

    try:
        fingerprint, known_hosts_entry = await run_blocking(
            scan_ssh_host_key,
            host.hostname.strip(),
            host.port,
            timeout=settings.blocking_io_timeout_seconds,
        )
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="SSH fingerprint scan timed out") from exc
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    host.ssh_host_key_fingerprint = fingerprint
    host.ssh_known_hosts_entry = known_hosts_entry
    from secaudit_core.asset_identity import normalize_identity_value
    from secaudit_core.enums import AssetIdentityKind
    from secaudit_core.models import AssetIdentity

    kind = AssetIdentityKind.SSH_FINGERPRINT
    identity_value = normalize_identity_value(kind, fingerprint)
    existing_identity = (
        await db.execute(
            select(AssetIdentity).where(
                AssetIdentity.kind == kind,
                AssetIdentity.value == identity_value,
            )
        )
    ).scalar_one_or_none()
    if existing_identity is None:
        db.add(AssetIdentity(host_id=host.id, kind=kind, value=identity_value))
    elif existing_identity.host_id != host.id:
        existing_identity.host_id = host.id
    await db.flush()

    await log_audit_event(
        db,
        request,
        user,
        action="host.scan_ssh_fingerprint",
        resource_type="host",
        resource_id=host.id,
        resource_name=host.name,
        metadata={"fingerprint": fingerprint},
    )
    return HostSshFingerprintScanResponse(fingerprint=fingerprint, saved=True)


@router.delete("/{host_id}", status_code=204)
async def delete_host(
    host_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> None:
    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail=_HOST_NOT_FOUND)
    await assert_host_visible(db, user, host, detail=_HOST_NOT_FOUND)
    try:
        error = await _delete_host_if_allowed(host_id, db, user)
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail=_HOST_DELETE_FAILED) from exc
    if error:
        raise HTTPException(status_code=409, detail=error)
    await log_audit_event(
        db,
        request,
        user,
        action="host.delete",
        resource_type="host",
        resource_id=host_id,
        resource_name=host.name if host else None,
    )


@router.put("/{host_id}/tags", response_model=HostRead)
async def set_host_tags(
    host_id: int,
    request: Request,
    data: HostTagAssignRequest,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> HostRead:
    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    await assert_host_visible(db, user, host)

    names = sorted(set(name.strip() for name in data.tag_names if name.strip()))
    await db.execute(delete(HostTagLink).where(HostTagLink.host_id == host_id))
    for name in names:
        tag_result = await db.execute(select(HostTag).where(HostTag.name == name))
        tag = tag_result.scalar_one_or_none()
        if not tag:
            tag = HostTag(name=name)
            db.add(tag)
            await db.flush()
        db.add(HostTagLink(host_id=host_id, tag_id=tag.id))

    await db.flush()
    await log_audit_event(
        db,
        request,
        user,
        action="host.tags_set",
        resource_type="host",
        resource_id=host_id,
        resource_name=host.name,
        metadata={"tags": names},
    )
    result = await db.execute(
        select(Host).options(*_HOST_LOAD_OPTIONS).where(Host.id == host_id)
    )
    return _host_to_read(result.scalar_one())
