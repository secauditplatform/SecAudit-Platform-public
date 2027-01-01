"""Read-only inventory connectors."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from secaudit_core.inventory_connectors import (
    ConnectorBind,
    InventoryConnectorError,
    probe_connector,
)

from app.core.auth import AuthUser
from app.core.config import settings
from app.core.database import get_db
from app.core.roles import require_inventory_scan, require_operate
from app.core.secrets import decrypt_secret, encrypt_secret
from app.models import InventorySource, InventorySourceSync, JobStatus
from app.schemas import (
    InventorySourceCreate,
    InventorySourceProbeRead,
    InventorySourceRead,
    InventorySourceSyncRead,
    InventorySourceTest,
    InventorySourceUpdate,
)
from app.services.audit_log import log_audit_event
from app.services.dispatch import commit_and_try_dispatch, enqueue_run_dispatch
from app.services.object_rbac import apply_owner_scope, assert_can_access, assign_owner

router = APIRouter()


def _secret_or_422(secret: str | None) -> str:
    if secret is None or not secret.strip():
        raise HTTPException(status_code=422, detail="Secret is required")
    if "\x00" in secret:
        raise HTTPException(status_code=422, detail="Secret contains unsupported characters")
    return secret


def _read(source: InventorySource) -> InventorySourceRead:
    return InventorySourceRead(
        id=source.id,
        name=source.name,
        kind=source.kind,
        base_url=source.base_url,
        username=source.username,
        verify_tls=source.verify_tls,
        is_active=source.is_active,
        cron_expression=source.cron_expression,
        is_scheduled=source.is_scheduled,
        last_scheduled_at=source.last_scheduled_at,
        has_secret=True,
        created_at=source.created_at,
    )


async def _audit(
    db: AsyncSession,
    request: Request,
    user: AuthUser,
    action: str,
    source: InventorySource,
    **metadata: object,
) -> None:
    await log_audit_event(
        db,
        request,
        user,
        action=action,
        resource_type="inventory_source",
        resource_id=source.id,
        resource_name=source.name,
        metadata=metadata or None,
    )


async def _get_source(db: AsyncSession, source_id: int, user: AuthUser) -> InventorySource:
    source = await db.get(InventorySource, source_id)
    if source is None:
        raise HTTPException(status_code=404, detail="Inventory source not found")
    assert_can_access(user, source.owner_sub, detail="Inventory source not found")
    return source


@router.get("/sources", response_model=list[InventorySourceRead])
async def list_inventory_sources(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_operate),
) -> list[InventorySourceRead]:
    stmt = select(InventorySource).order_by(InventorySource.created_at.desc()).limit(50)
    stmt = apply_owner_scope(stmt, InventorySource.owner_sub, user)
    result = await db.execute(stmt)
    return [_read(source) for source in result.scalars().all()]


@router.post("/sources", response_model=InventorySourceRead, status_code=201)
async def create_inventory_source(
    data: InventorySourceCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_inventory_scan),
) -> InventorySourceRead:
    source = InventorySource(
        name=data.name.strip(),
        kind=data.kind,
        base_url=data.base_url,
        username=(data.username or "").strip() or None,
        encrypted_secret=encrypt_secret(_secret_or_422(data.secret), settings),
        verify_tls=data.verify_tls,
        is_active=data.is_active,
        cron_expression=data.cron_expression if data.is_scheduled else None,
        is_scheduled=data.is_scheduled,
    )
    assign_owner(source, user)
    db.add(source)
    await db.flush()
    await _audit(db, request, user, "inventory_source.create", source, kind=source.kind)
    await db.commit()
    await db.refresh(source)
    return _read(source)


@router.patch("/sources/{source_id}", response_model=InventorySourceRead)
async def update_inventory_source(
    source_id: int,
    data: InventorySourceUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_inventory_scan),
) -> InventorySourceRead:
    source = await _get_source(db, source_id, user)
    payload = data.model_dump(exclude_unset=True)
    secret = payload.pop("secret", None)
    if "name" in payload and payload["name"] is not None:
        source.name = payload["name"].strip()
    if "kind" in payload and payload["kind"] is not None:
        source.kind = payload["kind"]
    if "base_url" in payload and payload["base_url"] is not None:
        source.base_url = payload["base_url"]
    if "username" in payload:
        source.username = (payload["username"] or "").strip() or None
    if "verify_tls" in payload:
        source.verify_tls = bool(payload["verify_tls"])
    if "is_active" in payload:
        source.is_active = bool(payload["is_active"])
    if "is_scheduled" in payload or "cron_expression" in payload:
        is_scheduled = bool(payload["is_scheduled"]) if "is_scheduled" in payload else source.is_scheduled
        cron = payload.get("cron_expression", source.cron_expression)
        if is_scheduled and not cron:
            raise HTTPException(status_code=400, detail="cron_expression is required when is_scheduled is true")
        source.is_scheduled = is_scheduled
        source.cron_expression = cron if is_scheduled else None
    if secret is not None and secret.strip():
        source.encrypted_secret = encrypt_secret(_secret_or_422(secret), settings)
    await _audit(db, request, user, "inventory_source.update", source, kind=source.kind)
    await db.commit()
    await db.refresh(source)
    return _read(source)


@router.delete("/sources/{source_id}", status_code=204, response_model=None)
async def delete_inventory_source(
    source_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_inventory_scan),
) -> None:
    source = await _get_source(db, source_id, user)
    await _audit(db, request, user, "inventory_source.delete", source, kind=source.kind)
    await db.delete(source)
    await db.commit()


@router.post("/sources/test", response_model=InventorySourceProbeRead)
async def test_inventory_source(
    data: InventorySourceTest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_inventory_scan),
) -> InventorySourceProbeRead:
    secret = data.secret.strip() if data.secret else ""
    kind = data.kind
    base_url = data.base_url
    username = data.username
    verify_tls = data.verify_tls
    source: InventorySource | None = None
    if data.source_id is not None:
        source = await _get_source(db, data.source_id, user)
        kind = source.kind
        base_url = source.base_url
        username = source.username
        verify_tls = source.verify_tls
        if not secret:
            try:
                secret = decrypt_secret(source.encrypted_secret, settings)
            except Exception as exc:
                raise HTTPException(status_code=422, detail="Stored secret could not be read") from exc
    secret = _secret_or_422(secret or None)
    bind = ConnectorBind(
        kind=kind,
        base_url=base_url,
        username=username or "",
        secret=secret,
        verify_tls=verify_tls,
    )
    try:
        result = await asyncio.to_thread(probe_connector, bind)
    except (InventoryConnectorError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if source is not None:
        await _audit(db, request, user, "inventory_source.test", source, kind=kind)
    return InventorySourceProbeRead(assets=result.assets, sample=result.sample, truncated=result.truncated)


@router.post("/sources/{source_id}/sync", response_model=InventorySourceSyncRead, status_code=201)
async def start_inventory_source_sync(
    source_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_inventory_scan),
) -> InventorySourceSync:
    source = await _get_source(db, source_id, user)
    if not source.is_active:
        raise HTTPException(status_code=409, detail="Inventory source is disabled")
    active = await db.execute(
        select(InventorySourceSync.id).where(
            InventorySourceSync.source_id == source.id,
            InventorySourceSync.status.in_((JobStatus.PENDING, JobStatus.RUNNING)),
        )
    )
    if active.scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail="Inventory import is already running")
    sync = InventorySourceSync(source_id=source.id, status=JobStatus.PENDING)
    assign_owner(sync, user)
    db.add(sync)
    await db.flush()
    await db.refresh(sync)
    await _audit(db, request, user, "inventory_source.sync", source, sync_id=sync.id)
    sync_id = sync.id
    outbox = await enqueue_run_dispatch(
        db,
        task_name="app.tasks.inventory_sources.run_inventory_source_sync_task",
        args=[sync_id],
        queue="inventory",
        callback_kind="inventory_source_sync",
        callback_ref_id=sync_id,
        correlation={"started_by_sub": user.sub, "sync_id": sync_id, "source_id": source.id},
    )
    await commit_and_try_dispatch(db, outbox_id=outbox.id, pending_entity=sync)
    sync = await db.get(InventorySourceSync, sync_id)
    if sync is None:
        raise HTTPException(status_code=404, detail="Inventory import not found")
    if sync.status == JobStatus.FAILED:
        raise HTTPException(status_code=503, detail=sync.error_message or "Failed to dispatch inventory import")
    return sync


@router.get("/syncs", response_model=list[InventorySourceSyncRead])
async def list_inventory_source_syncs(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_operate),
) -> list[InventorySourceSync]:
    stmt = select(InventorySourceSync).order_by(InventorySourceSync.created_at.desc()).limit(50)
    stmt = apply_owner_scope(stmt, InventorySourceSync.owner_sub, user)
    result = await db.execute(stmt)
    return list(result.scalars().all())
