import csv
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser, require_roles
from app.core.database import get_db
from app.models import AuditLog, UserRole
from app.pagination import paginate_scalars, pagination_params
from app.schemas import (
    AuditLogRead,
    AuditMetricPoint,
    AuditOverviewRead,
    AuditTimelinePoint,
    PaginatedResponse,
)
from app.services.audit_log import log_audit_event
from secaudit_core.sensitive_data import redact_sensitive

router = APIRouter()

_EXPORT_LIMIT = 10_000
_AUDIT_READ_ROLES = (
    UserRole.OPERATOR,
    UserRole.ADMIN,
    UserRole.AUDITOR,
    UserRole.SECURITY_APPROVER,
)


@router.get("", response_model=PaginatedResponse[AuditLogRead])
async def list_audit_logs(
    db: AsyncSession = Depends(get_db),
    _: AuthUser = Depends(require_roles(*_AUDIT_READ_ROLES)),
    page: tuple[int, int] = Depends(pagination_params),
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    actor_username: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    from_datetime: datetime | None = Query(default=None, alias="from"),
    to_datetime: datetime | None = Query(default=None, alias="to"),
) -> PaginatedResponse[AuditLogRead]:
    offset, limit = page
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    if actor_username:
        stmt = stmt.where(AuditLog.actor_username == actor_username)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if from_datetime:
        stmt = stmt.where(AuditLog.created_at >= from_datetime)
    if to_datetime:
        stmt = stmt.where(AuditLog.created_at <= to_datetime)
    stmt = stmt.order_by(AuditLog.created_at.desc())
    rows, total = await paginate_scalars(db, stmt, offset=offset, limit=limit)
    return PaginatedResponse(
        items=[
            AuditLogRead.model_validate(item).model_copy(
                update={"metadata_json": redact_sensitive(item.metadata_json)}
            )
            for item in rows
        ],
        total=total,
        offset=offset,
        limit=limit,
    )


@router.get("/export")
async def export_audit_logs(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(*_AUDIT_READ_ROLES)),
    format: Literal["csv", "json"] = Query(default="csv"),
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    actor_username: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    from_datetime: datetime | None = Query(default=None, alias="from"),
    to_datetime: datetime | None = Query(default=None, alias="to"),
) -> Response:
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    if actor_username:
        stmt = stmt.where(AuditLog.actor_username == actor_username)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if from_datetime:
        stmt = stmt.where(AuditLog.created_at >= from_datetime)
    if to_datetime:
        stmt = stmt.where(AuditLog.created_at <= to_datetime)
    stmt = stmt.order_by(AuditLog.created_at.desc()).limit(_EXPORT_LIMIT)
    rows = list((await db.execute(stmt)).scalars().all())

    await log_audit_event(
        db,
        request,
        user,
        action="audit_log.export",
        resource_type="audit_log",
        metadata={
            "format": format,
            "row_count": len(rows),
            "limit": _EXPORT_LIMIT,
            "action": action,
            "resource_type": resource_type,
            "actor_username": actor_username,
            "outcome": outcome,
        },
        durable=True,
    )
    await db.commit()

    if format == "json":
        payload = [
            {
                "id": row.id,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "actor_username": row.actor_username,
                "actor_roles": row.actor_roles,
                "action": row.action,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "resource_name": row.resource_name,
                "outcome": row.outcome,
                "ip_address": row.ip_address,
                "user_agent": row.user_agent,
                "metadata_json": redact_sensitive(row.metadata_json),
            }
            for row in rows
        ]
        body = json.dumps(payload, ensure_ascii=False, indent=2)
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="audit-logs.json"'},
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "id",
            "created_at",
            "actor_username",
            "actor_roles",
            "action",
            "resource_type",
            "resource_id",
            "resource_name",
            "outcome",
            "ip_address",
            "user_agent",
            "metadata_json",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                row.id,
                row.created_at.isoformat() if row.created_at else "",
                row.actor_username,
                json.dumps(row.actor_roles or [], ensure_ascii=False),
                row.action,
                row.resource_type,
                row.resource_id or "",
                row.resource_name or "",
                row.outcome,
                row.ip_address or "",
                row.user_agent or "",
                json.dumps(redact_sensitive(row.metadata_json) or {}, ensure_ascii=False),
            ]
        )
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="audit-logs.csv"'},
    )


@router.get("/overview", response_model=AuditOverviewRead)
async def get_audit_overview(
    db: AsyncSession = Depends(get_db),
    _: AuthUser = Depends(require_roles(*_AUDIT_READ_ROLES)),
    days: int = Query(default=14, ge=1, le=365),
    top: int = Query(default=8, ge=1, le=20),
) -> AuditOverviewRead:
    window_start = datetime.now(UTC) - timedelta(days=days)
    base_filter = AuditLog.created_at >= window_start

    total_stmt = select(func.count(AuditLog.id)).where(base_filter)
    total_events = int((await db.execute(total_stmt)).scalar_one() or 0)

    day_bucket = func.date_trunc("day", AuditLog.created_at).label("day")
    timeline_stmt = (
        select(day_bucket, func.count(AuditLog.id))
        .where(base_filter)
        .group_by(day_bucket)
        .order_by(day_bucket)
    )
    timeline_rows = (await db.execute(timeline_stmt)).all()
    events_over_time = [
        AuditTimelinePoint(day=day.isoformat()[:10], count=count)
        for day, count in timeline_rows
        if day is not None
    ]

    action_stmt = (
        select(AuditLog.action, func.count(AuditLog.id).label("count"))
        .where(base_filter)
        .group_by(AuditLog.action)
        .order_by(func.count(AuditLog.id).desc(), AuditLog.action.asc())
        .limit(top)
    )
    actor_stmt = (
        select(AuditLog.actor_username, func.count(AuditLog.id).label("count"))
        .where(base_filter)
        .group_by(AuditLog.actor_username)
        .order_by(func.count(AuditLog.id).desc(), AuditLog.actor_username.asc())
        .limit(top)
    )
    outcome_stmt = (
        select(AuditLog.outcome, func.count(AuditLog.id).label("count"))
        .where(base_filter)
        .group_by(AuditLog.outcome)
        .order_by(func.count(AuditLog.id).desc(), AuditLog.outcome.asc())
    )
    resource_stmt = (
        select(AuditLog.resource_type, func.count(AuditLog.id).label("count"))
        .where(base_filter)
        .group_by(AuditLog.resource_type)
        .order_by(func.count(AuditLog.id).desc(), AuditLog.resource_type.asc())
        .limit(top)
    )

    top_actions = [
        AuditMetricPoint(label=label, count=count) for label, count in (await db.execute(action_stmt)).all()
    ]
    top_actors = [
        AuditMetricPoint(label=label, count=count) for label, count in (await db.execute(actor_stmt)).all()
    ]
    outcomes = [
        AuditMetricPoint(label=label, count=count) for label, count in (await db.execute(outcome_stmt)).all()
    ]
    resource_types = [
        AuditMetricPoint(label=label, count=count) for label, count in (await db.execute(resource_stmt)).all()
    ]

    return AuditOverviewRead(
        total_events=total_events,
        period_days=days,
        events_over_time=events_over_time,
        top_actions=top_actions,
        top_actors=top_actors,
        outcomes=outcomes,
        resource_types=resource_types,
    )
