from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import and_, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser, get_current_user
from app.core.database import get_db
from app.models import InboxNotification, InboxNotificationRead

router = APIRouter()


class InboxItemRead(BaseModel):
    id: int
    event_type: str
    job_name: str | None = None
    run_id: int | None = None
    waiver_id: int | None = None
    rule_name: str | None = None
    days_left: int | None = None
    href: str
    created_at: str
    read: bool


class InboxRead(BaseModel):
    unread: int
    items: list[InboxItemRead]


def _read_ids(user_sub: str):
    return select(InboxNotificationRead.notification_id).where(InboxNotificationRead.user_sub == user_sub)


@router.get("", response_model=InboxRead)
async def list_inbox(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(get_current_user),
) -> InboxRead:
    hidden = select(InboxNotificationRead.notification_id).where(
        InboxNotificationRead.user_sub == user.sub,
        InboxNotificationRead.dismissed.is_(True),
    )
    rows = (
        await db.execute(
            select(InboxNotification)
            .where(InboxNotification.id.not_in(hidden))
            .order_by(InboxNotification.created_at.desc())
            .limit(30)
        )
    ).scalars().all()
    read_ids = set((await db.execute(_read_ids(user.sub))).scalars().all())
    unread = (
        await db.execute(
            select(func.count(InboxNotification.id))
            .outerjoin(
                InboxNotificationRead,
                and_(
                    InboxNotificationRead.notification_id == InboxNotification.id,
                    InboxNotificationRead.user_sub == user.sub,
                ),
            )
            .where(
                InboxNotificationRead.notification_id.is_(None),
                InboxNotification.id.not_in(hidden),
            )
        )
    ).scalar_one()
    return InboxRead(
        unread=int(unread or 0),
        items=[
            InboxItemRead(
                id=row.id,
                event_type=row.event_type,
                job_name=row.job_name,
                run_id=row.run_id,
                waiver_id=row.waiver_id,
                rule_name=row.rule_name,
                days_left=row.days_left,
                href=row.href,
                created_at=row.created_at.isoformat(),
                read=row.id in read_ids,
            )
            for row in rows
        ],
    )


@router.post("/read-all", status_code=204)
async def mark_inbox_read(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(get_current_user),
) -> None:
    missing = (
        await db.execute(
            select(InboxNotification.id)
            .outerjoin(
                InboxNotificationRead,
                and_(
                    InboxNotificationRead.notification_id == InboxNotification.id,
                    InboxNotificationRead.user_sub == user.sub,
                ),
            )
            .where(InboxNotificationRead.notification_id.is_(None))
        )
    ).scalars().all()
    for notification_id in missing:
        db.add(InboxNotificationRead(notification_id=notification_id, user_sub=user.sub))
    await db.commit()


@router.post("/clear", status_code=204)
async def clear_inbox(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(get_current_user),
) -> None:
    ids = (await db.execute(select(InboxNotification.id))).scalars().all()
    existing = {
        row.notification_id: row
        for row in (
            await db.execute(
                select(InboxNotificationRead).where(InboxNotificationRead.user_sub == user.sub)
            )
        ).scalars()
    }
    for notification_id in ids:
        row = existing.get(notification_id)
        if row is None:
            db.add(
                InboxNotificationRead(
                    notification_id=notification_id,
                    user_sub=user.sub,
                    dismissed=True,
                )
            )
        else:
            row.dismissed = True
    await db.commit()


@router.post("/{notification_id}/read", status_code=204)
async def mark_inbox_item_read(
    notification_id: int,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(get_current_user),
) -> None:
    row = await db.get(InboxNotification, notification_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found")
    db.add(InboxNotificationRead(notification_id=notification_id, user_sub=user.sub))
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
