"""API service helpers for compliance waivers."""

from __future__ import annotations

import csv
import io
import os
from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser
from app.core.config import settings
from app.models import ComplianceWaiver, Job, Profile, UserRole, WaiverStatus
from app.services.object_rbac import apply_owner_scope, apply_waiver_scope, assert_job_access
from secaudit_core.object_rbac import ownership_sub_for_create


def new_owner_sub(user: AuthUser) -> str:
    return ownership_sub_for_create(user.sub)


async def get_waiver_or_404(db: AsyncSession, waiver_id: int) -> ComplianceWaiver:
    waiver = await db.get(ComplianceWaiver, waiver_id)
    if not waiver:
        raise HTTPException(status_code=404, detail="Waiver not found")
    return waiver


async def assert_profile_exists(db: AsyncSession, profile_id: int) -> Profile:
    profile = await db.get(Profile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    return profile


async def assert_job_scope(db: AsyncSession, user: AuthUser, job_id: int | None) -> Job | None:
    if job_id is None:
        return None
    return await assert_job_access(db, user, job_id)


def actor_name(user: AuthUser) -> str:
    return user.username or user.sub or "unknown"


def _normalize_change_ticket(value: str | None) -> str | None:
    if value is None:
        return None
    ticket = value.strip()
    return ticket or None


def transition_approve(
    waiver: ComplianceWaiver,
    user: AuthUser,
    *,
    change_ticket: str | None = None,
) -> None:
    if waiver.status != WaiverStatus.PENDING or not waiver.is_active:
        raise HTTPException(status_code=400, detail="Only pending waivers can be approved")
    # Strict four-eyes ships enabled: even an admin cannot approve their own request.
    if waiver.requested_by == actor_name(user) and (
        settings.waiver_strict_four_eyes or not user.has_role(UserRole.ADMIN)
    ):
        raise HTTPException(status_code=400, detail="Requester cannot approve their own waiver")
    now = datetime.now(UTC)
    waiver.status = WaiverStatus.APPROVED
    waiver.approved_by = actor_name(user)
    waiver.approved_at = now
    waiver.rejected_by = None
    waiver.rejected_at = None
    waiver.rejection_reason = None
    waiver.is_active = True
    ticket = _normalize_change_ticket(change_ticket)
    if ticket is not None:
        waiver.change_ticket = ticket


def transition_reject(waiver: ComplianceWaiver, user: AuthUser, reason: str | None) -> None:
    if waiver.status != WaiverStatus.PENDING or not waiver.is_active:
        raise HTTPException(status_code=400, detail="Only pending waivers can be rejected")
    now = datetime.now(UTC)
    waiver.status = WaiverStatus.REJECTED
    waiver.rejected_by = actor_name(user)
    waiver.rejected_at = now
    waiver.rejection_reason = reason
    waiver.is_active = False


def transition_reopen(waiver: ComplianceWaiver) -> None:
    if waiver.status != WaiverStatus.APPROVED or not waiver.is_active:
        raise HTTPException(status_code=400, detail="Only an approved waiver can be reopened")
    waiver.status = WaiverStatus.PENDING
    waiver.approved_by = None
    waiver.approved_at = None
    waiver.is_active = True


def transition_revoke(waiver: ComplianceWaiver, _user: AuthUser) -> None:
    if waiver.status != WaiverStatus.APPROVED or not waiver.is_active:
        raise HTTPException(status_code=400, detail="Only approved active waivers can be revoked")
    waiver.status = WaiverStatus.REVOKED
    waiver.is_active = False


async def bulk_transition(
    db: AsyncSession,
    user: AuthUser,
    waiver_ids: list[int],
    *,
    action: str,
    change_ticket: str | None = None,
    reason: str | None = None,
) -> dict:
    succeeded: list[int] = []
    failed: list[dict] = []
    seen: set[int] = set()
    for waiver_id in waiver_ids:
        if waiver_id in seen:
            continue
        seen.add(waiver_id)
        try:
            waiver = await get_waiver_or_404(db, waiver_id)
            if action == "approve":
                transition_approve(waiver, user, change_ticket=change_ticket)
            elif action == "reject":
                transition_reject(waiver, user, reason)
            else:
                raise HTTPException(status_code=400, detail=f"Unsupported bulk action: {action}")
            succeeded.append(waiver_id)
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
            failed.append(
                {
                    "waiver_id": waiver_id,
                    "message": detail,
                    "code": str(exc.status_code),
                }
            )
    return {"succeeded": succeeded, "failed": failed}


async def list_waivers(
    db: AsyncSession,
    user: AuthUser,
    *,
    profile_id: int | None = None,
    host_id: int | None = None,
    job_id: int | None = None,
    status: WaiverStatus | None = None,
    active_only: bool | None = None,
) -> list[ComplianceWaiver]:
    stmt = select(ComplianceWaiver).order_by(ComplianceWaiver.id.desc())
    stmt = apply_waiver_scope(apply_owner_scope(stmt, ComplianceWaiver.owner_sub, user), user)
    if profile_id is not None:
        stmt = stmt.where(ComplianceWaiver.profile_id == profile_id)
    if host_id is not None:
        stmt = stmt.where(ComplianceWaiver.host_id == host_id)
    if job_id is not None:
        stmt = stmt.where(ComplianceWaiver.job_id == job_id)
    if status is not None:
        stmt = stmt.where(ComplianceWaiver.status == status)
    if active_only is True:
        stmt = stmt.where(ComplianceWaiver.is_active.is_(True))
    elif active_only is False:
        stmt = stmt.where(ComplianceWaiver.is_active.is_(False))
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def list_waivers_page(
    db: AsyncSession,
    user: AuthUser,
    *,
    offset: int,
    limit: int,
    profile_id: int | None = None,
    host_id: int | None = None,
    job_id: int | None = None,
    status: WaiverStatus | None = None,
    active_only: bool | None = None,
) -> tuple[list[ComplianceWaiver], int]:
    from app.pagination import paginate_scalars

    stmt = select(ComplianceWaiver).order_by(ComplianceWaiver.id.desc())
    stmt = apply_waiver_scope(apply_owner_scope(stmt, ComplianceWaiver.owner_sub, user), user)
    if profile_id is not None:
        stmt = stmt.where(ComplianceWaiver.profile_id == profile_id)
    if host_id is not None:
        stmt = stmt.where(ComplianceWaiver.host_id == host_id)
    if job_id is not None:
        stmt = stmt.where(ComplianceWaiver.job_id == job_id)
    if status is not None:
        stmt = stmt.where(ComplianceWaiver.status == status)
    if active_only is True:
        stmt = stmt.where(ComplianceWaiver.is_active.is_(True))
    elif active_only is False:
        stmt = stmt.where(ComplianceWaiver.is_active.is_(False))
    return await paginate_scalars(db, stmt, offset=offset, limit=limit)


def waiver_rule_label(waiver: ComplianceWaiver) -> str:
    from secaudit_core.waivers import waiver_rule_names

    return ", ".join(waiver_rule_names(waiver))


def waiver_scope_label(waiver: ComplianceWaiver) -> str:
    parts: list[str] = []
    if waiver.host_id is not None:
        parts.append(f"host {waiver.host_id}")
    if waiver.scope_site:
        parts.append(f"site {waiver.scope_site}")
    if waiver.scope_environment:
        parts.append(f"env {waiver.scope_environment}")
    if waiver.scope_tag:
        parts.append(f"tag {waiver.scope_tag}")
    return ", ".join(parts)


def render_waiver_registry_csv(rows: list[ComplianceWaiver]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "id",
            "profile_id",
            "rules",
            "host_id",
            "job_id",
            "scope_site",
            "scope_environment",
            "scope_tag",
            "status",
            "reason",
            "change_ticket",
            "expires_at",
            "requested_by",
            "approved_by",
        ]
    )
    for waiver in rows:
        status = waiver.status.value if hasattr(waiver.status, "value") else str(waiver.status)
        writer.writerow(
            [
                waiver.id,
                waiver.profile_id,
                waiver_rule_label(waiver),
                waiver.host_id or "",
                waiver.job_id or "",
                waiver.scope_site or "",
                waiver.scope_environment or "",
                waiver.scope_tag or "",
                status,
                waiver.reason,
                waiver.change_ticket or "",
                waiver.expires_at.isoformat() if waiver.expires_at else "",
                waiver.requested_by,
                waiver.approved_by or "",
            ]
        )
    return buffer.getvalue().encode("utf-8-sig")


def _pdf_font() -> str:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ]
    for path in candidates:
        if os.path.isfile(path):
            if "SecAuditSans" not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont("SecAuditSans", path))
            return "SecAuditSans"
    return "Helvetica"


def _pdf_text(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_waiver_registry_pdf(rows: list[ComplianceWaiver]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font = _pdf_font()
    body = ParagraphStyle("waiverBody", fontName=font, fontSize=8, leading=10)
    head = ParagraphStyle("waiverHead", fontName=font, fontSize=8, leading=10, textColor=colors.white)
    title = ParagraphStyle("waiverTitle", fontName=font, fontSize=14, leading=18)
    header = ["ID", "Rules", "Scope", "Status", "Expires", "Reason"]
    data = [[Paragraph(_pdf_text(item), head) for item in header]]
    for waiver in rows:
        status = waiver.status.value if hasattr(waiver.status, "value") else str(waiver.status)
        expires = waiver.expires_at.isoformat() if waiver.expires_at else ""
        data.append(
            [
                Paragraph(_pdf_text(waiver.id), body),
                Paragraph(_pdf_text(waiver_rule_label(waiver)), body),
                Paragraph(_pdf_text(waiver_scope_label(waiver)), body),
                Paragraph(_pdf_text(status), body),
                Paragraph(_pdf_text(expires), body),
                Paragraph(_pdf_text(waiver.reason), body),
            ]
        )
    table = Table(
        data,
        repeatRows=1,
        colWidths=[14 * mm, 55 * mm, 48 * mm, 22 * mm, 40 * mm, 78 * mm],
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=12 * mm,
        bottomMargin=12 * mm,
    )
    doc.build([Paragraph("SecAudit waiver registry", title), Spacer(1, 4 * mm), table])
    return buffer.getvalue()
