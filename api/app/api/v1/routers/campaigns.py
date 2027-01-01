"""Finding campaign cards: one rule, one scope, one owner (R&D §3.2.4)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.auth import AuthUser, require_roles
from app.core.database import get_db
from app.pagination import paginate_scalars, pagination_params
from app.schemas.core import PaginatedResponse
from app.core.roles import require_remediation
from app.models import FindingCampaign, Profile, Rule, UserRole
from app.schemas.campaigns import (
    FindingCampaignCreate,
    FindingCampaignRead,
    FindingCampaignRemediateRequest,
    FindingCampaignRemediateResponse,
    FindingCampaignUpdate,
)
from app.services.audit_log import log_audit_event
from app.services.campaigns import campaign_progress, create_campaign_remediation
from app.services.object_rbac import apply_owner_scope, assign_owner

router = APIRouter()


async def _campaign_to_read(db: AsyncSession, campaign: FindingCampaign) -> FindingCampaignRead:
    progress = await campaign_progress(db, campaign)
    profile = campaign.__dict__.get("profile")
    return FindingCampaignRead(
        id=campaign.id,
        profile_id=campaign.profile_id,
        profile_name=profile.profile_name if profile else None,
        rule_tech_name=campaign.rule_tech_name,
        scope_site=campaign.scope_site,
        scope_environment=campaign.scope_environment,
        scope_tags=list(campaign.scope_tags or []),
        status=campaign.status,
        owner_sub=campaign.owner_sub,
        created_at=campaign.created_at,
        updated_at=campaign.updated_at,
        progress=progress,
    )


async def _load_campaign(db: AsyncSession, campaign_id: int) -> FindingCampaign:
    result = await db.execute(
        select(FindingCampaign)
        .options(selectinload(FindingCampaign.profile))
        .where(FindingCampaign.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return campaign


@router.get("", response_model=PaginatedResponse[FindingCampaignRead])
async def list_campaigns(
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_remediation),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
) -> PaginatedResponse[FindingCampaignRead]:
    stmt = (
        select(FindingCampaign)
        .options(selectinload(FindingCampaign.profile))
        .order_by(FindingCampaign.id.desc())
    )
    stmt = apply_owner_scope(stmt, FindingCampaign.owner_sub, user)
    campaigns, total = await paginate_scalars(db, stmt, offset=offset, limit=limit)
    return PaginatedResponse(
        items=[await _campaign_to_read(db, campaign) for campaign in campaigns],
        total=total,
        offset=offset,
        limit=limit,
    )


@router.post("", response_model=FindingCampaignRead, status_code=201)
async def create_campaign(
    data: FindingCampaignCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> FindingCampaignRead:
    profile = await db.get(Profile, data.profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    rule_exists = (
        await db.execute(
            select(Rule.id).where(
                Rule.profile_id == data.profile_id, Rule.tech_name == data.rule_tech_name
            )
        )
    ).scalar_one_or_none()
    if rule_exists is None:
        raise HTTPException(status_code=400, detail="Rule does not exist on the profile")

    campaign = FindingCampaign(
        profile_id=data.profile_id,
        rule_tech_name=data.rule_tech_name,
        scope_site=data.scope_site,
        scope_environment=data.scope_environment,
        scope_tags=[str(tag).strip() for tag in data.scope_tags if str(tag).strip()] or None,
    )
    assign_owner(campaign, user)
    db.add(campaign)
    await db.flush()
    await db.refresh(campaign)
    await log_audit_event(
        db,
        request,
        user,
        action="campaign.create",
        resource_type="finding_campaign",
        resource_id=campaign.id,
        resource_name=campaign.rule_tech_name,
    )
    return await _campaign_to_read(db, campaign)


@router.patch("/{campaign_id}", response_model=FindingCampaignRead)
async def update_campaign(
    campaign_id: int,
    data: FindingCampaignUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> FindingCampaignRead:
    campaign = await _load_campaign(db, campaign_id)
    updates = data.model_dump(exclude_unset=True)
    if "scope_tags" in updates:
        tags = [str(tag).strip() for tag in (updates.pop("scope_tags") or []) if str(tag).strip()]
        campaign.scope_tags = tags or None
    for field, value in updates.items():
        setattr(campaign, field, value)
    await db.flush()
    await db.refresh(campaign)
    await log_audit_event(
        db,
        request,
        user,
        action="campaign.update",
        resource_type="finding_campaign",
        resource_id=campaign.id,
        resource_name=campaign.rule_tech_name,
        metadata={"status": campaign.status},
    )
    return await _campaign_to_read(db, campaign)


@router.delete("/{campaign_id}", status_code=204)
async def delete_campaign(
    campaign_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> None:
    campaign = await _load_campaign(db, campaign_id)
    await db.delete(campaign)
    await log_audit_event(
        db,
        request,
        user,
        action="campaign.delete",
        resource_type="finding_campaign",
        resource_id=campaign_id,
        resource_name=campaign.rule_tech_name,
    )


@router.post("/{campaign_id}/remediate", response_model=FindingCampaignRemediateResponse, status_code=201)
async def remediate_campaign(
    campaign_id: int,
    data: FindingCampaignRemediateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> FindingCampaignRemediateResponse:
    campaign = await _load_campaign(db, campaign_id)
    result = await create_campaign_remediation(
        db, request, user, campaign, change_ticket=data.change_ticket
    )
    return FindingCampaignRemediateResponse(**result)
