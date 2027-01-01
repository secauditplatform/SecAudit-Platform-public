"""Admin enrollment for per-zone relay agents."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser, require_roles
from app.core.database import get_db
from app.models import RelayAgent, UserRole
from app.schemas.relay_agents import RelayAgentCreate, RelayAgentCreated, RelayAgentRead
from app.services.audit_log import log_audit_event
from app.services.relay_agents import encrypt_signing_key, generate_relay_agent_material

router = APIRouter()


@router.get("", response_model=list[RelayAgentRead])
async def list_relay_agents(
    db: AsyncSession = Depends(get_db),
    _: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> list[RelayAgentRead]:
    result = await db.execute(select(RelayAgent).order_by(RelayAgent.zone, RelayAgent.name))
    return [RelayAgentRead.model_validate(row) for row in result.scalars().all()]


@router.post("", response_model=RelayAgentCreated, status_code=201)
async def create_relay_agent(
    data: RelayAgentCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RelayAgentCreated:
    existing = await db.execute(select(RelayAgent).where(RelayAgent.name == data.name))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail="Relay agent name already exists")
    token, signing_key, token_hash = generate_relay_agent_material()
    row = RelayAgent(
        name=data.name,
        zone=data.zone,
        token_hash=token_hash,
        encrypted_signing_key=encrypt_signing_key(signing_key),
        status="active",
    )
    db.add(row)
    await db.flush()
    await log_audit_event(
        db,
        request,
        user,
        action="relay_agent.create",
        resource_type="relay_agent",
        resource_id=row.id,
        resource_name=row.name,
        metadata={"zone": row.zone},
    )
    payload = RelayAgentRead.model_validate(row).model_dump()
    return RelayAgentCreated(**payload, token=token, signing_key=signing_key)


@router.post("/{agent_id}/revoke", response_model=RelayAgentRead)
async def revoke_relay_agent(
    agent_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.ADMIN)),
) -> RelayAgentRead:
    row = await db.get(RelayAgent, agent_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Relay agent not found")
    row.status = "revoked"
    row.revoked_at = datetime.now(UTC)
    db.add(row)
    await log_audit_event(
        db,
        request,
        user,
        action="relay_agent.revoke",
        resource_type="relay_agent",
        resource_id=row.id,
        resource_name=row.name,
        metadata={"zone": row.zone},
    )
    return RelayAgentRead.model_validate(row)
