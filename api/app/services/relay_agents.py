"""Lookup and enrollment helpers for per-zone relay agents."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models import RelayAgent
from secaudit_core.relay_crypto import hash_relay_token, relay_signature_matches
from secaudit_core.secrets import decrypt_secret, encrypt_secret


def generate_relay_agent_material() -> tuple[str, str, str]:
    """Return (token, signing_key, token_hash)."""
    token = secrets.token_urlsafe(32)
    signing_key = secrets.token_urlsafe(32)
    return token, signing_key, hash_relay_token(token)


async def authenticate_relay_request(request: Request, db: AsyncSession) -> tuple[RelayAgent, str]:
    token = (request.headers.get("x-relay-token") or "").strip()
    signature = (request.headers.get("x-relay-signature") or "").strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid relay token")

    result = await db.execute(select(RelayAgent).where(RelayAgent.token_hash == hash_relay_token(token)))
    agent = result.scalar_one_or_none()
    if (
        agent is None
        or agent.status != "active"
        or agent.revoked_at is not None
        or not secrets.compare_digest(agent.token_hash, hash_relay_token(token))
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid relay token")

    signing_key = decrypt_secret(agent.encrypted_signing_key, settings)
    body = await request.body()
    if not relay_signature_matches(signing_key, body, signature):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid relay signature")

    agent.last_seen_at = datetime.now(UTC)
    db.add(agent)
    return agent, signing_key


def encrypt_signing_key(signing_key: str) -> str:
    return encrypt_secret(signing_key, settings)
