"""Signed relay request helpers for API tests."""

from __future__ import annotations

import json
import uuid

from sqlalchemy.orm import Session

from app.core.config import settings
from secaudit_core.models import RelayAgent
from secaudit_core.relay_crypto import hash_relay_token, sign_relay_body
from secaudit_core.secrets import encrypt_secret


def seed_relay_agent(engine, *, zone: str, token: str, signing_key: str, name: str | None = None) -> int:
    with Session(engine) as db:
        row = RelayAgent(
            name=name or f"relay-{zone}-{uuid.uuid4().hex[:8]}",
            zone=zone,
            token_hash=hash_relay_token(token),
            encrypted_signing_key=encrypt_secret(signing_key, settings),
            status="active",
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.id


def delete_relay_agent(engine, agent_id: int | None) -> None:
    if not agent_id:
        return
    with Session(engine) as db:
        row = db.get(RelayAgent, agent_id)
        if row is not None:
            db.delete(row)
            db.commit()


def post_signed_relay(client, path: str, payload: dict, *, token: str, signing_key: str, signature: str | None = None):
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Relay-Token": token,
        "X-Relay-Signature": signature if signature is not None else sign_relay_body(signing_key, body),
    }
    return client.post(path, content=body, headers=headers)
