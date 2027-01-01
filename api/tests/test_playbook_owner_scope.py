"""Playbook object RBAC (owner_sub)."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.api.v1.routers import playbooks as playbooks_router
from app.core.auth import AuthUser
from app.models import Playbook, PlaybookKind, UserRole
from app.schemas import PlaybookUpdate


def _playbook(**kwargs) -> Playbook:
    from datetime import UTC, datetime

    from app.models import JobScope

    defaults = {
        "id": 1,
        "name": "linux-baseline",
        "content": "---\n- hosts: all\n  tasks: []\n",
        "is_active": True,
        "owner_sub": "local:alice",
        "platform": "linux",
        "kind": PlaybookKind.USER,
        "scope": JobScope.STANDARD,
        "version": "1.0.0",
        "created_at": datetime.now(UTC),
        "updated_at": datetime.now(UTC),
    }
    defaults.update(kwargs)
    return Playbook(**defaults)


@pytest.mark.asyncio
async def test_update_playbook_allows_cross_owner_when_scope_disabled(monkeypatch):
    playbook = _playbook(owner_sub="local:bob")
    user = AuthUser(sub="local:alice", username="alice", roles=[UserRole.OPERATOR.value])
    db = AsyncMock()

    class _Result:
        def scalar_one_or_none(self):
            return playbook

    db.execute = AsyncMock(return_value=_Result())
    db.flush = AsyncMock()
    db.refresh = AsyncMock()
    monkeypatch.setattr(playbooks_router, "log_audit_event", AsyncMock())

    result = await playbooks_router.update_playbook(
        1,
        PlaybookUpdate(content="---\n"),
        MagicMock(),
        db,
        user,
    )
    assert playbook.content == "---\n"
    assert result is not None


@pytest.mark.asyncio
async def test_list_playbooks_does_not_filter_by_owner():
    user = AuthUser(sub="local:alice", username="alice", roles=[UserRole.OPERATOR.value])
    db = AsyncMock()

    class _Scalars:
        def all(self):
            return []

    class _Result:
        def scalars(self):
            return _Scalars()

    db.execute = AsyncMock(return_value=_Result())

    result = await playbooks_router.list_playbooks(
        db=db,
        user=user,
        scope=None,
        platform=None,
        kind=None,
    )
    assert result == []
    stmt = db.execute.await_args[0][0]
    assert stmt.whereclause is None
