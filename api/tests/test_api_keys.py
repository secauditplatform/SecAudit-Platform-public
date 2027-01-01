"""API keys / service accounts."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.api.v1.routers import api_keys as api_keys_router
from app.core.auth import AuthUser, require_roles_or_scopes
from app.models import ApiKey, UserRole
from app.schemas import ApiKeyCreate, ApiKeyUpdate
from app.services import api_keys as api_keys_service
from secaudit_core.enums import UserRole as CoreUserRole


def test_generate_and_parse_api_key_roundtrip():
    prefix, token, key_hash = api_keys_service.generate_api_key_material()
    assert token.startswith("sa_")
    parsed = api_keys_service.parse_api_key_token(token)
    assert parsed is not None
    assert parsed[0] == prefix
    assert api_keys_service.hash_api_key_secret(token) == key_hash
    assert api_keys_service.parse_api_key_token("not-a-key") is None


def test_normalize_scopes_rejects_unknown():
    with pytest.raises(HTTPException) as exc:
        api_keys_service.normalize_scopes(["jobs:run", "admin:all"])
    assert exc.value.status_code == 400


def test_normalize_scopes_ok():
    assert api_keys_service.normalize_scopes(["inventory:scan", "jobs:run"]) == [
        "inventory:scan",
        "jobs:run",
    ]


def test_is_api_key_usable_respects_revoke_and_expiry():
    row = MagicMock(
        is_active=True,
        revoked_at=None,
        expires_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    assert api_keys_service.is_api_key_usable(row) is False
    row.expires_at = datetime.now(UTC) + timedelta(hours=1)
    assert api_keys_service.is_api_key_usable(row) is True
    row.revoked_at = datetime.now(UTC)
    assert api_keys_service.is_api_key_usable(row) is False


@pytest.mark.asyncio
async def test_require_roles_or_scopes_allows_api_key_scope():
    checker = require_roles_or_scopes(CoreUserRole.OPERATOR, scopes=["jobs:run"])
    user = AuthUser(
        sub="api_key:1",
        username="ci",
        roles=[],
        auth_mode="api_key",
        scopes=["jobs:run"],
    )
    assert await checker(user) is user


@pytest.mark.asyncio
async def test_require_roles_or_scopes_denies_wrong_scope():
    checker = require_roles_or_scopes(CoreUserRole.OPERATOR, scopes=["jobs:run"])
    user = AuthUser(
        sub="api_key:1",
        username="ci",
        roles=[],
        auth_mode="api_key",
        scopes=["reports:read"],
    )
    with pytest.raises(HTTPException) as exc:
        await checker(user)
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_require_reports_does_not_accept_jobs_run_scope():
    from app.core.roles import require_reports

    user = AuthUser(
        sub="api_key:1",
        username="ci",
        roles=[],
        auth_mode="api_key",
        scopes=["jobs:run"],
    )
    with pytest.raises(HTTPException) as exc:
        await require_reports(user)
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_require_roles_or_scopes_allows_human_operator():
    checker = require_roles_or_scopes(CoreUserRole.OPERATOR, scopes=["jobs:run"])
    user = AuthUser(
        sub="local:op",
        username="op",
        roles=[UserRole.OPERATOR.value],
        auth_mode="local",
    )
    assert await checker(user) is user


class _Db:
    def __init__(self):
        self.rows: list[ApiKey] = []
        self._id = 0

    def add(self, obj: ApiKey):
        self._id += 1
        obj.id = self._id
        obj.created_at = datetime.now(UTC)
        self.rows.append(obj)

    async def flush(self):
        return None

    async def commit(self):
        return None

    async def refresh(self, _obj):
        return None

    async def get(self, _model, pk):
        return next((r for r in self.rows if r.id == pk), None)

    async def delete(self, obj):
        self.rows = [r for r in self.rows if r.id != obj.id]

    async def execute(self, stmt):
        sql = str(stmt).lower()
        if "api_keys.name" in sql.replace(" ", ""):
            return type("R", (), {"scalar_one_or_none": lambda self: None})()
        return type(
            "R",
            (),
            {
                "scalar_one_or_none": lambda self: None,
                "scalars": lambda self: type("S", (), {"all": lambda self: list(self.rows)})(),
            },
        )()


@pytest.mark.asyncio
async def test_create_rotate_revoke_api_key(monkeypatch):
    db = _Db()

    async def execute(stmt):
        sql = str(stmt)
        # Uniqueness checks use WHERE on name / id.
        if "WHERE" in sql.upper() and "api_keys.name" in sql.lower():
            return type("R", (), {"scalar_one_or_none": lambda self: None})()
        return type(
            "R",
            (),
            {
                "scalars": lambda self: type(
                    "S", (), {"all": lambda self2: list(db.rows)}
                )()
            },
        )()

    db.execute = execute  # type: ignore[method-assign]
    monkeypatch.setattr(api_keys_router, "log_audit_event", AsyncMock())
    actor = AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN.value])
    request = type("Req", (), {"headers": {}, "client": None})()

    created = await api_keys_router.create_api_key(
        data=ApiKeyCreate(name="ci-bot", scopes=["jobs:run", "reports:read"]),
        request=request,
        db=db,
        actor=actor,
    )
    assert created.secret.startswith("sa_")
    assert created.scopes == ["jobs:run", "reports:read"]
    assert db.rows[0].key_hash == api_keys_service.hash_api_key_secret(created.secret)

    listed = await api_keys_router.list_api_keys(db=db, _=actor)
    assert len(listed) == 1
    assert not hasattr(listed[0], "secret") or "secret" not in listed[0].model_dump()

    old_secret = created.secret
    rotated = await api_keys_router.rotate_api_key(
        key_id=created.id, request=request, db=db, actor=actor
    )
    assert rotated.secret != old_secret
    assert db.rows[0].key_hash == api_keys_service.hash_api_key_secret(rotated.secret)

    revoked = await api_keys_router.revoke_api_key(
        key_id=created.id, request=request, db=db, actor=actor
    )
    assert revoked.revoked_at is not None
    assert revoked.is_active is False

    with pytest.raises(HTTPException) as reactivated:
        await api_keys_router.update_api_key(
            key_id=created.id,
            data=ApiKeyUpdate(is_active=True),
            request=request,
            db=db,
            actor=actor,
        )
    assert reactivated.value.status_code == 400

    await api_keys_router.update_api_key(
        key_id=created.id,
        data=ApiKeyUpdate(name="ci-bot-2"),
        request=request,
        db=db,
        actor=actor,
    )
    assert db.rows[0].name == "ci-bot-2"

    await api_keys_router.delete_api_key(
        key_id=created.id, request=request, db=db, actor=actor
    )
    assert db.rows == []


@pytest.mark.asyncio
async def test_resolve_api_key_user_success(monkeypatch):
    prefix, token, key_hash = api_keys_service.generate_api_key_material()
    row = ApiKey(
        id=7,
        name="runner",
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=["inventory:scan"],
        is_active=True,
    )

    class Db:
        async def execute(self, _stmt):
            return type("R", (), {"scalar_one_or_none": lambda self: row})()

        async def commit(self):
            return None

    user, resolved = await api_keys_service.resolve_api_key_user(Db(), token)
    assert user.auth_mode == "api_key"
    assert user.scopes == ["inventory:scan"]
    assert user.sub == "api_key:7"
    assert resolved.last_used_at is not None


@pytest.mark.asyncio
async def test_resolve_api_key_user_rejects_bad_secret():
    prefix, token, key_hash = api_keys_service.generate_api_key_material()
    row = ApiKey(
        id=7,
        name="runner",
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=["jobs:run"],
        is_active=True,
    )

    class Db:
        async def execute(self, _stmt):
            return type("R", (), {"scalar_one_or_none": lambda self: row})()

        async def commit(self):
            return None

    bad = token[:-4] + "xxxx"
    with pytest.raises(HTTPException) as exc:
        await api_keys_service.resolve_api_key_user(Db(), bad)
    assert exc.value.status_code == 401
