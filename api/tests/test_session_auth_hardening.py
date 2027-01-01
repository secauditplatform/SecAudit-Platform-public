"""Refresh rotation, IP rate limits, MFA policy, API-key limits (R&D §3.2.5)."""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from jose import jwt

from app.api.v1.routers import auth as auth_router
from app.core.auth import create_local_token_pair, mfa_required_for_roles, refresh_local_tokens
from app.core.config import settings
from app.core.passwords import hash_password
from app.models import User, UserRole
from app.services.rate_limit import enforce_rate_limit


def test_refresh_local_tokens_mints_new_jti():
    pair = create_local_token_pair("alice", [UserRole.OPERATOR.value], local_source="database", jti="old-jti")
    refreshed = refresh_local_tokens(pair.refresh_token, [UserRole.OPERATOR.value])
    old = jwt.decode(pair.refresh_token, settings.secret_key, algorithms=["HS256"])
    new = jwt.decode(refreshed.refresh_token, settings.secret_key, algorithms=["HS256"])
    assert old["jti"] == "old-jti"
    assert new["jti"] != "old-jti"


def test_mfa_required_for_admin_and_operator(monkeypatch):
    monkeypatch.setattr(settings, "local_auth_mfa_required_roles", "admin,operator")
    assert mfa_required_for_roles(["admin"]) is False
    assert mfa_required_for_roles(["operator"]) is True
    assert mfa_required_for_roles(["auditor"]) is False


def test_mfa_enrollment_blocks_other_api_paths(monkeypatch):
    from app.core.auth import AuthUser, _enforce_mfa_enrollment

    monkeypatch.setattr(settings, "local_auth_mfa_required_roles", "admin,operator")
    monkeypatch.setattr(settings, "demo_mode", False)
    user = AuthUser(
        sub="local:alice",
        username="alice",
        roles=["operator"],
        auth_mode="local",
        local_source="database",
        mfa_enabled=False,
    )
    blocked = type("R", (), {"url": type("U", (), {"path": "/api/v1/hosts"})()})()
    with pytest.raises(HTTPException) as exc:
        _enforce_mfa_enrollment(blocked, user)
    assert exc.value.status_code == 403
    allowed = type("R", (), {"url": type("U", (), {"path": "/api/v1/auth/mfa/setup"})()})()
    _enforce_mfa_enrollment(allowed, user)


@pytest.mark.asyncio
async def test_rate_limit_counts_ip_and_username():
    class _FakeRedis:
        def __init__(self):
            self.keys: list[str] = []

        async def incr(self, key):
            self.keys.append(key)
            return 1

        async def expire(self, key, ttl):
            return True

        async def aclose(self):
            return None

    fake = _FakeRedis()

    class _Request:
        headers = {}
        client = type("C", (), {"host": "198.51.100.20"})()

    with patch("app.services.rate_limit.async_redis", return_value=fake):
        await enforce_rate_limit(
            _Request(),
            scope="auth_local",
            max_attempts=10,
            window_seconds=60,
            username="Alice",
        )

    assert "secaudit:ratelimit:auth_local:ip:198.51.100.20" in fake.keys
    assert "secaudit:ratelimit:auth_local:user:alice" in fake.keys


@pytest.mark.asyncio
async def test_ip_rate_limit_blocks_username_spray():
    class _FakeRedis:
        def __init__(self):
            self.values: dict[str, int] = {}

        async def incr(self, key):
            self.values[key] = self.values.get(key, 0) + 1
            return self.values[key]

        async def expire(self, key, ttl):
            return True

        async def aclose(self):
            return None

    fake = _FakeRedis()

    class _Request:
        headers = {}
        client = type("C", (), {"host": "198.51.100.21"})()

    with patch("app.services.rate_limit.async_redis", return_value=fake):
        for index in range(30):
            await enforce_rate_limit(
                _Request(),
                scope="auth_local",
                max_attempts=10,
                window_seconds=60,
                username=f"user{index}",
            )
        with pytest.raises(HTTPException) as exc:
            await enforce_rate_limit(
                _Request(),
                scope="auth_local",
                max_attempts=10,
                window_seconds=60,
                username="user-overflow",
            )
        assert exc.value.status_code == 429


def test_reused_refresh_token_is_rejected(client, monkeypatch):
    settings.auth_enabled = True
    settings.local_auth_enabled = True
    settings.local_auth_rate_limit_enabled = False
    settings.auth_idle_timeout_seconds = 0
    revoked: set[str] = set()

    async def _is_revoked(jti):
        return bool(jti) and jti in revoked

    async def _revoke(jti, **_kwargs):
        if jti:
            revoked.add(jti)

    monkeypatch.setattr(auth_router, "is_auth_token_revoked", _is_revoked)
    monkeypatch.setattr(auth_router, "revoke_auth_token", _revoke)
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    user = User(
        username="alice",
        email="alice@example.test",
        hashed_password=hash_password("correct-horse-battery"),
        role=UserRole.OPERATOR,
        is_active=True,
        token_version=0,
        mfa_enabled=False,
    )

    async def _auth(_db, username, password):
        return user if username == "alice" and password == "correct-horse-battery" else None

    async def _resolve(_db, token_user):
        from app.core.auth import AuthUser

        return (
            AuthUser(
                sub=f"local:{user.username}",
                username=user.username,
                roles=[user.role.value],
                auth_mode="local",
                local_source="database",
            ),
            "database",
        )

    monkeypatch.setattr(auth_router, "_authenticate_db_user", _auth)
    monkeypatch.setattr(auth_router, "_resolve_refresh_user", _resolve)
    monkeypatch.setattr(auth_router, "assert_account_not_locked", AsyncMock())
    monkeypatch.setattr(auth_router, "clear_login_failures", AsyncMock())

    login = client.post("/api/v1/auth/local", json={"username": "alice", "password": "correct-horse-battery"})
    assert login.status_code == 200, login.text
    refresh_token = login.json()["refresh_token"]
    first = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert first.status_code == 200, first.text
    reused = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert reused.status_code == 401


def test_login_marks_mfa_enrollment_when_policy_requires_it(client, monkeypatch):
    settings.auth_enabled = True
    settings.local_auth_enabled = True
    settings.local_auth_rate_limit_enabled = False
    settings.auth_idle_timeout_seconds = 0
    monkeypatch.setattr(settings, "local_auth_mfa_required_roles", "admin,operator")
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())
    monkeypatch.setattr(auth_router, "assert_account_not_locked", AsyncMock())
    monkeypatch.setattr(auth_router, "clear_login_failures", AsyncMock())

    user = User(
        username="alice",
        email="alice@example.test",
        hashed_password=hash_password("correct-horse-battery"),
        role=UserRole.OPERATOR,
        is_active=True,
        token_version=0,
        mfa_enabled=False,
    )

    async def _auth(_db, username, password):
        return user if username == "alice" else None

    monkeypatch.setattr(auth_router, "_authenticate_db_user", _auth)
    response = client.post("/api/v1/auth/local", json={"username": "alice", "password": "x"})
    assert response.status_code == 200, response.text
    assert response.json()["mfa_enrollment_required"] is True
    assert response.json()["access_token"]
