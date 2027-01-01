"""Tests for platform local-auth idle sessions."""

import pytest
from fastapi import HTTPException
from unittest.mock import patch

from app.core.config import settings
from app.services import auth_sessions


class _FakeRedis:
    def __init__(self):
        self.zset: dict[str, float] = {}
        self.ttl: int | None = None

    async def zremrangebyscore(self, _key, _min, max_score):
        cutoff = float(max_score)
        self.zset = {k: v for k, v in self.zset.items() if v > cutoff}
        return 0

    async def zadd(self, _key, mapping):
        self.zset.update({k: float(v) for k, v in mapping.items()})
        return len(mapping)

    async def expire(self, _key, ttl):
        self.ttl = ttl
        return True

    async def zrem(self, _key, member):
        return 1 if self.zset.pop(member, None) is not None else 0

    async def zscore(self, _key, member):
        return self.zset.get(member)

    async def aclose(self):
        return None


@pytest.mark.asyncio
async def test_touch_auth_session_rejects_idle_expired(monkeypatch: pytest.MonkeyPatch):
    settings.demo_mode = False
    settings.auth_enabled = True
    settings.local_auth_enabled = True
    settings.auth_idle_timeout_seconds = 14400
    fake = _FakeRedis()
    fake.zset["old"] = float(int(__import__("time").time()) - 5)

    with patch("app.services.auth_sessions.async_redis", return_value=fake):
        with pytest.raises(HTTPException) as exc:
            await auth_sessions.touch_auth_session("old")
        assert exc.value.status_code == 401
        assert "inactivity" in exc.value.detail

    settings.auth_idle_timeout_seconds = 14400


@pytest.mark.asyncio
async def test_acquire_and_touch_auth_session(monkeypatch: pytest.MonkeyPatch):
    settings.demo_mode = False
    settings.auth_enabled = True
    settings.local_auth_enabled = True
    settings.auth_idle_timeout_seconds = 14400
    fake = _FakeRedis()

    with patch("app.services.auth_sessions.async_redis", return_value=fake):
        session_id = await auth_sessions.acquire_auth_session()
        assert session_id in fake.zset
        assert fake.ttl == 14400
        await auth_sessions.touch_auth_session(session_id)
        await auth_sessions.release_auth_session(session_id)
        assert session_id not in fake.zset


@pytest.mark.asyncio
async def test_auth_idle_disabled_in_demo_mode():
    settings.demo_mode = True
    settings.auth_idle_timeout_seconds = 14400
    assert auth_sessions.auth_idle_enabled() is False
    settings.demo_mode = False
