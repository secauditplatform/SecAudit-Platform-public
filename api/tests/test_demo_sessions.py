"""Tests for demo concurrent session registry."""

import pytest
from fastapi import HTTPException
from unittest.mock import patch

from app.core.config import settings
from app.services import demo_sessions


class _FakeRedis:
    def __init__(self):
        self.zset: dict[str, float] = {}
        self.ttl: int | None = None

    async def zremrangebyscore(self, _key, _min, max_score):
        cutoff = float(max_score)
        self.zset = {k: v for k, v in self.zset.items() if v > cutoff}
        return 0

    async def zcard(self, _key):
        return len(self.zset)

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
async def test_acquire_demo_session_enforces_max(monkeypatch: pytest.MonkeyPatch):
    settings.demo_mode = True
    settings.demo_max_sessions = 2
    fake = _FakeRedis()

    with patch("app.services.demo_sessions.async_redis", return_value=fake):
        first = await demo_sessions.acquire_demo_session(ttl_seconds=120)
        second = await demo_sessions.acquire_demo_session(ttl_seconds=120)
        assert first != second
        with pytest.raises(HTTPException) as exc:
            await demo_sessions.acquire_demo_session(ttl_seconds=120)
        assert exc.value.status_code == 429

    settings.demo_mode = False
    settings.demo_max_sessions = 5


@pytest.mark.asyncio
async def test_release_demo_session_frees_slot(monkeypatch: pytest.MonkeyPatch):
    settings.demo_mode = True
    settings.demo_max_sessions = 1
    fake = _FakeRedis()

    with patch("app.services.demo_sessions.async_redis", return_value=fake):
        session_id = await demo_sessions.acquire_demo_session(ttl_seconds=120)
        with pytest.raises(HTTPException):
            await demo_sessions.acquire_demo_session(ttl_seconds=120)
        await demo_sessions.release_demo_session(session_id)
        again = await demo_sessions.acquire_demo_session(ttl_seconds=120)
        assert again

    settings.demo_mode = False
    settings.demo_max_sessions = 5


@pytest.mark.asyncio
async def test_touch_demo_session_rejects_idle_expired():
    settings.demo_mode = True
    settings.demo_session_idle_seconds = 60
    fake = _FakeRedis()
    # Already expired member.
    fake.zset["old"] = float(int(__import__("time").time()) - 5)

    with patch("app.services.demo_sessions.async_redis", return_value=fake):
        with pytest.raises(HTTPException) as exc:
            await demo_sessions.touch_demo_session("old", ttl_seconds=60)
        assert exc.value.status_code == 401
        assert "inactivity" in exc.value.detail

    settings.demo_mode = False
    settings.demo_session_idle_seconds = 600
