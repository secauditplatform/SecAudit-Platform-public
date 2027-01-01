"""Temporary username lockout after repeated local-login failures."""

from __future__ import annotations

import logging

from fastapi import HTTPException, status

from app.core.config import settings
from secaudit_core.redis_client import async_redis

logger = logging.getLogger(__name__)

_FAIL_PREFIX = "secaudit:auth:fail:"
_LOCK_PREFIX = "secaudit:auth:lock:"


def _subject(username: str) -> str:
    return username.strip().lower()


async def assert_account_not_locked(username: str) -> None:
    if not username.strip() or settings.local_auth_lockout_failures <= 0:
        return
    try:
        client = async_redis(settings.redis_url, settings=settings)
        try:
            if await client.exists(f"{_LOCK_PREFIX}{_subject(username)}"):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Account temporarily locked. Try again later.",
                )
        finally:
            await client.aclose()
    except HTTPException:
        raise
    except Exception:
        if settings.app_env == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication temporarily unavailable. Try again later.",
            ) from None
        logger.warning("Account lock check failed; allowing login", exc_info=True)


async def record_login_failure(username: str) -> None:
    if not username.strip() or settings.local_auth_lockout_failures <= 0:
        return
    subject = _subject(username)
    window = max(60, settings.local_auth_lockout_seconds)
    try:
        client = async_redis(settings.redis_url, settings=settings)
        try:
            key = f"{_FAIL_PREFIX}{subject}"
            count = await client.incr(key)
            if count == 1:
                await client.expire(key, window)
            if count >= settings.local_auth_lockout_failures:
                await client.setex(f"{_LOCK_PREFIX}{subject}", window, "1")
        finally:
            await client.aclose()
    except Exception:
        logger.warning("Failed to record login failure for %s", subject, exc_info=True)


async def clear_login_failures(username: str) -> None:
    if not username.strip():
        return
    subject = _subject(username)
    try:
        client = async_redis(settings.redis_url, settings=settings)
        try:
            await client.delete(f"{_FAIL_PREFIX}{subject}", f"{_LOCK_PREFIX}{subject}")
        finally:
            await client.aclose()
    except Exception:
        logger.warning("Failed to clear login failures for %s", subject, exc_info=True)
