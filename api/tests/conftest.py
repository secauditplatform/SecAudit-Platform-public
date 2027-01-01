import os
import sys
from pathlib import Path

# Ensure /app (api package root) is importable when pytest changes rootdir.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import asyncio

import pytest
from fastapi.testclient import TestClient

from app.core.auth import create_local_token
from app.main import app
from app.models import UserRole

# Skip Alembic on TestClient startup (unit tests do not require Postgres).
# Force override: compose sets SKIP_MIGRATIONS=0 for the running API container.
os.environ["SKIP_MIGRATIONS"] = "1"


def _dispose_async_engine() -> None:
    """Drop pooled asyncpg connections bound to a closed TestClient event loop."""
    from app.core.database import engine

    async def _dispose() -> None:
        await engine.dispose()

    try:
        asyncio.run(_dispose())
    except RuntimeError:
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(_dispose())
        finally:
            loop.close()


@pytest.fixture(autouse=True)
def _reset_async_engine_pool():
    yield
    _dispose_async_engine()


@pytest.fixture(autouse=True)
def _enable_local_auth_for_api_tokens(monkeypatch: pytest.MonkeyPatch):
    """Allow create_local_token() bearer headers in router tests."""
    from app.core.config import settings

    original = {
        "auth_enabled": settings.auth_enabled,
        "local_auth_enabled": settings.local_auth_enabled,
        "local_auth_revalidate_user": settings.local_auth_revalidate_user,
        "secret_key": settings.secret_key,
        "redis_url": settings.redis_url,
        "demo_mode": settings.demo_mode,
        "local_auth_mfa_required_roles": settings.local_auth_mfa_required_roles,
    }
    settings.auth_enabled = True
    settings.local_auth_enabled = True
    # Fixture JWTs use usernames that may not exist in Postgres; production still
    # revalidates via Settings defaults / env (local_auth_revalidate_user=True).
    settings.local_auth_revalidate_user = False
    settings.secret_key = "ci-test-secret"
    # Unit tests must not depend on Redis being available (or partially available).
    settings.redis_url = ""
    settings.demo_mode = False
    settings.local_auth_mfa_required_roles = ""
    os.environ["REDIS_URL"] = ""

    async def _not_revoked(_jti):
        return False

    async def _revoke(_jti, **_kwargs):
        return None

    monkeypatch.setattr("app.services.auth_sessions.is_auth_token_revoked", _not_revoked)
    monkeypatch.setattr("app.services.auth_sessions.revoke_auth_token", _revoke)
    monkeypatch.setattr("app.api.v1.routers.auth.is_auth_token_revoked", _not_revoked)
    monkeypatch.setattr("app.api.v1.routers.auth.revoke_auth_token", _revoke)
    yield
    for key, value in original.items():
        setattr(settings, key, value)


# Synthetic tokens skip DB lookup even if a test re-enables revalidation.
_FIXTURE_LOCAL_SOURCE = "fixture"


@pytest.fixture
def client() -> TestClient:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def auth_headers() -> dict[str, str]:
    token = create_local_token(
        "tester", [UserRole.OPERATOR.value], local_source=_FIXTURE_LOCAL_SOURCE
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def operator_headers() -> dict[str, str]:
    token = create_local_token(
        "operator", [UserRole.OPERATOR.value], local_source=_FIXTURE_LOCAL_SOURCE
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def engineer_headers() -> dict[str, str]:
    token = create_local_token(
        "engineer", [UserRole.OPERATOR.value], local_source=_FIXTURE_LOCAL_SOURCE
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin_headers() -> dict[str, str]:
    token = create_local_token(
        "admin", [UserRole.ADMIN.value], local_source=_FIXTURE_LOCAL_SOURCE
    )
    return {"Authorization": f"Bearer {token}"}
