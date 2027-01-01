"""Console sandbox config and WS URL helpers."""

import pytest

from app.core.auth import create_local_token, resolve_ws_user
from app.core.config import Settings
from app.services.console_proxy import sandbox_console_ws_url
from secaudit_core.enums import UserRole


def test_console_sandbox_disabled_without_url() -> None:
    settings = Settings(
        console_enabled=True,
        console_sandbox_enabled=True,
        console_sandbox_url=None,
        app_env="development",
    )
    assert settings.console_enabled_effective is True
    assert settings.console_sandbox_enabled_effective is False


def test_console_sandbox_enabled_with_url() -> None:
    settings = Settings(
        console_enabled=True,
        console_sandbox_enabled=True,
        console_sandbox_url="http://console:8001",
        app_env="development",
    )
    assert settings.console_sandbox_enabled_effective is True


def test_console_sandbox_off_in_production_without_allow() -> None:
    settings = Settings(
        console_enabled=True,
        console_allow_in_production=False,
        console_sandbox_enabled=True,
        console_sandbox_url="http://console:8001",
        app_env="production",
    )
    assert settings.console_enabled_effective is False
    assert settings.console_sandbox_enabled_effective is False


def test_sandbox_console_ws_url_never_puts_token_in_query() -> None:
    from app.services.console_proxy import sandbox_console_auth_headers

    assert sandbox_console_ws_url("http://console:8001") == "ws://console:8001/api/v1/ws/console"
    assert sandbox_console_ws_url("https://console.example") == "wss://console.example/api/v1/ws/console"
    url = sandbox_console_ws_url("http://console:8001")
    assert "token=" not in url
    assert "?" not in url
    headers = sandbox_console_auth_headers("abc.def")
    assert headers == {"Authorization": "Bearer abc.def"}
    assert sandbox_console_auth_headers(None) is None


@pytest.mark.asyncio
async def test_sandbox_resolve_ws_user_skips_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """Console image has no asyncpg; JWT-only auth must not import the DB engine."""

    async def boom(*_args, **_kwargs):
        raise AssertionError("sandbox must not revalidate against Postgres/Redis")

    monkeypatch.setattr("app.core.auth._enforce_local_access_token", boom)
    token = create_local_token("admin", [UserRole.ADMIN.value], local_source="database")
    user = await resolve_ws_user(token, live_revalidate=False)
    assert user is not None
    assert user.username == "admin"
    assert user.has_role(UserRole.ADMIN)


@pytest.mark.asyncio
async def test_sandbox_resolve_ws_user_rejects_garbage() -> None:
    assert await resolve_ws_user("not-a-jwt", live_revalidate=False) is None


def test_console_sandbox_app_accepts_local_jwt_header() -> None:
    from fastapi.testclient import TestClient

    from app.console_main import app as console_app
    from app.core.config import settings

    settings.console_enabled = True
    settings.console_allow_in_production = True
    token = create_local_token("operator", [UserRole.OPERATOR.value], local_source="database")
    with TestClient(console_app) as client:
        with client.websocket_connect(
            "/api/v1/ws/console",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            welcome = ws.receive_text()
            assert "SecAudit Console" in welcome


def test_console_sandbox_app_ignores_query_token() -> None:
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from app.console_main import app as console_app
    from app.core.config import settings

    settings.console_enabled = True
    settings.console_allow_in_production = True
    token = create_local_token("operator", [UserRole.OPERATOR.value], local_source="database")
    with TestClient(console_app) as client:
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect(f"/api/v1/ws/console?token={token}") as ws:
                ws.receive_text()
    assert exc.value.code == 4403
