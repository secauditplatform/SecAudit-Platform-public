"""Tests for demo-mode API guard."""

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.testclient import TestClient

from app.core.auth import create_local_token
from app.core.config import settings
from app.middleware.demo_mode import DemoModeGuardMiddleware
from secaudit_core.enums import UserRole


def _app(enabled: bool) -> Starlette:
    async def ok(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    app = Starlette(routes=[])
    app.add_middleware(DemoModeGuardMiddleware, enabled=enabled)
    app.add_route("/api/v1/jobs", ok, methods=["GET", "POST"])
    app.add_route("/api/v1/hosts", ok, methods=["GET", "POST"])
    app.add_route("/api/v1/users", ok, methods=["POST"])
    app.add_route("/api/v1/auth/login", ok, methods=["POST"])
    app.add_route("/api/v1/profiles", ok, methods=["GET", "POST"])
    return app


def test_demo_mode_allows_job_create() -> None:
    client = TestClient(_app(True))
    assert client.get("/api/v1/jobs").status_code == 200
    assert client.post("/api/v1/jobs").status_code == 200


def test_demo_mode_blocks_host_and_user_writes() -> None:
    client = TestClient(_app(True))
    blocked_hosts = client.post("/api/v1/hosts")
    assert blocked_hosts.status_code == 403
    assert "Demo stand" in blocked_hosts.json()["detail"]
    blocked_users = client.post("/api/v1/users")
    assert blocked_users.status_code == 403


def test_demo_mode_allows_auth_login() -> None:
    client = TestClient(_app(True))
    assert client.post("/api/v1/auth/login").status_code == 200


def test_demo_mode_off_allows_writes() -> None:
    client = TestClient(_app(False))
    assert client.post("/api/v1/hosts").status_code == 200


def test_demo_operator_bypasses_write_guard() -> None:
    previous = settings.demo_operator_usernames
    settings.demo_operator_usernames = "demo-op"
    try:
        token = create_local_token("demo-op", [UserRole.ADMIN.value], local_source="database")
        client = TestClient(_app(True))
        allowed = client.post("/api/v1/hosts", headers={"Authorization": f"Bearer {token}"})
        assert allowed.status_code == 200
    finally:
        settings.demo_operator_usernames = previous
