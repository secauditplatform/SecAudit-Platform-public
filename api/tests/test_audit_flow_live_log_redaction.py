"""AuditFlow live-log frames must not carry secrets that job logs already strip."""

import asyncio
import json
import threading

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.auth import create_local_token
from app.models import UserRole

_SECRET = "SuperSecretBanner"


class _Session:
    async def __aenter__(self):
        return object()

    async def __aexit__(self, *_args):
        return False


def test_audit_flow_ws_frame_omits_banner_secret(client: TestClient, monkeypatch):
    done = threading.Event()
    cached = json.dumps(
        {
            "audit_flow_run_id": 9,
            "level": "info",
            "message": (
                "Nmap scan report for 10.0.0.8\n"
                "22/tcp open ssh OpenSSH 8.9\n"
                f"Service Info: password: {_SECRET}\n"
                "OS: Linux"
            ),
            "timestamp": "2026-10-08T00:00:00+00:00",
        }
    )
    live = json.dumps(
        {
            "audit_flow_run_id": 9,
            "level": "warning",
            "message": f"SSH banner passphrase={_SECRET}",
            "timestamp": "2026-10-08T00:00:01+00:00",
        }
    )
    sent_live = False

    class _PubSub:
        async def subscribe(self, _channel: str) -> None:
            return None

        async def unsubscribe(self, _channel: str) -> None:
            return None

        async def get_message(self, ignore_subscribe_messages: bool = True, timeout: float = 1.0):
            nonlocal sent_live
            await asyncio.sleep(0.02)
            if not sent_live:
                sent_live = True
                return {"type": "message", "data": live}
            if done.is_set():
                raise WebSocketDisconnect()
            return None

        async def aclose(self) -> None:
            return None

    class _Redis:
        async def lrange(self, _key: str, _start: int, _end: int):
            return [cached]

        def pubsub(self):
            return _PubSub()

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr("app.api.v1.routers.ws.async_redis", lambda *_a, **_k: _Redis())
    monkeypatch.setattr("app.core.database.async_session", lambda: _Session())

    async def _allow(*_args, **_kwargs):
        return None

    monkeypatch.setattr("app.api.v1.routers.ws.assert_audit_flow_run_access", _allow)

    token = create_local_token("operator", [UserRole.OPERATOR.value], local_source="fixture")
    with client.websocket_connect("/api/v1/ws/audit-flow/9") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        first = ws.receive_text()
        second = ws.receive_text()
        done.set()

    assert _SECRET not in first
    assert _SECRET not in second
    assert "Nmap scan report for 10.0.0.8" in first
    assert "22/tcp open ssh OpenSSH 8.9" in first
    assert "OS: Linux" in first
    assert "SSH banner" in second
