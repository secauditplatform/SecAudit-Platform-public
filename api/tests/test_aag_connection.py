"""AAG-0 connection: validation, secret hygiene, demo and SSRF guards."""

import hashlib
import inspect

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.testclient import TestClient

from app.api.v1.routers import aag
from app.api.v1.routers.aag import (
    connection_to_read,
    probe_input_hash,
    probe_url,
    target_host,
    validate_connection_input,
)
from app.core.config import settings
from app.middleware.demo_mode import DemoModeGuardMiddleware
from app.schemas import AagConnectionUpdate
from secaudit_core.models import AagProviderConfig


def _update(**overrides):
    payload = {"provider": "none"}
    payload.update(overrides)
    return AagConnectionUpdate(**payload)


def test_provider_none_needs_no_url() -> None:
    assert validate_connection_input(_update(provider="none"), demo_mode=False) is None


def test_internal_requires_url() -> None:
    with pytest.raises(HTTPException) as exc:
        validate_connection_input(_update(provider="internal"), demo_mode=False)
    assert exc.value.status_code == 422


def test_internal_allows_perimeter_http() -> None:
    safe = validate_connection_input(
        _update(provider="internal", internal_base_url="http://192.168.10.5:11434"),
        demo_mode=False,
    )
    assert safe == "http://192.168.10.5:11434"
    assert target_host(safe) == "192.168.10.5"


def test_internal_rejects_metadata_and_loopback() -> None:
    for bad in (
        "http://169.254.169.254/",
        "http://127.0.0.1:11434/",
        "http://localhost:11434/",
        "http://user:secret@192.168.10.5:11434/",
    ):
        with pytest.raises(HTTPException) as exc:
            validate_connection_input(
                _update(provider="internal", internal_base_url=bad), demo_mode=False
            )
        assert exc.value.status_code == 422


def test_external_requires_https_url(monkeypatch) -> None:
    monkeypatch.setattr(settings, "outbound_webhooks_allow_private", True)
    with pytest.raises(HTTPException) as exc:
        validate_connection_input(_update(provider="external"), demo_mode=False)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        validate_connection_input(
            _update(provider="external", external_base_url="http://192.168.10.5/"),
            demo_mode=False,
        )
    assert exc.value.status_code == 422
    safe = validate_connection_input(
        _update(provider="external", external_base_url="https://192.168.10.5/"),
        demo_mode=False,
    )
    assert safe == "https://192.168.10.5/"


def test_external_blocked_in_demo_even_with_valid_url() -> None:
    with pytest.raises(HTTPException) as exc:
        validate_connection_input(
            _update(provider="external", external_base_url="https://192.168.10.5/"),
            demo_mode=True,
        )
    assert exc.value.status_code == 403


def test_probe_url_targets_openai_compatible_models() -> None:
    assert probe_url("https://api.example.com") == "https://api.example.com/v1/models"
    assert probe_url("https://api.example.com/") == "https://api.example.com/v1/models"
    assert probe_url("http://ollama:11434/v1") == "http://ollama:11434/v1/models"


def test_probe_hash_is_stable_and_key_free() -> None:
    first = probe_input_hash("external", "api.example.com", "model-x")
    assert first == hashlib.sha256(b"aag-connection-test:external:api.example.com:model-x").hexdigest()
    assert len(first) == 64
    signature = inspect.signature(probe_input_hash)
    assert "key" not in " ".join(signature.parameters)


def test_connection_read_never_exposes_key() -> None:
    row = AagProviderConfig(
        provider="external",
        external_base_url="https://api.example.com",
        model_name="model-x",
        encrypted_external_key="gAAAAA-encrypted",
        timeout_seconds=30,
        max_tokens=2000,
    )
    read = connection_to_read(row)
    assert read.has_external_key is True
    assert read.enabled is False
    dumped = read.model_dump_json().lower()
    assert "gaaaaa" not in dumped
    assert "external_api_key" not in dumped
    assert "encrypted" not in dumped


def test_update_schema_bounds() -> None:
    with pytest.raises(ValidationError):
        AagConnectionUpdate(provider="internal", timeout_seconds=0)
    AagConnectionUpdate(provider="internal", timeout_seconds=7200)
    with pytest.raises(ValidationError):
        AagConnectionUpdate(provider="internal", timeout_seconds=7201)
    AagConnectionUpdate(provider="internal", max_tokens=1_000_000)
    with pytest.raises(ValidationError):
        AagConnectionUpdate(provider="internal", max_tokens=1_000_001)
    with pytest.raises(ValidationError):
        AagConnectionUpdate(provider="unknown")


def test_router_has_only_connection_endpoints() -> None:
    routes = {(route.path, tuple(sorted(route.methods))) for route in aag.router.routes}
    assert routes == {
        ("/status", ("GET",)),
        ("/connection", ("GET",)),
        ("/connection", ("PUT",)),
        ("/connection/test", ("POST",)),
        ("/providers", ("GET",)),
        ("/providers/{provider_id}/select", ("POST",)),
        ("/providers/{provider_id}", ("DELETE",)),
        ("/calls", ("GET",)),
        ("/usage", ("GET",)),
        ("/calls/{call_id}", ("DELETE",)),
        ("/tasks", ("GET",)),
        ("/tasks", ("POST",)),
        ("/tasks/{artifact_id}", ("DELETE",)),
        ("/tasks/{artifact_id}/cancel", ("POST",)),
        ("/tasks/{artifact_id}/retry", ("POST",)),
        ("/explain/candidates", ("GET",)),
        ("/tasks/{artifact_id}/draft", ("PUT",)),
        ("/tasks/{artifact_id}/accept", ("POST",)),
    }


def test_router_cannot_touch_check_results() -> None:
    source = inspect.getsource(aag).lower()
    # The module docstring states the guarantee; the code itself must not act on it.
    code = source.split('"""', 2)[-1] if source.count('"""') >= 2 else source
    assert "check_result" not in code
    # Remediation drafts are accepted through aag_tasks (a service): the router may
    # mention remediation drafts, but never the machinery that executes them.
    assert "run_remediation" not in code
    assert "remediationjob" not in code
    assert "jobrun" not in code
    assert "decrypt_secret" not in code


def _demo_app() -> Starlette:
    async def ok(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    app = Starlette(routes=[])
    app.add_middleware(DemoModeGuardMiddleware, enabled=True)
    app.add_route("/api/v1/aag/connection", ok, methods=["GET", "PUT"])
    app.add_route("/api/v1/aag/status", ok, methods=["GET"])
    return app


def test_demo_mode_blocks_aag_writes_but_keeps_reads() -> None:
    client = TestClient(_demo_app())
    assert client.get("/api/v1/aag/status").status_code == 200
    assert client.get("/api/v1/aag/connection").status_code == 200
    blocked = client.put("/api/v1/aag/connection", json={"provider": "none"})
    assert blocked.status_code == 403
