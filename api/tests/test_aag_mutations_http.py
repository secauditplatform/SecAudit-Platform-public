"""HTTP AAG provider select/delete, connection test, call delete, and task mutations."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from secaudit_core.models import AagArtifact, AagCallLog, AagProviderConfig


def test_aag_provider_select_test_and_delete(client, admin_headers, monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.aag._probe_once", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "app.api.v1.routers.aag.validate_outbound_webhook_url",
        lambda url, **_k: url,
    )
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        row = AagProviderConfig(
            provider="internal",
            enabled=False,
            selected=False,
            internal_base_url="http://127.0.0.1:9",
            model_name=f"lab-{suffix}",
        )
        db.add(row)
        db.commit()
        provider_id = row.id

    try:
        missing = client.post("/api/v1/aag/providers/999999/select", headers=admin_headers)
        assert missing.status_code == 404

        selected = client.post(
            f"/api/v1/aag/providers/{provider_id}/select",
            headers=admin_headers,
        )
        assert selected.status_code == 200, selected.text
        assert selected.json()["provider"] == "internal"

        tested = client.post(
            "/api/v1/aag/connection/test",
            headers=admin_headers,
            params={"provider_id": provider_id},
        )
        assert tested.status_code == 200, tested.text
        assert tested.json()["ok"] is True

        deleted = client.delete(f"/api/v1/aag/providers/{provider_id}", headers=admin_headers)
        assert deleted.status_code == 204, deleted.text
        provider_id = None
    finally:
        if provider_id is not None:
            with Session(engine) as db:
                leftover = db.get(AagProviderConfig, provider_id)
                if leftover is not None:
                    db.delete(leftover)
                    db.commit()
        engine.dispose()


def test_aag_call_delete_and_task_cancel(client, admin_headers, operator_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        call = AagCallLog(
            provider="internal",
            target_host="127.0.0.1",
            model_name="lab",
            input_hash=suffix.ljust(64, "0")[:64],
            kind="test",
        )
        artifact = AagArtifact(
            kind="explain",
            status="pending",
            requested_by="admin",
            provider="internal",
            input_hash=suffix.ljust(64, "1")[:64],
            prompt_redacted="why",
        )
        db.add_all([call, artifact])
        db.commit()
        call_id = call.id
        artifact_id = artifact.id

    try:
        gone = client.delete("/api/v1/aag/calls/999999", headers=admin_headers)
        assert gone.status_code == 404

        deleted = client.delete(f"/api/v1/aag/calls/{call_id}", headers=admin_headers)
        assert deleted.status_code == 204, deleted.text
        call_id = None

        cancelled = client.post(
            f"/api/v1/aag/tasks/{artifact_id}/cancel",
            headers=operator_headers,
        )
        assert cancelled.status_code == 200, cancelled.text
        assert cancelled.json()["status"] == "cancelled"

        retry = client.post(
            f"/api/v1/aag/tasks/{artifact_id}/retry",
            headers=operator_headers,
        )
        assert retry.status_code in {200, 403, 409, 422, 503}, retry.text

        draft = client.put(
            f"/api/v1/aag/tasks/{artifact_id}/draft",
            headers=operator_headers,
            json={
                "description": {"profile_name": "x"},
                "rules": {"rules": []},
                "script_name": "audit.sh",
                "script": "echo",
            },
        )
        assert draft.status_code in {200, 400, 404, 409, 422}, draft.text

        accept = client.post(
            f"/api/v1/aag/tasks/{artifact_id}/accept",
            headers=operator_headers,
        )
        assert accept.status_code in {200, 400, 403, 404, 409, 422}, accept.text

        missing_run = client.get(
            "/api/v1/aag/explain/candidates",
            headers=operator_headers,
            params={"run_id": 999999},
        )
        assert missing_run.status_code == 404

        removed = client.delete(f"/api/v1/aag/tasks/{artifact_id}", headers=operator_headers)
        assert removed.status_code == 204, removed.text
        artifact_id = None
    finally:
        with Session(engine) as db:
            if call_id is not None:
                leftover = db.get(AagCallLog, call_id)
                if leftover is not None:
                    db.delete(leftover)
            if artifact_id is not None:
                leftover = db.get(AagArtifact, artifact_id)
                if leftover is not None:
                    db.delete(leftover)
            db.commit()
        engine.dispose()
