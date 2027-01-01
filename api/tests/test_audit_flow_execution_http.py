"""HTTP AuditFlow credentials, host patch, reprobe, execute, and compare."""

import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from secaudit_core.enums import AuditFlowStatus
from secaudit_core.models import AuditFlowHost, AuditFlowRun


async def _commit_only(db, *, outbox_id, pending_entity):
    await db.commit()
    await db.refresh(pending_entity)


async def _no_dispatch(*_a, **_k):
    return None


@pytest.fixture
def no_flow_dispatch(monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.audit_flow.commit_and_try_dispatch", _commit_only)
    monkeypatch.setattr("app.api.v1.routers.audit_flow.append_audit_flow_log", lambda *_a, **_k: None)
    monkeypatch.setattr("app.api.v1.routers.audit_flow.try_dispatch_outbox_immediate", _no_dispatch)
    monkeypatch.setattr("app.api.v1.routers.audit_flow.enqueue_reprobe", _no_dispatch)


def _ready_run(suffix: str, ip: str) -> tuple[object, int, int]:
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        run = AuditFlowRun(status=AuditFlowStatus.READY, targets_json=[ip], hosts_found=1)
        db.add(run)
        db.flush()
        host = AuditFlowHost(run_id=run.id, ip_address=ip, hostname=f"af-{suffix}")
        db.add(host)
        db.commit()
        return engine, run.id, host.id


def test_audit_flow_credentials_patch_reprobe_execute_and_compare(
    client, admin_headers, no_flow_dispatch
):
    suffix = uuid.uuid4().hex[:8]
    created = client.post(
        "/api/v1/audit-flow/runs",
        headers=admin_headers,
        json={"targets": ["10.7.7.7"], "credentials": [], "save_to_inventory": False},
    )
    assert created.status_code == 201, created.text
    pending_id = created.json()["id"]

    blocked = client.patch(
        f"/api/v1/audit-flow/runs/{pending_id}/hosts",
        headers=admin_headers,
        json={"hosts": [{"id": 1, "selected": False}]},
    )
    assert blocked.status_code == 409, blocked.text

    engine, run_id, host_id = _ready_run(suffix, "10.7.7.8")
    engine2, other_id, _other_host = _ready_run(f"{suffix}b", "10.7.7.9")
    try:
        added = client.post(
            f"/api/v1/audit-flow/runs/{run_id}/credentials",
            headers=admin_headers,
            json={
                "credential_type": "ssh_password",
                "username": "ops",
                "secret": "secret",
                "label": "lab",
            },
        )
        assert added.status_code == 200, added.text
        detail = client.get(f"/api/v1/audit-flow/runs/{run_id}", headers=admin_headers)
        assert detail.status_code == 200, detail.text
        assert detail.json()["credentials"], detail.text

        cred = client.post(
            "/api/v1/credentials",
            headers=admin_headers,
            json={
                "name": f"af-cat-{suffix}",
                "credential_type": "ssh_password",
                "username": "ops",
                "secret": "secret",
            },
        )
        assert cred.status_code == 201, cred.text
        cred_id = cred.json()["id"]

        catalog = client.post(
            f"/api/v1/audit-flow/runs/{run_id}/credentials/from-catalog",
            headers=admin_headers,
            json={"credential_id": cred_id},
        )
        assert catalog.status_code == 200, catalog.text

        patched = client.patch(
            f"/api/v1/audit-flow/runs/{run_id}/hosts",
            headers=admin_headers,
            json={"hosts": [{"id": host_id, "selected": False}]},
        )
        assert patched.status_code == 200, patched.text

        reprobe = client.post(
            f"/api/v1/audit-flow/runs/{run_id}/reprobe",
            headers=admin_headers,
            json={},
        )
        assert reprobe.status_code in {200, 409}, reprobe.text

        executed = client.post(
            f"/api/v1/audit-flow/runs/{run_id}/execute",
            headers=admin_headers,
        )
        assert executed.status_code == 200, executed.text
        assert executed.json()["status"] in {"running", "completed"}

        compared = client.get(
            "/api/v1/audit-flow/runs/compare",
            headers=admin_headers,
            params={"left_run_id": run_id, "right_run_id": other_id},
        )
        assert compared.status_code == 200, compared.text
        assert "summary" in compared.json()
        assert "items" in compared.json()

        same = client.get(
            "/api/v1/audit-flow/runs/compare",
            headers=admin_headers,
            params={"left_run_id": run_id, "right_run_id": run_id},
        )
        assert same.status_code == 400
    finally:
        client.delete(f"/api/v1/audit-flow/runs/{pending_id}", headers=admin_headers)
        client.delete(f"/api/v1/audit-flow/runs/{run_id}", headers=admin_headers)
        client.delete(f"/api/v1/audit-flow/runs/{other_id}", headers=admin_headers)
        if "cred_id" in locals():
            client.delete(f"/api/v1/credentials/{cred_id}", headers=admin_headers)
        engine.dispose()
        engine2.dispose()
