"""HTTP AuditFlow run and template lifecycle without starting nmap."""

import uuid

import pytest


async def _commit_only(db, *, outbox_id, pending_entity):
    await db.commit()
    await db.refresh(pending_entity)


@pytest.fixture
def no_scan_dispatch(monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.audit_flow.commit_and_try_dispatch", _commit_only)
    monkeypatch.setattr("app.api.v1.routers.audit_flow.append_audit_flow_log", lambda *_a, **_k: None)


def test_audit_flow_run_create_list_cancel_delete(client, admin_headers, no_scan_dispatch):
    created = client.post(
        "/api/v1/audit-flow/runs",
        headers=admin_headers,
        json={"targets": ["10.9.9.9"], "credentials": [], "save_to_inventory": False},
    )
    assert created.status_code == 201, created.text
    run_id = created.json()["id"]

    listed = client.get("/api/v1/audit-flow/runs", headers=admin_headers)
    assert listed.status_code == 200, listed.text
    assert any(item["id"] == run_id for item in listed.json())

    detail = client.get(f"/api/v1/audit-flow/runs/{run_id}", headers=admin_headers)
    assert detail.status_code == 200, detail.text

    cancelled = client.post(f"/api/v1/audit-flow/runs/{run_id}/cancel", headers=admin_headers)
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"

    deleted = client.delete(f"/api/v1/audit-flow/runs/{run_id}", headers=admin_headers)
    assert deleted.status_code == 204


def test_audit_flow_template_crud_and_run(client, admin_headers, no_scan_dispatch):
    name = f"af-http-{uuid.uuid4().hex[:8]}"
    created = client.post(
        "/api/v1/audit-flow/templates",
        headers=admin_headers,
        json={"name": name, "targets": ["10.9.9.8"], "credentials": []},
    )
    assert created.status_code == 201, created.text
    template_id = created.json()["id"]

    fetched = client.get(f"/api/v1/audit-flow/templates/{template_id}", headers=admin_headers)
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["name"] == name

    patched = client.patch(
        f"/api/v1/audit-flow/templates/{template_id}",
        headers=admin_headers,
        json={"description": "lab template"},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["description"] == "lab template"

    launched = client.post(
        f"/api/v1/audit-flow/templates/{template_id}/run",
        headers=admin_headers,
    )
    assert launched.status_code == 201, launched.text
    run_id = launched.json()["id"]
    client.post(f"/api/v1/audit-flow/runs/{run_id}/cancel", headers=admin_headers)
    client.delete(f"/api/v1/audit-flow/runs/{run_id}", headers=admin_headers)

    deleted = client.delete(f"/api/v1/audit-flow/templates/{template_id}", headers=admin_headers)
    assert deleted.status_code == 204
