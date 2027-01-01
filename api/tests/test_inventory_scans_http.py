"""HTTP inventory scan limits, start, stop, and delete."""

import pytest


async def _commit_only(db, *, outbox_id, pending_entity):
    await db.commit()
    await db.refresh(pending_entity)


@pytest.fixture
def no_scan_dispatch(monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.inventory.commit_and_try_dispatch", _commit_only)


def test_inventory_scan_http_lifecycle(client, admin_headers, no_scan_dispatch):
    limits = client.get("/api/v1/inventory/scan-limits", headers=admin_headers)
    assert limits.status_code == 200, limits.text
    assert limits.json()["max_cidr_prefix_len"] >= 8

    created = client.post(
        "/api/v1/inventory/scans",
        headers=admin_headers,
        json={"target": "10.9.9.10", "method": "nmap"},
    )
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    assert created.json()["target"] == "10.9.9.10"

    listed = client.get("/api/v1/inventory/scans", headers=admin_headers)
    assert listed.status_code == 200
    assert any(item["id"] == scan_id for item in listed.json())

    detail = client.get(f"/api/v1/inventory/scans/{scan_id}", headers=admin_headers)
    assert detail.status_code == 200, detail.text

    stopped = client.post(f"/api/v1/inventory/scans/{scan_id}/stop", headers=admin_headers)
    assert stopped.status_code == 200, stopped.text
    assert stopped.json()["status"] == "cancelled"

    deleted = client.delete(f"/api/v1/inventory/scans/{scan_id}", headers=admin_headers)
    assert deleted.status_code == 204
