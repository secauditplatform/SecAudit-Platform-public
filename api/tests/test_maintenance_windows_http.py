"""HTTP CRUD for remediation maintenance windows."""


def test_maintenance_window_crud(client, admin_headers, operator_headers):
    denied = client.post(
        "/api/v1/maintenance-windows",
        headers=operator_headers,
        json={"site": "msk", "environment": "prod"},
    )
    assert denied.status_code == 403

    created = client.post(
        "/api/v1/maintenance-windows",
        headers=admin_headers,
        json={
            "site": "msk",
            "environment": "prod",
            "days_of_week": "0,1,2,3,4",
            "start_time": "01:00",
            "end_time": "05:00",
            "tz": "UTC",
            "enabled": True,
        },
    )
    assert created.status_code == 201, created.text
    window_id = created.json()["id"]
    try:
        listed = client.get("/api/v1/maintenance-windows", headers=operator_headers)
        assert listed.status_code == 200, listed.text
        assert any(item["id"] == window_id for item in listed.json())

        updated = client.put(
            f"/api/v1/maintenance-windows/{window_id}",
            headers=admin_headers,
            json={"enabled": False},
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["enabled"] is False
    finally:
        deleted = client.delete(f"/api/v1/maintenance-windows/{window_id}", headers=admin_headers)
        assert deleted.status_code == 204
