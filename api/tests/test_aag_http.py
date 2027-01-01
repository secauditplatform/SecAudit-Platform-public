"""HTTP AAG status, usage, calls, and task gates while the contour is off."""


def test_aag_read_endpoints_and_task_blocked_when_off(client, admin_headers, operator_headers):
    status = client.get("/api/v1/aag/status", headers=operator_headers)
    assert status.status_code == 200, status.text
    assert "enabled" in status.json()

    providers = client.get("/api/v1/aag/providers", headers=admin_headers)
    assert providers.status_code == 200, providers.text
    assert isinstance(providers.json(), list)

    usage = client.get("/api/v1/aag/usage", headers=admin_headers)
    assert usage.status_code == 200, usage.text

    calls = client.get("/api/v1/aag/calls", headers=admin_headers)
    assert calls.status_code == 200, calls.text
    assert "items" in calls.json()

    tasks = client.get("/api/v1/aag/tasks", headers=operator_headers)
    assert tasks.status_code == 200, tasks.text
    assert "items" in tasks.json()

    blocked = client.post(
        "/api/v1/aag/tasks",
        headers=operator_headers,
        json={"kind": "explain", "prompt": "why did this fail", "run_id": 1},
    )
    assert blocked.status_code in {403, 404, 422, 503}, blocked.text

    forbidden = client.get("/api/v1/aag/usage", headers=operator_headers)
    assert forbidden.status_code == 403
