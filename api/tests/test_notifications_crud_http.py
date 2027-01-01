"""HTTP notification channel get, patch, test, and delete."""

import uuid


def test_notification_channel_crud_and_test(client, admin_headers):
    name = f"hook-{uuid.uuid4().hex[:8]}"
    created = client.post(
        "/api/v1/notifications",
        headers=admin_headers,
        json={
            "name": name,
            "channel_type": "webhook",
            "is_active": True,
            "events": ["job.completed"],
            "secret": "https://example.test/hook",
        },
    )
    assert created.status_code == 201, created.text
    channel_id = created.json()["id"]
    try:
        fetched = client.get(f"/api/v1/notifications/{channel_id}", headers=admin_headers)
        assert fetched.status_code == 200, fetched.text
        assert fetched.json()["name"] == name

        patched = client.patch(
            f"/api/v1/notifications/{channel_id}",
            headers=admin_headers,
            json={"is_active": False, "events": ["job.failed"]},
        )
        assert patched.status_code == 200, patched.text
        assert patched.json()["is_active"] is False

        tested = client.post(
            f"/api/v1/notifications/{channel_id}/test",
            headers=admin_headers,
        )
        assert tested.status_code == 200, tested.text
        assert "sent" in tested.json()
        assert "errors" in tested.json()
    finally:
        deleted = client.delete(f"/api/v1/notifications/{channel_id}", headers=admin_headers)
        assert deleted.status_code == 204, deleted.text

    missing = client.get(f"/api/v1/notifications/{channel_id}", headers=admin_headers)
    assert missing.status_code == 404
