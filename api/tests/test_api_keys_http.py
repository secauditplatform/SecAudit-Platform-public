"""HTTP admin CRUD for scoped API keys."""

import uuid


def test_api_key_http_create_rotate_revoke_delete(client, admin_headers, operator_headers):
    forbidden = client.get("/api/v1/api-keys", headers=operator_headers)
    assert forbidden.status_code == 403

    name = f"ci-{uuid.uuid4().hex[:8]}"
    created = client.post(
        "/api/v1/api-keys",
        headers=admin_headers,
        json={"name": name, "scopes": ["jobs:run", "reports:read"]},
    )
    assert created.status_code == 201, created.text
    body = created.json()
    key_id = body["id"]
    assert body["secret"].startswith("sa_")
    try:
        listed = client.get("/api/v1/api-keys", headers=admin_headers)
        assert listed.status_code == 200, listed.text
        match = next(item for item in listed.json() if item["id"] == key_id)
        assert "secret" not in match

        patched = client.patch(
            f"/api/v1/api-keys/{key_id}",
            headers=admin_headers,
            json={"scopes": ["reports:read"]},
        )
        assert patched.status_code == 200, patched.text
        assert patched.json()["scopes"] == ["reports:read"]

        rotated = client.post(f"/api/v1/api-keys/{key_id}/rotate", headers=admin_headers)
        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["secret"] != body["secret"]

        revoked = client.post(f"/api/v1/api-keys/{key_id}/revoke", headers=admin_headers)
        assert revoked.status_code == 200, revoked.text
        assert revoked.json()["is_active"] is False
    finally:
        deleted = client.delete(f"/api/v1/api-keys/{key_id}", headers=admin_headers)
        assert deleted.status_code == 204, deleted.text
