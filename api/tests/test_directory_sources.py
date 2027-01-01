"""Directory source API keeps the bind password out of responses."""

from secaudit_core.directory_discovery import DirectoryProbeResult


def test_create_directory_source_hides_password(client, auth_headers):
    created = client.post(
        "/api/v1/directory/sources",
        headers=auth_headers,
        json={
            "name": "Corp AD",
            "server": "dc.corp.local",
            "port": 389,
            "use_ssl": False,
            "start_tls": True,
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "bind_password": "s3cret-token",
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["has_bind_password"] is True
    assert "s3cret-token" not in created.text
    assert "encrypted_bind_password" not in body
    source_id = body["id"]

    listed = client.get("/api/v1/directory/sources", headers=auth_headers)
    assert listed.status_code == 200
    assert any(item["id"] == source_id for item in listed.json())

    deleted = client.delete(f"/api/v1/directory/sources/{source_id}", headers=auth_headers)
    assert deleted.status_code == 204


def test_directory_server_rejects_ldap_url(client, auth_headers):
    response = client.post(
        "/api/v1/directory/sources",
        headers=auth_headers,
        json={
            "name": "Bad",
            "server": "ldap://dc.corp.local",
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "bind_password": "s3cret-token",
        },
    )
    assert response.status_code == 422
    assert "s3cret-token" not in response.text


async def _commit_only(db, *, outbox_id, pending_entity):
    await db.commit()
    await db.refresh(pending_entity)


def test_directory_sync_start_and_list(client, auth_headers, monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.directory.commit_and_try_dispatch", _commit_only)
    created = client.post(
        "/api/v1/directory/sources",
        headers=auth_headers,
        json={
            "name": "Corp AD sync",
            "server": "dc.corp.local",
            "port": 389,
            "use_ssl": False,
            "start_tls": True,
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "bind_password": "s3cret-token",
        },
    )
    assert created.status_code == 201, created.text
    source_id = created.json()["id"]
    try:
        started = client.post(f"/api/v1/directory/sources/{source_id}/sync", headers=auth_headers)
        assert started.status_code == 201, started.text
        listed = client.get("/api/v1/directory/syncs", headers=auth_headers)
        assert listed.status_code == 200, listed.text
        assert any(item["id"] == started.json()["id"] for item in listed.json())
    finally:
        client.delete(f"/api/v1/directory/sources/{source_id}", headers=auth_headers)


def test_directory_probe_uses_supplied_password(client, auth_headers, monkeypatch):
    seen: dict = {}

    def fake_probe(bind):
        seen["password"] = bind.password
        seen["repr"] = repr(bind)
        return DirectoryProbeResult(computers=1, sample=["WS01 (ws01.corp.local)"])

    monkeypatch.setattr("app.api.v1.routers.directory.probe_directory", fake_probe)
    response = client.post(
        "/api/v1/directory/sources/test",
        headers=auth_headers,
        json={
            "server": "dc.corp.local",
            "base_dn": "DC=corp,DC=local",
            "bind_dn": "CN=svc,DC=corp,DC=local",
            "bind_password": "s3cret-token",
        },
    )
    assert response.status_code == 200, response.text
    assert seen["password"] == "s3cret-token"
    assert "s3cret-token" not in seen["repr"]
    assert "s3cret-token" not in response.text
    assert response.json()["sample"] == ["WS01 (ws01.corp.local)"]
