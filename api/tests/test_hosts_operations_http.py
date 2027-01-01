"""HTTP host tags, summary, bulk delete/classify, CSV import, preflight, and SSH fingerprint."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from secaudit_core.models import Host


def _seed_host(suffix: str, *, os_type: str = "linux") -> tuple[object, int]:
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        host = Host(
            name=f"ops-{suffix}",
            hostname=f"ops-{suffix}.example.test",
            os_type=os_type,
            is_active=True,
        )
        db.add(host)
        db.commit()
        return engine, host.id


def _drop_host(engine, host_id: int) -> None:
    with Session(engine) as db:
        host = db.get(Host, host_id)
        if host is not None:
            db.delete(host)
            db.commit()
    engine.dispose()


def test_host_tags_summary_bulk_and_csv(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    created = client.post(
        "/api/v1/hosts",
        headers=admin_headers,
        json={"name": f"tag-{suffix}", "hostname": f"tag-{suffix}.example.test", "os_type": "linux"},
    )
    assert created.status_code == 201, created.text
    host_id = created.json()["id"]
    try:
        tagged = client.put(
            f"/api/v1/hosts/{host_id}/tags",
            headers=admin_headers,
            json={"tag_names": ["lab", "edge"]},
        )
        assert tagged.status_code == 200, tagged.text
        assert set(tagged.json()["tags"]) == {"lab", "edge"}

        tags = client.get("/api/v1/hosts/tags", headers=admin_headers)
        assert tags.status_code == 200, tags.text
        names = {item["name"] for item in tags.json()}
        assert {"lab", "edge"} <= names

        summary = client.get("/api/v1/hosts/summary", headers=admin_headers)
        assert summary.status_code == 200, summary.text
        assert summary.json()["total"] >= 1

        classified = client.post(
            "/api/v1/hosts/bulk-classify",
            headers=admin_headers,
            json={"host_ids": [host_id], "site": "dc1", "environment": "lab", "criticality": "high"},
        )
        assert classified.status_code == 200, classified.text
        assert host_id in classified.json()["updated"]

        preview = client.post(
            "/api/v1/hosts/import/csv",
            headers=admin_headers,
            files={"file": ("hosts.csv", f"hostname,ip\ncsv-{suffix},10.8.8.8\n", "text/csv")},
        )
        assert preview.status_code == 200, preview.text
        assert preview.json()["apply"] is False
        assert preview.json()["created"] >= 1

        deleted = client.post(
            "/api/v1/hosts/bulk-delete",
            headers=admin_headers,
            json={"host_ids": [host_id]},
        )
        assert deleted.status_code == 200, deleted.text
        assert host_id in deleted.json()["deleted"]
        host_id = None
    finally:
        if host_id is not None:
            client.delete(f"/api/v1/hosts/{host_id}", headers=admin_headers)


def test_host_and_credential_preflight(client, admin_headers, monkeypatch):
    async def fake_probe(host_id, credential_id=None):
        return {
            "ok": True,
            "target": f"host-{host_id}",
            "credential_id": credential_id,
            "platform": "linux",
            "checks": [{"name": "tcp", "status": "ok", "detail": None}],
            "duration_ms": 4,
            "error": None,
        }

    monkeypatch.setattr("app.services.preflight.dispatch_host_probe", fake_probe)
    suffix = uuid.uuid4().hex[:8]
    host = client.post(
        "/api/v1/hosts",
        headers=admin_headers,
        json={"name": f"pf-{suffix}", "hostname": f"pf-{suffix}.example.test", "os_type": "linux"},
    )
    assert host.status_code == 201, host.text
    host_id = host.json()["id"]
    cred = client.post(
        "/api/v1/credentials",
        headers=admin_headers,
        json={
            "name": f"pf-cred-{suffix}",
            "credential_type": "ssh_password",
            "username": "ops",
            "secret": "secret",
        },
    )
    assert cred.status_code == 201, cred.text
    cred_id = cred.json()["id"]
    try:
        probed = client.post(f"/api/v1/hosts/{host_id}/preflight", headers=admin_headers)
        assert probed.status_code == 200, probed.text
        assert probed.json()["ok"] is True

        cred_probe = client.post(
            f"/api/v1/credentials/{cred_id}/preflight",
            headers=admin_headers,
            json={"host_id": host_id},
        )
        assert cred_probe.status_code == 200, cred_probe.text
        assert cred_probe.json()["credential_id"] == cred_id
    finally:
        client.delete(f"/api/v1/hosts/{host_id}", headers=admin_headers)
        client.delete(f"/api/v1/credentials/{cred_id}", headers=admin_headers)


def test_scan_ssh_fingerprint_saves_and_rejects_windows(client, admin_headers, monkeypatch):
    def fake_scan(hostname, port, timeout=None):
        return "SHA256:testhostkey", f"{hostname} ssh-ed25519 AAAATEST"

    monkeypatch.setattr("secaudit_core.ssh_fingerprint.scan_ssh_host_key", fake_scan)
    suffix = uuid.uuid4().hex[:8]
    linux_engine, linux_id = _seed_host(f"lin-{suffix}", os_type="linux")
    win_engine, win_id = _seed_host(f"win-{suffix}", os_type="windows")
    try:
        scanned = client.post(
            f"/api/v1/hosts/{linux_id}/scan-ssh-fingerprint",
            headers=admin_headers,
        )
        assert scanned.status_code == 200, scanned.text
        assert scanned.json()["fingerprint"] == "SHA256:testhostkey"
        assert scanned.json()["saved"] is True

        rejected = client.post(
            f"/api/v1/hosts/{win_id}/scan-ssh-fingerprint",
            headers=admin_headers,
        )
        assert rejected.status_code == 400, rejected.text
    finally:
        _drop_host(linux_engine, linux_id)
        _drop_host(win_engine, win_id)
