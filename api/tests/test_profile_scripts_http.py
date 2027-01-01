"""HTTP category seed, profile catalog stream, bulk import/disable, applicability, script editor."""

import io
import json
import uuid
import zipfile


def _package_zip(profile_name: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(
            "description.json",
            json.dumps(
                {
                    "profile_name": profile_name,
                    "version": "1.0",
                    "os": {"name": "Linux", "vendor": "Test", "version": "12"},
                    "profile_rules": "profile_rules.json",
                }
            ),
        )
        archive.writestr(
            "profile_rules.json",
            json.dumps(
                {
                    "version": 1,
                    "format": "secaudit.profile_rules",
                    "rules": [
                        {
                            "num": "1",
                            "requirement_id": "RULE0001",
                            "title": "summary",
                            "criticality": "LOW",
                            "check_script": "audit",
                            "match_pattern": "RULE1=(.*)",
                        }
                    ],
                }
            ),
        )
        archive.writestr("audit.sh", "#!/bin/bash\necho RULE1=PASS: ok\n")
    return buf.getvalue()


def test_categories_seed(client, admin_headers):
    seeded = client.post("/api/v1/categories/seed", headers=admin_headers)
    assert seeded.status_code == 200, seeded.text
    assert isinstance(seeded.json(), list)
    assert seeded.json()


def test_profile_catalog_bulk_scripts_and_applicability(client, admin_headers):
    name = f"ScriptEdit-{uuid.uuid4().hex[:8]}"
    imported = client.post(
        "/api/v1/profiles/import/upload",
        headers=admin_headers,
        files={"files": (f"{name}.zip", _package_zip(name), "application/zip")},
    )
    assert imported.status_code == 201, imported.text
    profile_id = imported.json()["id"]
    try:
        stream = client.get("/api/v1/profiles/catalog/stream", headers=admin_headers)
        assert stream.status_code == 200, stream.text
        assert '"type": "done"' in stream.text or '"type":"done"' in stream.text

        bulk = client.post(
            "/api/v1/profiles/import/bulk",
            headers=admin_headers,
            json={"package_paths": ["missing-package-path"], "skip_existing": True},
        )
        assert bulk.status_code == 200, bulk.text
        assert bulk.json()["errors"] or bulk.json()["skipped"] is not None

        disabled = client.post(
            "/api/v1/profiles/bulk/disable",
            headers=admin_headers,
            json={"profile_ids": [profile_id]},
        )
        assert disabled.status_code == 200, disabled.text
        assert profile_id in disabled.json()["succeeded"]

        enabled = client.post(
            "/api/v1/profiles/bulk/enable",
            headers=admin_headers,
            json={"profile_ids": [profile_id]},
        )
        assert enabled.status_code == 200, enabled.text

        host = client.post(
            "/api/v1/hosts",
            headers=admin_headers,
            json={"name": f"app-{name}", "hostname": f"app-{name}.example.test", "os_type": "linux"},
        )
        assert host.status_code == 201, host.text
        host_id = host.json()["id"]
        try:
            preview = client.post(
                f"/api/v1/profiles/{profile_id}/applicability",
                headers=admin_headers,
                json={"host_ids": [host_id]},
            )
            assert preview.status_code == 200, preview.text
        finally:
            client.delete(f"/api/v1/hosts/{host_id}", headers=admin_headers)

        detail = client.get(f"/api/v1/profiles/{profile_id}", headers=admin_headers)
        assert detail.status_code == 200, detail.text
        scripts = detail.json().get("check_scripts") or []
        assert scripts
        script_id = scripts[0]["id"]

        content = client.get(
            f"/api/v1/profiles/{profile_id}/scripts/{script_id}/content",
            headers=admin_headers,
        )
        assert content.status_code == 200, content.text
        assert "RULE1=PASS" in content.json()["content"]

        updated = client.put(
            f"/api/v1/profiles/{profile_id}/scripts/{script_id}/content",
            headers=admin_headers,
            json={"content": "#!/bin/bash\necho RULE1=FAIL: edited\n"},
        )
        assert updated.status_code == 200, updated.text
        assert "edited" in updated.json()["content"]
    finally:
        client.delete(f"/api/v1/profiles/{profile_id}?cascade=true", headers=admin_headers)
