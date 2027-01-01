"""HTTP profile import from an uploaded package."""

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


def test_import_upload_creates_profile(client, admin_headers):
    name = f"HttpImport-{uuid.uuid4().hex[:8]}"
    response = client.post(
        "/api/v1/profiles/import/upload",
        headers=admin_headers,
        files={"files": (f"{name}.zip", _package_zip(name), "application/zip")},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["profile_name"] == name
    profile_id = body["id"]

    listed = client.get("/api/v1/profiles", headers=admin_headers)
    assert listed.status_code == 200
    assert any(item["id"] == profile_id for item in listed.json())

    deleted = client.delete(
        f"/api/v1/profiles/{profile_id}?cascade=true",
        headers=admin_headers,
    )
    assert deleted.status_code == 204, deleted.text


def test_import_upload_rejects_auditor(client):
    from app.core.auth import create_local_token
    from app.models import UserRole

    token = create_local_token("auditor", [UserRole.AUDITOR.value], local_source="fixture")
    response = client.post(
        "/api/v1/profiles/import/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"files": ("x.zip", _package_zip("Nope"), "application/zip")},
    )
    assert response.status_code == 403
