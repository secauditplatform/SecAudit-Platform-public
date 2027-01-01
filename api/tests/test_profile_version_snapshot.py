"""Profile version script snapshot (former R&D 3.1.2): versions capture script hashes,
the script-hashes endpoint reports current files, and the two drift apart when a
script is edited."""

import hashlib
import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import UserRole
from secaudit_core.enums import ExecutionType, ScriptKind
from secaudit_core.models import CheckScript, Profile, ProfileVersion

USER = "admin"
PACKAGE = {
    "description.json": b"{}",
    "audit.sh": b"echo '{\"tech_name\": \"R1\", \"status\": \"pass\"}'\n",
}


@pytest.fixture()
def admin_headers(client):
    token = create_local_token(USER, [UserRole.ADMIN.value], local_source="fixture")
    return {"Authorization": f"Bearer {token}"}


def _seed(suffix: str, tmp_path):
    engine = create_engine(settings.database_url_sync)
    package_dir = tmp_path / f"pkg-{suffix}"
    package_dir.mkdir(parents=True)
    for name, content in PACKAGE.items():
        (package_dir / name).write_bytes(content)
    with Session(engine) as db:
        profile = Profile(profile_name=f"snapshot-{suffix}", package_path=str(package_dir))
        db.add(profile)
        db.flush()
        db.add(
            CheckScript(
                profile_id=profile.id,
                name="audit",
                script_file="audit.sh",
                execution_type=ExecutionType.SSH,
                script_kind=ScriptKind.AUDIT,
            )
        )
        db.commit()
        ids = {"profile_id": profile.id, "package_dir": package_dir, "engine": engine}
    return ids


def _cleanup(ids):
    engine = ids["engine"]
    with Session(engine) as db:
        for row in db.execute(
            ProfileVersion.__table__.select().where(
                ProfileVersion.profile_id == ids["profile_id"]
            )
        ).mappings():
            version = db.get(ProfileVersion, row["id"])
            if version is not None:
                db.delete(version)
        for row in db.execute(
            CheckScript.__table__.select().where(
                CheckScript.profile_id == ids["profile_id"]
            )
        ).mappings():
            script = db.get(CheckScript, row["id"])
            if script is not None:
                db.delete(script)
        profile = db.get(Profile, ids["profile_id"])
        if profile is not None:
            db.delete(profile)
        db.commit()
        engine.dispose()


def _current_hashes(package_dir) -> dict[str, str]:
    return {
        "audit.sh": hashlib.sha256((package_dir / "audit.sh").read_bytes()).hexdigest()
    }


def test_create_version_writes_script_snapshot(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    try:
        created = client.post(
            f"/api/v1/profiles/{ids['profile_id']}/versions",
            json={"requirement_ids": ["RULE1"], "label": "snapshot-test", "activate": False},
            headers=admin_headers,
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["script_snapshot"] == _current_hashes(ids["package_dir"])

        # The version detail endpoint exposes the same snapshot.
        detail = client.get(
            f"/api/v1/profiles/{ids['profile_id']}/versions/{body['id']}",
            headers=admin_headers,
        )
        assert detail.status_code == 200
        assert detail.json()["script_snapshot"] == body["script_snapshot"]
    finally:
        _cleanup(ids)


def test_script_hashes_endpoint_tracks_current_files(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    try:
        created = client.post(
            f"/api/v1/profiles/{ids['profile_id']}/versions",
            json={"requirement_ids": ["RULE1"], "label": "drift-test", "activate": False},
            headers=admin_headers,
        )
        assert created.status_code == 201
        snapshot = created.json()["script_snapshot"]

        # In sync: current hashes match the version snapshot.
        before = client.get(
            f"/api/v1/profiles/{ids['profile_id']}/script-hashes", headers=admin_headers
        )
        assert before.status_code == 200
        assert before.json()["hashes"] == snapshot

        # The script file changes: current hashes drift away from the snapshot.
        (ids["package_dir"] / "audit.sh").write_bytes(b"echo edited\n")
        after = client.get(
            f"/api/v1/profiles/{ids['profile_id']}/script-hashes", headers=admin_headers
        )
        assert after.status_code == 200
        assert after.json()["hashes"] != snapshot
        assert (
            after.json()["hashes"]["audit.sh"]
            == hashlib.sha256(b"echo edited\n").hexdigest()
        )
    finally:
        _cleanup(ids)


def test_version_snapshot_captures_content_not_pointer(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    try:
        # Two versions created around a script edit hold different hashes.
        first = client.post(
            f"/api/v1/profiles/{ids['profile_id']}/versions",
            json={"requirement_ids": ["RULE1"], "label": "before", "activate": False},
            headers=admin_headers,
        )
        (ids["package_dir"] / "audit.sh").write_bytes(b"echo second\n")
        second = client.post(
            f"/api/v1/profiles/{ids['profile_id']}/versions",
            json={"requirement_ids": ["RULE1"], "label": "after", "activate": False},
            headers=admin_headers,
        )
        assert first.status_code == 201 and second.status_code == 201
        before = first.json()["script_snapshot"]["audit.sh"]
        after = second.json()["script_snapshot"]["audit.sh"]
        assert before == hashlib.sha256(PACKAGE["audit.sh"]).hexdigest()
        assert after == hashlib.sha256(b"echo second\n").hexdigest()
        assert before != after
    finally:
        _cleanup(ids)
