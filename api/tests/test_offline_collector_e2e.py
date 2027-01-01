"""Offline collector e2e: download → bundle → import against the real DB (R&D §3.3.2)."""

import base64
import gzip
import hashlib
import io
import json
import re
import tarfile
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import CheckResult, Credential, CredentialType, Host, Job, UserRole
from secaudit_core.enums import CheckStatus, ExecutionType, ScriptKind
from secaudit_core.models import CheckScript, JobRun, Profile

USER = "admin"


@pytest.fixture()
def admin_headers(client):
    token = create_local_token(USER, [UserRole.ADMIN.value], local_source="fixture")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def relay_token(monkeypatch):
    monkeypatch.setattr(settings, "relay_api_token", "unused")


def _seed(suffix: str):
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        package = {
            "description.json": b"{}",
            "audit.sh": b"echo '{\"tech_name\": \"R1\", \"status\": \"pass\", \"message\": \"ok\"}'\n",
        }
        profile = Profile(profile_name=f"collector-e2e-profile-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(
            name=f"collector-e2e-known-{suffix}",
            hostname=f"known-{suffix}.example.test",
            os_type="linux",
            is_active=True,
        )
        db.add(host)
        db.flush()
        job = Job(
            name=f"collector-e2e-job-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        db.add(job)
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
        ids = {
            "profile_id": profile.id,
            "known_host_id": host.id,
            "job_id": job.id,
            "engine": engine,
            "package": package,
        }
    return ids


def _cleanup(ids, run_id=None):
    engine = ids["engine"]
    with Session(engine) as db:
        # Every job tied to the profile: the seeded one and the system
        # "Offline import - ..." job the import creates.
        jobs = list(
            db.execute(select(Job).where(Job.profile_id == ids["profile_id"])).scalars()
        )
        for job in jobs:
            for run in db.execute(
                select(JobRun).where(JobRun.job_id == job.id)
            ).scalars():
                for row in db.execute(
                    select(CheckResult).where(CheckResult.job_run_id == run.id)
                ).scalars():
                    db.delete(row)
                db.delete(run)
            db.delete(job)
        if run_id is not None:
            for row in db.execute(
                select(CheckResult).where(CheckResult.job_run_id == run_id)
            ).scalars():
                db.delete(row)
            run = db.get(
                JobRun, run_id
            )
            if run is not None:
                db.delete(run)
        for host_id in (ids.get("known_host_id"), ids.get("adhoc_host_id")):
            if host_id is None:
                continue
            host = db.get(Host, host_id)
            if host is not None:
                db.delete(host)
        from secaudit_core.models import CheckScript

        for row in db.execute(
            select(CheckScript).where(CheckScript.profile_id == ids["profile_id"])
        ).scalars():
            db.delete(row)
        profile = db.get(Profile, ids["profile_id"])
        if profile is not None:
            db.delete(profile)
        db.commit()
        engine.dispose()


def _collector_meta(content: str) -> dict:
    match = re.search(r"SECAUDIT_COLLECTOR_META='(.*)'", content)
    assert match, "collector meta header missing"
    return json.loads(match.group(1).replace("\\u0027", "'"))


def _tar_members(blob: bytes) -> dict[str, bytes]:
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz:
        raw = gz.read()
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            handle = archive.extractfile(member)
            if handle is not None:
                files[member.name] = handle.read()
    return files


def _results_archive(bundle: dict) -> bytes:
    payload = json.dumps(bundle).encode("utf-8")
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        info = tarfile.TarInfo("bundle.json")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as gz:
        gz.write(tar_buffer.getvalue())
    return out.getvalue()


def test_offline_collector_download_import_and_guards(
    client, admin_headers, monkeypatch, tmp_path
):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix)
    profile_id = ids["profile_id"]
    run_id = None
    created_host_id = None
    try:
        # Point the profile package at a real directory with the audit script.
        package_dir = tmp_path / "pkg"
        package_dir.mkdir()
        for name, content in ids["package"].items():
            (package_dir / name).write_bytes(content)
        engine = create_engine(settings.database_url_sync)
        with Session(engine) as db:
            profile = db.get(Profile, profile_id)
            profile.package_path = str(package_dir)
            db.commit()

        # 1. Download the signed Linux collector archive (launcher + scripts).
        download = client.get(
            f"/api/v1/profiles/{profile_id}/collector/download?os=linux",
            headers=admin_headers,
        )
        assert download.status_code == 200, download.content[:200]
        assert "secaudit-collector-" in download.headers["content-disposition"]
        assert download.headers["content-disposition"].endswith('.tar.gz"')
        packed = _tar_members(download.content)
        assert packed["run.sh"].startswith(b"#!/bin/sh")
        assert packed["scripts/audit.sh"] == ids["package"]["audit.sh"]
        assert "scripts/description.json" not in packed
        meta = _collector_meta(packed["run.sh"].decode("utf-8"))

        # Deterministic rebuild: downloading again yields the same payload hash.
        again = client.get(
            f"/api/v1/profiles/{profile_id}/collector/download?os=linux",
            headers=admin_headers,
        )
        again_launcher = _tar_members(again.content)["run.sh"].decode("utf-8")
        assert _collector_meta(again_launcher)["payload_sha256"] == meta["payload_sha256"]

        # 2. Simulate the isolated host: build the bundle exactly as the collector would.
        script_output = (
            '{"tech_name": "R1", "status": "pass", "message": "ok-' + suffix + '"}'
        )
        raw = script_output
        results_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        bundle = {
            "schema": "secaudit-bundle/1",
            "profile_id": profile_id,
            "version_id": None,
            "profile_version": None,
            "os": "linux",
            "hostname": f"airgapped-{suffix}.example.test",
            "os_details": "Linux 5.15.0 generic",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "results_sha256": results_sha,
            "collector_payload_sha256": meta["payload_sha256"],
            "collector_signature": meta["signature"],
            "script_outputs": [{"script_file": "audit.sh", "output": script_output}],
        }
        # 3. Import the results archive the launcher writes.
        imported = client.post(
            f"/api/v1/profiles/{profile_id}/collector/import?confirm_new_host=true",
            content=_results_archive(bundle),
            headers={**admin_headers, "Content-Type": "application/octet-stream"},
        )
        assert imported.status_code == 200, imported.text
        summary = imported.json()
        assert summary["host_created"] is True
        assert summary["status"] == "completed"
        assert summary["results_count"] == 1
        # A legacy bundle without an enrollment is accepted but marked unverified.
        assert summary["ingress"] == "collector_unverified"
        run_id = summary["run_id"]
        created_host_id = summary["host_id"]
        ids["adhoc_host_id"] = summary["host_id"]

        # 3b. The runs listing filter exposes collector runs (Operations → Offline jobs).
        runs_filter = client.get(
            "/api/v1/jobs/runs?subset_kind=collector",
            headers=admin_headers,
        )
        assert runs_filter.status_code == 200
        assert runs_filter.json()["total"] >= 1

        engine = create_engine(settings.database_url_sync)
        with Session(engine) as db:
            host = db.get(Host, summary["host_id"])
            assert host is not None and host.is_ephemeral is True
            assert host.hostname == f"airgapped-{suffix}.example.test"
            rows = list(
                db.execute(select(CheckResult).where(CheckResult.job_run_id == run_id)).scalars()
            )
            assert len(rows) == 1 and rows[0].rule_tech_name == "R1"

        # 3c. Replay guard: the same bundle must not be imported twice.
        replay = client.post(
            f"/api/v1/profiles/{profile_id}/collector/import?confirm_new_host=true",
            content=_results_archive(bundle),
            headers={**admin_headers, "Content-Type": "application/octet-stream"},
        )
        assert replay.status_code == 409, replay.text
        assert "already imported" in replay.text

        # 4. Guard: tampered results (hash recomputed but signature/payload unchanged)
        #    is accepted at the hash layer only when the hash matches — flipping a
        #    result WITHOUT recomputing the hash must be rejected.
        tampered = dict(bundle)
        tampered["script_outputs"] = [
            {"script_file": "audit.sh", "output": script_output + "injected"}
        ]
        tampered_response = client.post(
            f"/api/v1/profiles/{profile_id}/collector/import",
            content=json.dumps(tampered).encode("utf-8"),
            headers={**admin_headers, "Content-Type": "application/octet-stream"},
        )
        assert tampered_response.status_code == 400
        assert "hash mismatch" in tampered_response.text

        # 5. Guard: a foreign/rebuilt collector (unknown payload hash) is rejected
        #    before parsing — even with a self-consistent bundle.
        foreign = dict(bundle)
        foreign["collector_payload_sha256"] = hashlib.sha256(b"rebuilt").hexdigest()
        foreign["collector_signature"] = base64.b64encode(b"nope").decode("ascii")
        foreign_response = client.post(
            f"/api/v1/profiles/{profile_id}/collector/import",
            content=json.dumps(foreign).encode("utf-8"),
            headers={**admin_headers, "Content-Type": "application/octet-stream"},
        )
        assert foreign_response.status_code == 400

        # 6. Guard: garbage bundle.
        garbage = client.post(
            f"/api/v1/profiles/{profile_id}/collector/import",
            content=b"not json at all",
            headers={**admin_headers, "Content-Type": "application/octet-stream"},
        )
        assert garbage.status_code == 400
    finally:
        _cleanup(ids, run_id)
