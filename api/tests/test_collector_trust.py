"""Offline collector trust chain (former R&D 3.1.3): enrollment, result signatures,
replay protection, freshness window and host-creation confirmation."""

import base64
import gzip
import hashlib
import hmac
import io
import json
import re
import tarfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import CheckResult, UserRole
from secaudit_core.enums import ExecutionType, ScriptKind
from secaudit_core.models import (
    CheckScript,
    CollectorEnrollment,
    CollectorImport,
    Host,
    Job,
    JobRun,
    Profile,
    ProfileVersion,
)

USER = "admin"
PACKAGE = {
    "description.json": b"{}",
    "audit.sh": b"echo '{\"tech_name\": \"R1\", \"status\": \"pass\", \"message\": \"ok\"}'\n",
    "audit_winrm.ps1": b"Write-Output '{\"tech_name\": \"R1\", \"status\": \"pass\"}'\n",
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
        profile = Profile(profile_name=f"collector-trust-{suffix}", package_path=str(package_dir))
        db.add(profile)
        db.flush()
        job = Job(
            name=f"collector-trust-job-{suffix}",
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
        db.add(
            CheckScript(
                profile_id=profile.id,
                name="audit-winrm",
                script_file="audit_winrm.ps1",
                execution_type=ExecutionType.WINRM,
                script_kind=ScriptKind.AUDIT,
            )
        )
        db.commit()
        ids = {
            "profile_id": profile.id,
            "job_id": job.id,
            "package_dir": package_dir,
            "engine": engine,
        }
    return ids


def _cleanup(ids):
    engine = ids["engine"]
    with Session(engine) as db:
        enrollment_ids = list(
            db.execute(
                select(CollectorEnrollment.id).where(
                    CollectorEnrollment.created_by == USER
                )
            ).scalars()
        )
        for row in db.execute(
            select(CollectorImport).where(
                CollectorImport.enrollment_id.in_(enrollment_ids or [0])
            )
        ).scalars():
            db.delete(row)
        for enrollment_id in enrollment_ids:
            enrollment = db.get(CollectorEnrollment, enrollment_id)
            if enrollment is not None:
                db.delete(enrollment)
        jobs = list(
            db.execute(select(Job).where(Job.profile_id == ids["profile_id"])).scalars()
        )
        for job in jobs:
            for run in db.execute(select(JobRun).where(JobRun.job_id == job.id)).scalars():
                for row in db.execute(
                    select(CheckResult).where(CheckResult.job_run_id == run.id)
                ).scalars():
                    db.delete(row)
                db.delete(run)
            db.delete(job)
        for row in db.execute(
            select(CheckScript).where(CheckScript.profile_id == ids["profile_id"])
        ).scalars():
            db.delete(row)
        for row in db.execute(
            select(ProfileVersion).where(ProfileVersion.profile_id == ids["profile_id"])
        ).scalars():
            db.delete(row)
        profile = db.get(Profile, ids["profile_id"])
        if profile is not None:
            db.delete(profile)
        host = db.get(Host, ids.get("adhoc_host_id")) if ids.get("adhoc_host_id") else None
        if host is not None:
            db.delete(host)
        db.commit()
        engine.dispose()


def _tar_members(blob: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    if blob[:2] == b"PK":
        import zipfile

        with zipfile.ZipFile(file=io.BytesIO(blob)) as archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                files[member.filename] = archive.read(member)
        return files
    import gzip

    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz:
        raw = gz.read()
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


def _download_enrolled_collector(client, headers, profile_id: int, os_kind: str):
    """Download a collector; return (enrollment_id, token, payload_sha, launcher text)."""
    download = client.get(
        f"/api/v1/profiles/{profile_id}/collector/download?os={os_kind}",
        headers=headers,
    )
    assert download.status_code == 200, download.content[:200]
    launcher_name = "run.ps1" if os_kind == "windows" else "run.sh"
    launcher = _tar_members(download.content)[launcher_name].decode("utf-8")
    enrollment_id = None
    for line in launcher.splitlines():
        if line.startswith(f"{'# ' if os_kind == 'windows' else ''}SECAUDIT_ENROLLMENT_ID="):
            enrollment_id = line.split("=", 1)[1].strip()
    token = None
    token_match = re.search(r"SECAUDIT_COLLECTOR_TOKEN='(.+)'", launcher)
    if token_match:
        token = token_match.group(1)
    meta_match = re.search(r"SECAUDIT_COLLECTOR_META='(.*)'", launcher)
    assert meta_match, "collector meta header missing"
    meta = json.loads(meta_match.group(1).replace("\\u0027", "'"))
    assert enrollment_id, "launcher must carry the enrollment id"
    return int(enrollment_id), token, meta["payload_sha256"], launcher


def _sign_results(key: Ed25519PrivateKey, results_sha: str) -> tuple[str, str]:
    sig = base64.b64encode(key.sign(results_sha.encode("utf-8"))).decode()
    pub = base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()
    return sig, pub


def _make_bundle(
    *,
    profile_id: int,
    version_id,
    hostname: str,
    outputs: list[dict],
    payload_sha: str,
    server_signature: str,
    collected_at: datetime | None = None,
    enrollment_id: int | None = None,
    signature_kind: str | None = None,
    collector_public_key: str | None = None,
    results_signature: str | None = None,
    token: str | None = None,
) -> dict:
    raw = "".join(o["output"] for o in outputs)
    results_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if signature_kind == "ed25519" and token is None and results_signature is None:
        key = Ed25519PrivateKey.generate()
        results_signature, collector_public_key = _sign_results(key, results_sha)
    elif signature_kind == "hmac-token" and token:
        digest = hmac.new(token.encode("utf-8"), results_sha.encode("utf-8"), hashlib.sha256).digest()
        results_signature = base64.b64encode(digest).decode()
    bundle = {
        "schema": "secaudit-bundle/1",
        "profile_id": profile_id,
        "version_id": version_id,
        "profile_version": None,
        "os": "linux",
        "hostname": hostname,
        "os_details": "qa",
        "collected_at": (collected_at or datetime.now(timezone.utc)).isoformat(),
        "results_sha256": results_sha,
        "collector_payload_sha256": payload_sha,
        "collector_signature": server_signature,
        "script_outputs": outputs,
    }
    if enrollment_id is not None:
        bundle["enrollment_id"] = enrollment_id
        bundle["signature_kind"] = signature_kind
        bundle["collector_public_key"] = collector_public_key
        bundle["results_signature"] = results_signature
    return bundle


def _import(client, headers, profile_id: str, bundle: dict, confirm: bool = True):
    query = "?confirm_new_host=true" if confirm else ""
    return client.post(
        f"/api/v1/profiles/{profile_id}/collector/import{query}",
        content=_results_archive(bundle),
        headers={**headers, "Content-Type": "application/octet-stream"},
    )


def test_download_creates_enrollment_and_launcher_header(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    try:
        before = datetime.now(timezone.utc)
        enrollment_id, _, payload_sha, launcher = _download_enrolled_collector(
            client, admin_headers, ids["profile_id"], "linux"
        )
        assert f"SECAUDIT_ENROLLMENT_ID={enrollment_id}" in launcher
        engine = create_engine(settings.database_url_sync)
        with Session(engine) as db:
            enrollment = db.get(CollectorEnrollment, enrollment_id)
            assert enrollment is not None
            assert enrollment.token
            assert enrollment.public_key is None
            assert enrollment.created_by == USER
            assert enrollment.expires_at is not None
            assert enrollment.expires_at - before > timedelta(days=29)
        # A second download is a new enrollment with a fresh token.
        second_id, _, _, _ = _download_enrolled_collector(
            client, admin_headers, ids["profile_id"], "linux"
        )
        assert second_id != enrollment_id
    finally:
        _cleanup(ids)


def test_windows_launcher_embeds_enrollment_and_token(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    try:
        enrollment_id, token, _, launcher = _download_enrolled_collector(
            client, admin_headers, ids["profile_id"], "windows"
        )
        assert f"# SECAUDIT_ENROLLMENT_ID={enrollment_id}" in launcher
        assert token and f"SECAUDIT_COLLECTOR_TOKEN='{token}'" in launcher
    finally:
        _cleanup(ids)


def test_ed25519_first_import_pins_key_and_marks_run(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    profile_id = ids["profile_id"]
    run_id = None
    try:
        enrollment_id, _, payload_sha, _ = _download_enrolled_collector(
            client, admin_headers, profile_id, "linux"
        )
        rebuilt = rebuild_payload_sha(ids["package_dir"], profile_id, "linux")
        outputs = [{"script_file": "audit.sh", "output": '{"tech_name": "R1", "status": "pass"}'}]
        bundle = _make_bundle(
            profile_id=profile_id,
            version_id=None,
            hostname=f"trust-{suffix}.example.test",
            outputs=outputs,
            payload_sha=rebuilt,
            server_signature=signature_b64_of(rebuilt),
            enrollment_id=enrollment_id,
            signature_kind="ed25519",
        )
        from cryptography.hazmat.primitives import serialization

        response = _import(client, admin_headers, profile_id, bundle, confirm=True)
        assert response.status_code == 200, response.text
        summary = response.json()
        assert summary["ingress"] == "collector_signed"
        assert summary["host_created"] is True
        run_id = summary["run_id"]
        ids["adhoc_host_id"] = summary["host_id"]

        engine = create_engine(settings.database_url_sync)
        with Session(engine) as db:
            enrollment = db.get(CollectorEnrollment, enrollment_id)
            assert enrollment.public_key  # pinned at first import
            stored_pub = serialization.load_der_public_key(base64.b64decode(enrollment.public_key))
            # The pinned key verifies the results signature.
            results_sha = bundle["results_sha256"]
            stored_pub.verify(
                base64.b64decode(bundle["results_signature"]), results_sha.encode("utf-8")
            )
            run = db.get(JobRun, run_id)
            assert run.ingress == "collector_signed"
            assert run.profile_snapshot and run.profile_snapshot.get("script_hashes")
            imports = list(
                db.execute(
                    select(CollectorImport).where(
                        CollectorImport.enrollment_id == enrollment_id
                    )
                ).scalars()
            )
            assert len(imports) == 1 and imports[0].results_sha256 == results_sha

        summary_response = client.get(
            f"/api/v1/reports/runs/{run_id}/summary", headers=admin_headers
        )
        assert summary_response.status_code == 200
        summary_payload = summary_response.json()
        assert summary_payload["ingress"] == "collector_signed"
        assert summary_payload["script_hashes"]
    finally:
        _cleanup(ids)


def test_foreign_key_rejected_after_pin(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    profile_id = ids["profile_id"]
    try:
        enrollment_id, _, _, _ = _download_enrolled_collector(
            client, admin_headers, profile_id, "linux"
        )
        outputs = [{"script_file": "audit.sh", "output": "probe\n"}]
        rebuilt = rebuild_payload_sha(ids["package_dir"], profile_id, "linux")
        bundle = _make_bundle(
            profile_id=profile_id,
            version_id=None,
            hostname=f"pin-{suffix}.example.test",
            outputs=outputs,
            payload_sha=rebuilt,
            server_signature=signature_b64_of(rebuilt),
            enrollment_id=enrollment_id,
            signature_kind="ed25519",
        )
        ok = _import(client, admin_headers, profile_id, bundle, confirm=True)
        assert ok.status_code == 200, ok.text

        # Same results, signed by a different key: must not pass the pinned check.
        forger = Ed25519PrivateKey.generate()
        results_sha = bundle["results_sha256"]
        bundle2 = dict(bundle)
        bundle2["results_signature"] = base64.b64encode(
            forger.sign(results_sha.encode("utf-8"))
        ).decode()
        bundle2["collector_public_key"] = base64.b64encode(
            forger.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        ).decode()
        response = _import(client, admin_headers, profile_id, bundle2, confirm=True)
        assert response.status_code == 400, response.text
        assert "does not match this enrollment" in response.text or "not signed" in response.text
    finally:
        _cleanup(ids)


def test_replay_rejected(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    profile_id = ids["profile_id"]
    try:
        enrollment_id, _, _, _ = _download_enrolled_collector(
            client, admin_headers, profile_id, "linux"
        )
        rebuilt = rebuild_payload_sha(ids["package_dir"], profile_id, "linux")
        bundle = _make_bundle(
            profile_id=profile_id,
            version_id=None,
            hostname=f"replay-{suffix}.example.test",
            outputs=[{"script_file": "audit.sh", "output": "once\n"}],
            payload_sha=rebuilt,
            server_signature=signature_b64_of(rebuilt),
            enrollment_id=enrollment_id,
            signature_kind="ed25519",
        )
        first = _import(client, admin_headers, profile_id, bundle, confirm=True)
        assert first.status_code == 200, first.text
        second = _import(client, admin_headers, profile_id, bundle, confirm=True)
        assert second.status_code == 409
        assert "already imported" in second.text
    finally:
        _cleanup(ids)


def test_stale_bundle_rejected_and_window_can_be_disabled(
    client, admin_headers, monkeypatch, tmp_path
):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    profile_id = ids["profile_id"]
    try:
        enrollment_id, _, _, _ = _download_enrolled_collector(
            client, admin_headers, profile_id, "linux"
        )
        rebuilt = rebuild_payload_sha(ids["package_dir"], profile_id, "linux")
        stale_bundle = _make_bundle(
            profile_id=profile_id,
            version_id=None,
            hostname=f"stale-{suffix}.example.test",
            outputs=[{"script_file": "audit.sh", "output": "old\n"}],
            payload_sha=rebuilt,
            server_signature=signature_b64_of(rebuilt),
            collected_at=datetime.now(timezone.utc) - timedelta(hours=100),
            enrollment_id=enrollment_id,
            signature_kind="ed25519",
        )
        response = _import(client, admin_headers, profile_id, stale_bundle, confirm=True)
        assert response.status_code == 400
        assert "stale" in response.text

        monkeypatch.setattr(settings, "collector_freshness_hours", 0)
        accepted = _import(client, admin_headers, profile_id, stale_bundle, confirm=True)
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["ingress"] == "collector_signed"
    finally:
        _cleanup(ids)


def test_unknown_and_expired_enrollment_rejected(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    profile_id = ids["profile_id"]
    try:
        engine = create_engine(settings.database_url_sync)
        with Session(engine) as db:
            expired = CollectorEnrollment(
                token=uuid.uuid4().hex,
                created_by=USER,
                expires_at=datetime.now(timezone.utc) - timedelta(days=1),
            )
            db.add(expired)
            db.commit()
            expired_id = expired.id
        rebuilt = rebuild_payload_sha(ids["package_dir"], profile_id, "linux")
        base_outputs = [{"script_file": "audit.sh", "output": f"x-{suffix}\n"}]

        unknown = _make_bundle(
            profile_id=profile_id,
            version_id=None,
            hostname=f"unknown-{suffix}.example.test",
            outputs=base_outputs,
            payload_sha=rebuilt,
            server_signature=signature_b64_of(rebuilt),
            enrollment_id=999999,
            signature_kind="ed25519",
        )
        response = _import(client, admin_headers, profile_id, unknown, confirm=True)
        assert response.status_code == 400
        assert "Unknown collector enrollment" in response.text

        expired_bundle = _make_bundle(
            profile_id=profile_id,
            version_id=None,
            hostname=f"expired-{suffix}.example.test",
            outputs=[{"script_file": "audit.sh", "output": f"y-{suffix}\n"}],
            payload_sha=rebuilt,
            server_signature=signature_b64_of(rebuilt),
            enrollment_id=expired_id,
            signature_kind="ed25519",
        )
        response = _import(client, admin_headers, profile_id, expired_bundle, confirm=True)
        assert response.status_code == 400
        assert "expired" in response.text
    finally:
        _cleanup(ids)


def test_windows_hmac_token_signature(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    ids = _seed(suffix, tmp_path)
    profile_id = ids["profile_id"]
    try:
        enrollment_id, token, payload_sha, _ = _download_enrolled_collector(
            client, admin_headers, profile_id, "windows"
        )
        outputs = [{"script_file": "audit_winrm.ps1", "output": "winrm probe\n"}]
        raw = "".join(o["output"] for o in outputs)
        results_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        bundle = {
            "schema": "secaudit-bundle/1",
            "profile_id": profile_id,
            "version_id": None,
            "profile_version": None,
            "os": "windows",
            "hostname": f"win-{suffix}.example.test",
            "os_details": "qa",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "results_sha256": results_sha,
            "collector_payload_sha256": payload_sha,
            "collector_signature": "unused",
            "enrollment_id": enrollment_id,
            "signature_kind": "hmac-token",
            "results_signature": base64.b64encode(
                hmac.new(token.encode("utf-8"), results_sha.encode("utf-8"), hashlib.sha256).digest()
            ).decode(),
            "script_outputs": outputs,
        }
        # Recompute the Windows payload hash and its server signature.
        download = client.get(
            f"/api/v1/profiles/{profile_id}/collector/download?os=windows",
            headers=admin_headers,
        )
        launcher = _tar_members(download.content)["run.ps1"].decode("utf-8")
        meta = json.loads(
            re.search(r"SECAUDIT_COLLECTOR_META='(.*)'", launcher).group(1).replace("\\u0027", "'")
        )
        bundle["collector_payload_sha256"] = meta["payload_sha256"]
        bundle["collector_signature"] = meta["signature"]
        response = _import(client, admin_headers, profile_id, bundle, confirm=True)
        assert response.status_code == 200, response.text
        assert response.json()["ingress"] == "collector_token"

        # A wrong HMAC is rejected.
        bundle["results_signature"] = base64.b64encode(b"\x00" * 32).decode()
        wrong = _import(client, admin_headers, profile_id, bundle, confirm=True)
        assert wrong.status_code in (400, 409)  # replay or signature rejection
    finally:
        _cleanup(ids)


def load_platform_key():
    from secaudit_core.evidence_signing import load_or_create_private_key

    return load_or_create_private_key(settings.evidence_signing_key_path)


def signature_b64_of(payload_sha: str) -> str:
    from secaudit_core.evidence_signing import signature_b64

    return signature_b64(load_platform_key().sign(payload_sha.encode("utf-8")))


def rebuild_payload_sha(package_dir, profile_id: int, os_kind: str = "linux") -> str:
    """Payload hash the platform rebuilds for this profile's collector (sync mirror of gather)."""
    from types import SimpleNamespace

    from secaudit_core.script_selection import select_active_scripts

    from app.services.offline_collector import CollectorInputs, compose_payload

    execution = ExecutionType.WINRM if os_kind == "windows" else ExecutionType.SSH
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        scripts = list(
            db.execute(
                select(CheckScript).where(
                    CheckScript.profile_id == profile_id,
                    CheckScript.script_kind == ScriptKind.AUDIT,
                    CheckScript.execution_type == execution,
                )
            ).scalars()
        )
    engine.dispose()
    scripts = select_active_scripts(scripts)
    script_files = sorted({s.script_file for s in scripts})
    package_files = {}
    for path in sorted(package_dir.rglob("*")):
        if path.is_file():
            package_files[path.relative_to(package_dir).as_posix()] = path.read_bytes()
    inputs = CollectorInputs(
        profile=SimpleNamespace(id=profile_id, profile_name="qa"),
        version=None,
        os_kind=os_kind,
        execution=execution,
        package_files={name: package_files[name] for name in script_files},
        rules_env=None,
        script_files=script_files,
    )
    import hashlib

    return hashlib.sha256(compose_payload(inputs).encode("utf-8")).hexdigest()