"""HTTP report HTML/compare/artifacts, waiver PDF and bulk reject, remediation backup download."""

import uuid
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import settings
from secaudit_core.enums import ExecutionType
from secaudit_core.models import (
    CheckResult,
    CheckStatus,
    Host,
    Job,
    JobRun,
    JobStatus,
    Profile,
    RemediationBackupArtifact,
    RemediationJob,
    RemediationRun,
    ReportArtifact,
)
from secaudit_core.remediation_backup import store_backup_bytes


def test_report_html_compare_and_artifacts(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    pack = tmp_path / f"report-{suffix}.zip"
    pack.write_bytes(b"PK\x03\x04fake-pack")
    with Session(engine) as db:
        profile = Profile(profile_name=f"art-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(name=f"art-{suffix}", hostname=f"art-{suffix}.example.test", is_active=True)
        db.add(host)
        db.flush()
        job = Job(name=f"art-job-{suffix}", profile_id=profile.id, is_active=True)
        db.add(job)
        db.flush()
        first = JobRun(job_id=job.id, status=JobStatus.COMPLETED, profile_id=profile.id)
        second = JobRun(job_id=job.id, status=JobStatus.COMPLETED, profile_id=profile.id)
        db.add_all([first, second])
        db.flush()
        db.add(
            CheckResult(
                job_run_id=first.id,
                host_id=host.id,
                rule_tech_name="R-ART",
                status=CheckStatus.FAIL,
                message="broken",
            )
        )
        ready = ReportArtifact(
            job_run_id=first.id,
            kind="pack",
            mode="full",
            locale="en",
            status="ready",
            file_path=str(pack),
        )
        pending = ReportArtifact(
            job_run_id=first.id,
            kind="pack",
            mode="full",
            locale="en",
            status="pending",
        )
        db.add_all([ready, pending])
        db.commit()
        ids = {
            "profile_id": profile.id,
            "host_id": host.id,
            "job_id": job.id,
            "first_id": first.id,
            "second_id": second.id,
            "ready_id": ready.id,
            "pending_id": pending.id,
        }

    try:
        html = client.get(
            f"/api/v1/reports/runs/{ids['first_id']}/report.html",
            headers=admin_headers,
        )
        assert html.status_code == 200, html.text
        assert "R-ART" in html.text

        ops = client.get("/api/v1/reports/trends/operations", headers=admin_headers)
        assert ops.status_code == 200, ops.text

        compared = client.get(
            "/api/v1/reports/compare.csv",
            headers=admin_headers,
            params={"run_ids": f"{ids['first_id']},{ids['second_id']}"},
        )
        assert compared.status_code == 200, compared.text

        artifact = client.get(
            f"/api/v1/reports/artifacts/{ids['ready_id']}",
            headers=admin_headers,
        )
        assert artifact.status_code == 200, artifact.text
        assert artifact.json()["status"] == "ready"

        downloaded = client.get(
            f"/api/v1/reports/artifacts/{ids['ready_id']}/download",
            headers=admin_headers,
        )
        assert downloaded.status_code == 200, downloaded.text
        assert downloaded.content.startswith(b"PK")

        not_ready = client.get(
            f"/api/v1/reports/artifacts/{ids['pending_id']}/download",
            headers=admin_headers,
        )
        assert not_ready.status_code == 409
    finally:
        with Session(engine) as db:
            for artifact_id in (ids["ready_id"], ids["pending_id"]):
                row = db.get(ReportArtifact, artifact_id)
                if row is not None:
                    db.delete(row)
            for run_id in (ids["first_id"], ids["second_id"]):
                for check in db.execute(select(CheckResult).where(CheckResult.job_run_id == run_id)).scalars():
                    db.delete(check)
                run = db.get(JobRun, run_id)
                if run is not None:
                    db.delete(run)
            job = db.get(Job, ids["job_id"])
            if job is not None:
                db.delete(job)
            host = db.get(Host, ids["host_id"])
            if host is not None:
                db.delete(host)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
        if pack.exists():
            pack.unlink()


def test_waiver_pdf_and_bulk_reject(client, admin_headers, operator_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"wpdf-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.commit()
        profile_id = profile.id

    waiver_id = None
    try:
        created = client.post(
            "/api/v1/waivers",
            headers=operator_headers,
            json={
                "profile_id": profile_id,
                "rule_tech_name": "R-PDF",
                "reason": "Need a PDF export row",
            },
        )
        assert created.status_code == 201, created.text
        waiver_id = created.json()["id"]

        pdf = client.get("/api/v1/waivers/export.pdf", headers=admin_headers)
        assert pdf.status_code == 200, pdf.text
        assert pdf.content.startswith(b"%PDF")

        rejected = client.post(
            "/api/v1/waivers/bulk/reject",
            headers=admin_headers,
            json={"waiver_ids": [waiver_id], "reason": "bulk no"},
        )
        assert rejected.status_code == 200, rejected.text
        assert waiver_id in rejected.json()["succeeded"]
    finally:
        if waiver_id is not None:
            client.delete(f"/api/v1/waivers/{waiver_id}", headers=admin_headers)
        with Session(engine) as db:
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
                db.commit()
        engine.dispose()


def test_remediation_backup_download(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    payload = b"running-config-backup"
    blob, storage_ref, digest, size = store_backup_bytes(
        payload,
        settings=settings,
        run_id=1,
        host_id=1,
        path_key="running-config",
    )
    with Session(engine) as db:
        profile = Profile(profile_name=f"bak-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(name=f"bak-{suffix}", hostname=f"bak-{suffix}.example.test", is_active=True)
        db.add(host)
        db.flush()
        job = RemediationJob(
            name=f"bak-job-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        db.add(job)
        db.flush()
        run = RemediationRun(remediation_job_id=job.id, status=JobStatus.COMPLETED)
        db.add(run)
        db.flush()
        artifact = RemediationBackupArtifact(
            remediation_run_id=run.id,
            host_id=host.id,
            platform="linux",
            kind="file",
            path_or_key="/etc/ssh/sshd_config",
            encrypted_blob=blob,
            storage_ref=storage_ref,
            sha256=digest,
            byte_size=size,
        )
        db.add(artifact)
        db.commit()
        ids = {
            "profile_id": profile.id,
            "host_id": host.id,
            "job_id": job.id,
            "run_id": run.id,
            "artifact_id": artifact.id,
        }

    try:
        missing = client.get(
            f"/api/v1/remediations/runs/{ids['run_id']}/backups/999999/download",
            headers=admin_headers,
        )
        assert missing.status_code == 404

        downloaded = client.get(
            f"/api/v1/remediations/runs/{ids['run_id']}/backups/{ids['artifact_id']}/download",
            headers=admin_headers,
        )
        assert downloaded.status_code == 200, downloaded.text
        assert downloaded.content == payload
    finally:
        with Session(engine) as db:
            artifact = db.get(RemediationBackupArtifact, ids["artifact_id"])
            if artifact is not None:
                db.delete(artifact)
            run = db.get(RemediationRun, ids["run_id"])
            if run is not None:
                db.delete(run)
            job = db.get(RemediationJob, ids["job_id"])
            if job is not None:
                db.delete(job)
            host = db.get(Host, ids["host_id"])
            if host is not None:
                db.delete(host)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
        if storage_ref:
            Path(storage_ref).unlink(missing_ok=True)
