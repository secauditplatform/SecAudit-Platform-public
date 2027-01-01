"""HTTP PDF, SARIF, XLSX exports and the evidence public key."""

import uuid

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import CheckResult, CheckStatus, Host, Job, JobRun, JobStatus
from secaudit_core.models import Profile


def _seed():
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"exp-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(name=f"exp-{suffix}", hostname=f"exp-{suffix}.example.test", is_active=True)
        db.add(host)
        db.flush()
        job = Job(name=f"exp-job-{suffix}", profile_id=profile.id, is_active=True)
        db.add(job)
        db.flush()
        run = JobRun(job_id=job.id, status=JobStatus.COMPLETED, profile_id=profile.id)
        db.add(run)
        db.flush()
        db.add(
            CheckResult(
                job_run_id=run.id,
                host_id=host.id,
                rule_tech_name="R-EXP",
                status=CheckStatus.FAIL,
                message="broken",
            )
        )
        db.commit()
        return {
            "engine": engine,
            "profile_id": profile.id,
            "host_id": host.id,
            "job_id": job.id,
            "run_id": run.id,
        }


def _cleanup(ids):
    engine = ids["engine"]
    with Session(engine) as db:
        for row in db.execute(select(CheckResult).where(CheckResult.job_run_id == ids["run_id"])).scalars():
            db.delete(row)
        run = db.get(JobRun, ids["run_id"])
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


def test_report_pdf_sarif_xlsx_and_evidence_key(client, admin_headers):
    ids = _seed()
    try:
        pdf = client.get(f"/api/v1/reports/runs/{ids['run_id']}/report.pdf", headers=admin_headers)
        assert pdf.status_code in {200, 503}, pdf.text
        if pdf.status_code == 200:
            assert pdf.content.startswith(b"%PDF")

        sarif = client.get(f"/api/v1/reports/runs/{ids['run_id']}/report.sarif", headers=admin_headers)
        assert sarif.status_code == 200, sarif.text
        assert "R-EXP" in sarif.text

        xlsx = client.get(f"/api/v1/reports/runs/{ids['run_id']}/report.xlsx", headers=admin_headers)
        assert xlsx.status_code == 200, xlsx.text
        assert xlsx.content[:2] == b"PK"

        key = client.get("/api/v1/reports/evidence-public-key", headers=admin_headers)
        assert key.status_code == 200, key.text
        assert b"BEGIN PUBLIC KEY" in key.content
    finally:
        _cleanup(ids)
