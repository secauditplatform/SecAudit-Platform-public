"""HTTP host history lists profiles, rules, and a missing host."""

import uuid

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import CheckResult, CheckStatus, Host, Job, JobRun, JobStatus
from secaudit_core.models import Profile


def test_host_history_returns_rule_and_profile(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"hist-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(name=f"hist-{suffix}", hostname=f"hist-{suffix}.example.test", is_active=True)
        db.add(host)
        db.flush()
        job = Job(name=f"hist-job-{suffix}", profile_id=profile.id, is_active=True)
        db.add(job)
        db.flush()
        run = JobRun(job_id=job.id, status=JobStatus.COMPLETED, profile_id=profile.id)
        db.add(run)
        db.flush()
        db.add(
            CheckResult(
                job_run_id=run.id,
                host_id=host.id,
                rule_tech_name="R-HIST",
                status=CheckStatus.FAIL,
            )
        )
        db.commit()
        ids = {
            "profile_id": profile.id,
            "host_id": host.id,
            "job_id": job.id,
            "run_id": run.id,
        }

    try:
        history = client.get(f"/api/v1/hosts/{ids['host_id']}/history", headers=admin_headers)
        assert history.status_code == 200, history.text
        body = history.json()
        assert any(item["id"] == ids["profile_id"] for item in body["profiles"])
        assert "R-HIST" in body["rules"]

        missing = client.get("/api/v1/hosts/999999/history", headers=admin_headers)
        assert missing.status_code == 404
    finally:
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
