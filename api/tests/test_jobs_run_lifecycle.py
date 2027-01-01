"""HTTP stop, rerun-targets, run hosts, and subset rerun for compliance jobs."""

import uuid

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import CheckResult, CheckStatus, Host, Job, JobHost, JobRun, JobRunHost, JobStatus
from secaudit_core.enums import ExecutionType
from secaudit_core.models import Profile


async def _commit_only(db, *, outbox_id, pending_entity):
    await db.commit()
    await db.refresh(pending_entity)


def _seed(suffix: str):
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"joblife-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(
            name=f"joblife-{suffix}",
            hostname=f"joblife-{suffix}.example.test",
            os_type="linux",
            is_active=True,
        )
        db.add(host)
        db.flush()
        job = Job(
            name=f"joblife-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        db.add(job)
        db.flush()
        db.add(JobHost(job_id=job.id, host_id=host.id))
        pending = JobRun(job_id=job.id, status=JobStatus.PENDING, host_ids=[host.id])
        finished = JobRun(
            job_id=job.id,
            status=JobStatus.COMPLETED,
            host_ids=[host.id],
        )
        db.add_all([pending, finished])
        db.flush()
        db.add(JobRunHost(job_run_id=finished.id, host_id=host.id, status="completed"))
        db.add(
            CheckResult(
                job_run_id=finished.id,
                host_id=host.id,
                rule_tech_name="R1",
                status=CheckStatus.FAIL,
            )
        )
        db.commit()
        ids = {
            "engine": engine,
            "profile_id": profile.id,
            "host_id": host.id,
            "job_id": job.id,
            "pending_id": pending.id,
            "finished_id": finished.id,
        }
    return ids


def _cleanup(ids):
    engine = ids["engine"]
    with Session(engine) as db:
        runs = list(db.execute(select(JobRun).where(JobRun.job_id == ids["job_id"])).scalars())
        for run in runs:
            for row in db.execute(select(CheckResult).where(CheckResult.job_run_id == run.id)).scalars():
                db.delete(row)
            for row in db.execute(select(JobRunHost).where(JobRunHost.job_run_id == run.id)).scalars():
                db.delete(row)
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


def test_stop_pending_compliance_run(client, admin_headers):
    ids = _seed(uuid.uuid4().hex[:8])
    try:
        stopped = client.post(f"/api/v1/jobs/runs/{ids['pending_id']}/stop", headers=admin_headers)
        assert stopped.status_code == 200, stopped.text
        assert stopped.json()["status"] == "cancelled"
        again = client.post(f"/api/v1/jobs/runs/{ids['finished_id']}/stop", headers=admin_headers)
        assert again.status_code == 409
    finally:
        _cleanup(ids)


def test_rerun_targets_hosts_and_failed_subset(client, admin_headers, monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.jobs.commit_and_try_dispatch", _commit_only)
    ids = _seed(uuid.uuid4().hex[:8])
    try:
        targets = client.get(
            f"/api/v1/jobs/runs/{ids['finished_id']}/rerun-targets",
            headers=admin_headers,
        )
        assert targets.status_code == 200, targets.text
        body = targets.json()
        assert body["source_run_id"] == ids["finished_id"]
        assert ids["host_id"] in body["failed_host_ids"]

        hosts = client.get(f"/api/v1/jobs/runs/{ids['finished_id']}/hosts", headers=admin_headers)
        assert hosts.status_code == 200, hosts.text
        assert hosts.json()[0]["host_id"] == ids["host_id"]

        rerun = client.post(
            f"/api/v1/jobs/runs/{ids['finished_id']}/rerun",
            headers=admin_headers,
            json={"subset": "failed"},
        )
        assert rerun.status_code == 201, rerun.text
        payload = rerun.json()
        assert payload["id"] != ids["finished_id"]
        assert payload["is_partial"] is True
        assert payload["host_ids"] == [ids["host_id"]]
    finally:
        _cleanup(ids)
