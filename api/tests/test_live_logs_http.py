"""HTTP live-log endpoints for job, remediation, and AuditFlow runs."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import Job, JobRun, JobStatus, RemediationJob, RemediationRun
from secaudit_core.enums import AuditFlowStatus, ExecutionType
from secaudit_core.models import AuditFlowRun, Profile


class _FakeRedis:
    async def lrange(self, *_args, **_kwargs):
        return []

    async def aclose(self):
        return None


def test_live_log_http_endpoints_return_lists(client, admin_headers, monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.ws.async_redis", lambda *_a, **_k: _FakeRedis())
    monkeypatch.setattr("app.api.v1.routers.audit_flow.async_redis", lambda *_a, **_k: _FakeRedis())

    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"logs-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(name=f"logs-job-{suffix}", profile_id=profile.id, is_active=True)
        rem = RemediationJob(
            name=f"logs-rem-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        flow = AuditFlowRun(status=AuditFlowStatus.READY, targets_json=["10.9.9.11"])
        db.add_all([job, rem, flow])
        db.flush()
        job_run = JobRun(job_id=job.id, status=JobStatus.COMPLETED)
        rem_run = RemediationRun(remediation_job_id=rem.id, status=JobStatus.COMPLETED)
        db.add_all([job_run, rem_run])
        db.commit()
        ids = {
            "profile_id": profile.id,
            "job_id": job.id,
            "job_run_id": job_run.id,
            "rem_id": rem.id,
            "rem_run_id": rem_run.id,
            "flow_id": flow.id,
        }

    try:
        job_logs = client.get(f"/api/v1/ws/job-runs/{ids['job_run_id']}/logs", headers=admin_headers)
        assert job_logs.status_code == 200, job_logs.text
        assert job_logs.json() == []

        rem_logs = client.get(
            f"/api/v1/ws/remediation-runs/{ids['rem_run_id']}/logs",
            headers=admin_headers,
        )
        assert rem_logs.status_code == 200, rem_logs.text
        assert rem_logs.json() == []

        flow_logs = client.get(f"/api/v1/audit-flow/runs/{ids['flow_id']}/logs", headers=admin_headers)
        assert flow_logs.status_code == 200, flow_logs.text
        assert flow_logs.json() == []

        missing = client.get("/api/v1/ws/job-runs/999999/logs", headers=admin_headers)
        assert missing.status_code == 404
    finally:
        with Session(engine) as db:
            job_run = db.get(JobRun, ids["job_run_id"])
            if job_run is not None:
                db.delete(job_run)
            rem_run = db.get(RemediationRun, ids["rem_run_id"])
            if rem_run is not None:
                db.delete(rem_run)
            flow = db.get(AuditFlowRun, ids["flow_id"])
            if flow is not None:
                db.delete(flow)
            job = db.get(Job, ids["job_id"])
            if job is not None:
                db.delete(job)
            rem = db.get(RemediationJob, ids["rem_id"])
            if rem is not None:
                db.delete(rem)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
