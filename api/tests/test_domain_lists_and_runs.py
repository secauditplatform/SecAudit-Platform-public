"""Job run idempotency, newest trend window, job delete files, and list pages."""

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import Job, JobRun, JobStatus, ReportArtifact
from secaudit_core.enums import ExecutionType
from secaudit_core.models import Profile


def _engine():
    return create_engine(settings.database_url_sync)


def test_second_job_run_is_conflict_and_idempotency_replays(client, operator_headers, monkeypatch):
    async def _no_dispatch(db, *, outbox_id, pending_entity):
        pending_entity.status = JobStatus.PENDING
        await db.commit()
        await db.refresh(pending_entity)

    monkeypatch.setattr("app.services.run_start.commit_and_try_dispatch", _no_dispatch)
    suffix = uuid.uuid4().hex[:8]
    engine = _engine()
    with Session(engine) as db:
        profile = Profile(profile_name=f"idem-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(name=f"idem-{suffix}", profile_id=profile.id, execution_type=ExecutionType.SSH, is_active=True)
        db.add(job)
        db.commit()
        job_id = job.id
        profile_id = profile.id

    headers = {**operator_headers, "Idempotency-Key": f"key-{suffix}"}
    try:
        first = client.post(f"/api/v1/jobs/{job_id}/run", headers=headers)
        assert first.status_code == 201, first.text
        run_id = first.json()["id"]
        assert first.json()["run_ids"] == [run_id]

        replay = client.post(f"/api/v1/jobs/{job_id}/run", headers=headers)
        assert replay.status_code == 201, replay.text
        assert replay.json()["id"] == run_id

        conflict = client.post(f"/api/v1/jobs/{job_id}/run", headers=operator_headers)
        assert conflict.status_code == 409, conflict.text
    finally:
        with Session(engine) as db:
            db.query(JobRun).filter(JobRun.job_id == job_id).delete()
            db.query(Job).filter(Job.id == job_id).delete()
            db.query(Profile).filter(Profile.id == profile_id).delete()
            db.commit()


def test_jobs_list_is_paginated(client, admin_headers):
    response = client.get("/api/v1/jobs?offset=0&limit=1", headers=admin_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) >= {"items", "total", "offset", "limit"}
    assert body["limit"] == 1
    assert len(body["items"]) <= 1


def test_delete_job_removes_report_files(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    report = tmp_path / f"report-{suffix}.zip"
    report.write_bytes(b"zip")
    engine = _engine()
    with Session(engine) as db:
        profile = Profile(profile_name=f"del-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(name=f"del-{suffix}", profile_id=profile.id, execution_type=ExecutionType.SSH, is_active=True)
        db.add(job)
        db.flush()
        run = JobRun(job_id=job.id, status=JobStatus.COMPLETED)
        db.add(run)
        db.flush()
        db.add(
            ReportArtifact(
                job_run_id=run.id,
                kind="pack",
                mode="full",
                locale="en",
                status="ready",
                file_path=str(report),
            )
        )
        db.commit()
        job_id = job.id
        profile_id = profile.id

    deleted = client.delete(f"/api/v1/jobs/{job_id}", headers=admin_headers)
    assert deleted.status_code == 204, deleted.text
    assert not Path(report).exists()
    with Session(engine) as db:
        db.query(Profile).filter(Profile.id == profile_id).delete()
        db.commit()


def test_timeline_keeps_the_newest_run(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = _engine()
    now = datetime.now(UTC)
    with Session(engine) as db:
        profile = Profile(profile_name=f"trend-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(name=f"trend-{suffix}", profile_id=profile.id, execution_type=ExecutionType.SSH, is_active=True)
        db.add(job)
        db.flush()
        newest_id = None
        for index in range(51):
            run = JobRun(
                job_id=job.id,
                status=JobStatus.COMPLETED,
                finished_at=now - timedelta(minutes=51 - index),
                pass_count=1,
                fail_count=0,
                check_count=1,
            )
            db.add(run)
            db.flush()
            newest_id = run.id
        db.commit()
        job_id = job.id
        profile_id = profile.id

    try:
        response = client.get(
            f"/api/v1/reports/trends/compliance?job_id={job_id}&limit=50",
            headers=admin_headers,
        )
        assert response.status_code == 200, response.text
        ids = [point["run_id"] for point in response.json()]
        assert newest_id in ids
        assert len(ids) == 50
    finally:
        with Session(engine) as db:
            db.query(JobRun).filter(JobRun.job_id == job_id).delete()
            db.query(Job).filter(Job.id == job_id).delete()
            db.query(Profile).filter(Profile.id == profile_id).delete()
            db.commit()
