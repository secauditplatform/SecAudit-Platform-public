"""HTTP job preflight enqueue and status poll."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from secaudit_core.models import Job, Profile


def test_job_preflight_queues_and_reads_status(client, admin_headers, monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.jobs.enqueue_job_preflight", lambda job_id: f"task-{job_id}")
    monkeypatch.setattr(
        "app.api.v1.routers.jobs.read_job_preflight",
        lambda task_id: {
            "task_id": task_id,
            "status": "ready",
            "error": None,
            "probes": [],
            "applicability": None,
        },
    )
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"pf-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(name=f"pf-job-{suffix}", profile_id=profile.id, is_active=True)
        db.add(job)
        db.commit()
        job_id = job.id
        profile_id = profile.id

    try:
        queued = client.post(f"/api/v1/jobs/{job_id}/preflight", headers=admin_headers)
        assert queued.status_code == 202, queued.text
        assert queued.json()["task_id"] == f"task-{job_id}"
        assert queued.json()["status"] == "pending"

        status = client.get(f"/api/v1/jobs/preflight/task-{job_id}", headers=admin_headers)
        assert status.status_code == 200, status.text
        assert status.json()["status"] == "ready"

        missing = client.post("/api/v1/jobs/999999/preflight", headers=admin_headers)
        assert missing.status_code == 404
    finally:
        with Session(engine) as db:
            job = db.get(Job, job_id)
            if job is not None:
                db.delete(job)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
