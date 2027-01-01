from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.schemas import JobTemplateBase, JobTemplateCreate, JobTemplateRead


def test_job_template_requires_profile_or_playbook():
    with pytest.raises(ValidationError):
        JobTemplateCreate(name="preset", host_ids=[1])


def test_job_template_accepts_profile_only():
    template = JobTemplateCreate(name="weekly-linux", profile_id=1, host_ids=[])
    assert template.profile_id == 1


def test_job_template_read_keeps_a_saved_template_without_a_target():
    now = datetime.now(UTC)
    template = JobTemplateRead(id=1, name="Ubuntu", created_at=now, updated_at=now)
    assert template.profile_id is None
    assert template.playbook_id is None


def test_job_template_base_validates_cron():
    template = JobTemplateBase(
        name="weekly",
        profile_id=1,
        is_scheduled=True,
        cron_expression="0 2 * * 1",
    )
    assert template.cron_expression == "0 2 * * 1"


def test_job_template_crud_and_apply(client, admin_headers):
    import uuid

    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from app.core.config import settings
    from app.models import Host, Job, JobHost
    from secaudit_core.models import JobTemplate, JobTemplateHost, Profile

    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"tpl-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host = Host(name=f"tpl-{suffix}", hostname=f"tpl-{suffix}.example.test", is_active=True)
        db.add(host)
        db.commit()
        profile_id = profile.id
        host_id = host.id

    name = f"preset-{suffix}"
    created = client.post(
        "/api/v1/job-templates",
        headers=admin_headers,
        json={"name": name, "profile_id": profile_id, "host_ids": [host_id]},
    )
    job_id = None
    template_id = None
    try:
        assert created.status_code == 201, created.text
        template_id = created.json()["id"]
        fetched = client.get(f"/api/v1/job-templates/{template_id}", headers=admin_headers)
        assert fetched.status_code == 200, fetched.text
        patched = client.patch(
            f"/api/v1/job-templates/{template_id}",
            headers=admin_headers,
            json={"description": "lab preset"},
        )
        assert patched.status_code == 200, patched.text
        applied = client.post(
            f"/api/v1/job-templates/{template_id}/apply",
            headers=admin_headers,
            json={"name": f"from-{name}", "host_ids": [host_id]},
        )
        assert applied.status_code == 200, applied.text
        job_id = applied.json()["id"]
        deleted = client.delete(f"/api/v1/job-templates/{template_id}", headers=admin_headers)
        assert deleted.status_code == 204
        template_id = None
    finally:
        with Session(engine) as db:
            if job_id is not None:
                for row in db.execute(select(JobHost).where(JobHost.job_id == job_id)).scalars():
                    db.delete(row)
                job = db.get(Job, job_id)
                if job is not None:
                    db.delete(job)
            if template_id is not None:
                for row in db.execute(
                    select(JobTemplateHost).where(JobTemplateHost.template_id == template_id)
                ).scalars():
                    db.delete(row)
                template = db.get(JobTemplate, template_id)
                if template is not None:
                    db.delete(template)
            host = db.get(Host, host_id)
            if host is not None:
                db.delete(host)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()


def test_job_templates_router_requires_auth():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        response = client.get("/api/v1/job-templates")
    assert response.status_code == 401
