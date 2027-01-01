from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from secaudit_core.enums import ScheduledReportDelivery, ScheduledReportFormat
from secaudit_core.models import ScheduledReport
from secaudit_core.scheduled_reports import build_report_attachments, should_trigger_schedule


def test_should_trigger_schedule_when_never_delivered():
    schedule = ScheduledReport(
        id=1,
        name="weekly",
        job_id=1,
        cron_expression="0 2 * * 1",
        is_active=True,
        report_format=ScheduledReportFormat.PDF,
        delivery_type=ScheduledReportDelivery.EMAIL,
    )
    schedule.last_delivered_at = None
    assert should_trigger_schedule(schedule, datetime(2026, 7, 7, 3, 0, tzinfo=UTC)) is True


def test_should_trigger_schedule_skips_when_already_fired():
    schedule = ScheduledReport(
        id=1,
        name="weekly",
        job_id=1,
        cron_expression="0 2 * * 1",
        is_active=True,
        report_format=ScheduledReportFormat.PDF,
        delivery_type=ScheduledReportDelivery.EMAIL,
    )
    schedule.last_delivered_at = datetime(2026, 7, 7, 2, 30, tzinfo=UTC)
    assert should_trigger_schedule(schedule, datetime(2026, 7, 7, 2, 45, tzinfo=UTC)) is False


def test_build_report_attachments_pdf_only(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "secaudit_core.scheduled_reports.render_run_report_pdf",
        lambda *_args, **_kwargs: b"%PDF-1.4",
    )
    job_run = SimpleNamespace(id=7, check_results=[], job=SimpleNamespace(name="Audit"))
    attachments = build_report_attachments(job_run, None, {}, ScheduledReportFormat.PDF)
    assert len(attachments) == 1
    assert attachments[0][0].endswith(".pdf")


def test_build_report_attachments_both_formats(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "secaudit_core.scheduled_reports.render_run_report_html",
        lambda *_args, **_kwargs: "<html></html>",
    )
    monkeypatch.setattr(
        "secaudit_core.scheduled_reports.render_run_report_pdf",
        lambda *_args, **_kwargs: b"%PDF-1.4",
    )
    job_run = SimpleNamespace(id=7, check_results=[], job=SimpleNamespace(name="Audit"))
    attachments = build_report_attachments(job_run, None, {}, ScheduledReportFormat.BOTH)
    assert len(attachments) == 2
    names = {item[0] for item in attachments}
    assert any(name.endswith(".html") for name in names)
    assert any(name.endswith(".pdf") for name in names)


def test_scheduled_reports_crud(client, admin_headers):
    import uuid

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.core.config import settings
    from secaudit_core.models import Job, Profile

    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"sched-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(name=f"sched-job-{suffix}", profile_id=profile.id, is_active=True)
        db.add(job)
        db.commit()
        job_id = job.id
        profile_id = profile.id

    name = f"weekly-{suffix}"
    created = client.post(
        "/api/v1/scheduled-reports",
        headers=admin_headers,
        json={
            "name": name,
            "job_id": job_id,
            "cron_expression": "0 2 * * 1",
            "report_format": "pdf",
            "delivery_type": "email",
            "config_json": {"to": "ops@example.test"},
        },
    )
    try:
        assert created.status_code == 201, created.text
        schedule_id = created.json()["id"]
        fetched = client.get(f"/api/v1/scheduled-reports/{schedule_id}", headers=admin_headers)
        assert fetched.status_code == 200, fetched.text
        patched = client.patch(
            f"/api/v1/scheduled-reports/{schedule_id}",
            headers=admin_headers,
            json={"is_active": False},
        )
        assert patched.status_code == 200, patched.text
        assert patched.json()["is_active"] is False
        delivered = client.post(
            f"/api/v1/scheduled-reports/{schedule_id}/deliver",
            headers=admin_headers,
        )
        assert delivered.status_code in {200, 502}, delivered.text
        deleted = client.delete(f"/api/v1/scheduled-reports/{schedule_id}", headers=admin_headers)
        assert deleted.status_code == 204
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


def test_scheduled_reports_router_requires_auth():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        response = client.get("/api/v1/scheduled-reports")
    assert response.status_code == 401
