"""Spot checks for the audit events added in former R&D 3.2.1, plus the
waiver four-eyes posture (former R&D 3.2.3)."""

import uuid

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import AuditLog, Host, Job, JobRun, UserRole
from secaudit_core.enums import DeadLetterStatus, JobStatus
from secaudit_core.models import TaskDeadLetter
from tests.relay_helpers import delete_relay_agent, post_signed_relay, seed_relay_agent
from secaudit_core.models import (
    Category,
    CheckScript,
    ComplianceWaiver,
    Profile,
)

USER = "admin"


@pytest.fixture()
def admin_headers(client):
    token = create_local_token(USER, [UserRole.ADMIN.value], local_source="fixture")
    return {"Authorization": f"Bearer {token}"}


def _engine():
    return create_engine(settings.database_url_sync)


def _audit_rows(action: str, session: Session):
    return list(
        session.execute(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.desc())
        ).scalars()
    )


def _seed_profile(suffix: str, engine):
    with Session(engine) as db:
        profile = Profile(profile_name=f"audit-coverage-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(
            name=f"audit-coverage-job-{suffix}",
            profile_id=profile.id,
            execution_type=None,
            is_active=True,
        )
        db.add(job)
        db.commit()
        return profile.id, job.id


def _cleanup_profile(profile_id: int, engine):
    from app.models import CheckResult

    with Session(engine) as db:
        jobs = list(db.execute(select(Job).where(Job.profile_id == profile_id)).scalars())
        for job in jobs:
            for run in db.execute(select(JobRun).where(JobRun.job_id == job.id)).scalars():
                for row in db.execute(
                    select(CheckResult).where(CheckResult.job_run_id == run.id)
                ).scalars():
                    db.delete(row)
                db.delete(run)
            db.delete(job)
        for row in db.execute(
            select(CheckScript).where(CheckScript.profile_id == profile_id)
        ).scalars():
            db.delete(row)
        profile = db.get(Profile, profile_id)
        if profile is not None:
            db.delete(profile)
        db.commit()


def test_category_create_is_journalled(client, admin_headers):
    engine = _engine()
    name = f"qa-category-{uuid.uuid4().hex[:8]}"
    try:
        created = client.post(
            "/api/v1/categories", json={"name": name, "slug": name, "category_type": "os"}, headers=admin_headers
        )
        assert created.status_code == 201, created.text
        with Session(engine) as db:
            rows = _audit_rows("category.create", db)
            assert rows and rows[0].resource_name == name
    finally:
        with Session(engine) as db:
            category = db.get(Category, created.json()["id"])
            if category is not None:
                db.delete(category)
                db.commit()


def test_dead_letter_discard_is_journalled(client, admin_headers):
    engine = _engine()
    
    suffix = uuid.uuid4().hex[:8]
    letter_id = None
    try:
        with Session(engine) as db:
            letter = TaskDeadLetter(
                celery_task_id=f"qa-{suffix}",
                task_name="app.tasks.qa.probe",
                queue="maintenance",
                args_json="[]",
                exception_type="QA",
                status=DeadLetterStatus.PENDING,
            )
            db.add(letter)
            db.commit()
            letter_id = letter.id
        response = client.post(
            f"/api/v1/dead-letters/{letter_id}/discard", headers=admin_headers
        )
        assert response.status_code == 200, response.text
        with Session(engine) as db:
            rows = _audit_rows("dead_letter.discard", db)
            assert rows and str(rows[0].resource_id) == str(letter_id)
    finally:
        with Session(engine) as db:
            letter = db.get(TaskDeadLetter, letter_id)
            if letter is not None:
                db.delete(letter)
                db.commit()


def test_relay_results_are_journalled(client, admin_headers):
    engine = _engine()
    suffix = uuid.uuid4().hex[:8]
    profile_id, job_id = _seed_profile(suffix, engine)
    run_id = None
    agent_id = seed_relay_agent(
        engine, zone="qa-zone", token="qa-relay-token", signing_key="qa-relay-signing-key"
    )
    try:
        with Session(engine) as db:
            host = Host(
                name=f"relay-audit-{suffix}",
                hostname=f"relay-audit-{suffix}.example.test",
                os_type="linux",
                is_active=True,
            )
            db.add(host)
            db.flush()
            run = JobRun(
                job_id=job_id,
                status=JobStatus.RUNNING,
                zone="qa-zone",
            )
            db.add(run)
            db.commit()
            run_id = run.id
            host_id = host.id
        response = post_signed_relay(
            client,
            "/api/v1/relay/results",
            {
                "zone": "qa-zone",
                "run_id": run_id,
                "results": [
                    {
                        "host_id": host_id,
                        "rule_tech_name": "R1",
                        "status": "pass",
                        "message": "ok",
                    }
                ],
                "host_errors": [],
                "finished": True,
            },
            token="qa-relay-token",
            signing_key="qa-relay-signing-key",
        )
        assert response.status_code == 200, response.text
        with Session(engine) as db:
            rows = _audit_rows("relay.results", db)
            assert rows and any(
                (row.metadata_json or {}).get("zone") == "qa-zone" for row in rows
            )
            run = db.get(JobRun, run_id)
            assert run is not None and run.ingress is None  # relay runs are not collector imports
    finally:
        from app.models import CheckResult

        with Session(engine) as db:
            for row in db.execute(
                select(CheckResult).where(CheckResult.job_run_id == run_id)
            ).scalars():
                db.delete(row)
            run = db.get(JobRun, run_id)
            if run is not None:
                db.delete(run)
            host = db.get(
                Host,
                (
                    db.execute(
                        select(Host.id).where(Host.name == f"relay-audit-{suffix}")
                    ).scalar_one_or_none()
                ),
            )
            if host is not None:
                db.delete(host)
            job = db.get(Job, job_id)
            if job is not None:
                db.delete(job)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()
        delete_relay_agent(engine, agent_id)


def test_admin_cannot_self_approve_waiver_by_default(client, admin_headers):
    engine = _engine()
    suffix = uuid.uuid4().hex[:8]
    profile_id, _ = _seed_profile(suffix, engine)
    waiver_id = None
    try:
        created = client.post(
            "/api/v1/waivers",
            json={
                "profile_id": profile_id,
                "rule_tech_name": "RULE1",
                "reason": "qa four-eyes probe",
                "auto_approve": True,
            },
            headers=admin_headers,
        )
        assert created.status_code == 201, created.text
        waiver = created.json()
        waiver_id = waiver["id"]
        # Former R&D 3.2.3: strict four-eyes ships on, so auto-approval is refused
        # even for an administrator.
        assert waiver["status"] == "pending"

        approved = client.post(
            f"/api/v1/waivers/{waiver_id}/approve",
            json={},
            headers=admin_headers,
        )
        assert approved.status_code == 400
        assert "own waiver" in approved.text
    finally:
        with Session(engine) as db:
            waiver = db.get(ComplianceWaiver, waiver_id)
            if waiver is not None:
                db.delete(waiver)
            for job in db.execute(select(Job).where(Job.profile_id == profile_id)).scalars():
                db.delete(job)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()


def test_single_admin_mode_auto_approves_and_journals(client, admin_headers, monkeypatch):
    engine = _engine()
    monkeypatch.setattr(settings, "waiver_single_admin_mode", True)
    suffix = uuid.uuid4().hex[:8]
    profile_id, _ = _seed_profile(suffix, engine)
    waiver_id = None
    try:
        created = client.post(
            "/api/v1/waivers",
            json={
                "profile_id": profile_id,
                "rule_tech_name": "RULE1",
                "reason": "qa single-admin probe",
                "auto_approve": True,
            },
            headers=admin_headers,
        )
        assert created.status_code == 201, created.text
        waiver = created.json()
        waiver_id = waiver["id"]
        assert waiver["status"] == "approved"

        with Session(engine) as db:
            rows = _audit_rows("waiver.create", db)
            assert rows and (rows[0].metadata_json or {}).get("single_admin_mode") is True
    finally:
        with Session(engine) as db:
            waiver = db.get(ComplianceWaiver, waiver_id)
            if waiver is not None:
                db.delete(waiver)
            for job in db.execute(select(Job).where(Job.profile_id == profile_id)).scalars():
                db.delete(job)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()


def test_security_approver_can_approve_foreign_request(client):
    engine = _engine()
    suffix = uuid.uuid4().hex[:8]
    profile_id, _ = _seed_profile(suffix, engine)
    operator_headers = {
        "Authorization": "Bearer "
        + create_local_token("qa-operator", [UserRole.OPERATOR.value], local_source="fixture")
    }
    approver_headers = {
        "Authorization": "Bearer "
        + create_local_token(
            "qa-approver", [UserRole.SECURITY_APPROVER.value], local_source="fixture"
        )
    }
    waiver_id = None
    try:
        created = client.post(
            "/api/v1/waivers",
            json={
                "profile_id": profile_id,
                "rule_tech_name": "RULE1",
                "reason": "qa approver probe",
            },
            headers=operator_headers,
        )
        assert created.status_code == 201, created.text
        waiver_id = created.json()["id"]

        # The operator is stopped by the role gate before the four-eyes check.
        self_approved = client.post(
            f"/api/v1/waivers/{waiver_id}/approve", json={}, headers=operator_headers
        )
        assert self_approved.status_code == 403

        approved = client.post(
            f"/api/v1/waivers/{waiver_id}/approve", json={}, headers=approver_headers
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "approved"
    finally:
        with Session(engine) as db:
            waiver = db.get(ComplianceWaiver, waiver_id)
            if waiver is not None:
                db.delete(waiver)
            for job in db.execute(select(Job).where(Job.profile_id == profile_id)).scalars():
                db.delete(job)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()
