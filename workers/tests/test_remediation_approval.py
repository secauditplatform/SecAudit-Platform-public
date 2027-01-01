"""Scheduled and dispatched remediation under four-eyes, including the one-administrator switch."""

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.tasks import remediation
from secaudit_core import remediation_approval
from secaudit_core.base import Base
from secaudit_core.enums import ExecutionType, JobStatus
from secaudit_core.models import (
    Host,
    RemediationApproval,
    RemediationJob,
    RemediationJobHost,
    RemediationRun,
    TaskOutbox,
)

APPROVAL_ERROR = "remediation requires approval by another administrator"


class _HostWorkReached(Exception):
    """Raised instead of the host work: the run got past every gate."""


@pytest.fixture()
def sessions(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'approval.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(remediation, "SessionLocal", factory)
    monkeypatch.setattr(remediation, "publish_remediation_log", lambda *args, **kwargs: None)
    monkeypatch.setattr(remediation.settings, "redis_url", "")  # no System-settings override
    return factory


def _job_with_host(db, *, environment: str) -> RemediationJob:
    host = Host(
        id=1,
        name="web01",
        hostname="10.0.0.8",
        port=22,
        os_type="linux",
        is_active=True,
        environment=environment,
    )
    job = RemediationJob(
        name="Nightly fix",
        profile_id=1,
        execution_type=ExecutionType.SSH,
        cron_expression="* * * * *",
        is_scheduled=True,
        is_active=True,
    )
    db.add_all([host, job])
    db.flush()
    db.add(RemediationJobHost(remediation_job_id=job.id, host_id=host.id))
    db.commit()
    return job


def _rows(sessions, model) -> list:
    with sessions() as db:
        return list(db.execute(select(model)).scalars().all())


def _count(sessions, model) -> int:
    with sessions() as db:
        return db.execute(select(func.count()).select_from(model)).scalar_one()


# --- The schedule cannot approve anything: it files a request, not a run -------------------


def test_schedule_files_a_request_instead_of_a_run_on_prod(sessions):
    with sessions() as db:
        _job_with_host(db, environment="prod")

    assert remediation._run_scheduled_remediation_jobs_locked()["count"] == 1

    (run,) = _rows(sessions, RemediationRun)
    (approval,) = _rows(sessions, RemediationApproval)
    assert run.status == JobStatus.PENDING
    assert (approval.remediation_run_id, approval.kind, approval.status) == (run.id, "run", "pending")
    assert approval.requested_by == "schedule"
    assert _count(sessions, TaskOutbox) == 0


def test_schedule_keeps_one_waiting_request_per_job(sessions):
    with sessions() as db:
        _job_with_host(db, environment="prod")

    schedule = remediation._run_scheduled_remediation_jobs_locked
    assert schedule()["count"] == 1
    with sessions() as db:
        db.execute(select(RemediationJob)).scalar_one().last_scheduled_at = None  # next due time
        db.commit()

    assert schedule()["count"] == 0
    assert _count(sessions, RemediationRun) == 1


def test_schedule_starts_dev_remediation_without_approval(sessions):
    with sessions() as db:
        _job_with_host(db, environment="dev")

    assert remediation._run_scheduled_remediation_jobs_locked()["count"] == 1

    assert _count(sessions, RemediationApproval) == 0
    (outbox,) = _rows(sessions, TaskOutbox)
    assert outbox.task_name == "app.tasks.run_remediation_job"


def test_one_administrator_setting_lets_the_schedule_start_prod_runs(sessions, monkeypatch):
    monkeypatch.setattr(remediation.settings, "redis_url", "redis://test:6379/0")
    monkeypatch.setattr(
        remediation_approval, "get_remediation_approval_required", lambda url, *, env_default: False
    )
    with sessions() as db:
        _job_with_host(db, environment="prod")

    assert remediation._run_scheduled_remediation_jobs_locked()["count"] == 1

    assert _count(sessions, RemediationApproval) == 0
    assert _count(sessions, TaskOutbox) == 1


# --- The worker checks again before touching a host ----------------------------------------


def _prod_run(sessions, *, status: str | None) -> int:
    with sessions() as db:
        job = _job_with_host(db, environment="prod")
        run = RemediationRun(remediation_job_id=job.id, status=JobStatus.PENDING, change_ticket="CHG-1")
        db.add(run)
        db.flush()
        if status:
            db.add(RemediationApproval(remediation_run_id=run.id, status=status, requested_by="alice"))
        db.commit()
        return run.id


def _stop_at_host_work(monkeypatch) -> None:
    def _host_work(*_args):
        raise _HostWorkReached

    monkeypatch.setattr("app.cancel_context.active_run_scope", _host_work)


@pytest.mark.parametrize("status", [None, "pending", "rejected"])
def test_worker_refuses_a_prod_run_that_was_not_approved(sessions, status):
    run_id = _prod_run(sessions, status=status)

    result = remediation.run_remediation_job.run(run_id)

    assert result["error"] == "approval_required"
    with sessions() as db:
        run = db.get(RemediationRun, run_id)
        assert (run.status, run.error_message) == (JobStatus.FAILED, APPROVAL_ERROR)


def test_worker_runs_a_prod_run_once_another_admin_approved_it(sessions, monkeypatch):
    run_id = _prod_run(sessions, status="approved")
    _stop_at_host_work(monkeypatch)

    with pytest.raises(_HostWorkReached):
        remediation.run_remediation_job.run(run_id)


def test_worker_runs_a_prod_run_alone_in_one_administrator_mode(sessions, monkeypatch):
    monkeypatch.setattr(remediation.settings, "redis_url", "redis://test:6379/0")
    monkeypatch.setattr(
        remediation_approval, "get_remediation_approval_required", lambda url, *, env_default: False
    )
    run_id = _prod_run(sessions, status=None)
    _stop_at_host_work(monkeypatch)

    with pytest.raises(_HostWorkReached):
        remediation.run_remediation_job.run(run_id)
