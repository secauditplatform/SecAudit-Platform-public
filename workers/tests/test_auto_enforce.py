"""Opt-in auto-enforce after a scheduled compliance run (R&D §3.2.3)."""

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import auto_enforce
from app.tasks import remediation  # noqa: F401  (imports app.celery_app.settings like production)
from secaudit_core.base import Base
from secaudit_core.enums import (
    CheckStatus,
    ExecutionType,
    JobScope,
    JobStatus,
    NotificationChannelType,
)
from secaudit_core.models import (
    AuditLog,
    CheckResult,
    CheckScript,
    ComplianceWaiver,
    Host,
    Job,
    JobRun,
    MaintenanceWindow,
    NotificationChannel,
    RemediationApproval,
    RemediationJob,
    RemediationJobHost,
    RemediationRun,
    Rule,
    ScriptKind,
    TaskOutbox,
)


@pytest.fixture()
def db_factory(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'auto_enforce.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(auto_enforce.settings, "notifications_enabled", False)
    monkeypatch.setattr(auto_enforce.settings, "redis_url", "")  # no System-settings override
    return factory


def _seed_planned_run(db, *, rule: str = "R1", host_ids: tuple[int, ...] = (1,)):
    job = Job(
        id=10,
        name="weekly",
        profile_id=1,
        is_scheduled=True,
        is_active=True,
        scope=JobScope.STANDARD,
        execution_type=ExecutionType.SSH,
        auto_enforce_enabled=True,
        auto_enforce_rules=[rule],
    )
    db.add(job)
    db.add(JobRun(id=5, job_id=job.id, status=JobStatus.COMPLETED, is_partial=False, check_mode=False))
    for host_id in host_ids:
        db.add(
            Host(
                id=host_id,
                name=f"h{host_id}",
                hostname=f"h{host_id}.example.test",
                is_active=True,
                environment="dev",
            )
        )
        db.add(
            CheckResult(
                job_run_id=5,
                host_id=host_id,
                rule_tech_name=rule,
                status=CheckStatus.FAIL,
            )
        )
    db.add(
        Rule(profile_id=1, tech_name=rule, remediation_risk="safe")
    )
    db.add(
        CheckScript(
            id=9,
            profile_id=1,
            name="fix",
            execution_type=ExecutionType.SSH,
            script_file="fix.sh",
            script_kind=ScriptKind.REMEDIATION,
            is_primary=True,
        )
    )
    db.commit()
    return job


def _created_jobs(db):
    return list(db.execute(select(RemediationJob)).scalars().all())


def test_skips_when_disabled_or_empty(db_factory):
    with db_factory() as db:
        job = _seed_planned_run(db)
        job.auto_enforce_enabled = False
        db.commit()
        run = db.get(JobRun, 5)
        assert auto_enforce.auto_enforce_from_run(db, job=job, job_run=run) == []
        assert _created_jobs(db) == []

        job.auto_enforce_enabled = True
        job.auto_enforce_rules = []
        db.commit()
        assert auto_enforce.auto_enforce_from_run(db, job=job, job_run=run) == []
        assert _created_jobs(db) == []


@pytest.mark.parametrize(
    "patch_run,patch_job",
    [
        ({"is_partial": True}, {}),
        ({"check_mode": True}, {}),
        ({}, {"is_scheduled": False}),
        ({}, {"scope": JobScope.NETWORK}),
        ({}, {"profile_id": None}),
    ],
)
def test_skips_non_planned_runs(db_factory, patch_run, patch_job):
    with db_factory() as db:
        job = _seed_planned_run(db)
        run = db.get(JobRun, 5)
        for field, value in patch_run.items():
            setattr(run, field, value)
        for field, value in patch_job.items():
            setattr(job, field, value)
        db.commit()
        assert auto_enforce.auto_enforce_from_run(db, job=job, job_run=run) == []
        assert _created_jobs(db) == []


def test_rule_without_safe_risk_is_not_enforced(db_factory):
    with db_factory() as db:
        job = _seed_planned_run(db)
        rule = db.query(Rule).one()
        rule.remediation_risk = "reboot_required"
        db.commit()
        run = db.get(JobRun, 5)
        assert auto_enforce.auto_enforce_from_run(db, job=job, job_run=run) == []
        assert _created_jobs(db) == []


def test_waived_host_is_skipped(db_factory):
    with db_factory() as db:
        job = _seed_planned_run(db, host_ids=(1,))
        db.add(
            ComplianceWaiver(
                profile_id=1,
                rule_tech_name="R1",
                host_id=1,
                reason="known",
                status="approved",
                requested_by="alice",
                approved_by="bob",
                is_active=True,
            )
        )
        db.commit()
        run = db.get(JobRun, 5)
        assert auto_enforce.auto_enforce_from_run(db, job=job, job_run=run) == []
        assert _created_jobs(db) == []


def test_host_outside_window_is_skipped(db_factory, monkeypatch):
    with db_factory() as db:
        job = _seed_planned_run(db, host_ids=(1,))
        host = db.get(Host, 1)
        host.site = "msk"
        db.add(
            MaintenanceWindow(
                site="msk",
                days_of_week="0,1,2,3,4,5,6",
                start_time="00:00",
                end_time="00:01",
                tz="UTC",
                enabled=True,
            )
        )
        # Every applicable window is closed right now: the host waits for the next run.
        monkeypatch.setattr(auto_enforce, "window_allows_now", lambda window, now=None: False)
        db.commit()
        run = db.get(JobRun, 5)
        assert auto_enforce.auto_enforce_from_run(db, job=job, job_run=run) == []
        assert _created_jobs(db) == []


def test_enforces_one_job_per_rule_and_dispatches(db_factory):
    with db_factory() as db:
        job = _seed_planned_run(db, rule="R1", host_ids=(1,))
        # Host 2 is targeted by the job but passed the rule in this run.
        db.add(Host(id=2, name="h2", hostname="h2.example.test", is_active=True, environment="dev"))
        db.add(
            CheckResult(job_run_id=5, host_id=2, rule_tech_name="R1", status=CheckStatus.PASS)
        )
        db.commit()
        run = db.get(JobRun, 5)

        created = auto_enforce.auto_enforce_from_run(db, job=job, job_run=run)
        db.commit()
        assert len(created) == 1

        enforce_job = db.get(RemediationJob, created[0])
        assert enforce_job.rule_tech_names == ["R1"]
        assert enforce_job.auto_recheck_failed is True
        assert enforce_job.source_run_id == 5
        assert enforce_job.remediation_script_id == 9
        host_ids = [
            row[0]
            for row in db.execute(
                select(RemediationJobHost.host_id).where(
                    RemediationJobHost.remediation_job_id == enforce_job.id
                )
            ).all()
        ]
        assert host_ids == [1]

        dispatched = list(db.execute(select(TaskOutbox)).scalars().all())
        assert [row.task_name for row in dispatched] == ["app.tasks.run_remediation_job"]

        events = list(db.execute(select(AuditLog)).scalars().all())
        assert [event.action for event in events] == ["remediation.auto_enforce"]
        assert events[0].metadata_json["rule"] == "R1"
        assert events[0].metadata_json["source_run_id"] == 5


def test_prod_hosts_file_an_approval_instead_of_running(db_factory, monkeypatch):
    with db_factory() as db:
        job = _seed_planned_run(db, host_ids=(1,))
        host = db.get(Host, 1)
        host.environment = "prod"
        db.commit()
        # Keep the gate deterministic: the decision helper itself says approval is needed.
        monkeypatch.setattr(auto_enforce, "remediation_needs_approval", lambda *args, **kwargs: True)
        run = db.get(JobRun, 5)

        created = auto_enforce.auto_enforce_from_run(db, job=job, job_run=run)
        db.commit()
        assert len(created) == 1
        approval = db.query(RemediationApproval).one()
        assert approval.requested_by == "auto-enforce"
        assert approval.status == "pending"
        assert list(db.execute(select(TaskOutbox)).scalars().all()) == []


def test_retry_does_not_duplicate_enforcement(db_factory):
    with db_factory() as db:
        job = _seed_planned_run(db)
        run = db.get(JobRun, 5)
        first = auto_enforce.auto_enforce_from_run(db, job=job, job_run=run)
        db.commit()
        second = auto_enforce.auto_enforce_from_run(db, job=job, job_run=run)
        assert len(first) == 1 and second == []
        assert len(_created_jobs(db)) == 1


def test_siem_outbox_when_channel_subscribes(db_factory, monkeypatch):
    with db_factory() as db:
        job = _seed_planned_run(db)
        db.add(
            NotificationChannel(
                name="siem",
                channel_type=NotificationChannelType.SIEM,
                is_active=True,
                events=["audit_event"],
                owner_sub=None,
            )
        )
        db.commit()
        monkeypatch.setattr(auto_enforce.settings, "notifications_enabled", True)
        run = db.get(JobRun, 5)
        auto_enforce.auto_enforce_from_run(db, job=job, job_run=run)
        db.commit()
        tasks = sorted(row.task_name for row in db.execute(select(TaskOutbox)).scalars().all())
        assert tasks == ["app.tasks.maintenance.send_notification", "app.tasks.run_remediation_job"]
