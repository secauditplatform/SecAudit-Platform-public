"""Scheduler zoning (R&D §3.3.1): zoned targets become relay runs, central runs
only carry unzoned hosts."""

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.tasks import compliance
from secaudit_core.base import Base
from secaudit_core.enums import ExecutionType, JobStatus, JobScope
from secaudit_core.models import Host, Job, JobHost, JobRun, TaskOutbox


@pytest.fixture()
def db_factory(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'zones.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(compliance, "SessionLocal", factory)
    monkeypatch.setattr(compliance.settings, "redis_url", "")
    return factory


def _seed_job(db, *, name: str, zones: tuple[str | None, ...]):
    job = Job(
        name=name,
        profile_id=1,
        execution_type=ExecutionType.SSH,
        is_active=True,
        is_scheduled=True,
        cron_expression="0 2 * * *",
        scope=JobScope.STANDARD,
    )
    db.add(job)
    db.flush()
    for index, zone in enumerate(zones, start=1):
        db.add(Host(id=1000 + index, name=f"h{index}", hostname=f"h{index}.test",
                    is_active=True, zone=zone))
        db.add(JobHost(job_id=job.id, host_id=1000 + index))
    db.commit()
    return job


def _runs(db):
    return list(db.execute(select(JobRun)).scalars().all())


def _outbox_run_ids(db):
    return [
        row.callback_ref_id
        for row in db.execute(select(TaskOutbox).where(TaskOutbox.callback_kind == "job_run")).scalars()
    ]


def test_mixed_targets_split_into_central_and_zone_runs(db_factory):
    with db_factory() as db:
        _seed_job(db, name="mixed", zones=(None, "dmz-1"))
        result = compliance._run_scheduled_jobs_locked()
        db.commit()

        assert result["count"] == 2
        runs = _runs(db)
        central = [r for r in runs if r.zone is None]
        zoned = [r for r in runs if r.zone == "dmz-1"]
        assert len(central) == 1 and len(zoned) == 1
        assert central[0].host_ids == [1001]
        assert central[0].is_partial is True
        assert zoned[0].host_ids == [1002]
        assert zoned[0].status == JobStatus.PENDING

        # The central run is dispatched; the zone run waits for its relay.
        assert _outbox_run_ids(db) == [central[0].id]


def test_all_zoned_job_produces_only_a_relay_run(db_factory):
    with db_factory() as db:
        _seed_job(db, name="all-zoned", zones=("ot", "ot"))
        result = compliance._run_scheduled_jobs_locked()
        db.commit()

        assert result["count"] == 1
        runs = _runs(db)
        assert len(runs) == 1
        assert runs[0].zone == "ot"
        assert runs[0].host_ids == [1001, 1002]
        assert _outbox_run_ids(db) == []


def test_unzoned_job_keeps_central_behavior(db_factory):
    with db_factory() as db:
        _seed_job(db, name="central", zones=(None, None))
        result = compliance._run_scheduled_jobs_locked()
        db.commit()

        assert result["count"] == 1
        runs = _runs(db)
        assert len(runs) == 1
        assert runs[0].zone is None
        assert runs[0].host_ids is None  # whole job target set, as before
        assert runs[0].is_partial is False
        assert len(_outbox_run_ids(db)) == 1
