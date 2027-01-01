"""Partial job-run restart helpers and baseline guard."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.core.auth import AuthUser
from app.models import CheckResult, CheckStatus, Job, JobRun, JobStatus, UserRole
from app.services import drift as drift_service
from app.services import job_run_subset as subset_service


def _operator() -> AuthUser:
    return AuthUser(sub="local:ops", username="ops", roles=[UserRole.OPERATOR.value])


def test_choose_rerun_hosts_failed_only():
    source = JobRun(id=10, job_id=1, status=JobStatus.COMPLETED, host_ids=[1, 2, 3])
    source.check_results = [
        CheckResult(id=1, job_run_id=10, host_id=1, rule_tech_name="R1", status=CheckStatus.PASS),
        CheckResult(id=2, job_run_id=10, host_id=2, rule_tech_name="R1", status=CheckStatus.ERROR),
        CheckResult(id=3, job_run_id=10, host_id=3, rule_tech_name="R1", status=CheckStatus.SKIP),
    ]
    assert subset_service.choose_rerun_hosts(source, subset="failed", host_ids=None) == [2]
    assert subset_service.choose_rerun_hosts(source, subset="skipped", host_ids=None) == [3]
    assert subset_service.choose_rerun_hosts(source, subset="selected", host_ids=[3, 1]) == [1, 3]


@pytest.mark.asyncio
async def test_create_subset_run_marks_partial():
    job = Job(id=1, name="weekly")
    source = JobRun(id=10, job_id=1, status=JobStatus.COMPLETED, host_ids=[1, 2])
    source.check_results = [
        CheckResult(id=1, job_run_id=10, host_id=1, rule_tech_name="R1", status=CheckStatus.FAIL),
        CheckResult(id=2, job_run_id=10, host_id=2, rule_tech_name="R1", status=CheckStatus.PASS),
    ]
    run = await subset_service.create_subset_run(
        AsyncMock(),
        job=job,
        source=source,
        subset="failed",
        host_ids=None,
    )
    assert run.is_partial is True
    assert run.subset_kind == "failed"
    assert run.host_ids == [1]
    assert run.source_run_id == 10


@pytest.mark.asyncio
async def test_create_subset_run_all_is_not_partial():
    job = Job(id=1, name="weekly")
    source = JobRun(id=10, job_id=1, status=JobStatus.COMPLETED)
    source.check_results = []
    run = await subset_service.create_subset_run(
        AsyncMock(),
        job=job,
        source=source,
        subset="all",
        host_ids=None,
    )
    assert run.is_partial is False
    assert run.host_ids is None
    assert run.source_run_id == 10


@pytest.mark.asyncio
async def test_set_job_baseline_rejects_partial_run(monkeypatch):
    job = Job(id=1, name="weekly", baseline_run_id=None)
    run = JobRun(id=5, job_id=1, status=JobStatus.COMPLETED, is_partial=True)
    fake_db = AsyncMock()
    fake_db.get = AsyncMock(return_value=job)

    async def _get_run(_db, run_id):
        assert run_id == 5
        return run

    monkeypatch.setattr(drift_service, "_get_job_run", _get_run)
    with pytest.raises(HTTPException) as exc:
        await drift_service.set_job_baseline(fake_db, 1, 5)
    assert exc.value.status_code == 400
    assert "Partial" in str(exc.value.detail)


@pytest.mark.asyncio
async def test_load_source_run_requires_finished():
    run = JobRun(id=3, job_id=1, status=JobStatus.RUNNING)
    job = Job(id=1, name="weekly", owner_sub="local:ops")
    run.job = job
    fake_db = AsyncMock()

    async def _execute(_stmt):
        return MagicMock(scalar_one_or_none=lambda: run)

    fake_db.execute = _execute
    with pytest.raises(HTTPException) as exc:
        await subset_service.load_source_run(fake_db, _operator(), 3)
    assert exc.value.status_code == 400
