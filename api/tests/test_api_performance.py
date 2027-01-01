"""R&D 3.5: event-loop import, cached sync engines, large-table upgrade notes, paged results."""

from __future__ import annotations

import asyncio
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.sync_db import reset_sync_engines, sync_session_factory
from app.models import CheckResult, CheckStatus, Host, Job, JobRun, JobStatus
from app.services.profiles import ProfileService
from secaudit_core.enums import ExecutionType
from secaudit_core.models import Profile


def test_list_profile_counts_uses_stored_rules_count(monkeypatch):
    monkeypatch.setattr(
        "app.services.profiles.count_profile_rules_metadata",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("list must not read package files")),
    )
    profile = SimpleNamespace(id=7, package_path="/missing/pkg", rules_count=12)

    class _Result:
        def all(self):
            return []

    db = AsyncMock()
    db.execute = AsyncMock(return_value=_Result())
    counts = asyncio.run(ProfileService().list_profile_counts(db, [profile]))
    assert counts[7]["rules_count"] == 12


def test_sync_session_factory_reuses_engine(monkeypatch):
    reset_sync_engines()
    created: list[str] = []
    real_create = __import__("app.core.sync_db", fromlist=["create_engine"]).create_engine

    def _tracking(url, *args, **kwargs):
        created.append(url)
        return real_create(url, *args, **kwargs)

    monkeypatch.setattr("app.core.sync_db.create_engine", _tracking)
    url = settings.database_url_sync
    first = sync_session_factory(url)
    second = sync_session_factory(url)
    assert first is second
    assert created == [url]
    reset_sync_engines()


def test_alembic_env_supports_lock_timeout():
    source = Path(__file__).resolve().parents[1] / "alembic" / "env.py"
    text = source.read_text(encoding="utf-8")
    assert "ALEMBIC_LOCK_TIMEOUT" in text
    assert "lock_timeout" in text


def test_backfill_script_updates_null_counters_in_batches():
    script = Path("/scripts/backfill_job_run_counters.py")
    if not script.is_file():
        script = Path(__file__).resolve().parents[2] / "scripts" / "backfill_job_run_counters.py"
    if not script.is_file():
        pytest.skip("backfill script is not included in this repository")
    text = script.read_text(encoding="utf-8")
    assert "batch_size" in text
    assert "check_count IS NULL" in text


def test_run_results_are_paged_and_filtered(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"page-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host_a = Host(name=f"a-{suffix}", hostname=f"a-{suffix}.example.test", is_active=True)
        host_b = Host(name=f"b-{suffix}", hostname=f"b-{suffix}.example.test", is_active=True)
        db.add_all([host_a, host_b])
        db.flush()
        job = Job(
            name=f"page-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        db.add(job)
        db.flush()
        run = JobRun(job_id=job.id, status=JobStatus.COMPLETED, host_ids=[host_a.id, host_b.id])
        db.add(run)
        db.flush()
        db.add_all(
            [
                CheckResult(
                    job_run_id=run.id,
                    host_id=host_a.id,
                    rule_tech_name="R-PASS",
                    status=CheckStatus.PASS,
                    message="ok",
                ),
                CheckResult(
                    job_run_id=run.id,
                    host_id=host_b.id,
                    rule_tech_name="R-FAIL",
                    status=CheckStatus.FAIL,
                    message="ssh root",
                ),
                CheckResult(
                    job_run_id=run.id,
                    host_id=host_b.id,
                    rule_tech_name="R-SKIP",
                    status=CheckStatus.SKIP,
                    message="n/a",
                ),
            ]
        )
        db.commit()
        ids = {
            "profile_id": profile.id,
            "host_ids": [host_a.id, host_b.id],
            "job_id": job.id,
            "run_id": run.id,
        }

    try:
        detail = client.get(
            f"/api/v1/jobs/runs/{ids['run_id']}?include_results=false",
            headers=admin_headers,
        )
        assert detail.status_code == 200, detail.text
        assert detail.json()["check_results"] == []

        page = client.get(
            f"/api/v1/jobs/runs/{ids['run_id']}/results?offset=0&limit=1",
            headers=admin_headers,
        )
        assert page.status_code == 200, page.text
        body = page.json()
        assert body["total"] == 3
        assert body["limit"] == 1
        assert len(body["items"]) == 1

        failed = client.get(
            f"/api/v1/jobs/runs/{ids['run_id']}/results?status=fail&message=root",
            headers=admin_headers,
        )
        assert failed.status_code == 200, failed.text
        assert failed.json()["total"] == 1
        assert failed.json()["items"][0]["rule_tech_name"] == "R-FAIL"
    finally:
        with Session(engine) as db:
            for row in db.execute(select(CheckResult).where(CheckResult.job_run_id == ids["run_id"])).scalars():
                db.delete(row)
            run = db.get(JobRun, ids["run_id"])
            if run is not None:
                db.delete(run)
            job = db.get(Job, ids["job_id"])
            if job is not None:
                db.delete(job)
            for host_id in ids["host_ids"]:
                host = db.get(Host, host_id)
                if host is not None:
                    db.delete(host)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()


@pytest.mark.asyncio
async def test_slow_package_extract_does_not_block_event_loop(monkeypatch):
    def _slow_materialize(_uploads):
        time.sleep(0.35)
        raise ValueError("stop after extract")

    monkeypatch.setattr("app.services.profiles.materialize_uploaded_package", _slow_materialize)

    async def _tick() -> float:
        started = time.perf_counter()
        await asyncio.sleep(0.05)
        return time.perf_counter() - started

    task = asyncio.create_task(
        ProfileService().import_from_upload(AsyncMock(), [("pkg.zip", b"x")])
    )
    elapsed = await _tick()
    with pytest.raises(ValueError, match="stop after extract"):
        await task
    assert elapsed < 0.2
