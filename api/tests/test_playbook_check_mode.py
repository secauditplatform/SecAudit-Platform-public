from unittest.mock import AsyncMock

import pytest

from app.core.auth import AuthUser
from app.models import Job, JobRun, JobStatus, Playbook, UserRole
from app.services.playbooks import PlaybookService


def _user() -> AuthUser:
    return AuthUser(sub="local:alice", username="alice", roles=[UserRole.OPERATOR.value])


def _host():
    return type("Host", (), {"id": 9, "name": "web-1", "is_active": True, "owner_sub": "local:alice"})()


async def _stub_run(monkeypatch, added: list[object]) -> dict:
    captured: dict = {}
    db = AsyncMock()
    db.get.return_value = _host()
    db.add = added.append

    async def flush():
        for item in added:
            if isinstance(item, Job):
                item.id = 11
            elif isinstance(item, JobRun):
                item.id = 12

    db.flush = flush
    db.refresh = AsyncMock()

    async def enqueue(_db, **kwargs):
        captured.update(kwargs)
        return type("Outbox", (), {"id": 1})()

    monkeypatch.setattr("app.services.playbooks.enqueue_run_dispatch", enqueue)

    async def dispatch(_db, *, outbox_id, pending_entity):
        pending_entity.status = JobStatus.RUNNING

    monkeypatch.setattr("app.services.playbooks.commit_and_try_dispatch", dispatch)
    return db, captured


@pytest.mark.asyncio
async def test_playbook_run_check_mode_persists_and_dispatches(monkeypatch):
    added: list[object] = []
    db, captured = await _stub_run(monkeypatch, added)
    run = await PlaybookService().run_playbook(
        db,
        _user(),
        Playbook(id=3, name="harden-ssh", content="---", is_active=True),
        [9],
        check_mode=True,
    )
    job = next(item for item in added if isinstance(item, Job))
    job_run = next(item for item in added if isinstance(item, JobRun))
    assert run.id == 12
    assert job_run.check_mode is True
    assert "[check]" in job.name
    assert captured["kwargs"]["check_mode"] is True
    assert captured["kwargs"]["connection_mode"] == "auto"


@pytest.mark.asyncio
async def test_playbook_run_live_apply_is_not_check_mode(monkeypatch):
    added: list[object] = []
    db, captured = await _stub_run(monkeypatch, added)
    await PlaybookService().run_playbook(
        db,
        _user(),
        Playbook(id=3, name="harden-ssh", content="---", is_active=True),
        [9],
    )
    job = next(item for item in added if isinstance(item, Job))
    job_run = next(item for item in added if isinstance(item, JobRun))
    assert job_run.check_mode is False
    assert "[check]" not in job.name
    assert captured["kwargs"]["check_mode"] is False
