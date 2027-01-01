"""Four-eyes approval of remediation: the gate, the one-administrator switch, requests and decisions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import ANY, AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session, selectinload

from app.api.v1.routers import health as health_router
from app.api.v1.routers import remediations as remediations_router
from app.core.auth import AuthUser
from app.core.config import settings
from app.models import (
    ExecutionType,
    Host,
    JobScope,
    JobStatus,
    RemediationApproval,
    RemediationJob,
    RemediationRun,
    UserRole,
)
from app.schemas import (
    RemediationApprovalDecision,
    RemediationImpactRead,
    RemediationRunStartRequest,
    SystemHealthSettingsRead,
    SystemHealthSettingsUpdate,
)
from app.services import remediation_approvals as approval_service
from app.services.remediation_gates import assert_remediation_allowed
from secaudit_core import runtime_settings
from secaudit_core.base import Base
from secaudit_core.remediation_approval import APPROVAL_REJECTED, approval_required, remediation_needs_approval
from secaudit_core.stale_runs import sweep_orphan_pending_remediation_runs

START_RUN = "app.services.run_start.start_remediation_run"


def _admin(name: str) -> AuthUser:
    return AuthUser(sub=f"local:{name}", username=name, roles=[UserRole.ADMIN.value])


def _job(**overrides) -> RemediationJob:
    fields = dict(
        id=4,
        name="Fix sshd",
        profile_id=1,
        execution_type=ExecutionType.SSH,
        check_mode=False,
        scope=JobScope.STANDARD,
    )
    fields.update(overrides)
    return RemediationJob(**fields)


def _host(environment: str | None, host_id: int = 1) -> Host:
    return Host(id=host_id, environment=environment)


def _config(**overrides) -> SimpleNamespace:
    fields = dict(auth_enabled=True, redis_url="", remediation_require_approval_envs="prod")
    fields.update(overrides)
    return SimpleNamespace(**fields)


# --- The gate -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("job", "hosts", "config", "expected"),
    [
        (_job(), [_host("prod")], _config(), True),
        (_job(), [_host(" PROD ")], _config(), True),  # environment names ignore case and spaces
        (_job(), [_host("dev"), _host("prod", 2)], _config(), True),  # one prod host is enough
        (_job(), [_host("dev"), _host(None, 2)], _config(), False),
        (_job(check_mode=True), [_host("prod")], _config(), False),  # a dry run changes nothing
        (_job(scope=JobScope.NETWORK), [_host("prod")], _config(), False),  # snapshot download only
        (_job(), [_host("prod")], _config(auth_enabled=False), False),  # a single synthetic admin
        (_job(), [_host("prod")], _config(remediation_require_approval_envs=""), False),
        (_job(), [_host("prod")], _config(remediation_require_approval_envs="stage"), False),
    ],
)
def test_remediation_needs_approval_matrix(job, hosts, config, expected):
    assert remediation_needs_approval(job, hosts, config) is expected


class _FakeRedis:
    def __init__(self, store: dict[str, str]) -> None:
        self.store = store

    def get(self, key: str):
        return self.store.get(key)

    def set(self, key: str, value: str) -> None:
        self.store[key] = value

    def close(self) -> None:
        pass


@pytest.fixture()
def redis_store(monkeypatch) -> dict[str, str]:
    store: dict[str, str] = {}
    monkeypatch.setattr(runtime_settings, "sync_redis", lambda url, decode_responses: _FakeRedis(store))
    return store


def test_one_administrator_switch_turns_four_eyes_off_and_on(redis_store):
    config = _config(redis_url="redis://test:6379/0")
    job, hosts = _job(), [_host("prod")]
    assert remediation_needs_approval(job, hosts, config) is True  # no override yet: the env list decides

    runtime_settings.set_remediation_approval_required(config.redis_url, False)

    assert redis_store == {runtime_settings.REMEDIATION_APPROVAL_REQUIRED_KEY: "0"}
    assert remediation_needs_approval(job, hosts, config) is False

    runtime_settings.set_remediation_approval_required(config.redis_url, True)
    assert remediation_needs_approval(job, hosts, config) is True


def test_switch_falls_back_to_the_env_list_when_redis_is_down(monkeypatch):
    def _unreachable(url, decode_responses):
        raise ConnectionError("redis down")

    monkeypatch.setattr(runtime_settings, "sync_redis", _unreachable)
    on = _config(redis_url="redis://test:6379/0")
    off = _config(redis_url="redis://test:6379/0", remediation_require_approval_envs="")
    assert approval_required(on) is True
    assert approval_required(off) is False


class _HostDb:
    """Answers the gate's queries: explicit host ids, the hosts themselves, maintenance windows."""

    def __init__(self, hosts: list[Host]) -> None:
        self.hosts = hosts

    async def execute(self, stmt):
        sql = str(stmt)
        rows: list = self.hosts
        if "remediation_job_hosts" in sql:
            rows = [host.id for host in self.hosts]
        elif "maintenance_windows" in sql:
            rows = []
        result = MagicMock()
        result.scalars.return_value.all.return_value = rows
        return result


@pytest.mark.asyncio
async def test_gate_asks_for_a_second_admin_on_prod():
    assert await assert_remediation_allowed(_HostDb([_host("prod")]), _job(), change_ticket="CHG-1") is True


@pytest.mark.asyncio
async def test_gate_waives_dev_hosts_and_dry_runs():
    assert await assert_remediation_allowed(_HostDb([_host("dev")]), _job(), change_ticket=None) is False
    assert (
        await assert_remediation_allowed(_HostDb([_host("prod")]), _job(check_mode=True), change_ticket="CHG-1")
        is False
    )


@pytest.mark.asyncio
async def test_gate_still_needs_a_ticket_on_prod():
    with pytest.raises(HTTPException) as exc:
        await assert_remediation_allowed(_HostDb([_host("prod")]), _job(), change_ticket="   ")
    assert exc.value.status_code == 422


# --- Orphan sweep and the loaded-decision property -----------------------------------------


@pytest.fixture()
def db():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def _waiting_run(db: Session) -> RemediationRun:
    run = RemediationRun(
        remediation_job_id=4,
        status=JobStatus.PENDING,
        created_at=datetime.now(UTC) - timedelta(hours=2),
    )
    db.add(run)
    db.flush()
    db.add(RemediationApproval(remediation_run_id=run.id, requested_by="alice"))
    db.commit()
    return run


def test_orphan_sweep_keeps_a_run_waiting_for_approval(db):
    run = _waiting_run(db)

    assert sweep_orphan_pending_remediation_runs(db, datetime.now(UTC)) == []
    db.commit()
    db.expire_all()
    assert db.get(RemediationRun, run.id).status == JobStatus.PENDING


def test_orphan_sweep_fails_the_run_once_its_request_is_rejected(db):
    run = _waiting_run(db)
    db.execute(update(RemediationApproval).values(status=APPROVAL_REJECTED))
    db.commit()

    assert sweep_orphan_pending_remediation_runs(db, datetime.now(UTC)) == [run.id]
    db.commit()
    db.expire_all()
    assert db.get(RemediationRun, run.id).status == JobStatus.FAILED


def test_run_approval_is_the_latest_loaded_decision(db):
    run = _waiting_run(db)
    db.add(RemediationApproval(remediation_run_id=run.id, kind="rollback", requested_by="schedule"))
    db.commit()
    db.expire_all()

    loaded = db.execute(select(RemediationRun).options(selectinload(RemediationRun.approvals))).scalar_one()

    assert [item.kind for item in loaded.approvals] == ["run", "rollback"]
    assert loaded.approval.kind == "rollback"
    # Without a loaded relationship the answer is "no decision", never a lazy load.
    assert RemediationRun(id=run.id).approval is None


# --- Launch: request instead of run -------------------------------------------------------


class _FakeDb:
    """Async-session stand-in: captured writes, no database behind them."""

    def __init__(self, job: RemediationJob) -> None:
        self.job = job
        self.added: list = []
        self.committed = False

    async def get(self, _model, _ident):
        return self.job

    def add(self, obj) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        # Column defaults the INSERT would apply.
        for obj in self.added:
            if isinstance(obj, RemediationRun) and obj.id is None:
                obj.id = 77
                obj.backup_status = "none"
                obj.created_at = datetime.now(UTC)
            elif isinstance(obj, RemediationApproval) and obj.id is None:
                obj.id = 9 + sum(isinstance(item, RemediationApproval) for item in self.added)
                obj.kind = obj.kind or "run"
                obj.status = obj.status or "pending"
                obj.requested_at = datetime.now(UTC)

    async def refresh(self, _obj) -> None:
        return None

    async def commit(self) -> None:
        self.committed = True


class _LaunchDb(_FakeDb):
    async def execute(self, _stmt):
        return MagicMock(scalar_one_or_none=lambda: self.job)


def _launch(db, body=None, admin="alice"):
    return remediations_router.run_remediation_job(4, MagicMock(), db, _admin(admin), body)


@pytest.mark.asyncio
async def test_launch_on_prod_parks_the_run_and_asks_for_a_second_admin():
    db = _LaunchDb(_job())
    approval = SimpleNamespace()
    with (
        patch.object(remediations_router, "assert_remediation_allowed", AsyncMock(return_value=True)),
        patch.object(remediations_router, "has_pending_request", AsyncMock(return_value=False)),
        patch.object(remediations_router, "request_approval", AsyncMock(return_value=approval)) as request,
        patch(START_RUN, AsyncMock()) as dispatched,
    ):
        result = await _launch(db, RemediationRunStartRequest(change_ticket=" CHG-1 "))

    run = db.added[0]
    assert (result.status, result.approval) == (JobStatus.PENDING, approval)
    assert run.change_ticket == "CHG-1"
    request.assert_awaited_once_with(db, ANY, ANY, db.job, run, change_ticket=" CHG-1 ")
    dispatched.assert_not_awaited()


@pytest.mark.asyncio
async def test_launch_refuses_a_second_request_while_one_is_pending():
    db = _LaunchDb(_job())
    with (
        patch.object(remediations_router, "assert_remediation_allowed", AsyncMock(return_value=True)),
        patch.object(remediations_router, "has_pending_request", AsyncMock(return_value=True)),
        patch.object(remediations_router, "request_approval", AsyncMock()) as request,
        patch(START_RUN, AsyncMock()) as dispatched,
    ):
        with pytest.raises(HTTPException) as exc:
            await _launch(db, RemediationRunStartRequest(change_ticket="CHG-1"))

    assert exc.value.status_code == 409
    request.assert_not_awaited()
    dispatched.assert_not_awaited()


@pytest.mark.asyncio
async def test_launch_on_dev_dispatches_immediately():
    db = _LaunchDb(_job())
    run = RemediationRun(
        id=77,
        remediation_job_id=4,
        status=JobStatus.RUNNING,
        backup_status="none",
        created_at=datetime.now(UTC),
    )
    with (
        patch.object(remediations_router, "assert_remediation_allowed", AsyncMock(return_value=False)),
        patch.object(remediations_router, "request_approval", AsyncMock()) as request,
        patch(START_RUN, AsyncMock(return_value=run)) as dispatched,
    ):
        result = await _launch(db)

    assert (result.status, result.approval) == (JobStatus.RUNNING, None)
    request.assert_not_awaited()
    dispatched.assert_awaited_once()


@pytest.mark.asyncio
async def test_request_approval_records_who_asked_and_with_which_ticket():
    db = _FakeDb(_job())
    run = RemediationRun(id=77, remediation_job_id=4, status=JobStatus.PENDING)
    with patch.object(approval_service, "log_audit_event", AsyncMock()) as audit:
        read = await approval_service.request_approval(
            db, MagicMock(), _admin("alice"), db.job, run, change_ticket=" CHG-9 ", kind="rollback", host_id=3
        )

    stored = db.added[0]
    assert (stored.remediation_run_id, stored.kind, stored.host_id, stored.requested_by) == (77, "rollback", 3, "alice")
    assert stored.change_ticket == "CHG-9"
    assert (read.status, read.requested_by, read.kind) == ("pending", "alice", "rollback")
    assert db.committed is True
    assert audit.await_args.kwargs["action"] == "remediation.approval_requested"


# --- Decisions -----------------------------------------------------------------------------


def _decided_run(kind: str = "run") -> tuple[RemediationRun, RemediationJob, RemediationApproval]:
    run = RemediationRun(
        id=77,
        remediation_job_id=4,
        status=JobStatus.PENDING,
        change_ticket="CHG-1",
        backup_status="none",
        created_at=datetime.now(UTC),
    )
    approval = RemediationApproval(
        id=9,
        kind=kind,
        status="pending",
        host_id=None,
        requested_by="alice",
        requested_at=datetime.now(UTC),
        change_ticket="CHG-1",
    )
    run.approvals = [approval]
    run.results = []
    run.backup_artifacts = []
    return run, _job(), approval


class _DecisionDb(_FakeDb):
    def __init__(self, run: RemediationRun, job: RemediationJob) -> None:
        super().__init__(job)
        self.run = run

    async def execute(self, _stmt):
        return MagicMock(scalar_one_or_none=lambda: self.run)


def _decide(db, admin="bob", **decision):
    body = RemediationApprovalDecision(**decision)
    return remediations_router.decide_remediation_approval(77, body, MagicMock(), db, _admin(admin))


@pytest.mark.asyncio
async def test_requester_cannot_approve_their_own_run():
    run, job, approval = _decided_run()
    gate = AsyncMock()
    with (
        patch.object(remediations_router, "approval_required", return_value=True),
        patch.object(remediations_router, "assert_remediation_allowed", gate),
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
        patch(START_RUN, AsyncMock()) as dispatched,
    ):
        with pytest.raises(HTTPException) as exc:
            await _decide(_DecisionDb(run, job), admin="alice", approve=True)

    assert exc.value.status_code == 400
    assert approval.status == "pending"
    gate.assert_not_awaited()
    dispatched.assert_not_awaited()


@pytest.mark.asyncio
async def test_one_administrator_mode_lets_the_requester_approve_their_own_run():
    run, job, approval = _decided_run()
    with (
        patch.object(remediations_router, "approval_required", return_value=False),
        patch.object(remediations_router, "assert_remediation_allowed", AsyncMock()) as gate,
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
        patch(START_RUN, AsyncMock(return_value=run)) as dispatched,
    ):
        await _decide(_DecisionDb(run, job), admin="alice", approve=True)

    gate.assert_awaited_once()
    dispatched.assert_awaited_once()
    assert (approval.status, approval.decided_by) == ("approved", "alice")


@pytest.mark.asyncio
async def test_second_admin_approval_dispatches_the_run_with_the_ticket():
    run, job, approval = _decided_run()
    gate = AsyncMock(return_value=True)
    db = _DecisionDb(run, job)
    with (
        patch.object(remediations_router, "assert_remediation_allowed", gate),
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
        patch(START_RUN, AsyncMock(return_value=run)) as dispatched,
    ):
        result = await _decide(db, approve=True, change_ticket=" CHG-2 ")

    gate.assert_awaited_once_with(db, job, change_ticket="CHG-2")
    dispatched.assert_awaited_once_with(db, ANY, ANY, job, run, audit_metadata={"approval_id": 9})
    assert run.change_ticket == "CHG-2"
    assert (result.approval.status, result.approval.decided_by) == ("approved", "bob")


@pytest.mark.asyncio
async def test_refused_gate_leaves_the_request_pending():
    # The request may be hours old: a window that closed since blocks the approval.
    run, job, approval = _decided_run()
    with (
        patch.object(
            remediations_router, "assert_remediation_allowed", AsyncMock(side_effect=HTTPException(409, "blocked"))
        ),
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
        patch(START_RUN, AsyncMock()) as dispatched,
    ):
        with pytest.raises(HTTPException) as exc:
            await _decide(_DecisionDb(run, job), approve=True)

    assert exc.value.status_code == 409
    assert (approval.status, approval.decided_by, run.status) == ("pending", None, JobStatus.PENDING)
    dispatched.assert_not_awaited()


@pytest.mark.asyncio
async def test_rejecting_a_request_cancels_the_run():
    run, job, approval = _decided_run()
    with (
        patch.object(remediations_router, "log_audit_event", AsyncMock()) as audit,
        patch(START_RUN, AsyncMock()) as dispatched,
    ):
        result = await _decide(_DecisionDb(run, job), approve=False)

    assert result.status == JobStatus.CANCELLED
    assert result.finished_at is not None
    assert (result.approval.status, result.approval.decided_by) == ("rejected", "bob")
    dispatched.assert_not_awaited()
    assert audit.await_args.kwargs["action"] == "remediation.approval_rejected"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("approval_status", "run_status", "detail"),
    [
        ("approved", JobStatus.PENDING, "No pending approval request for this run"),
        ("pending", JobStatus.CANCELLED, "Run is not pending"),
    ],
)
async def test_approval_needs_a_pending_request_on_a_pending_run(approval_status, run_status, detail):
    run, job, approval = _decided_run()
    approval.status = approval_status
    run.status = run_status
    with (
        patch.object(remediations_router, "assert_remediation_allowed", AsyncMock()) as gate,
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
        patch(START_RUN, AsyncMock()) as dispatched,
    ):
        with pytest.raises(HTTPException) as exc:
            await _decide(_DecisionDb(run, job), approve=True)

    assert (exc.value.status_code, exc.value.detail) == (409, detail)
    gate.assert_not_awaited()
    dispatched.assert_not_awaited()


@pytest.mark.asyncio
async def test_approved_rollback_request_dispatches_the_rollback():
    run, job, approval = _decided_run(kind="rollback")
    approval.host_id = 3
    with (
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
        patch.object(remediations_router, "assert_remediation_allowed", AsyncMock()) as gate,
        patch.object(remediations_router, "enqueue_run_dispatch", AsyncMock(return_value=SimpleNamespace(id=31))) as enqueue,
        patch.object(remediations_router, "commit_and_try_dispatch", AsyncMock()) as commit,
    ):
        result = await _decide(_DecisionDb(run, job), approve=True)

    gate.assert_not_awaited()  # rollback approval does not re-open the run gates
    assert enqueue.await_args.kwargs["task_name"] == "app.tasks.run_remediation_rollback"
    assert enqueue.await_args.kwargs["args"] == [77, 3]
    commit.assert_awaited_once_with(ANY, outbox_id=31)
    assert result.approval.status == "approved"


# --- Rollback is a change too --------------------------------------------------------------


def _rollback(db, host_id=None):
    return remediations_router.rollback_remediation_run(77, MagicMock(), db, _admin("alice"), host_id=host_id)


def _finished_run(kind: str = "run") -> tuple[RemediationRun, RemediationJob, RemediationApproval]:
    run, job, approval = _decided_run(kind)
    run.status = JobStatus.COMPLETED
    run.backup_status = "ok"
    approval.status = "approved"
    return run, job, approval


@pytest.mark.asyncio
async def test_rollback_on_prod_waits_for_a_second_admin():
    run, job, _ = _finished_run()
    db = _DecisionDb(run, job)
    with (
        patch.object(remediations_router, "load_job_hosts", AsyncMock(return_value=[_host("prod")])),
        patch.object(remediations_router, "request_approval", AsyncMock()) as request,
        patch.object(remediations_router, "enqueue_run_dispatch", AsyncMock()) as enqueue,
    ):
        result = await _rollback(db, host_id=3)

    request.assert_awaited_once_with(db, ANY, ANY, job, run, kind="rollback", change_ticket="CHG-1", host_id=3)
    enqueue.assert_not_awaited()
    assert result.status == JobStatus.COMPLETED


@pytest.mark.asyncio
async def test_rollback_response_reports_the_new_request_not_the_old_decision():
    # Found live: the run already carried an approved "run" request loaded in the session.
    run, job, _ = _finished_run()
    db = _DecisionDb(run, job)
    with (
        patch.object(remediations_router, "load_job_hosts", AsyncMock(return_value=[_host("prod")])),
        patch.object(approval_service, "log_audit_event", AsyncMock()),
        patch.object(remediations_router, "enqueue_run_dispatch", AsyncMock()) as enqueue,
    ):
        result = await _rollback(db, host_id=3)

    assert (result.approval.kind, result.approval.status, result.approval.host_id) == (
        "rollback",
        "pending",
        3,
    )
    enqueue.assert_not_awaited()


@pytest.mark.asyncio
async def test_rollback_refuses_a_second_request_while_one_is_pending():
    run, job, approval = _finished_run()
    approval.kind, approval.status = "rollback", "pending"
    with (
        patch.object(remediations_router, "load_job_hosts", AsyncMock(return_value=[_host("prod")])),
        patch.object(remediations_router, "request_approval", AsyncMock()) as request,
        patch.object(remediations_router, "enqueue_run_dispatch", AsyncMock()) as enqueue,
    ):
        with pytest.raises(HTTPException) as exc:
            await _rollback(_DecisionDb(run, job), host_id=3)

    assert exc.value.status_code == 409
    request.assert_not_awaited()
    enqueue.assert_not_awaited()


@pytest.mark.asyncio
async def test_rollback_on_dev_dispatches_immediately():
    run, job, _ = _finished_run()
    db = _DecisionDb(run, job)
    with (
        patch.object(remediations_router, "load_job_hosts", AsyncMock(return_value=[_host("dev")])),
        patch.object(remediations_router, "request_approval", AsyncMock()) as request,
        patch.object(remediations_router, "enqueue_run_dispatch", AsyncMock(return_value=SimpleNamespace(id=31))) as enqueue,
        patch.object(remediations_router, "commit_and_try_dispatch", AsyncMock()) as commit,
        patch.object(remediations_router, "log_audit_event", AsyncMock()),
    ):
        await _rollback(db, host_id=3)

    request.assert_not_awaited()
    assert enqueue.await_args.kwargs["args"] == [77, 3]
    commit.assert_awaited_once_with(db, outbox_id=31)


# --- Launch impact preview -----------------------------------------------------------------


def _impact_db(rows_by_marker: dict[str, list]):
    async def _execute(stmt):
        sql = str(stmt)
        for marker, rows in rows_by_marker.items():
            if marker in sql:
                return SimpleNamespace(all=lambda: rows)
        raise AssertionError(f"unexpected query: {sql}")

    return SimpleNamespace(execute=_execute)


@pytest.mark.asyncio
async def test_impact_counts_only_what_the_source_run_failed():
    # A job born from an audit run fixes (host, failed rule) pairs, not hosts x rules.
    job = _job(source_run_id=50, rule_tech_names=["R1", "R2", "R9"])
    db = _impact_db(
        {
            "FROM rules": [("R1", "service_restart"), ("R2", "safe")],
            "check_results": [("R1", 12), ("R9", 3)],
        }
    )
    with patch.object(approval_service, "load_job_hosts", AsyncMock(return_value=[_host("prod")])):
        impact = await approval_service.build_impact(db, job)

    assert impact == RemediationImpactRead(
        hosts=1, safe=0, service_restart=12, reboot_required=0, unknown=3, requires_approval=True
    )


@pytest.mark.asyncio
async def test_impact_counts_every_host_and_rule_of_a_plain_job():
    job = _job(source_run_id=None, rule_tech_names=None)
    db = _impact_db({"FROM rules": [("R1", "reboot_required"), ("R2", "safe"), ("R3", "nonsense")]})
    hosts = [_host("dev", 1), _host("dev", 2), _host("dev", 3)]
    with patch.object(approval_service, "load_job_hosts", AsyncMock(return_value=hosts)):
        impact = await approval_service.build_impact(db, job)

    assert impact == RemediationImpactRead(
        hosts=3, safe=3, service_restart=0, reboot_required=3, unknown=3, requires_approval=False
    )


# --- System settings: one administrator or two ---------------------------------------------


def _update_settings(payload: SystemHealthSettingsUpdate):
    return health_router.update_system_health_settings(payload, MagicMock(), MagicMock(), _admin("alice"))


@pytest.mark.asyncio
async def test_system_settings_save_the_switch_and_audit_it():
    saved: list[bool] = []
    with (
        patch.object(
            health_router,
            "set_remediation_approval_required",
            lambda url, required: saved.append(required) or required,
        ),
        patch.object(health_router, "_effective_remediation_approval_required", return_value=False),
        patch.object(health_router, "_effective_retention_days", return_value=30),
        patch.object(health_router, "log_audit_event", AsyncMock()) as audit,
    ):
        result = await _update_settings(SystemHealthSettingsUpdate(remediation_approval_required=False))

    assert saved == [False]
    assert result == SystemHealthSettingsRead(retention_days=30, remediation_approval_required=False)
    assert audit.await_args.kwargs["action"] == "system.remediation_approval.update"
    assert audit.await_args.kwargs["metadata"] == {
        "previous": False,
        "remediation_approval_required": False,
    }


@pytest.mark.asyncio
async def test_retention_update_reports_the_switch_it_did_not_touch():
    with (
        patch.object(health_router, "set_job_run_retention_days", lambda url, days: days),
        patch.object(health_router, "_effective_retention_days", return_value=45),
        patch.object(health_router, "_effective_remediation_approval_required", return_value=True),
        patch.object(health_router, "log_audit_event", AsyncMock()) as audit,
    ):
        result = await _update_settings(SystemHealthSettingsUpdate(retention_days=45))

    assert result == SystemHealthSettingsRead(retention_days=45, remediation_approval_required=True)
    assert audit.await_count == 1
    assert audit.await_args.kwargs["action"] == "system.retention.update"


@pytest.mark.asyncio
async def test_system_settings_without_fields_are_rejected():
    with pytest.raises(HTTPException) as exc:
        await _update_settings(SystemHealthSettingsUpdate())
    assert exc.value.status_code == 400


def test_only_admins_may_change_the_switch(client, operator_headers):
    response = client.patch(
        "/api/v1/health/system/settings",
        json={"remediation_approval_required": False},
        headers=operator_headers,
    )
    assert response.status_code == 403
