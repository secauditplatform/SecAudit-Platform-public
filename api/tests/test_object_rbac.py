"""Tests for object-level RBAC helpers."""

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.api.v1.routers import audit_flow, hosts, jobs, network_operations
from app.core.auth import AuthUser
from app.models import AuditFlowRun, Host, Job, JobRun, JobScope, RemediationJob, UserRole
from app.schemas import JobUpdate
from app.services import aag_tasks, audit_map, job_run_subset
from app.services import object_rbac as object_rbac_service
from app.services import waivers as waiver_service
from secaudit_core.object_rbac import can_access_owned_resource


def test_can_access_owned_resource_allows_all_roles():
    for roles in (
        [UserRole.OPERATOR.value],
        [UserRole.ADMIN.value],
        [UserRole.AUDITOR.value],
    ):
        assert can_access_owned_resource(roles, "local:alice", "local:alice") is True
        assert can_access_owned_resource(roles, "local:alice", "local:bob") is True
        assert can_access_owned_resource(roles, "local:alice", None) is True


def test_assign_host_target_scope_never_enforces_owner_scope():
    operator_job = Job()
    admin_job = RemediationJob()

    object_rbac_service.assign_host_target_scope(
        operator_job,
        AuthUser(sub="local:alice", username="alice", roles=[UserRole.OPERATOR.value]),
    )
    object_rbac_service.assign_host_target_scope(
        admin_job,
        AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN.value]),
    )

    assert operator_job.enforce_host_owner_scope is False
    assert admin_job.enforce_host_owner_scope is False


@pytest.mark.asyncio
async def test_list_hosts_does_not_apply_owner_filter(monkeypatch):
    fake_db = AsyncMock()
    captured: dict[str, str] = {}

    async def _fake_paginate(_db, stmt, *, offset, limit):
        captured["sql"] = str(stmt)
        return [], 0

    monkeypatch.setattr(hosts, "paginate_scalars", _fake_paginate)
    await hosts.list_hosts(
        db=fake_db,
        user=AuthUser(sub="local:op1", username="op1", roles=[UserRole.OPERATOR.value]),
        page=(0, 50),
        tag=[],
        active_only=False,
        search=None,
        os_type=None,
        site=None,
        environment=None,
            criticality=None,
            ids=[],
        )
    assert "hosts.owner_sub =" not in captured["sql"]
    assert "hosts.owner_sub==" not in captured["sql"]


from datetime import datetime, timezone

@pytest.mark.asyncio
async def test_get_host_allows_cross_owner_for_operator():
    host = Host(
        id=1,
        name="h1",
        hostname="10.0.0.1",
        port=22,
        is_active=True,
        owner_sub="local:bob",
        created_at=datetime.now(timezone.utc),
    )
    fake_db = AsyncMock()

    async def _execute(_stmt):
        return type("R", (), {"scalar_one_or_none": lambda self: host})()

    fake_db.execute = _execute
    result = await hosts.get_host(
        host_id=1,
        db=fake_db,
        user=AuthUser(sub="local:alice", username="alice", roles=[UserRole.OPERATOR.value]),
    )
    assert result.id == 1


@pytest.mark.asyncio
async def test_list_jobs_does_not_apply_owner_filter(monkeypatch):
    fake_db = AsyncMock()
    captured: list[str] = []

    async def _execute(stmt):
        captured.append(str(stmt))
        return type(
            "R",
            (),
            {
                "scalars": lambda self: type("S", (), {"all": lambda self: []})(),
                "scalar_one": lambda self: 0,
            },
        )()

    fake_db.execute = _execute
    await jobs.list_jobs(
        db=fake_db,
        user=AuthUser(sub="local:op1", username="op1", roles=[UserRole.OPERATOR.value]),
        offset=0,
        limit=50,
    )
    sql = "\n".join(captured)
    assert "jobs.owner_sub =" not in sql
    assert "jobs.owner_sub==" not in sql


@pytest.mark.asyncio
async def test_assert_hosts_accessible_allows_foreign_host_for_operator():
    foreign = Host(id=5, name="other", hostname="1.1.1.1", port=22, is_active=True, owner_sub="local:bob")
    fake_db = AsyncMock()
    fake_db.get = AsyncMock(return_value=foreign)
    await object_rbac_service.assert_hosts_accessible(
        fake_db,
        AuthUser(sub="local:alice", username="alice", roles=[UserRole.OPERATOR.value]),
        [5],
    )


def _scoped_operator() -> AuthUser:
    return AuthUser(
        sub="local:ops", username="ops", roles=[UserRole.OPERATOR.value], access_sites=("site-a",)
    )


def _job(scope: JobScope = JobScope.STANDARD) -> Job:
    return Job(id=3, name="weekly", owner_sub="local:admin", scope=scope)


def _run() -> JobRun:
    run = JobRun(id=7, job_id=3)
    run.job = _job()
    return run


class _ScopeDb:
    """Session stand-in: full-row loads answer their row, the single-column scope lookup finds nothing."""

    def __init__(self, rows):
        self.rows = rows
        self.scope_lookups = 0

    async def get(self, model, _id):
        return self.rows.get(model)

    async def execute(self, stmt):
        if len(stmt.selected_columns) == 1:
            self.scope_lookups += 1
            found = None
        else:
            found = self.rows.get(stmt.column_descriptions[0]["entity"])
        return type("R", (), {"scalar_one_or_none": lambda self: found})()


def _job_db(scope: JobScope = JobScope.STANDARD) -> _ScopeDb:
    return _ScopeDb({Job: _job(scope)})


def _run_db() -> _ScopeDb:
    return _ScopeDb({JobRun: _run(), Job: _job()})


def _host_db() -> _ScopeDb:
    return _ScopeDb({Host: Host(id=5, owner_sub="local:admin")})


def _audit_flow_run_db() -> _ScopeDb:
    return _ScopeDb({AuditFlowRun: AuditFlowRun(id=7, owner_sub="local:admin")})


# The list scope must hold on direct ids too: an operator limited to site-a cannot act on
# an object whose job or host sits in another site.
_BY_ID_CASES = [
    ("job-patch", _job_db, lambda db, u: jobs.update_job(3, JobUpdate(), MagicMock(), db, u), "Job not found"),
    ("job-preflight", _job_db, lambda db, u: jobs.preflight_job(3, MagicMock(), db, u), "Job not found"),
    ("job-run", _job_db, lambda db, u: jobs.run_job(3, MagicMock(), db, u), "Job not found"),
    ("job-delete", _job_db, lambda db, u: jobs.delete_job(3, MagicMock(), db, u), "Job not found"),
    (
        "network-configs",
        lambda: _job_db(JobScope.NETWORK),
        lambda db, u: network_operations.list_network_configs(3, db, u),
        "Job not found",
    ),
    ("run-get", _run_db, lambda db, u: jobs.get_job_run(7, db, u, False), "Job run not found"),
    ("run-stop", _run_db, lambda db, u: jobs.stop_job_run(7, MagicMock(), db, u), "Job run not found"),
    ("run-delete", _run_db, lambda db, u: jobs.delete_job_run(7, MagicMock(), db, u), "Job run not found"),
    ("run-rerun-source", _run_db, lambda db, u: job_run_subset.load_source_run(db, u, 7), "Job run not found"),
    (
        "audit-flow-run",
        _audit_flow_run_db,
        lambda db, u: audit_flow.get_audit_flow_run(7, db, u),
        "AuditFlow run not found",
    ),
    ("audit-map-host", _host_db, lambda db, u: audit_map._require_host(db, u, 5), "Host not found"),
    ("waiver-job", _job_db, lambda db, u: waiver_service.assert_job_scope(db, u, 3), "Job not found"),
    ("aag-cited-run", _run_db, lambda db, u: aag_tasks.assert_cited_run_visible(db, u, 7), "Job run not found"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("label", "rows", "call", "detail"), _BY_ID_CASES)
async def test_by_id_endpoints_hide_foreign_objects_from_scoped_operator(label, rows, call, detail):
    db = rows()
    with pytest.raises(HTTPException) as exc:
        await call(db, _scoped_operator())
    # Rejected by the scope lookup itself, not by the row loading that precedes it.
    assert (exc.value.status_code, exc.value.detail) == (404, detail)
    assert db.scope_lookups == 1


@pytest.mark.asyncio
async def test_job_run_access_skips_scope_lookup_for_unrestricted_operator():
    run = JobRun(id=7, job_id=3)
    fake_db = AsyncMock()
    fake_db.get = AsyncMock(side_effect=lambda model, _id: {JobRun: run, Job: Job(id=3, owner_sub="local:bob")}[model])
    fake_db.execute = AsyncMock(side_effect=AssertionError("no scope lookup expected"))

    assert await object_rbac_service.assert_job_run_access(
        fake_db, AuthUser(sub="local:op1", username="op1", roles=[UserRole.OPERATOR.value]), 7
    ) is run


@pytest.mark.asyncio
async def test_audit_map_hosts_follow_operator_scope():
    captured: dict[str, str] = {}
    fake_db = AsyncMock()

    async def _execute(stmt):
        captured["sql"] = str(stmt)
        rows = type("Rows", (), {"all": lambda self: []})()
        return type("R", (), {"scalars": lambda self: type("S", (), {"unique": lambda self: rows})()})()

    fake_db.execute = _execute
    await audit_map._visible_hosts(
        fake_db, _scoped_operator(), environment=None, criticality=None, tag=None
    )
    assert "hosts.site IN" in captured["sql"]
