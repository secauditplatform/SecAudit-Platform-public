"""Compliance waiver matching, scoring, expiry, and bulk approve transitions."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from secaudit_core.enums import CheckStatus, UserRole, WaiverStatus
from secaudit_core.reports import build_report_summary_dict
from secaudit_core.waivers import expire_due_waivers, find_matching_waiver


def _waiver(**kwargs):
    defaults = dict(
        id=1,
        profile_id=10,
        rule_tech_name="R1",
        host_id=None,
        job_id=None,
        status=WaiverStatus.APPROVED,
        is_active=True,
        expires_at=None,
        change_ticket=None,
        requested_by="bob",
        scope_site=None,
        scope_environment=None,
        scope_tag=None,
        rule_tech_names=None,
    )
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


def _check(check_id: int, host_id: int, rule: str, status: CheckStatus):
    return SimpleNamespace(id=check_id, host_id=host_id, rule_tech_name=rule, status=status)


def test_find_matching_waiver_prefers_more_specific_scope():
    global_waiver = _waiver(id=1, host_id=None, job_id=None)
    host_waiver = _waiver(id=2, host_id=5, job_id=None)
    match = find_matching_waiver(
        [global_waiver, host_waiver],
        profile_id=10,
        rule_tech_name="R1",
        host_id=5,
        job_id=3,
    )
    assert match is not None
    assert match.id == 2


def test_find_matching_waiver_ignores_expired():
    expired = _waiver(expires_at=datetime.now(UTC) - timedelta(hours=1))
    match = find_matching_waiver(
        [expired],
        profile_id=10,
        rule_tech_name="R1",
        host_id=1,
        job_id=None,
    )
    assert match is None


def test_build_report_summary_counts_waived_toward_compliance():
    checks = [
        _check(1, 1, "R1", CheckStatus.PASS),
        _check(2, 1, "R2", CheckStatus.FAIL),
        _check(3, 1, "R3", CheckStatus.FAIL),
    ]
    summary = build_report_summary_dict(7, checks, waived_check_ids={2})
    assert summary["passed"] == 1
    assert summary["failed"] == 2
    assert summary["waived"] == 1
    assert summary["compliance_percent_raw"] == 33.33
    assert summary["compliance_percent"] == 66.67


def test_expire_due_waivers_marks_expired():
    class _Scalars:
        def all(self):
            return [waiver]

    class _Result:
        def scalars(self):
            return _Scalars()

    class _Db:
        def execute(self, _stmt):
            return _Result()

    waiver = _waiver(
        id=9,
        status=WaiverStatus.APPROVED,
        is_active=True,
        expires_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    expired_ids = expire_due_waivers(_Db())
    assert expired_ids == [9]
    assert waiver.status == WaiverStatus.EXPIRED
    assert waiver.is_active is False


def test_transition_approve_sets_change_ticket():
    from app.core.auth import AuthUser
    from app.services.waivers import transition_approve

    waiver = _waiver(status=WaiverStatus.PENDING, is_active=True, change_ticket=None)
    user = AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN])
    transition_approve(waiver, user, change_ticket="  CHG-42  ")
    assert waiver.status == WaiverStatus.APPROVED
    assert waiver.change_ticket == "CHG-42"


@pytest.mark.asyncio
async def test_bulk_transition_approve_partial_failures(monkeypatch):
    from app.core.auth import AuthUser
    from app.services import waivers as waiver_service

    pending = _waiver(id=1, status=WaiverStatus.PENDING, is_active=True)
    already = _waiver(id=2, status=WaiverStatus.APPROVED, is_active=True)
    user = AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN])

    async def get_or_404(_db, waiver_id: int):
        if waiver_id == 1:
            return pending
        if waiver_id == 2:
            return already
        raise HTTPException(status_code=404, detail="Waiver not found")

    monkeypatch.setattr(waiver_service, "get_waiver_or_404", get_or_404)
    result = await waiver_service.bulk_transition(
        AsyncMock(),
        user,
        [1, 2, 1, 3],
        action="approve",
        change_ticket="INC-9",
    )
    assert result["succeeded"] == [1]
    assert [item["waiver_id"] for item in result["failed"]] == [2, 3]
    assert pending.change_ticket == "INC-9"
    assert pending.status == WaiverStatus.APPROVED
