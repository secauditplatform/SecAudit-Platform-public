"""Bulk site, environment, and criticality updates leave blank fields untouched."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.routers import hosts
from app.core.auth import AuthUser
from app.models import Host, UserRole
from app.schemas import HostBulkClassifyRequest


def _host(**kwargs) -> Host:
    defaults = {
        "name": "web",
        "hostname": "10.0.0.5",
        "port": 22,
        "is_active": True,
        "owner_sub": "local:admin",
        "site": "old-site",
        "environment": "prod",
        "criticality": "low",
    }
    defaults.update(kwargs)
    return Host(**defaults)


def _user() -> AuthUser:
    return AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN.value])


class _Rows:
    def __init__(self, items: list[Host]) -> None:
        self._items = items

    def scalars(self) -> "_Rows":
        return self

    def all(self) -> list[Host]:
        return self._items


@pytest.mark.asyncio
async def test_bulk_classify_skips_blank_fields_and_missing_hosts(monkeypatch):
    kept = _host(id=1, site="old-site", environment="prod", criticality="low")
    other = _host(id=2, site="spb", environment="stage", criticality="high")
    fake_db = AsyncMock()
    fake_db.execute = AsyncMock(return_value=_Rows([kept, other]))
    fake_db.flush = AsyncMock()
    log_audit = AsyncMock()
    monkeypatch.setattr(hosts, "log_audit_event", log_audit)

    result = await hosts.bulk_classify_hosts(
        HostBulkClassifyRequest(host_ids=[1, 2, 1, 99], site="  msk-dc1  ", environment="", criticality=""),
        MagicMock(),
        fake_db,
        _user(),
    )

    assert result.updated == [1, 2]
    assert [item.host_id for item in result.skipped] == [99]
    assert kept.site == "msk-dc1"
    assert kept.environment == "prod"
    assert kept.criticality == "low"
    assert other.environment == "stage"
    assert other.criticality == "high"
    fake_db.flush.assert_awaited_once()
    log_audit.assert_awaited_once()
    assert log_audit.await_args.kwargs["action"] == "host.bulk_classify"
    assert log_audit.await_args.kwargs["metadata"]["fields"] == ["site"]


@pytest.mark.asyncio
async def test_bulk_classify_rejects_empty_payload():
    with pytest.raises(HTTPException) as exc:
        await hosts.bulk_classify_hosts(
            HostBulkClassifyRequest(host_ids=[1]),
            MagicMock(),
            AsyncMock(),
            _user(),
        )
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_bulk_classify_skips_hosts_the_operator_cannot_change(monkeypatch):
    visible = _host(id=1, owner_sub="local:admin")
    hidden = _host(id=2, owner_sub="local:other", site="secret-site")
    fake_db = AsyncMock()
    fake_db.execute = AsyncMock(return_value=_Rows([visible, hidden]))
    fake_db.flush = AsyncMock()
    monkeypatch.setattr(hosts, "log_audit_event", AsyncMock())

    async def _guard(_db, user, host, **_kwargs):
        if host.owner_sub != user.sub:
            raise HTTPException(status_code=404, detail="Host not found")

    monkeypatch.setattr(hosts, "assert_host_visible", _guard)

    result = await hosts.bulk_classify_hosts(
        HostBulkClassifyRequest(host_ids=[1, 2], criticality="critical"),
        MagicMock(),
        fake_db,
        _user(),
    )

    assert result.updated == [1]
    assert result.skipped[0].host_id == 2
    assert visible.criticality == "critical"
    assert hidden.site == "secret-site"
    assert hidden.criticality == "low"


def test_bulk_classify_rejects_unknown_criticality():
    with pytest.raises(ValidationError):
        HostBulkClassifyRequest(host_ids=[1], criticality="urgent")
