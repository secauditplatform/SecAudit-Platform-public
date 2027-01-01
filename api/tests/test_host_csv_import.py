"""CSV host import previews without writing and never starts a scan."""

import io
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from starlette.datastructures import UploadFile

from app.api.v1.routers import hosts
from app.core.auth import AuthUser
from app.models import UserRole
from secaudit_core.host_csv_import import CsvHostRecord


def _user() -> AuthUser:
    return AuthUser(sub="local:operator", username="operator", roles=[UserRole.OPERATOR.value])


def _upload(text: str) -> UploadFile:
    return UploadFile(file=io.BytesIO(text.encode("utf-8")), filename="hosts.csv")


@pytest.mark.asyncio
async def test_csv_preview_matches_nmap_host_and_does_not_write(monkeypatch):
    known = CsvHostRecord(id=4, name="web-1", hostname="10.0.0.5", port=22)
    monkeypatch.setattr(hosts, "_load_csv_inventory", AsyncMock(return_value=([known], {})))
    audit = AsyncMock()
    monkeypatch.setattr(hosts, "log_audit_event", audit)
    db = AsyncMock()

    result = await hosts.import_hosts_csv(
        request=MagicMock(),
        apply=False,
        file=_upload("hostname,ip,site\nweb-1,10.0.0.5,dc1\n"),
        db=db,
        user=_user(),
    )

    assert result.apply is False
    assert result.created == 0
    assert result.updated == 1
    assert result.rejected == []
    db.add.assert_not_called()
    audit.assert_not_awaited()


@pytest.mark.asyncio
async def test_csv_apply_creates_a_host_without_credentials_or_a_scan(monkeypatch):
    monkeypatch.setattr(hosts, "_load_csv_inventory", AsyncMock(return_value=([], {})))
    audit = AsyncMock()
    monkeypatch.setattr(hosts, "log_audit_event", audit)
    db = MagicMock()
    db.flush = AsyncMock()

    result = await hosts.import_hosts_csv(
        request=MagicMock(),
        apply=True,
        file=_upload("hostname,ip,os_type\nweb-1,10.1.1.5,linux\n"),
        db=db,
        user=_user(),
    )

    assert result.created == 1
    assert result.updated == 0
    added = db.add.call_args.args[0]
    assert added.name == "web-1"
    assert added.hostname == "10.1.1.5"
    assert added.os_type == "linux"
    assert added.credential_id is None
    assert added.__class__.__name__ == "Host"
    audit.assert_awaited_once()


@pytest.mark.asyncio
async def test_csv_password_column_is_rejected_before_write(monkeypatch):
    monkeypatch.setattr(hosts, "_load_csv_inventory", AsyncMock(return_value=([], {})))
    db = AsyncMock()

    with pytest.raises(HTTPException) as exc:
        await hosts.import_hosts_csv(
            request=MagicMock(),
            apply=True,
            file=_upload("hostname,ip,password\nweb-1,10.0.0.5,secret\n"),
            db=db,
            user=_user(),
        )

    assert exc.value.status_code == 400
    assert "passwords" in str(exc.value.detail)
    db.add.assert_not_called()
