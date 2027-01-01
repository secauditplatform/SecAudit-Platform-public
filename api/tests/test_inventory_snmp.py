from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.api.v1.routers import inventory as inventory_router
from app.core.auth import AuthUser
from app.models import UserRole
from app.schemas import InventoryScanCreate


@pytest.mark.asyncio
async def test_snmp_scan_requires_credential():
    user = AuthUser(sub="local:eng1", username="eng1", roles=[UserRole.OPERATOR.value])
    with pytest.raises(HTTPException) as caught:
        await inventory_router.start_inventory_scan(
            InventoryScanCreate(target="10.0.0.0/30", method="snmp"),
            db=AsyncMock(),
            user=user,
        )
    assert caught.value.status_code == 400
    assert "credential" in str(caught.value.detail).lower()


@pytest.mark.asyncio
async def test_snmp_scan_disabled_in_demo(monkeypatch):
    monkeypatch.setattr(inventory_router.settings, "demo_mode", True)
    user = AuthUser(sub="local:eng1", username="eng1", roles=[UserRole.OPERATOR.value])
    with pytest.raises(HTTPException) as caught:
        await inventory_router.start_inventory_scan(
            InventoryScanCreate(target="10.0.0.0/30", method="snmp", credential_id=7),
            db=AsyncMock(),
            user=user,
        )
    assert caught.value.status_code == 403
