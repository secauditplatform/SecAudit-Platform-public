"""Relay protocol + zone run splitting (R&D §3.3.1)."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from app.services import zones as zones_service


@pytest.mark.asyncio
async def test_apply_zone_split_promotes_single_zone_run():
    """All targets in one zone: the main run becomes a relay run, no central dispatch."""
    job = SimpleNamespace(id=1, scope="standard", owner_sub=None, enforce_host_owner_scope=False,
                          dynamic_filter=None)
    main_run = SimpleNamespace(
        id=5, job_id=1, status="pending", profile_id=None, check_mode=False,
        host_ids=None, is_partial=False, subset_kind=None, zone=None, source_run_id=None,
    )
    fake_db = AsyncMock()
    with patch.object(zones_service, "resolve_job_host_ids", AsyncMock(return_value=[1, 2, 3])), \
        patch.object(
            zones_service,
            "host_zones_for",
            AsyncMock(return_value={1: "dmz-1", 2: "dmz-1", 3: "dmz-1"}),
        ):
        dispatch_central = await zones_service.apply_zone_split(fake_db, job, main_run)

    assert dispatch_central is False
    assert main_run.zone == "dmz-1"
    assert main_run.host_ids == [1, 2, 3]
    assert main_run.is_partial is True
    fake_db.add.assert_not_called()  # nothing split off: the main run IS the zone run


@pytest.mark.asyncio
async def test_apply_zone_split_mixed_targets_keeps_central_and_children():
    job = SimpleNamespace(id=1, scope="standard", owner_sub=None, enforce_host_owner_scope=False,
                          dynamic_filter=None)
    main_run = SimpleNamespace(
        id=5, job_id=1, status="pending", profile_id=2, check_mode=False,
        host_ids=None, is_partial=False, subset_kind=None, zone=None, source_run_id=None,
    )
    fake_db = AsyncMock()
    with patch.object(zones_service, "resolve_job_host_ids", AsyncMock(return_value=[1, 2, 3])), \
        patch.object(
            zones_service,
            "host_zones_for",
            AsyncMock(return_value={1: None, 2: "dmz-1", 3: "ot"}),
        ):
        dispatch_central = await zones_service.apply_zone_split(fake_db, job, main_run)

    assert dispatch_central is True
    assert main_run.host_ids == [1]
    assert main_run.zone is None
    added = [call[0][0] for call in fake_db.add.call_args_list]
    zones_added = {child.zone: child.host_ids for child in added}
    assert zones_added == {"dmz-1": [2], "ot": [3]}
    assert all(child.is_partial and child.subset_kind == "zone" for child in added)
    assert all(child.source_run_id == 5 for child in added)


@pytest.mark.asyncio
async def test_apply_zone_split_skips_network_scope():
    job = SimpleNamespace(id=1, scope="network", owner_sub=None, enforce_host_owner_scope=False,
                          dynamic_filter=None)
    main_run = SimpleNamespace(id=5, job_id=1, zone=None, host_ids=None)
    dispatch_central = await zones_service.apply_zone_split(AsyncMock(), job, main_run)
    assert dispatch_central is True
    assert main_run.zone is None


@pytest.mark.asyncio
async def test_mark_pending_zone_run_claims_oldest_once():
    fake_db = AsyncMock()
    found = MagicMock()
    found.scalar_one_or_none.return_value = 7
    claimed = MagicMock()
    claimed.rowcount = 1
    fake_db.execute = AsyncMock(side_effect=[found, claimed])
    fake_db.commit = AsyncMock()
    fake_db.get = AsyncMock(return_value=SimpleNamespace(id=7))

    run = await zones_service.mark_pending_zone_run(fake_db, "dmz-1")
    assert run is not None and run.id == 7

    # Lost race: the conditional UPDATE matched nothing.
    lost = MagicMock()
    lost.scalar_one_or_none.return_value = 7
    not_claimed = MagicMock()
    not_claimed.rowcount = 0
    fake_db.execute = AsyncMock(side_effect=[lost, not_claimed])
    assert await zones_service.mark_pending_zone_run(fake_db, "dmz-1") is None


# --- relay HTTP auth gate ---


def test_relay_endpoints_reject_missing_token(client):
    response = client.post("/api/v1/relay/pull", json={"zone": "dmz-1"})
    assert response.status_code == 401


def test_relay_endpoints_reject_wrong_token(client):
    response = client.post(
        "/api/v1/relay/pull",
        json={"zone": "dmz-1"},
        headers={"X-Relay-Token": "nope"},
    )
    assert response.status_code == 401
