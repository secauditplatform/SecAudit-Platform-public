"""Finding campaigns: progress computation and canary remediation (R&D §3.2.4)."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from app.services import campaigns as campaigns_service
from app.api.v1.routers.jobs import _validate_auto_enforce_rules
from app.models import CategoryType, CheckStatus, ExecutionType, RemediationRun, UserRole
from app.core.auth import AuthUser
from app.schemas.campaigns import FindingCampaignCreate, FindingCampaignUpdate


ADMIN = AuthUser(sub="local:alice", username="alice", roles=[UserRole.ADMIN.value])


def _campaign(**overrides):
    campaign = SimpleNamespace(
        id=3,
        profile_id=1,
        rule_tech_name="sshd_cfg",
        scope_site="msk",
        scope_environment="dev",
        scope_tags=["edge"],
        status="open",
        owner_sub="local:alice",
        created_at=None,
        updated_at=None,
    )
    for key, value in overrides.items():
        setattr(campaign, key, value)
    return campaign


def _execute_result(scalars_all=None, rows_all=None):
    result = MagicMock()
    if scalars_all is not None:
        result.scalars.return_value.unique.return_value.all.return_value = scalars_all
        result.scalars.return_value.all.return_value = scalars_all
    if rows_all is not None:
        result.all.return_value = rows_all
    return result


@pytest.mark.asyncio
async def test_campaign_progress_counts_latest_results_per_host():
    hosts = [SimpleNamespace(id=1, site="msk", environment="dev"), SimpleNamespace(id=2, site="msk", environment="dev")]
    fake_db = AsyncMock()
    fake_db.execute = AsyncMock(
        side_effect=[
            _execute_result(scalars_all=hosts),
            _execute_result(
                rows_all=[(1, CheckStatus.FAIL), (2, CheckStatus.PASS)]
            ),
        ]
    )
    with patch.object(
        campaigns_service, "load_active_waivers", AsyncMock(return_value=[])
    ):
        progress = await campaigns_service.campaign_progress(fake_db, _campaign())

    assert progress.hosts_total == 2
    assert progress.fail == 1
    assert progress.pass_count == 1
    assert progress.waived == 0


@pytest.mark.asyncio
async def test_campaign_progress_counts_waived_failures():
    hosts = [SimpleNamespace(id=1, site=None, environment=None), SimpleNamespace(id=2, site=None, environment=None)]
    fake_db = AsyncMock()
    fake_db.execute = AsyncMock(
        side_effect=[
            _execute_result(scalars_all=hosts),
            _execute_result(rows_all=[(1, CheckStatus.FAIL), (2, CheckStatus.FAIL)]),
        ]
    )
    waiver = SimpleNamespace(id=1, profile_id=1, rule_tech_name="sshd_cfg", rule_tech_names=None, host_id=1,
                             job_id=None, scope_site=None, scope_environment=None, scope_tag=None, is_active=True,
                             status="approved", expires_at=None)
    with patch.object(campaigns_service, "load_active_waivers", AsyncMock(return_value=[waiver])):
        progress = await campaigns_service.campaign_progress(fake_db, _campaign(scope_site=None, scope_environment=None))

    assert progress.fail == 1
    assert progress.waived == 1
    assert progress.pass_count == 0


@pytest.mark.asyncio
async def test_campaign_remediation_requires_failing_hosts():
    fake_db = AsyncMock()
    empty = {"progress": SimpleNamespace(hosts_total=0, fail=0, pass_count=0, waived=0), "fail_host_ids": []}
    with patch.object(campaigns_service, "campaign_progress", AsyncMock(return_value=empty)):
        with pytest.raises(HTTPException) as exc:
            await campaigns_service.create_campaign_remediation(
                fake_db, None, ADMIN, _campaign(), change_ticket=None
            )
    assert exc.value.status_code == 409


@pytest.mark.asyncio
async def test_campaign_remediation_rejects_network_profiles():
    fake_db = AsyncMock()
    network = SimpleNamespace(category=SimpleNamespace(category_type=CategoryType.NETWORK), package_path=None)
    fake_db.get = AsyncMock(return_value=network)
    data = {
        "progress": SimpleNamespace(hosts_total=2, fail=1, pass_count=0, waived=0),
        "fail_host_ids": [1],
    }
    with patch.object(campaigns_service, "campaign_progress", AsyncMock(return_value=data)):
        with pytest.raises(HTTPException) as exc:
            await campaigns_service.create_campaign_remediation(
                fake_db, None, ADMIN, _campaign(), change_ticket=None
            )
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_campaign_remediation_requires_isolated_script():
    fake_db = AsyncMock()
    profile = SimpleNamespace(
        id=1, package_path=None, category=SimpleNamespace(category_type=CategoryType.OS)
    )
    fake_db.get = AsyncMock(return_value=profile)
    script = SimpleNamespace(
        id=9, name="fix", execution_type=ExecutionType.SSH, script_file="fix.sh", is_primary=True
    )
    fake_db.execute = AsyncMock(
        side_effect=[_execute_result(scalars_all=[script]), _execute_result(rows_all=[(1, "dev")])]
    )
    data = {
        "progress": SimpleNamespace(hosts_total=2, fail=1, pass_count=1, waived=0),
        "fail_host_ids": [1],
    }
    with patch.object(campaigns_service, "campaign_progress", AsyncMock(return_value=data)):
        with patch.object(campaigns_service, "script_file_isolates_rules", return_value=False):
            with pytest.raises(HTTPException) as exc:
                await campaigns_service.create_campaign_remediation(
                    fake_db, None, ADMIN, _campaign(), change_ticket=None
                )
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_campaign_remediation_creates_canary_job_and_starts_run():
    fake_db = AsyncMock()
    fake_db.add = MagicMock()
    fake_db.flush = AsyncMock()
    profile = SimpleNamespace(
        id=1, package_path=None, category=SimpleNamespace(category_type=CategoryType.OS)
    )
    fake_db.get = AsyncMock(return_value=profile)
    script = SimpleNamespace(
        id=9, name="fix", execution_type=ExecutionType.SSH, script_file="fix.sh", is_primary=True
    )
    fake_db.execute = AsyncMock(
        side_effect=[_execute_result(scalars_all=[script]), _execute_result(rows_all=[(1, "dev"), (2, "dev")])]
    )
    data = {
        "progress": SimpleNamespace(hosts_total=3, fail=2, pass_count=1, waived=0),
        "fail_host_ids": [1, 2],
    }
    created_run = SimpleNamespace(id=77, status="running")
    with patch.object(campaigns_service, "campaign_progress", AsyncMock(return_value=data)), \
        patch.object(campaigns_service, "assert_remediation_allowed", AsyncMock(return_value=False)), \
        patch(
            "app.services.run_start.start_remediation_run", AsyncMock(return_value=created_run)
        ) as start_mock:
        result = await campaigns_service.create_campaign_remediation(
            fake_db, None, ADMIN, _campaign(), change_ticket="CHG-1"
        )

    assert result["approval_pending"] is False
    assert result["remediation_run_id"] == 77
    assert "remediation_job_id" in result
    job = fake_db.add.call_args_list[0][0][0]
    assert job.rule_tech_names == ["sshd_cfg"]
    assert job.canary_enabled is True
    assert job.auto_recheck_failed is True
    added = [call[0][0] for call in fake_db.add.call_args_list]
    run = next(item for item in added if isinstance(item, RemediationRun))
    assert run.change_ticket == "CHG-1"
    # Wave 1 pinned on the run from the scope hosts.
    assert run.wave_index == 1
    assert run.wave_count == 2
    assert len(run.host_ids) == 1
    start_mock.assert_awaited_once()
    assert start_mock.call_args.kwargs["audit_action"] == "campaign.remediate"


@pytest.mark.asyncio
async def test_campaign_remediation_files_approval_for_prod_gate():
    fake_db = AsyncMock()
    fake_db.add = MagicMock()
    fake_db.flush = AsyncMock()
    profile = SimpleNamespace(
        id=1, package_path=None, category=SimpleNamespace(category_type=CategoryType.OS)
    )
    fake_db.get = AsyncMock(return_value=profile)
    script = SimpleNamespace(
        id=9, name="fix", execution_type=ExecutionType.SSH, script_file="fix.sh", is_primary=True
    )
    fake_db.execute = AsyncMock(
        side_effect=[_execute_result(scalars_all=[script]), _execute_result(rows_all=[(1, "prod")])]
    )
    data = {
        "progress": SimpleNamespace(hosts_total=1, fail=1, pass_count=0, waived=0),
        "fail_host_ids": [1],
    }
    with patch.object(campaigns_service, "campaign_progress", AsyncMock(return_value=data)), \
        patch.object(campaigns_service, "assert_remediation_allowed", AsyncMock(return_value=True)), \
        patch(
            "app.services.remediation_approvals.request_approval", AsyncMock()
        ) as approval_mock:
        result = await campaigns_service.create_campaign_remediation(
            fake_db, None, ADMIN, _campaign(), change_ticket="CHG-9"
        )

    assert result["approval_pending"] is True
    approval_mock.assert_awaited_once()


@pytest.mark.asyncio
async def test_campaign_create_validates_rule_exists():
    from app.api.v1.routers.campaigns import create_campaign

    fake_db = AsyncMock()
    fake_db.get = AsyncMock(return_value=SimpleNamespace(id=1))
    found = MagicMock()
    found.scalar_one_or_none.return_value = None  # rule missing on the profile
    fake_db.execute = AsyncMock(return_value=found)

    with pytest.raises(HTTPException) as exc:
        await create_campaign(
            FindingCampaignCreate(profile_id=1, rule_tech_name="ghost"),
            None,
            db=fake_db,
            user=ADMIN,
        )
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_campaign_update_normalizes_tags_and_blank_scope():
    from app.api.v1.routers.campaigns import update_campaign

    campaign = _campaign()
    fake_db = AsyncMock()
    fake_db.flush = AsyncMock()

    async def _load(db, campaign_id):
        return campaign

    with patch("app.api.v1.routers.campaigns._load_campaign", _load), \
        patch("app.api.v1.routers.campaigns._campaign_to_read", AsyncMock(return_value=object())), \
        patch("app.api.v1.routers.campaigns.log_audit_event", AsyncMock()):
        await update_campaign(
            3,
            FindingCampaignUpdate(scope_site="  ", scope_tags=[" a ", "", "b"]),
            None,
            db=fake_db,
            user=ADMIN,
        )

    assert campaign.scope_site is None
    assert campaign.scope_tags == ["a", "b"]


# --- auto-enforce rule validation on audit jobs (R&D §3.2.3) ---


def _safe_rules_db(safe_names):
    fake_db = AsyncMock()
    fake_db.execute = AsyncMock(return_value=_execute_result(scalars_all=safe_names))
    return fake_db


@pytest.mark.asyncio
async def test_auto_enforce_rules_accept_safe_rules_only():
    fake_db = _safe_rules_db(["R1"])
    assert await _validate_auto_enforce_rules(fake_db, profile_id=1, rules=["R1", "R1", " R1 "]) == ["R1"]


@pytest.mark.asyncio
async def test_auto_enforce_rules_reject_unknown_or_unsafe():
    fake_db = _safe_rules_db(["R1"])
    with pytest.raises(HTTPException) as exc:
        await _validate_auto_enforce_rules(fake_db, profile_id=1, rules=["R1", "ghost"])
    assert exc.value.status_code == 400
    assert "ghost" in exc.value.detail

    with pytest.raises(HTTPException) as exc:
        await _validate_auto_enforce_rules(_safe_rules_db([]), profile_id=1, rules=["R1"])
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_auto_enforce_rules_require_profile_and_list():
    with pytest.raises(HTTPException):
        await _validate_auto_enforce_rules(AsyncMock(), profile_id=None, rules=["R1"])
    with pytest.raises(HTTPException):
        await _validate_auto_enforce_rules(AsyncMock(), profile_id=1, rules=["", " "])
