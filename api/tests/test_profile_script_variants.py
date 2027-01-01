"""Tests for uploading and deleting profile script variants (audit/remediation)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.services.profiles import ProfileService
from secaudit_core.enums import ExecutionType, ScriptKind
from secaudit_core.models import CheckScript, InterpreterRule, Profile, RemediationJob
from secaudit_core.profile_packages import load_profile_package


def _write_package(root: Path) -> Path:
    package_dir = root / "pkg"
    package_dir.mkdir(parents=True, exist_ok=True)
    (package_dir / "description.json").write_text(
        json.dumps(
            {
                "profile_name": "Variant Profile",
                "version": "1.0",
                "os": {"name": "Linux", "vendor": "Test", "version": "12"},
                "profile_rules": "profile_rules.json",
            }
        ),
        encoding="utf-8",
    )
    (package_dir / "profile_rules.json").write_text(
        json.dumps(
            {
                "version": 1,
                "format": "secaudit.profile_rules",
                "rules": [
                    {
                        "num": "1",
                        "requirement_id": "RULE0001",
                        "title": "summary",
                        "criticality": "LOW",
                        "check_script": "audit",
                        "match_pattern": "RULE1=(.*)",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (package_dir / "audit.sh").write_text("#!/bin/bash\necho RULE1=PASS: ok\n", encoding="utf-8")
    (package_dir / "audit_remediation.sh").write_text("#!/bin/bash\necho fix\n", encoding="utf-8")
    return package_dir


async def _make_profile(db: AsyncSession, package_dir: Path) -> Profile:
    profile = Profile(
        profile_name=f"Variants-{uuid.uuid4().hex[:8]}",
        version="1.0.0",
        package_path=str(package_dir),
        source_format="custom",
        is_active=True,
    )
    db.add(profile)
    await db.flush()
    # Mirrors an imported profile: the packaged audit script is active with its rules.
    base = CheckScript(
        profile_id=profile.id,
        name="audit",
        execution_type=ExecutionType.SSH,
        script_file="audit.sh",
        script_kind=ScriptKind.AUDIT,
        is_primary=True,
    )
    base.interpreter_rules = [
        InterpreterRule(regex=r"RULE1=(.*)", extraction_type="SINGLE", tech_name="RULE0001")
    ]
    db.add(base)
    # The packaged remediation script is active too, like after a real import.
    db.add(
        CheckScript(
            profile_id=profile.id,
            name="audit_remediation",
            execution_type=ExecutionType.SSH,
            script_file="audit_remediation.sh",
            script_kind=ScriptKind.REMEDIATION,
            is_primary=True,
        )
    )
    await db.flush()
    return profile


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine(settings.database_url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as db:
        try:
            yield db
        finally:
            await db.rollback()
    await engine.dispose()


@pytest.mark.asyncio
async def test_add_audit_variant_uses_shared_interpreter_rules(tmp_path: Path, db_session: AsyncSession) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)

    scripts = await service.add_check_scripts(
        db_session, profile.id, ScriptKind.AUDIT, [("audit.py", b"print('RULE1=PASS: ok')\n")]
    )

    assert len(scripts) == 1
    script = scripts[0]
    assert script.name == "audit"
    assert script.script_file == "audit.py"
    assert script.script_kind is ScriptKind.AUDIT
    assert script.execution_type is ExecutionType.PYTHON
    assert [rule.tech_name for rule in script.interpreter_rules] == ["RULE0001"]
    assert script.is_primary is False
    assert (package_dir / "audit.py").read_bytes() == b"print('RULE1=PASS: ok')\n"

    # A later resync rebuilds rows from the package, so the variant must be discoverable there.
    discovered = {
        item["script_file"] for item in load_profile_package(package_dir)["scripts"]
    }
    assert discovered == {"audit.sh", "audit.py"}


@pytest.mark.asyncio
async def test_first_upload_becomes_active_without_an_active_script(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)
    for script in (
        await db_session.execute(
            select(CheckScript).where(CheckScript.profile_id == profile.id)
        )
    ).scalars().all():
      script.is_primary = False
    await db_session.flush()

    scripts = await service.add_check_scripts(
        db_session, profile.id, ScriptKind.AUDIT, [("extra.py", b"print(1)\n")]
    )

    assert scripts[0].is_primary is True
    rows = (
        await db_session.execute(
            select(CheckScript).where(CheckScript.profile_id == profile.id)
        )
    ).scalars().all()
    assert [item.script_file for item in rows if item.is_primary] == ["extra.py"]


@pytest.mark.asyncio
async def test_add_remediation_variant_then_delete(tmp_path: Path, db_session: AsyncSession) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)

    scripts = await service.add_check_scripts(
        db_session,
        profile.id,
        ScriptKind.REMEDIATION,
        [("audit_remediation_alt.sh", b"#!/bin/sh\necho fix\n")],
    )
    assert len(scripts) == 1
    script = scripts[0]
    assert script.script_kind is ScriptKind.REMEDIATION
    assert script.execution_type is ExecutionType.SSH
    assert script.interpreter_rules == []
    # The packaged remediation script stays active; the new variant waits for activation.
    assert script.is_primary is False
    assert (package_dir / "audit_remediation_alt.sh").is_file()

    # Each API request gets its own session; expire so the delete re-reads the profile.
    profile_id = profile.id
    script_id = script.id
    db_session.expire_all()
    await service.delete_check_script(db_session, profile_id, script_id)

    assert not (package_dir / "audit_remediation_alt.sh").exists()
    remaining = (
        await db_session.execute(select(CheckScript).where(CheckScript.id == script_id))
    ).scalar_one_or_none()
    assert remaining is None
    leftover_rules = (
        await db_session.execute(
            select(InterpreterRule).where(InterpreterRule.check_script_id == script_id)
        )
    ).scalars().all()
    assert leftover_rules == []


@pytest.mark.asyncio
async def test_add_audit_script_with_new_name_reuses_base_checks(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)

    scripts = await service.add_check_scripts(
        db_session, profile.id, ScriptKind.AUDIT, [("extra.py", b"print('RULE1=PASS: ok')\n")]
    )

    assert len(scripts) == 1
    script = scripts[0]
    assert script.name == "extra"
    assert script.script_file == "extra.py"
    assert script.execution_type is ExecutionType.PYTHON
    assert [rule.tech_name for rule in script.interpreter_rules] == ["RULE0001"]
    assert (package_dir / "extra.py").is_file()


@pytest.mark.asyncio
async def test_add_audit_script_requires_choice_between_two_audit_scripts(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)
    db_session.add(
        CheckScript(
            profile_id=profile.id,
            name="second",
            execution_type=ExecutionType.SSH,
            script_file="second.sh",
            script_kind=ScriptKind.AUDIT,
        )
    )
    await db_session.flush()

    with pytest.raises(ValueError, match="rules_from"):
        await service.add_check_scripts(
            db_session, profile.id, ScriptKind.AUDIT, [("extra.py", b"print(1)\n")]
        )
    assert not (package_dir / "extra.py").exists()

    scripts = await service.add_check_scripts(
        db_session,
        profile.id,
        ScriptKind.AUDIT,
        [("extra.py", b"print(1)\n")],
        rules_from="audit",
    )
    assert [rule.tech_name for rule in scripts[0].interpreter_rules] == ["RULE0001"]

    with pytest.raises(ValueError, match="Rules base script not found"):
        await service.add_check_scripts(
            db_session,
            profile.id,
            ScriptKind.AUDIT,
            [("other.py", b"print(1)\n")],
            rules_from="missing",
        )
    assert not (package_dir / "other.py").exists()


@pytest.mark.asyncio
async def test_add_rejects_remediation_script_without_marker(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)

    with pytest.raises(ValueError, match="_remediation"):
        await service.add_check_scripts(
            db_session, profile.id, ScriptKind.REMEDIATION, [("fix.sh", b"#!/bin/sh\n")]
        )

    with pytest.raises(ValueError, match="_remediation"):
        await service.add_check_scripts(
            db_session, profile.id, ScriptKind.AUDIT, [("audit_remediation_extra.sh", b"#!/bin/sh\n")]
        )

    assert not (package_dir / "fix.sh").exists()
    assert not (package_dir / "audit_remediation_extra.sh").exists()


@pytest.mark.asyncio
async def test_add_rejects_unsupported_extension(tmp_path: Path, db_session: AsyncSession) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)

    with pytest.raises(ValueError, match="Unsupported script file"):
        await service.add_check_scripts(
            db_session, profile.id, ScriptKind.AUDIT, [("audit.exe", b"MZ")]
        )


@pytest.mark.asyncio
async def test_add_is_all_or_nothing_and_never_overwrites(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)

    with pytest.raises(ValueError):
        await service.add_check_scripts(
            db_session,
            profile.id,
            ScriptKind.AUDIT,
            [("audit.py", b"print('ok')\n"), ("extra.exe", b"MZ")],
        )
    assert not (package_dir / "audit.py").exists()
    assert not (package_dir / "extra.exe").exists()
    assert (package_dir / "audit.sh").read_text(encoding="utf-8") == "#!/bin/bash\necho RULE1=PASS: ok\n"

    await service.add_check_scripts(
        db_session, profile.id, ScriptKind.AUDIT, [("audit.py", b"print('v1')\n")]
    )
    with pytest.raises(ValueError, match="already exists"):
        await service.add_check_scripts(
            db_session, profile.id, ScriptKind.AUDIT, [("audit.py", b"print('v2')\n")]
        )
    assert (package_dir / "audit.py").read_bytes() == b"print('v1')\n"


@pytest.mark.asyncio
async def test_delete_rejects_script_pinned_by_remediation_job(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)
    script = (
        await service.add_check_scripts(
            db_session,
            profile.id,
            ScriptKind.REMEDIATION,
            [("audit_remediation_extra.sh", b"#!/bin/sh\necho fix\n")],
        )
    )[0]
    profile_id = profile.id
    script_id = script.id
    db_session.expire_all()
    db_session.add(
        RemediationJob(
            name=f"job-{uuid.uuid4().hex[:8]}",
            profile_id=profile_id,
            remediation_script_id=script_id,
            execution_type=ExecutionType.SSH,
        )
    )
    await db_session.flush()

    with pytest.raises(ValueError, match="remediation job"):
        await service.delete_check_script(db_session, profile_id, script_id)

    assert (package_dir / "audit_remediation_extra.sh").is_file()
    assert (
        await db_session.execute(select(CheckScript).where(CheckScript.id == script_id))
    ).scalar_one_or_none() is not None


@pytest.mark.asyncio
async def test_primary_script_is_one_per_profile(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)
    base = (
        await db_session.execute(
            select(CheckScript).where(
                CheckScript.profile_id == profile.id,
                CheckScript.script_kind == ScriptKind.AUDIT,
            )
        )
    ).scalar_one()
    second = CheckScript(
        profile_id=profile.id,
        name="second",
        execution_type=ExecutionType.SSH,
        script_file="second.sh",
        script_kind=ScriptKind.AUDIT,
    )
    winrm = CheckScript(
        profile_id=profile.id,
        name="windows",
        execution_type=ExecutionType.WINRM,
        script_file="windows.ps1",
        script_kind=ScriptKind.AUDIT,
    )
    db_session.add_all([second, winrm])
    await db_session.flush()
    profile_id = profile.id
    remediation_id = (
        await db_session.execute(
            select(CheckScript.id).where(
                CheckScript.profile_id == profile_id,
                CheckScript.script_kind == ScriptKind.REMEDIATION,
            )
        )
    ).scalar_one()
    base_id, second_id, winrm_id = base.id, second.id, winrm.id
    # Rows added outside the relationship need a fresh read, as with separate API requests.
    db_session.expire_all()

    await service.set_primary_check_script(db_session, profile_id, second_id)
    await db_session.flush()
    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(CheckScript).where(CheckScript.profile_id == profile_id)
            )
        ).scalars()
    }
    assert rows[base_id].is_primary is False
    assert rows[second_id].is_primary is True
    assert rows[winrm_id].is_primary is False

    # Another execution type does not get its own active script: still exactly one audit script.
    await service.set_primary_check_script(db_session, profile_id, winrm_id)
    await db_session.flush()
    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(CheckScript).where(CheckScript.profile_id == profile_id)
            )
        ).scalars()
    }
    assert [
        row.id for row in rows.values() if row.is_primary and row.script_kind == ScriptKind.AUDIT
    ] == [winrm_id]
    # Remediation keeps its own active script.
    assert [
        row.id
        for row in rows.values()
        if row.is_primary and row.script_kind == ScriptKind.REMEDIATION
    ] == [remediation_id]

    await service.set_primary_check_script(db_session, profile_id, base_id)
    await db_session.flush()
    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(CheckScript).where(CheckScript.profile_id == profile_id)
            )
        ).scalars()
    }
    assert [
        row.id for row in rows.values() if row.is_primary and row.script_kind == ScriptKind.AUDIT
    ] == [base_id]
    assert [
        row.id
        for row in rows.values()
        if row.is_primary and row.script_kind == ScriptKind.REMEDIATION
    ] == [remediation_id]

    # A second remediation script can be activated without touching the audit choice.
    second_remediation = CheckScript(
        profile_id=profile_id,
        name="fix2",
        execution_type=ExecutionType.SSH,
        script_file="fix2_remediation.sh",
        script_kind=ScriptKind.REMEDIATION,
    )
    db_session.add(second_remediation)
    await db_session.flush()
    second_remediation_id = second_remediation.id
    db_session.expire_all()
    await service.set_primary_check_script(db_session, profile_id, second_remediation_id)
    await db_session.flush()
    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(CheckScript).where(CheckScript.profile_id == profile_id)
            )
        ).scalars()
    }
    assert [
        row.id
        for row in rows.values()
        if row.is_primary and row.script_kind == ScriptKind.REMEDIATION
    ] == [second_remediation_id]
    assert [
        row.id for row in rows.values() if row.is_primary and row.script_kind == ScriptKind.AUDIT
    ] == [base_id]


def test_select_active_scripts_prefers_primary() -> None:
    from types import SimpleNamespace

    from secaudit_core.script_selection import select_active_scripts

    first = SimpleNamespace(is_primary=False)
    second = SimpleNamespace(is_primary=True)
    assert select_active_scripts([first, second]) == [second]
    assert select_active_scripts([first]) == [first]
    assert select_active_scripts([]) == []


@pytest.mark.asyncio
async def test_primary_script_survives_reimport(
    tmp_path: Path, db_session: AsyncSession, monkeypatch
) -> None:
    from app.core.config import settings
    from secaudit_core.models import Category, CategoryType

    mount = tmp_path / "mount"
    package_dir = _write_package(mount)
    monkeypatch.setattr(settings, "profiles_path", str(mount))
    monkeypatch.setattr(settings, "profiles_storage_path", str(tmp_path / "storage"))

    suffix = uuid.uuid4().hex[:8]
    category = Category(
        name=f"Linux {suffix}",
        slug=f"linux-{suffix}",
        category_type=CategoryType.OS,
    )
    db_session.add(category)
    await db_session.flush()
    category_id = category.id

    service = ProfileService()
    profile = await service.import_from_path(db_session, str(package_dir), category_id)
    profile_id = profile.id
    imported = (
        await db_session.execute(
            select(CheckScript).where(CheckScript.profile_id == profile_id)
        )
    ).scalars().all()
    imported_actives = {
        item.script_kind: item.script_file for item in imported if item.is_primary
    }
    assert imported_actives[ScriptKind.AUDIT] == "audit.sh"
    assert imported_actives[ScriptKind.REMEDIATION] == "audit_remediation.sh"
    audit = next(item for item in imported if item.script_kind == ScriptKind.AUDIT)
    await service.set_primary_check_script(db_session, profile_id, audit.id)
    await db_session.flush()
    db_session.expire_all()

    await service.import_from_path(
        db_session, str(package_dir), category_id, replace_existing=True
    )
    await db_session.flush()

    scripts = (
        await db_session.execute(
            select(CheckScript).where(CheckScript.profile_id == profile_id)
        )
    ).scalars().all()
    primaries = {item.script_kind: item.script_file for item in scripts if item.is_primary}
    assert primaries[ScriptKind.AUDIT] == "audit.sh"
    assert primaries[ScriptKind.REMEDIATION] == "audit_remediation.sh"


@pytest.mark.asyncio
async def test_delete_active_script_promotes_another(
    tmp_path: Path, db_session: AsyncSession
) -> None:
    service = ProfileService()
    package_dir = _write_package(tmp_path)
    profile = await _make_profile(db_session, package_dir)
    second = CheckScript(
        profile_id=profile.id,
        name="second",
        execution_type=ExecutionType.SSH,
        script_file="second.sh",
        script_kind=ScriptKind.AUDIT,
    )
    db_session.add(second)
    await db_session.flush()
    profile_id = profile.id
    base = (
        await db_session.execute(
            select(CheckScript).where(
                CheckScript.profile_id == profile_id,
                CheckScript.script_file == "audit.sh",
            )
        )
    ).scalar_one()
    base_id = base.id
    await service.set_primary_check_script(db_session, profile_id, base_id)
    await service.delete_check_script(db_session, profile_id, base_id)

    rows = (
        await db_session.execute(
            select(CheckScript).where(CheckScript.profile_id == profile_id)
        )
    ).scalars().all()
    assert [
        item.script_file
        for item in rows
        if item.is_primary and item.script_kind == ScriptKind.AUDIT
    ] == ["second.sh"]


def _created_script() -> SimpleNamespace:
    return SimpleNamespace(
        id=41,
        name="audit",
        execution_type=ExecutionType.PYTHON,
        script_file="audit.py",
        script_kind=ScriptKind.AUDIT,
        description=None,
        interpreter_rules=[],
    )


def test_upload_scripts_requires_admin(client: TestClient, operator_headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/profiles/1/scripts",
        headers=operator_headers,
        data={"script_kind": "audit"},
        files={"files": ("audit.py", b"print(1)\n", "text/plain")},
    )
    assert response.status_code == 403


def test_upload_scripts_returns_created_rows(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    service = AsyncMock(return_value=[_created_script()])
    with patch(
        "app.api.v1.routers.profiles.profile_service.add_check_scripts",
        new=service,
    ):
        response = client.post(
            "/api/v1/profiles/1/scripts",
            headers=admin_headers,
            data={"script_kind": "audit", "rules_from": "FreeBSD15"},
            files={"files": ("FreeBSD14.sh", b"echo RULE1=PASS\n", "text/plain")},
        )

    assert response.status_code == 201
    payload = response.json()
    assert [item["script_file"] for item in payload] == ["audit.py"]
    assert payload[0]["execution_type"] == "python"
    assert service.await_args.kwargs["rules_from"] == "FreeBSD15"


def test_upload_scripts_maps_service_errors(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    def call(exc: Exception):
        with patch(
            "app.api.v1.routers.profiles.profile_service.add_check_scripts",
            new=AsyncMock(side_effect=exc),
        ):
            return client.post(
                "/api/v1/profiles/1/scripts",
                headers=admin_headers,
                data={"script_kind": "remediation"},
                files={"files": ("fix_remediation.sh", b"#!/bin/sh\n", "text/plain")},
            )

    bad_request = call(ValueError("Choose the audit script whose checks this script provides (rules_from)"))
    assert bad_request.status_code == 400
    assert "rules_from" in bad_request.json()["detail"]

    missing = call(LookupError("Profile not found"))
    assert missing.status_code == 404


def test_delete_script_requires_admin_and_maps_conflicts(
    client: TestClient, operator_headers: dict[str, str], admin_headers: dict[str, str]
) -> None:
    forbidden = client.delete("/api/v1/profiles/1/scripts/41", headers=operator_headers)
    assert forbidden.status_code == 403

    with patch(
        "app.api.v1.routers.profiles.profile_service.delete_check_script",
        new=AsyncMock(return_value=None),
    ):
        deleted = client.delete("/api/v1/profiles/1/scripts/41", headers=admin_headers)
    assert deleted.status_code == 204

    with patch(
        "app.api.v1.routers.profiles.profile_service.delete_check_script",
        new=AsyncMock(side_effect=ValueError("Script is used by 1 remediation job(s)")),
    ):
        conflict = client.delete("/api/v1/profiles/1/scripts/41", headers=admin_headers)
    assert conflict.status_code == 409
    assert "remediation job" in conflict.json()["detail"]

    with patch(
        "app.api.v1.routers.profiles.profile_service.delete_check_script",
        new=AsyncMock(side_effect=LookupError("Check script not found")),
    ):
        missing = client.delete("/api/v1/profiles/1/scripts/999", headers=admin_headers)
    assert missing.status_code == 404


def test_primary_script_endpoints(
    client: TestClient, operator_headers: dict[str, str], admin_headers: dict[str, str]
) -> None:
    forbidden = client.post("/api/v1/profiles/1/scripts/41/primary", headers=operator_headers)
    assert forbidden.status_code == 403

    script = _created_script()
    script.is_primary = True
    service = AsyncMock(return_value=script)
    with patch(
        "app.api.v1.routers.profiles.profile_service.set_primary_check_script",
        new=service,
    ):
        marked = client.post("/api/v1/profiles/1/scripts/41/primary", headers=admin_headers)

    assert marked.status_code == 200
    assert marked.json()["is_primary"] is True
    # Activating is one-way: there is no "clear" call that would let several scripts run.
    assert service.await_args.args[1:] == (1, 41)

    with patch(
        "app.api.v1.routers.profiles.profile_service.set_primary_check_script",
        new=AsyncMock(side_effect=ValueError("Script belongs to another profile")),
    ):
        bad = client.post("/api/v1/profiles/1/scripts/41/primary", headers=admin_headers)
    assert bad.status_code == 400

    with patch(
        "app.api.v1.routers.profiles.profile_service.set_primary_check_script",
        new=AsyncMock(side_effect=LookupError("Check script not found")),
    ):
        missing = client.post("/api/v1/profiles/1/scripts/999/primary", headers=admin_headers)
    assert missing.status_code == 404
