"""Creating a selected-rules remediation refuses a script that would apply every rule."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.api.v1.routers import remediations as router
from app.models import ExecutionType, Profile

GATED = "if secaudit_rule_enabled 5; then\n    chmod 644 /etc/crontab\n    sec_audit_remediate_done 5 'crontab mode'\nfi\n"
UNGATED = GATED.replace("if secaudit_rule_enabled 5; then\n    ", "").replace("fi\n", "")


def _db(tmp_path, text: str) -> AsyncMock:
    (tmp_path / "x_remediation.sh").write_text(text, encoding="utf-8")
    db = AsyncMock()
    db.get = AsyncMock(
        side_effect=lambda model, _id: (
            MagicMock(package_path=str(tmp_path))
            if model is Profile
            else MagicMock(name="x", script_file="x_remediation.sh")
        )
    )
    return db


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text", "rules", "execution_type", "refused"),
    [
        (GATED, ["RULE5"], ExecutionType.SSH, False),
        (UNGATED, ["RULE5"], ExecutionType.SSH, True),
        # No selection applies everything on purpose; Ansible limits the run with --tags.
        (UNGATED, [], ExecutionType.SSH, False),
        (UNGATED, ["RULE5"], ExecutionType.ANSIBLE, False),
    ],
)
async def test_selected_rules_need_a_script_with_gates(tmp_path, text, rules, execution_type, refused):
    kwargs = dict(profile_id=1, execution_type=execution_type, script_id=1, rule_tech_names=rules)

    if not refused:
        await router._assert_remediation_rule_scope_allowed(_db(tmp_path, text), **kwargs)
        return

    with pytest.raises(HTTPException) as exc:
        await router._assert_remediation_rule_scope_allowed(_db(tmp_path, text), **kwargs)
    assert exc.value.status_code == 400
    assert "would apply every rule" in exc.value.detail
