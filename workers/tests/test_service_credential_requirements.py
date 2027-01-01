from pathlib import Path
from types import SimpleNamespace

import pytest

from app.tasks.compliance import (
    _scripts_need_service_credentials,
    _service_env_for_profile,
)


def test_os_style_script_does_not_require_service_credentials(tmp_path: Path) -> None:
    (tmp_path / "Docker.sh").write_text("#!/bin/bash\ndocker info\n", encoding="utf-8")

    assert _scripts_need_service_credentials(tmp_path, ["Docker.sh"]) is False


def test_script_using_injected_env_requires_service_credentials(tmp_path: Path) -> None:
    (tmp_path / "db.sh").write_text('psql -U "$DB_USER"\n', encoding="utf-8")

    assert _scripts_need_service_credentials(tmp_path, ["db.sh"]) is True


def test_script_accepting_software_user_requires_service_credentials(tmp_path: Path) -> None:
    (tmp_path / "PSQL.sh").write_text(
        'case "$1" in\n  -software_user) user="$2";;\nesac\n',
        encoding="utf-8",
    )

    assert _scripts_need_service_credentials(tmp_path, ["PSQL.sh"]) is True


def test_missing_or_escaping_script_is_ignored(tmp_path: Path) -> None:
    assert _scripts_need_service_credentials(tmp_path, ["missing.sh"]) is False
    assert _scripts_need_service_credentials(tmp_path, ["../outside.sh"]) is False


def test_service_env_is_skipped_when_not_required() -> None:
    assert _service_env_for_profile(None, None, requires_service=False) == {}


def test_service_env_raises_when_required_and_missing() -> None:
    host = SimpleNamespace(credential=None, credential_links=[])
    profile = SimpleNamespace(profile_name="PostgreSQL")

    with pytest.raises(ValueError, match="requires service credentials"):
        _service_env_for_profile(host, profile, requires_service=True)
