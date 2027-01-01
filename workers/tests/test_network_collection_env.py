"""Network collection env: upload uses the same vendor profile surface as remote."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from app.tasks import compliance
from secaudit_core.enums import NetworkCheckMode


def test_network_env_remote_is_empty():
    job = SimpleNamespace(id=1, network_check_mode=NetworkCheckMode.REMOTE)
    host = SimpleNamespace(id=7)
    assert compliance._network_script_extra_env(MagicMock(), job, host) == {}


def test_network_env_config_upload_sets_offline_and_file(tmp_path, monkeypatch):
    cfg = SimpleNamespace(id=3, host_id=7, content="hostname edge\n")
    scalars = MagicMock()
    scalars.all.return_value = [cfg]
    result = MagicMock()
    result.scalars.return_value = scalars
    db = MagicMock()
    db.execute.return_value = result

    created = {}

    class _Tmp:
        def __init__(self, *args, **kwargs):
            self.name = str(tmp_path / "upload.cfg")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def write(self, data):
            created["content"] = data
            Path = __import__("pathlib").Path
            Path(self.name).write_text(data, encoding="utf-8")

    monkeypatch.setattr(compliance.tempfile, "NamedTemporaryFile", _Tmp)

    job = SimpleNamespace(id=1, network_check_mode=NetworkCheckMode.CONFIG_UPLOAD)
    host = SimpleNamespace(id=7)
    env = compliance._network_script_extra_env(db, job, host)

    assert env["SECAUDIT_OFFLINE_MODE"] == "1"
    assert env["SECAUDIT_PREFER_CONFIG_FILE"] == "1"
    assert env["SECAUDIT_NETWORK_CHECK_MODE"] == "config_upload"
    assert "SECAUDIT_CONFIG_FILE" in env
    assert created["content"] == "hostname edge\n"


def test_network_env_both_without_upload_stays_online():
    scalars = MagicMock()
    scalars.all.return_value = []
    result = MagicMock()
    result.scalars.return_value = scalars
    db = MagicMock()
    db.execute.return_value = result
    job = SimpleNamespace(id=1, network_check_mode=NetworkCheckMode.BOTH)
    host = SimpleNamespace(id=7)
    env = compliance._network_script_extra_env(db, job, host)
    assert env.get("SECAUDIT_OFFLINE_MODE") is None
    assert "SECAUDIT_CONFIG_FILE" not in env
    assert env["SECAUDIT_NETWORK_CHECK_MODE"] == "both"
