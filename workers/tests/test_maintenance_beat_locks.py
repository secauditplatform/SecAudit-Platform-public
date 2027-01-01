"""Beat schedule locks on maintenance tasks that previously ran unlocked."""

from __future__ import annotations

import sys
import types
from unittest.mock import MagicMock, patch


def _stub_optional_worker_deps() -> None:
    """maintenance → compliance pulls winrm/paramiko; stub them for unit import."""

    def ensure(name: str) -> types.ModuleType:
        mod = sys.modules.get(name)
        if isinstance(mod, types.ModuleType) and not isinstance(mod, MagicMock):
            return mod
        mod = types.ModuleType(name)
        sys.modules[name] = mod
        return mod

    winrm = ensure("winrm")
    winrm_exc = ensure("winrm.exceptions")
    winrm_exc.WinRMOperationTimeoutError = type("WinRMOperationTimeoutError", (Exception,), {})
    winrm_exc.WinRMTransportError = type("WinRMTransportError", (Exception,), {})
    winrm.exceptions = winrm_exc
    winrm.Session = MagicMock

    for name in ("paramiko", "ansible_runner", "nornir", "netmiko"):
        ensure(name)


_stub_optional_worker_deps()

from app.tasks import maintenance  # noqa: E402


def _lock_held():
    return MagicMock(), "token-abc"


def _lock_missed():
    return None, None


def test_sweep_stale_runs_skips_without_lock():
    with patch.object(maintenance, "acquire_beat_lock", return_value=_lock_missed()):
        with patch.object(maintenance, "release_beat_lock") as release:
            result = maintenance.sweep_stale_runs_task()
    assert result == {"skipped": True, "reason": "lock_not_acquired"}
    release.assert_not_called()


def test_dispatch_outbox_skips_without_lock():
    with patch.object(maintenance, "acquire_beat_lock", return_value=_lock_missed()):
        result = maintenance.dispatch_outbox_task()
    assert result == {"skipped": True, "reason": "lock_not_acquired"}


def test_expire_waivers_skips_without_lock():
    with patch.object(maintenance, "acquire_beat_lock", return_value=_lock_missed()):
        result = maintenance.expire_compliance_waivers_task()
    assert result == {"skipped": True, "reason": "lock_not_acquired"}


def test_worker_heartbeat_skips_without_lock():
    with patch.object(maintenance, "acquire_beat_lock", return_value=_lock_missed()):
        result = maintenance.check_worker_heartbeat_task()
    assert result == {"skipped": True, "reason": "lock_not_acquired"}


def test_expire_waivers_releases_lock_after_work():
    expired = [1, 2]
    session = MagicMock()
    session.__enter__ = MagicMock(return_value=session)
    session.__exit__ = MagicMock(return_value=False)

    with patch.object(maintenance, "acquire_beat_lock", return_value=_lock_held()) as acquire:
        with patch.object(maintenance, "release_beat_lock") as release:
            with patch.object(maintenance, "SessionLocal", return_value=session):
                with patch.object(maintenance, "expire_due_waivers", return_value=expired):
                    result = maintenance.expire_compliance_waivers_task()

    assert result == {"expired": expired, "count": 2, "expiring_notified": 0}
    acquire.assert_called_once()
    assert acquire.call_args.args[1] == "beat:schedule_lock:expire_waivers"
    release.assert_called_once()
