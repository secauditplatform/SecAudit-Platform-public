"""Unit coverage for worker modules that previously had no tests."""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


def _stub_optional_worker_deps() -> None:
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

from app.host_lock_guard import host_tcp_ready  # noqa: E402
from app.preflight_probe import _check  # noqa: E402
from secaudit_core.enums import NetworkVendor  # noqa: E402


def test_host_tcp_ready_uses_hostname_and_port(monkeypatch):
    seen = {}

    def fake_tcp(hostname, port, timeout=3.0):
        seen["hostname"] = hostname
        seen["port"] = port
        return True, "open"

    monkeypatch.setattr("app.host_lock_guard.tcp_reachable", fake_tcp)
    ok, detail = host_tcp_ready(SimpleNamespace(hostname="edge.lab", port=2222))
    assert ok is True
    assert detail == "open"
    assert seen == {"hostname": "edge.lab", "port": 2222}


def test_preflight_check_helper_keeps_status():
    assert _check("tcp", "ok") == {"name": "tcp", "status": "ok", "detail": None}
    assert _check("ssh", "fail", "denied")["detail"] == "denied"


def test_network_exec_requires_netmiko_when_missing(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == "app.probe_transport":
            raise ImportError("missing")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    from app.executors.network_exec import run_network_commands

    with pytest.raises(RuntimeError, match="netmiko"):
        run_network_commands(
            hostname="10.0.0.1",
            port=22,
            username="ops",
            password="x",
            vendor=NetworkVendor.CISCO_IOS,
            commands=["show version"],
        )


def test_aag_demo_mode_reads_settings_flag():
    from app.aag_runner import _demo_mode

    assert _demo_mode(SimpleNamespace(demo_mode=True)) is True
    assert _demo_mode(SimpleNamespace(demo_mode=False)) is False


def test_notify_records_inbox_for_terminal_job(monkeypatch):
    recorded = {}

    class _Db:
        def commit(self):
            recorded["committed"] = True

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr("app.tasks.compliance.SessionLocal", lambda: _Db())
    monkeypatch.setattr(
        "app.notify.record_run_inbox",
        lambda db, **kwargs: recorded.update(kwargs),
    )
    monkeypatch.setattr("secaudit_core.notifications.enqueue_run_notification", lambda **_k: None)

    from app.notify import emit_run_notification
    from secaudit_core.enums import JobStatus
    from secaudit_core.settings import SecAuditSettings

    emit_run_notification(
        SecAuditSettings(),
        run_kind="job",
        run_id=9,
        job_id=3,
        job_name="weekly",
        status=JobStatus.COMPLETED,
    )
    assert recorded["run_id"] == 9
    assert recorded["committed"] is True


def test_scheduled_reports_skip_without_beat_lock(monkeypatch):
    monkeypatch.setattr(
        "app.tasks.scheduled_reports.acquire_beat_lock",
        lambda *_a, **_k: (None, None),
    )
    from app.tasks.scheduled_reports import run_scheduled_reports

    assert run_scheduled_reports() == {"skipped": True, "reason": "lock_not_acquired"}


def test_report_pack_missing_artifact(monkeypatch):
    class _Db:
        def get(self, _model, _id):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr("app.tasks.report_artifacts.SessionLocal", lambda: _Db())
    monkeypatch.setattr(
        "app.tasks.report_artifacts.SecAuditSettings",
        lambda: SimpleNamespace(report_artifacts_path="."),
    )
    from app.tasks.report_artifacts import build_report_pack

    assert build_report_pack(404) == {"ok": False, "reason": "missing"}


def test_directory_and_inventory_sync_tasks_delegate(monkeypatch):
    called = {}
    monkeypatch.setattr(
        "app.tasks.directory.run_directory_sync",
        lambda sync_id, **_k: called.setdefault("directory", sync_id),
    )
    monkeypatch.setattr(
        "app.tasks.inventory_sources.run_inventory_source_sync",
        lambda sync_id, **_k: called.setdefault("inventory", sync_id),
    )
    from app.tasks.directory import run_directory_sync_task
    from app.tasks.inventory_sources import run_inventory_source_sync_task

    assert run_directory_sync_task(11) == {"sync_id": 11}
    assert run_inventory_source_sync_task(12) == {"sync_id": 12}
    assert called == {"directory": 11, "inventory": 12}


def test_aag_task_delegates_to_runner(monkeypatch):
    seen = {}
    monkeypatch.setattr(
        "app.tasks.aag.run_aag_artifact",
        lambda artifact_id, **_k: seen.setdefault("id", artifact_id),
    )
    from app.tasks.aag import run_aag_task

    assert run_aag_task(7) == {"artifact_id": 7}
    assert seen["id"] == 7
