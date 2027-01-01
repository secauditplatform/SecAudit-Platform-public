"""Unit coverage for AuditFlow, SNMP, directory/inventory sync, and backup collectors."""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace
from unittest.mock import MagicMock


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


def test_audit_flow_helpers_classify_linux_and_network():
    from app.audit_flow_runner import _looks_like_linux_facts, _ports_from_row, _use_netmiko

    assert _looks_like_linux_facts("ID=ubuntu\nPRETTY_NAME=Ubuntu") is True
    assert _looks_like_linux_facts("Windows Server") is False
    assert _use_netmiko([22, 23], "cisco ios ssh") is True
    assert _ports_from_row(SimpleNamespace(open_ports="22,80,x")) == [22, 80]
    assert _ports_from_row(SimpleNamespace(open_ports=None)) == []


def test_audit_flow_scan_skips_unclaimed_run(monkeypatch):
    claimed = SimpleNamespace(rowcount=0)

    class _Db:
        def execute(self, _stmt):
            return claimed

        def commit(self):
            return None

        def get(self, *_a, **_k):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(
        "app.audit_flow_runner.create_engine",
        lambda *_a, **_k: SimpleNamespace(dispose=lambda: None),
    )
    monkeypatch.setattr("app.audit_flow_runner.sessionmaker", lambda **_k: (lambda: _Db()))
    monkeypatch.setattr("app.audit_flow_runner.SecAuditSettings", lambda: SimpleNamespace())
    from app.audit_flow_runner import run_audit_flow_scan_sync

    run_audit_flow_scan_sync(9, database_url="sqlite://", redis_url="")


def test_audit_flow_execute_missing_run(monkeypatch):
    class _Result:
        def scalar_one_or_none(self):
            return None

    class _Db:
        def execute(self, _stmt):
            return _Result()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(
        "app.audit_flow_execute.create_engine",
        lambda *_a, **_k: SimpleNamespace(dispose=lambda: None),
    )
    monkeypatch.setattr("app.audit_flow_execute.sessionmaker", lambda **_k: (lambda: _Db()))
    from app.audit_flow_execute import _is_durable_catalog_credential, run_audit_flow_execute_sync

    assert _is_durable_catalog_credential(None) is False
    assert _is_durable_catalog_credential(
        SimpleNamespace(is_ephemeral=False, description="lab")
    ) is True
    assert run_audit_flow_execute_sync(404, database_url="sqlite://", redis_url="") == {
        "audit_flow_run_id": 404,
        "launched": 0,
        "error": "not_found",
    }


def test_snmp_probe_counts_timeouts(monkeypatch):
    async def fake_probe(*_a, **_k):
        return "timeout", None

    monkeypatch.setattr("app.snmp_probe._probe_one", fake_probe)
    from app.snmp_probe import probe_snmp_addresses

    report = probe_snmp_addresses(["10.0.0.8"], version="2c", port=161, community="public")
    assert report.hits == []
    assert report.timeouts == 1


def test_directory_and_inventory_sync_skip_unclaimed(monkeypatch):
    class _Db:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr("app.directory_sync_runner.create_engine", lambda *_a, **_k: object())
    monkeypatch.setattr("app.directory_sync_runner.sessionmaker", lambda **_k: (lambda: _Db()))
    monkeypatch.setattr("app.directory_sync_runner.claim_pending_run", lambda *_a, **_k: False)
    monkeypatch.setattr("app.inventory_source_sync_runner.create_engine", lambda *_a, **_k: object())
    monkeypatch.setattr("app.inventory_source_sync_runner.sessionmaker", lambda **_k: (lambda: _Db()))
    monkeypatch.setattr("app.inventory_source_sync_runner.claim_pending_run", lambda *_a, **_k: False)

    from app.directory_sync_runner import run_directory_sync
    from app.inventory_source_sync_runner import run_inventory_source_sync

    settings = SimpleNamespace(directory_max_computers=10)
    run_directory_sync(1, database_url="sqlite://", settings=settings)
    run_inventory_source_sync(2, database_url="sqlite://", settings=settings)


def test_network_backup_encodes_running_config(monkeypatch):
    monkeypatch.setattr(
        "app.executors.network_exec.fetch_running_config",
        lambda **_k: "hostname edge\n",
    )
    from app.remediation_backup_exec import read_network_running_config

    payload = read_network_running_config(
        hostname="10.0.0.1",
        port=22,
        username="ops",
        password="x",
        private_key=None,
        vendor="cisco_ios",
    )
    assert payload == b"hostname edge\n"
