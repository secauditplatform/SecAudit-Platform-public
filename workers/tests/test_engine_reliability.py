"""Engine reliability guards (former R&D 3.3.1–3.3.10): celery visibility timeout,
beat lock TTL, interpreter hardening, per-host connection reuse and check_outputs."""

import asyncio
import hashlib

from secaudit_core.interpreter import (
    InterpreterTimeoutError,
    _compiled_pattern,
    apply_interpreter_rules,
    validate_rule_regex,
)
from secaudit_core.settings import SecAuditSettings


def test_redis_visibility_timeout_exceeds_longest_task():
    settings = SecAuditSettings()
    assert settings.celery_visibility_timeout > settings.celery_task_soft_time_limit
    transport = settings.celery_transport_options()
    assert transport.get("visibility_timeout") == settings.celery_visibility_timeout


def test_beat_lock_ttl_covers_two_intervals():
    settings = SecAuditSettings()
    assert settings.beat_lock_ttl_seconds >= 2 * 60


def test_regex_patterns_are_compiled_once():
    pattern = r"(?m)^STATUS:\s*(PASS|FAIL)"
    _compiled_pattern.cache_clear()
    _compiled_pattern(pattern)
    _compiled_pattern(pattern)
    info = _compiled_pattern.cache_info()
    assert info.hits >= 1 and info.misses == 1


def test_apply_interpreter_rules_parses_and_dedups():
    rules = [{"tech_name": "R1", "regex": r"(?m)^R1:\s*(PASS|FAIL)"}]
    output = "R1: PASS\nR1: FAIL"
    results = apply_interpreter_rules(output, rules)
    assert len(results) == 1  # one tech name -> one result
    assert results[0]["status"].value == "pass"  # first regex match wins


def test_validator_rejects_catastrophic_regex():
    import pytest

    with pytest.raises(ValueError, match="catastroph"):
        validate_rule_regex(r"(a+)+b")
    with pytest.raises(ValueError, match="Invalid regex"):
        validate_rule_regex(r"(unclosed")
    validate_rule_regex(r"(?m)^R1:\s*(PASS|FAIL)$")  # fine


def test_deadline_raises_between_rules():
    rules = [
        {"tech_name": f"R{i}", "regex": r"(?m)^line-\d+"} for i in range(2000)
    ]
    output = "\n".join(f"line-{i}" for i in range(5000))
    with __import__("pytest").raises(InterpreterTimeoutError):
        apply_interpreter_rules(output, rules, deadline_seconds=0.5)


def test_ssh_connection_cache_reuses_and_releases(monkeypatch):
    from app.executors import ssh

    ssh._host_connections.clear()
    created = []

    class FakeConn:
        def __init__(self, tag):
            self.tag = tag
            self.closed = False

        def close(self):
            self.closed = True

    connects = []

    async def fake_connect(**kwargs):
        conn = FakeConn(len(connects))
        connects.append(conn)
        return conn
    monkeypatch.setattr(ssh.asyncssh, "connect", fake_connect)

    async def main():
        loop_id = id(ssh._get_event_loop())
        key1 = (loop_id, "h1", 22, "root", "pw", None, None)
        conn1 = await ssh._acquire_host_connection(key1, {})
        conn2 = await ssh._acquire_host_connection(key1, {})
        assert conn1 is conn2  # reused for the same cache key
        key2 = (loop_id, "h2", 22, "root", "pw", None, None)
        await ssh._acquire_host_connection(key2, {})
        assert len(connects) == 2

    # Drive main() through ssh's own thread-local loop, exactly like the
    # production executor does, so the cache keys match release_host_connections().
    ssh._run_async(main())
    # Released from the sync context, exactly like process_host finally.
    ssh.release_host_connections()
    assert all(conn.closed for conn in connects)
    assert not ssh._host_connections


def test_check_outputs_model_has_unique_run_host():
    from sqlalchemy import Table
    from sqlalchemy.schema import CreateTable

    from secaudit_core.models import CheckOutput

    ddl = str(CreateTable(CheckOutput.__table__))
    assert "uq_check_output_run_host" in ddl


def test_check_result_links_output():
    from secaudit_core.models import CheckResult

    assert hasattr(CheckResult, "output_id")
