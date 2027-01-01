"""Integration tests: relay branches drive the REAL central executors.

The transports are faked one layer down (winrm.Session, asyncssh.connect), so
the actual upload/env/execution/result-parsing code paths run end to end.
"""

from types import SimpleNamespace

import pytest

from app import relay


def _package_dir(tmp_path, files: dict[str, str]):
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    for name, content in files.items():
        target = package_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return package_dir


@pytest.mark.asyncio
async def test_winrm_real_executor_end_to_end(tmp_path, monkeypatch):
    captured: dict = {}

    class FakeSession:
        def __init__(self, endpoint, auth, transport, server_cert_validation, **kwargs):
            captured["endpoint"] = endpoint
            captured["auth"] = auth
            captured["transport"] = transport
            captured["cert_validation"] = server_cert_validation

        def run_ps(self, ps_command):
            captured["ps_command"] = ps_command
            return SimpleNamespace(
                status_code=0,
                std_out=b'{"tech_name": "W9", "status": "pass", "message": "ok"}',
                std_err=b"",
            )

    from app.executors import winrm_exec

    monkeypatch.setattr(winrm_exec, "winrm", SimpleNamespace(Session=FakeSession))

    package_dir = _package_dir(tmp_path, {"audit.ps1": '{"tech_name": "W9"}\n'})
    host = {
        "id": 1,
        "name": "win1",
        "hostname": "win1.corp",
        "port": 5986,
        "os_type": "windows",
        "username": "Administrator",
        "credential_type": "winrm",
        "secret": "p@ss",
    }
    scripts = [{"name": "audit", "script_file": "audit.ps1", "execution_type": "winrm"}]
    rules = {"audit.ps1": [{"tech_name": "W9", "regex": "W9", "extraction_type": "SINGLE"}]}
    results, error = await relay._run_host_winrm(
        host,
        scripts,
        rules,
        package_dir,
        env={"SECAUDIT_RULES": "W9"},
        check_mode=True,
        transport={"winrm_cert_validation": "ignore"},
    )

    assert error is None
    assert [item["rule_tech_name"] for item in results] == ["W9"]
    assert results[0]["status"] == "pass"
    assert captured["endpoint"] == "https://win1.corp:5986/wsman"
    assert captured["auth"] == ("Administrator", "p@ss")
    assert captured["cert_validation"] == "ignore"
    # The env block and the check-mode flag travel inside the PowerShell command.
    assert "$env:SECAUDIT_RULES = 'W9'" in captured["ps_command"]
    assert "$env:SECAUDIT_CHECK_MODE = '1'" in captured["ps_command"]


@pytest.mark.asyncio
async def test_scap_real_executor_end_to_end(tmp_path, monkeypatch):
    results_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2">'
        '<rule-result idref="R1-x"><result>pass</result></rule-result>'
        '<rule-result idref="R2-x"><result>fail</result></rule-result>'
        "</TestResult>"
    )
    commands: list[str] = []
    uploaded: list[str] = []

    class FakeSftp:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def put(self, local, remote):
            uploaded.append(remote)

    class FakeConn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def run(self, command, **kwargs):
            commands.append(command)
            if "command -v oscap" in command:
                return SimpleNamespace(stdout="/usr/bin/oscap\n", stderr="", exit_status=0)
            return SimpleNamespace(stdout=results_xml, stderr="", exit_status=0)

        def start_sftp_client(self):
            return FakeSftp()

    from app.executors import oscap_exec

    def fake_connect(**kwargs):
        captured["connect_kwargs"] = kwargs
        return FakeConn()

    captured: dict = {}
    monkeypatch.setattr(oscap_exec.asyncssh, "connect", fake_connect)

    package_dir = _package_dir(
        tmp_path,
        {"benchmark.xml": "<xccdf/>", "cpe-oval.xml": "<oval/>"},
    )
    host = {
        "id": 2,
        "name": "rhel1",
        "hostname": "rhel1.corp",
        "port": 22,
        "os_type": "linux",
        "username": "root",
        "credential_type": "ssh_password",
        "secret": "pw",
        "become_method": "sudo",
        "become_username": "root",
        "become_password": "sudopw",
    }
    scap = {
        "mode": "xccdf",
        "benchmark_file": "benchmark.xml",
        "content_files": ["cpe-oval.xml"],
        "scap_profile_id": None,
        "rules_payload": [
            {"tech_name": "R1", "scap_rule_id": "R1-x", "title": "First"},
            {"tech_name": "R2", "scap_rule_id": "R2-x", "title": "Second"},
        ],
    }
    results, error = await relay._run_host_scap(host, scap, package_dir)

    assert error is None
    by_rule = {item["rule_tech_name"]: item["status"] for item in results}
    assert by_rule == {"R1": "pass", "R2": "fail"}

    # The benchmark and its referenced content reached the host over SFTP.
    assert any(remote.endswith("/benchmark.xml") for remote in uploaded)
    assert any(remote.endswith("/cpe-oval.xml") for remote in uploaded)
    # oscap evaluated the benchmark on the host, writing results to stdout.
    eval_cmd = next(command for command in commands if "oscap xccdf eval" in command)
    assert "cat results.xml" in eval_cmd
    connect_kwargs = captured["connect_kwargs"]
    assert connect_kwargs["password"] == "pw"
    # Privilege escalation travels inside the wrapped command + stdin, not the session.
    assert "sudo" in eval_cmd


@pytest.mark.asyncio
async def test_scap_branch_reports_missing_oscap(monkeypatch, tmp_path):
    """A host without oscap and no relay fallback surfaces a clean error."""

    class FakeSftp:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def put(self, local, remote):
            return None

    class FakeConn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def run(self, command, **kwargs):
            if "command -v oscap" in command:
                return SimpleNamespace(stdout="", stderr="", exit_status=1)
            return SimpleNamespace(stdout="", stderr="", exit_status=0)

        def start_sftp_client(self):
            return FakeSftp()

    from app.executors import oscap_exec

    def fake_connect(**kwargs):
        return FakeConn()

    monkeypatch.setattr(oscap_exec.asyncssh, "connect", fake_connect)

    package_dir = _package_dir(tmp_path, {"benchmark.xml": "<xccdf/>"})
    host = {
        "id": 3,
        "name": "no-oscap",
        "hostname": "bare.corp",
        "port": 22,
        "os_type": "linux",
        "username": "root",
        "credential_type": "ssh_password",
        "secret": "pw",
    }
    scap = {
        "mode": "xccdf",
        "benchmark_file": "benchmark.xml",
        "rules_payload": [{"tech_name": "R1", "scap_rule_id": "R1-x", "title": "First"}],
    }
    results, error = await relay._run_host_scap(host, scap, package_dir)
    assert results == []
    assert error is not None and "oscap" in error.lower()
