"""Relay transports: WinRM, OpenSCAP and Ansible branches (R&D §3.3.1)."""

import io
import zipfile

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
async def test_winrm_branch_runs_ps1_and_parses_results(tmp_path, monkeypatch):
    package_dir = _package_dir(tmp_path, {"audit.ps1": "Get-Item /x\n"})
    captured = {}

    def fake_winrm(hostname, port, username, password, script_path, **kwargs):
        captured.update(
            hostname=hostname,
            port=port,
            username=username,
            password=password,
            extra_env=kwargs.get("extra_env"),
        )
        return '{"tech_name": "W1", "status": "pass", "message": "ok"}\n'

    monkeypatch.setattr("app.executors.winrm_exec.run_script_over_winrm", fake_winrm)
    host = {
        "id": 3,
        "name": "win1",
        "hostname": "win1.corp",
        "port": 5986,
        "os_type": "windows",
        "username": "Administrator",
        "credential_type": "winrm",
        "secret": "p@ss",
    }
    scripts = [{"name": "audit", "script_file": "audit.ps1", "execution_type": "winrm"}]
    rules = {"audit.ps1": [{"tech_name": "W1", "regex": "W1", "extraction_type": "SINGLE"}]}
    results, error = await relay._run_host_winrm(
        host, scripts, rules, package_dir,
        env={"SECAUDIT_RULES": "W1"}, check_mode=True,
        transport={"winrm_cert_validation": "ignore"},
    )
    assert error is None
    assert [item["rule_tech_name"] for item in results] == ["W1"]
    assert results[0]["status"] == "pass"
    assert captured["hostname"] == "win1.corp"
    assert captured["username"] == "Administrator"
    assert captured["extra_env"]["SECAUDIT_RULES"] == "W1"
    assert captured["extra_env"]["SECAUDIT_CHECK_MODE"] == "1"


@pytest.mark.asyncio
async def test_winrm_branch_requires_winrm_credential(tmp_path):
    host = {"id": 4, "name": "win2", "hostname": "win2", "os_type": "windows",
            "credential_type": "ssh_password", "secret": "x"}
    results, error = await relay._run_host_winrm(
        host, [], {}, tmp_path, None, False, {}
    )
    assert results == []
    assert "winrm" in error


@pytest.mark.asyncio
async def test_scap_branch_maps_outcomes_via_catalog(tmp_path, monkeypatch):
    package_dir = _package_dir(tmp_path, {"benchmark.xml": "<xccdf/>"})
    captured = {}

    def fake_oscap(hostname, port, username, password, private_key, benchmark_path, **kwargs):
        captured["benchmark_path"] = benchmark_path
        captured["hostname"] = hostname
        return {"R1-x": "pass", "R2-x": "fail"}, "<raw/>"

    monkeypatch.setattr("app.executors.oscap_exec.run_oscap_eval_over_ssh", fake_oscap)
    host = {
        "id": 5,
        "name": "rhel1",
        "hostname": "rhel1.corp",
        "port": 22,
        "os_type": "linux",
        "username": "root",
        "credential_type": "ssh_password",
        "secret": "pw",
    }
    scap = {
        "mode": "xccdf",
        "benchmark_file": "benchmark.xml",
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
    assert captured["benchmark_path"].name == "benchmark.xml"


@pytest.mark.asyncio
async def test_ansible_branch_parses_status_lines(tmp_path, monkeypatch):
    playbook = {"content": "- hosts: all\n  tasks: []", "sidecars": {}}

    def fake_run_playbook(content, inventory_hosts, **kwargs):
        captured.update(inventory=inventory_hosts, credentials=kwargs.get("credentials"))
        return "PLAY OK\nPASS|A1|hardened|detail\nFAIL|A2|drift|detail\n"

    captured: dict = {}
    monkeypatch.setattr("app.executors.ansible_exec.run_playbook", fake_run_playbook)
    host = {
        "id": 6,
        "name": "app1",
        "hostname": "app1.corp",
        "port": 22,
        "os_type": "linux",
        "username": "deploy",
        "credential_type": "ssh_password",
        "secret": "pw",
        "skip_become": True,
    }
    results, error = await relay._run_host_ansible(
        host, playbook, None, env=None, check_mode=False
    )
    assert error is None
    by_rule = {item["rule_tech_name"]: item["status"] for item in results}
    assert by_rule["A1"] == "pass"
    assert by_rule["A2"] == "fail"
    shell = by_rule.get("PLAYBOOK_ERROR")
    assert shell == "fail"  # one FAIL check marks the shell row
    assert captured["credentials"]["username"] == "deploy"
    assert "become_method" not in captured["credentials"]  # skip_become honoured


@pytest.mark.asyncio
async def test_execute_job_ansible_flow_posts_results(tmp_path, monkeypatch):
    import base64

    package_dir = tmp_path / "pkg"
    package_dir.mkdir()
    (package_dir / "marker.txt").write_text("x", encoding="utf-8")
    zip_bytes = io.BytesIO()
    with zipfile.ZipFile(zip_bytes, "w") as archive:
        archive.writestr("marker.txt", "x")

    posted = {}

    async def fake_api_request(path, payload):
        posted["path"], posted["payload"] = path, payload
        return None

    monkeypatch.setattr(relay, "_api_request", fake_api_request)
    monkeypatch.setattr(
        "app.executors.ansible_exec.run_playbook",
        lambda content, inventory, **kwargs: "PASS|A1|ok|d",
    )
    payload = {
        "run_id": 11,
        "zone": "dmz-1",
        "check_mode": False,
        "playbook": {"content": "- hosts: all", "sidecars": {}},
        "package_zip_b64": base64.b64encode(zip_bytes.getvalue()).decode("ascii"),
        "hosts": [
            {"id": 8, "name": "h", "hostname": "h.test", "port": 22, "os_type": "linux",
             "username": "deploy", "credential_type": "ssh_password", "secret": "pw"}
        ],
    }
    await relay.execute_job(payload)
    assert posted["path"] == "results"
    body = posted["payload"]
    assert body["finished"] is True
    rules = [item["rule_tech_name"] for item in body["results"]]
    assert "A1" in rules and "PLAYBOOK_OK" in rules
    assert body["host_errors"] == []
