"""Relay runner guards: zip unpacking, host preconditions, routing, failure reporting."""

import base64
import io
import tempfile
import zipfile
from pathlib import Path

import pytest

from app import relay


def _workdir() -> Path:
    path = Path(tempfile.mkdtemp(prefix="relay-test-"))
    path.mkdir(exist_ok=True)
    return path


def test_zipfile_extract_unpacks_normally(tmp_path):
    target = tmp_path / "package"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("description.json", "{}")
        archive.writestr("scripts/audit.sh", "echo hi\n")
    relay.zipfile_extract(buffer.getvalue(), target)
    assert (target / "description.json").read_text() == "{}"
    assert (target / "scripts" / "audit.sh").exists()


def test_zipfile_extract_blocks_zip_slip(tmp_path):
    target = tmp_path / "package"
    target.mkdir()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../evil.sh", "pwned")
    relay.zipfile_extract(buffer.getvalue(), target)
    # Nothing escapes the workdir.
    assert not (tmp_path / "evil.sh").exists()
    assert not (target / "evil.sh").exists()


@pytest.mark.asyncio
async def test_run_host_ssh_requires_a_credential():
    host = {"id": 2, "name": "bare", "os_type": "linux", "secret": None}
    results, error = await relay._run_host_ssh(host, [], {}, _workdir(), None, False)
    assert results == []
    assert error is not None and "credential" in error


@pytest.mark.asyncio
async def test_execute_job_routes_windows_hosts_to_winrm(monkeypatch):
    routed = {}

    async def fake_winrm(host, scripts, rules, package_dir, env, check_mode, transport):
        routed["host"] = host
        return [{"host_id": host["id"], "rule_tech_name": "W1", "status": "pass"}], None

    async def fail_ssh(*_args, **_kwargs):
        raise AssertionError("windows host must not run on the ssh branch")

    posted = {}

    async def fake_api_request(path, payload):
        posted["payload"] = payload
        return None

    monkeypatch.setattr(relay, "_run_host_winrm", fake_winrm)
    monkeypatch.setattr(relay, "_run_host_ssh", fail_ssh)
    monkeypatch.setattr(relay, "_api_request", fake_api_request)

    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("a.ps1", "Get-Process")

    await relay.execute_job(
        {
            "run_id": 3,
            "zone": "z",
            "package_zip_b64": base64.b64encode(package.getvalue()).decode("ascii"),
            "scripts": [{"name": "a", "script_file": "a.ps1", "execution_type": "winrm"}],
            "hosts": [
                {"id": 1, "name": "win", "hostname": "w", "port": 5986,
                 "os_type": "windows", "credential_type": "winrm", "secret": "p"}
            ],
        }
    )
    assert routed["host"]["id"] == 1
    assert posted["payload"]["results"][0]["rule_tech_name"] == "W1"


@pytest.mark.asyncio
async def test_execute_job_reports_missing_package(monkeypatch):
    posted = {}

    async def fake_api_request(path, payload):
        posted["path"], posted["payload"] = path, payload
        return None

    monkeypatch.setattr(relay, "_api_request", fake_api_request)
    await relay.execute_job(
        {"run_id": 9, "zone": "dmz-1", "package_zip_b64": None, "scripts": []}
    )
    assert posted["path"] == "results"
    assert posted["payload"]["finished"] is True
    assert "no package" in posted["payload"]["error"].lower()
