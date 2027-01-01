import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.executors.ansible_exec import (
    _run_playbook,
    normalize_private_key,
)


def test_production_ansible_requires_stored_host_key(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SSH_KNOWN_HOSTS_PATH", raising=False)
    with pytest.raises(ValueError, match="no stored SSH host key"):
        _run_playbook(
            "- hosts: all\n  tasks: []\n",
            [{"name": "server", "hostname": "server.example", "port": 22}],
            None,
            None,
            "ssh",
        )


def test_production_ansible_uses_per_run_known_hosts(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SSH_KNOWN_HOSTS_PATH", raising=False)
    captured = {}

    def fake_run(run_kwargs, cancel_event, work_dir, **_kwargs):
        captured.update(run_kwargs["envvars"])
        option = captured["ANSIBLE_SSH_ARGS"].split("UserKnownHostsFile=", 1)[1]
        captured["known_hosts"] = Path(option).read_text(encoding="utf-8")
        return SimpleNamespace(events=[], stdout=None, status="successful", rc=0)

    monkeypatch.setattr("app.executors.ansible_exec._run_ansible_child", fake_run)
    output = _run_playbook(
        "- hosts: all\n  tasks: []\n",
        [
            {
                "name": "server",
                "hostname": "server.example",
                "port": 22,
                "ssh_known_hosts_entry": "server.example ssh-ed25519 AAAATEST",
            }
        ],
        None,
        None,
        "ssh",
    )

    assert captured["ANSIBLE_HOST_KEY_CHECKING"] == "True"
    assert captured["HOME"] != "/nonexistent"
    assert captured["ANSIBLE_LOCAL_TMP"].startswith(captured["HOME"])
    assert "server.example ssh-ed25519 AAAATEST" in captured["known_hosts"]
    assert "Playbook completed" in output


def test_ansible_runner_sets_writable_local_tmp(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    captured = {}

    def fake_run(run_kwargs, cancel_event, work_dir, **_kwargs):
        captured.update(run_kwargs["envvars"])
        captured["local_tmp_exists"] = Path(captured["ANSIBLE_LOCAL_TMP"]).is_dir()
        captured["ssh_dir_exists"] = Path(captured["HOME"], ".ssh").is_dir()
        inv = json.loads(Path(run_kwargs["inventory"]).read_text(encoding="utf-8"))
        captured["common_args"] = inv["all"]["hosts"]["server"]["ansible_ssh_common_args"]
        option = captured["ANSIBLE_SSH_ARGS"].split("UserKnownHostsFile=", 1)[1].strip()
        captured["known_hosts_path"] = option
        captured["known_hosts_parent"] = str(Path(option).parent)
        return SimpleNamespace(events=[], stdout=None, status="successful", rc=0)

    monkeypatch.setattr("app.executors.ansible_exec._run_ansible_child", fake_run)
    _run_playbook(
        "- hosts: all\n  tasks: []\n",
        [{"name": "server", "hostname": "server.example", "port": 22}],
        None,
        None,
        "ssh",
    )

    assert captured["HOME"] != "/nonexistent"
    assert captured["local_tmp_exists"]
    assert captured["ssh_dir_exists"]
    assert captured["ANSIBLE_LOCAL_TMP"].startswith(captured["HOME"])
    assert captured["known_hosts_parent"] == captured["HOME"]
    assert "UserKnownHostsFile=" in captured["ANSIBLE_SSH_ARGS"]
    assert "UserKnownHostsFile=" in captured["common_args"]
    assert "/nonexistent" not in captured["ANSIBLE_SSH_ARGS"]


def test_normalize_private_key_strips_crlf_and_adds_newline():
    raw = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nAAAA\r\n-----END OPENSSH PRIVATE KEY-----"
    normalized = normalize_private_key(raw)
    assert "\r" not in normalized
    assert normalized.endswith("\n")
    assert normalized.startswith("-----BEGIN OPENSSH PRIVATE KEY-----\n")


