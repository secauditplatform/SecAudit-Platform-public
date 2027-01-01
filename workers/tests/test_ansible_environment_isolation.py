"""Ansible child process must not inherit platform secrets."""

import json
from types import SimpleNamespace

import pytest

from app.executors.ansible_exec import (
    _ansible_child_env,
    _collect_runner_output,
    _run_ansible_child,
    run_playbook,
)


def test_ansible_child_env_excludes_platform_secrets(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "platform-secret")
    monkeypatch.setenv("POSTGRES_PASSWORD", "db-password")
    monkeypatch.setenv("REDIS_PASSWORD", "redis-password")
    monkeypatch.setenv("VAULT_TOKEN", "vault-token")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    env = _ansible_child_env()

    assert env["PATH"] == "/usr/bin:/bin"
    for key in ("SECRET_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "VAULT_TOKEN"):
        assert key not in env


def test_run_ansible_child_passes_sanitized_env(monkeypatch, tmp_path):
    monkeypatch.setenv("SECRET_KEY", "platform-secret")
    captured = {}

    class FakePopen:
        returncode = 0

        def __init__(self, *args, **kwargs):
            captured.update(kwargs)

        def poll(self):
            return 0

        def communicate(self, input=None, timeout=None):
            (tmp_path / "runner-result.json").write_text(
                json.dumps(
                    {
                        "status": "successful",
                        "rc": 0,
                        "stats": {},
                        "events": [],
                        "stdout": "",
                        "error": None,
                    }
                ),
                encoding="utf-8",
            )
            return "", ""

    monkeypatch.setattr("app.executors.ansible_exec.subprocess.Popen", FakePopen)

    runner = _run_ansible_child({}, None, tmp_path)

    assert "SECRET_KEY" not in captured["env"]
    assert runner.status == "successful"
    assert runner.rc == 0


def test_runner_output_redacts_credentials():
    runner = SimpleNamespace(
        events=[
            {
                "event": "runner_on_ok",
                "event_data": {
                    "host": "server",
                    "task": "debug",
                    "res": {"msg": "password is s3cret-value"},
                },
            }
        ],
        stdout=None,
        rc=0,
        status="successful",
    )

    output, _ = _collect_runner_output(runner, redact_values=["s3cret-value"])

    assert "s3cret-value" not in output
    assert "***" in output


def test_inventory_local_connection_is_rejected(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")

    with pytest.raises(ValueError, match="not allowed in inventory"):
        run_playbook(
            "- hosts: all\n  tasks: []\n",
            [
                {
                    "name": "server",
                    "hostname": "server.example",
                    "port": 22,
                    "ansible_vars": {"ansible_connection": "local"},
                }
            ],
        )
