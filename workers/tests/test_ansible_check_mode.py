from types import SimpleNamespace

from app.executors.ansible_exec import _run_playbook


def test_ansible_check_mode_passes_check_and_diff(monkeypatch):
    captured = {}

    def fake_run(run_kwargs, cancel_event, work_dir, *, timeout_seconds=None):
        captured.update(run_kwargs)
        return SimpleNamespace(events=[], stdout=None, status="successful", rc=0)

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setattr("app.executors.ansible_exec._run_ansible_child", fake_run)
    output = _run_playbook(
        "- hosts: all\n  tasks: []\n",
        [{"name": "server", "hostname": "server.example", "port": 22}],
        None,
        None,
        "ssh",
        check_mode=True,
    )

    assert captured["cmdline"] == "--check --diff"
    assert "check mode, no changes applied" in output


def test_ansible_live_apply_omits_check_cmdline(monkeypatch):
    captured = {}

    def fake_run(run_kwargs, cancel_event, work_dir, *, timeout_seconds=None):
        captured.update(run_kwargs)
        return SimpleNamespace(events=[], stdout=None, status="successful", rc=0)

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setattr("app.executors.ansible_exec._run_ansible_child", fake_run)
    output = _run_playbook(
        "- hosts: all\n  tasks: []\n",
        [{"name": "server", "hostname": "server.example", "port": 22}],
        None,
        None,
        "ssh",
    )

    assert "cmdline" not in captured
    assert "check mode" not in output


def test_ansible_check_mode_with_tags(monkeypatch):
    captured = {}

    def fake_run(run_kwargs, cancel_event, work_dir, *, timeout_seconds=None):
        captured.update(run_kwargs)
        return SimpleNamespace(events=[], stdout=None, status="successful", rc=0)

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setattr("app.executors.ansible_exec._run_ansible_child", fake_run)
    _run_playbook(
        "- hosts: all\n  tasks: []\n",
        [{"name": "server", "hostname": "server.example", "port": 22}],
        None,
        None,
        "ssh",
        check_mode=True,
        tags=["rule.a", "rule.b"],
    )
    assert captured["cmdline"] == "--check --diff --tags rule.a,rule.b"


def test_ansible_check_mode_labels_would_change(monkeypatch):
    def fake_run(run_kwargs, cancel_event, work_dir, *, timeout_seconds=None):
        return SimpleNamespace(
            events=[
                {
                    "event": "runner_on_ok",
                    "event_data": {
                        "host": "server",
                        "task": "Install package",
                        "res": {"changed": True, "msg": "would install"},
                    },
                }
            ],
            stdout=None,
            status="successful",
            rc=0,
        )

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setattr("app.executors.ansible_exec._run_ansible_child", fake_run)
    output = _run_playbook(
        "- hosts: all\n  tasks: []\n",
        [{"name": "server", "hostname": "server.example", "port": 22}],
        None,
        None,
        "ssh",
        check_mode=True,
    )
    assert "WOULD CHANGE [server] Install package: would install" in output
