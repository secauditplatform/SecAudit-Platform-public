"""A rule selection reaches a host only through a script that gates every rule."""

from __future__ import annotations

from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.tasks import remediation
from secaudit_core.base import Base
from secaudit_core.enums import ExecutionType, JobScope, JobStatus, NetworkVendor, ScriptKind
from secaudit_core.models import (
    CheckScript,
    Host,
    NetworkRemediationConfig,
    Profile,
    RemediationJob,
    RemediationRun,
)

GATED = "if secaudit_rule_enabled 5; then\n    chmod 644 /etc/crontab\n    sec_audit_remediate_done 5 'crontab mode'\nfi\n"
UNGATED = "chmod 644 /etc/crontab\nsec_audit_remediate_done 5 'crontab mode'\n"


@pytest.fixture()
def sessions(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'scope.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)  # the job outlives its session
    monkeypatch.setattr(remediation, "SessionLocal", factory)
    monkeypatch.setattr(remediation, "publish_remediation_log", lambda *args, **kwargs: None)
    monkeypatch.setattr(remediation, "_is_run_cancelled", lambda db, run_id: False)  # no Redis
    monkeypatch.setattr(remediation.settings, "redis_url", "")  # no System-settings override
    return factory


def test_rule_selection_needs_a_gate_around_the_actions(tmp_path):
    (tmp_path / "gated_remediation.sh").write_text(GATED, encoding="utf-8")
    (tmp_path / "ungated_remediation.sh").write_text(UNGATED, encoding="utf-8")
    scripts = [
        CheckScript(name=name, script_file=f"{name}_remediation.sh") for name in ("gated", "ungated")
    ]

    assert remediation._scripts_without_rule_scope(tmp_path, scripts, ["RULE5"]) == ["ungated"]
    assert remediation._scripts_without_rule_scope(tmp_path, scripts, None) == []


def test_network_config_keeps_only_the_selected_rule_commands(tmp_path):
    def script(text: str) -> CheckScript:
        (tmp_path / "r_remediation.sh").write_text(text, encoding="utf-8")
        return CheckScript(name="r", script_file="r_remediation.sh")

    marked = script("# RULE1\nno ip http server\n# RULE2-4\nno ip finger\n# RULE2\nservice pad\n")
    assert remediation._commands_from_remediation_script(tmp_path, marked, rule_tech_names=["RULE1"]) == [
        "no ip http server"
    ]
    assert remediation._commands_from_remediation_script(tmp_path, marked) == [
        "no ip http server",
        "no ip finger",
        "service pad",
    ]

    # Without units every command would land in the config, selected or not.
    plain = script("no ip http server\nservice pad\n")
    with pytest.raises(ValueError, match="no '# RULEn' markers"):
        remediation._commands_from_remediation_script(tmp_path, plain, rule_tech_names=["RULE1"])
    assert remediation._commands_from_remediation_script(tmp_path, plain) == ["no ip http server", "service pad"]


def _network_job(db, package, script_file: str) -> RemediationJob:
    host = Host(id=1, name="r1", hostname="10.0.0.8", port=22, os_type="network", is_active=True)
    job = RemediationJob(
        name="Fix one rule",
        profile_id=1,
        execution_type=ExecutionType.PYTHON,
        scope=JobScope.NETWORK,
        is_scheduled=False,
        is_active=True,
    )
    db.add_all(
        [
            Profile(id=1, profile_name="X", package_path=str(package)),
            host,
            job,
            CheckScript(
                profile_id=1,
                name=script_file,
                execution_type=ExecutionType.PYTHON,
                script_file=script_file,
                script_kind=ScriptKind.REMEDIATION,
            ),
        ]
    )
    db.commit()
    return job


def _run(db, job) -> RemediationRun:
    run = RemediationRun(remediation_job_id=job.id, status=JobStatus.RUNNING, backup_status="ok")
    db.add(run)
    db.commit()
    return run


def test_network_python_remediation_runs_the_script_instead_of_its_lines(sessions, tmp_path, monkeypatch):
    (tmp_path / "X_remediation.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    with sessions() as db:
        job = _network_job(db, tmp_path, "X_remediation.py")
    delegated = []
    monkeypatch.setattr(
        remediation,
        "_run_remediation_job",
        lambda db, job_, run, profile, hosts: delegated.append((job_.id, run.id, profile.id)) or (1, []),
    )

    with sessions() as db:
        run = _run(db, job)
        count, errors = remediation._run_network_remediation_job(
            db, job, run, db.get(Profile, 1), [db.get(Host, 1)]
        )

    # The lines of a Python script are not device commands: no config is generated from them.
    assert (count, errors) == (1, [])
    assert delegated == [(job.id, run.id, 1)]
    with sessions() as db:
        assert db.execute(select(NetworkRemediationConfig)).scalars().all() == []


def test_network_cli_remediation_still_generates_a_config(sessions, tmp_path, monkeypatch):
    (tmp_path / "routers_remediation.sh").write_text("# RULE1\nno ip http server\n", encoding="utf-8")
    with sessions() as db:
        job = _network_job(db, tmp_path, "routers_remediation.sh")
    monkeypatch.setattr(remediation, "_run_remediation_job", lambda *args: pytest.fail("delegated"))
    monkeypatch.setattr(remediation, "host_tcp_ready", lambda host: (True, ""))
    monkeypatch.setattr(remediation, "resolve_host_vendor", lambda host: next(iter(NetworkVendor)))
    monkeypatch.setattr(
        remediation, "generate_remediation_config", lambda vendor, hostname, commands: "\n".join(commands)
    )
    monkeypatch.setattr("app.remediation_backup_ops.collect_network_snapshot", lambda *args, **kwargs: 1)

    @contextmanager
    def _lock(*_args, **_kwargs):
        yield True

    monkeypatch.setattr(remediation, "hold_host_lock", _lock)

    with sessions() as db:
        run = _run(db, job)
        count, errors = remediation._run_network_remediation_job(
            db, job, run, db.get(Profile, 1), [db.get(Host, 1)]
        )
        config = db.execute(select(NetworkRemediationConfig)).scalar_one()

    assert (count, errors) == (1, [])
    assert config.content == "no ip http server"


def test_network_job_snapshots_the_running_config_before_the_script(sessions, tmp_path, monkeypatch):
    (tmp_path / "X_remediation.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    with sessions() as db:
        job = _network_job(db, tmp_path, "X_remediation.py")
    events = []
    monkeypatch.setattr(
        remediation, "run_hosts_parallel", lambda hosts, _limit, process, should_cancel=None: [process(h) for h in hosts]
    )
    monkeypatch.setattr(remediation, "wrap_process_host", lambda _settings, process, **kwargs: process)
    monkeypatch.setattr(
        "app.remediation_backup_ops.collect_network_snapshot",
        lambda db, *, run, host: events.append("snapshot") or 1,
    )
    monkeypatch.setattr(
        "app.remediation_backup_ops.collect_host_script_backup",
        lambda *args, **kwargs: events.append("script backup") or 0,
    )
    monkeypatch.setattr(
        remediation, "_execute_remediation", lambda *args, **kwargs: events.append("execute") or "[remediation] done"
    )
    monkeypatch.setattr(remediation, "_store_remediation_script_results", lambda *args, **kwargs: 1)

    with sessions() as db:
        run = _run(db, job)
        count, errors = remediation._run_remediation_job(db, job, run, db.get(Profile, 1), [db.get(Host, 1)])

    assert (count, errors) == (1, [])
    assert events == ["snapshot", "execute"]
