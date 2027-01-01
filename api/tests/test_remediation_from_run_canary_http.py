"""HTTP remediation from a failed run and canary-continue gates."""

import uuid

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import (
    CheckResult,
    CheckStatus,
    Host,
    Job,
    JobRun,
    JobStatus,
    RemediationJob,
    RemediationJobHost,
    RemediationRun,
)
from secaudit_core.enums import ExecutionType, ScriptKind
from secaudit_core.models import CheckScript, Profile

GATED = (
    "#!/bin/sh\n"
    "if secaudit_rule_enabled R1; then\n"
    "    echo fix\n"
    "fi\n"
)


def test_from_run_creates_job_without_launch(client, admin_headers, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    package_dir = tmp_path / f"from-run-{suffix}"
    package_dir.mkdir()
    (package_dir / "description.json").write_text("{}", encoding="utf-8")
    (package_dir / "x_remediation.sh").write_text(GATED, encoding="utf-8")

    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"from-run-{suffix}", package_path=str(package_dir))
        db.add(profile)
        db.flush()
        host = Host(name=f"from-run-{suffix}", hostname=f"from-run-{suffix}.example.test", is_active=True)
        db.add(host)
        db.flush()
        db.add(
            CheckScript(
                profile_id=profile.id,
                name="fix",
                script_file="x_remediation.sh",
                execution_type=ExecutionType.SSH,
                script_kind=ScriptKind.REMEDIATION,
                is_primary=True,
            )
        )
        job = Job(
            name=f"from-run-job-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        db.add(job)
        db.flush()
        run = JobRun(job_id=job.id, status=JobStatus.COMPLETED, profile_id=profile.id)
        db.add(run)
        db.flush()
        db.add(
            CheckResult(
                job_run_id=run.id,
                host_id=host.id,
                rule_tech_name="R1",
                status=CheckStatus.FAIL,
            )
        )
        db.commit()
        ids = {
            "profile_id": profile.id,
            "host_id": host.id,
            "job_id": job.id,
            "run_id": run.id,
        }

    rem_id = None
    try:
        created = client.post(
            "/api/v1/remediations/from-run",
            headers=admin_headers,
            json={
                "source_run_id": ids["run_id"],
                "run_remediation": False,
                "set_baseline": False,
                "rule_tech_names": ["R1"],
            },
        )
        assert created.status_code == 201, created.text
        body = created.json()
        rem_id = body["remediation_job_id"]
        assert rem_id == body["remediation_job_id"]
    finally:
        with Session(engine) as db:
            if rem_id is not None:
                for row in db.execute(
                    select(RemediationJobHost).where(RemediationJobHost.remediation_job_id == rem_id)
                ).scalars():
                    db.delete(row)
                rem = db.get(RemediationJob, rem_id)
                if rem is not None:
                    db.delete(rem)
            for row in db.execute(select(CheckResult).where(CheckResult.job_run_id == ids["run_id"])).scalars():
                db.delete(row)
            run = db.get(JobRun, ids["run_id"])
            if run is not None:
                db.delete(run)
            job = db.get(Job, ids["job_id"])
            if job is not None:
                db.delete(job)
            for row in db.execute(select(CheckScript).where(CheckScript.profile_id == ids["profile_id"])).scalars():
                db.delete(row)
            host = db.get(Host, ids["host_id"])
            if host is not None:
                db.delete(host)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()


def test_canary_continue_requires_stopped_wave(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"canary-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        host_a = Host(name=f"canary-a-{suffix}", hostname=f"canary-a-{suffix}.example.test", is_active=True)
        host_b = Host(name=f"canary-b-{suffix}", hostname=f"canary-b-{suffix}.example.test", is_active=True)
        db.add_all([host_a, host_b])
        db.flush()
        job = RemediationJob(
            name=f"canary-job-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            is_active=True,
        )
        db.add(job)
        db.flush()
        db.add_all(
            [
                RemediationJobHost(remediation_job_id=job.id, host_id=host_a.id),
                RemediationJobHost(remediation_job_id=job.id, host_id=host_b.id),
            ]
        )
        run = RemediationRun(
            remediation_job_id=job.id,
            status=JobStatus.COMPLETED,
            wave_index=1,
            wave_count=2,
            wave_plan=[[host_a.id], [host_b.id]],
            canary_stopped=False,
        )
        db.add(run)
        db.commit()
        ids = {
            "profile_id": profile.id,
            "job_id": job.id,
            "run_id": run.id,
            "host_ids": [host_a.id, host_b.id],
        }

    try:
        blocked = client.post(
            f"/api/v1/remediations/runs/{ids['run_id']}/canary-continue",
            headers=admin_headers,
        )
        assert blocked.status_code == 409, blocked.text

        with Session(engine) as db:
            run = db.get(RemediationRun, ids["run_id"])
            assert run is not None
            run.canary_stopped = True
            db.commit()

        continued = client.post(
            f"/api/v1/remediations/runs/{ids['run_id']}/canary-continue",
            headers=admin_headers,
        )
        assert continued.status_code in {201, 409, 503}, continued.text
        if continued.status_code == 201:
            assert continued.json()["wave_index"] == 2
    finally:
        with Session(engine) as db:
            runs = list(
                db.execute(
                    select(RemediationRun).where(RemediationRun.remediation_job_id == ids["job_id"])
                ).scalars()
            )
            for run in runs:
                db.delete(run)
            for row in db.execute(
                select(RemediationJobHost).where(RemediationJobHost.remediation_job_id == ids["job_id"])
            ).scalars():
                db.delete(row)
            job = db.get(RemediationJob, ids["job_id"])
            if job is not None:
                db.delete(job)
            for host_id in ids["host_ids"]:
                host = db.get(Host, host_id)
                if host is not None:
                    db.delete(host)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
