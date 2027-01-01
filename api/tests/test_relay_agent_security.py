"""Per-zone relay agents, signed results, and zone isolation (R&D §3.2.2)."""

import uuid

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import Host, UserRole
from secaudit_core.enums import JobStatus
from secaudit_core.models import AuditLog, Job, JobRun, RelayAgent
from secaudit_core.relay_crypto import unwrap_relay_secret

from tests.relay_helpers import delete_relay_agent, post_signed_relay, seed_relay_agent

TOKEN_A = "agent-a-token"
KEY_A = "agent-a-signing-key"
TOKEN_B = "agent-b-token"
KEY_B = "agent-b-signing-key"


@pytest.fixture()
def admin_headers():
    token = create_local_token("admin", [UserRole.ADMIN.value], local_source="fixture")
    return {"Authorization": f"Bearer {token}"}


def _engine():
    return create_engine(settings.database_url_sync)


def test_unsigned_relay_results_are_rejected(client):
    engine = _engine()
    agent_id = seed_relay_agent(engine, zone="zone-a", token=TOKEN_A, signing_key=KEY_A)
    try:
        response = post_signed_relay(
            client,
            "/api/v1/relay/results",
            {"run_id": 1, "zone": "zone-a", "finished": True},
            token=TOKEN_A,
            signing_key=KEY_A,
            signature="",
        )
        assert response.status_code == 401
    finally:
        delete_relay_agent(engine, agent_id)
        engine.dispose()


def test_agent_cannot_pull_another_zone(client):
    engine = _engine()
    agent_a = seed_relay_agent(engine, zone="zone-a", token=TOKEN_A, signing_key=KEY_A)
    agent_b = seed_relay_agent(engine, zone="zone-b", token=TOKEN_B, signing_key=KEY_B)
    run_id = None
    job_id = None
    try:
        with Session(engine) as db:
            job = Job(name=f"zone-iso-{uuid.uuid4().hex[:8]}", is_active=True)
            db.add(job)
            db.flush()
            run = JobRun(job_id=job.id, status=JobStatus.PENDING, zone="zone-b")
            db.add(run)
            db.commit()
            job_id, run_id = job.id, run.id

        stolen = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": "zone-b"},
            token=TOKEN_A,
            signing_key=KEY_A,
        )
        assert stolen.status_code == 403

        own = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": "zone-a"},
            token=TOKEN_A,
            signing_key=KEY_A,
        )
        assert own.status_code == 200
        assert own.json() is None

        claimed = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": "zone-b"},
            token=TOKEN_B,
            signing_key=KEY_B,
        )
        assert claimed.status_code in (200, 409)
        if claimed.status_code == 200 and claimed.json():
            assert claimed.json()["zone"] == "zone-b"
            assert claimed.json()["run_id"] == run_id
    finally:
        with Session(engine) as db:
            if run_id is not None:
                run = db.get(JobRun, run_id)
                if run is not None:
                    db.delete(run)
            if job_id is not None:
                job = db.get(Job, job_id)
                if job is not None:
                    db.delete(job)
            db.commit()
        delete_relay_agent(engine, agent_a)
        delete_relay_agent(engine, agent_b)
        engine.dispose()


def test_signed_results_are_journalled(client):
    engine = _engine()
    agent_id = seed_relay_agent(engine, zone="zone-audit", token=TOKEN_A, signing_key=KEY_A)
    suffix = uuid.uuid4().hex[:8]
    run_id = None
    job_id = None
    host_id = None
    try:
        with Session(engine) as db:
            host = Host(
                name=f"relay-sign-{suffix}",
                hostname=f"relay-sign-{suffix}.example.test",
                os_type="linux",
                is_active=True,
            )
            db.add(host)
            db.flush()
            job = Job(name=f"relay-sign-job-{suffix}", is_active=True)
            db.add(job)
            db.flush()
            run = JobRun(job_id=job.id, status=JobStatus.RUNNING, zone="zone-audit")
            db.add(run)
            db.commit()
            run_id, job_id, host_id = run.id, job.id, host.id

        response = post_signed_relay(
            client,
            "/api/v1/relay/results",
            {
                "run_id": run_id,
                "zone": "zone-audit",
                "results": [
                    {
                        "host_id": host_id,
                        "rule_tech_name": "R1",
                        "status": "pass",
                        "message": "ok",
                    }
                ],
                "finished": True,
            },
            token=TOKEN_A,
            signing_key=KEY_A,
        )
        assert response.status_code == 200, response.text
        with Session(engine) as db:
            rows = list(
                db.execute(select(AuditLog).where(AuditLog.action == "relay.results")).scalars()
            )
            assert any((row.metadata_json or {}).get("zone") == "zone-audit" for row in rows)
    finally:
        from app.models import CheckResult

        with Session(engine) as db:
            if run_id is not None:
                for row in db.execute(select(CheckResult).where(CheckResult.job_run_id == run_id)).scalars():
                    db.delete(row)
                run = db.get(JobRun, run_id)
                if run is not None:
                    db.delete(run)
            if job_id is not None:
                job = db.get(Job, job_id)
                if job is not None:
                    db.delete(job)
            if host_id is not None:
                host = db.get(Host, host_id)
                if host is not None:
                    db.delete(host)
            db.commit()
        delete_relay_agent(engine, agent_id)
        engine.dispose()


def test_admin_can_enroll_relay_agent(client, admin_headers):
    engine = _engine()
    name = f"agent-{uuid.uuid4().hex[:8]}"
    agent_id = None
    try:
        created = client.post(
            "/api/v1/relay-agents",
            json={"name": name, "zone": "dmz-enroll"},
            headers=admin_headers,
        )
        assert created.status_code == 201, created.text
        body = created.json()
        agent_id = body["id"]
        assert body["token"]
        assert body["signing_key"]
        listed = client.get("/api/v1/relay-agents", headers=admin_headers)
        assert listed.status_code == 200
        assert any(row["name"] == name for row in listed.json())
        with Session(engine) as db:
            row = db.get(RelayAgent, agent_id)
            assert row is not None
            assert row.token_hash != body["token"]
    finally:
        delete_relay_agent(engine, agent_id)
        engine.dispose()


def test_pull_wraps_host_secrets(client, admin_headers, tmp_path):
    from app.models import Credential, CredentialType, JobHost
    from secaudit_core.enums import ExecutionType, ScriptKind
    from secaudit_core.models import CheckScript, Profile
    from secaudit_core.secrets import encrypt_secret

    engine = _engine()
    agent_id = seed_relay_agent(engine, zone="zone-wrap", token=TOKEN_A, signing_key=KEY_A)
    package_dir = tmp_path / "wrap-package"
    package_dir.mkdir()
    (package_dir / "audit.sh").write_text("echo ok\n", encoding="utf-8")
    suffix = uuid.uuid4().hex[:8]
    created: dict = {}
    run_id = None
    try:
        with Session(engine) as db:
            cred = Credential(
                name=f"wrap-cred-{suffix}",
                credential_type=CredentialType.SSH_PASSWORD,
                username="root",
                encrypted_secret=encrypt_secret("s3cret", settings),
            )
            db.add(cred)
            db.flush()
            host = Host(
                name=f"wrap-h-{suffix}",
                hostname=f"wrap-{suffix}.example.test",
                os_type="linux",
                zone="zone-wrap",
                credential_id=cred.id,
                is_active=True,
                ssh_known_hosts_entry="wrap.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGexamplekeydata",
            )
            db.add(host)
            db.flush()
            profile = Profile(profile_name=f"wrap-profile-{suffix}", package_path=str(package_dir))
            db.add(profile)
            db.flush()
            job = Job(
                name=f"wrap-job-{suffix}",
                profile_id=profile.id,
                execution_type=ExecutionType.SSH,
                is_active=True,
            )
            db.add(job)
            db.flush()
            db.add(JobHost(job_id=job.id, host_id=host.id))
            db.add(
                CheckScript(
                    profile_id=profile.id,
                    name="audit",
                    script_file="audit.sh",
                    execution_type=ExecutionType.SSH,
                    script_kind=ScriptKind.AUDIT,
                )
            )
            db.commit()
            created.update(host_id=host.id, job_id=job.id, cred_id=cred.id, profile_id=profile.id)

        launch = client.post(f"/api/v1/jobs/{created['job_id']}/run", headers=admin_headers)
        assert launch.status_code == 201, launch.text
        run_id = launch.json()["id"]
        pull = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": "zone-wrap"},
            token=TOKEN_A,
            signing_key=KEY_A,
        )
        assert pull.status_code == 200, pull.text
        payload = pull.json()
        assert payload["hosts"][0]["secret"] != "s3cret"
        assert unwrap_relay_secret(KEY_A, payload["hosts"][0]["secret"]) == "s3cret"
        assert payload["hosts"][0]["ssh_known_hosts_entry"]
    finally:
        from app.models import CheckResult, JobHost as JobHostModel
        from secaudit_core.models import CheckScript as CheckScriptModel
        from secaudit_core.models import InterpreterRule, Profile as ProfileModel

        with Session(engine) as db:
            if run_id is not None:
                for row in db.execute(select(CheckResult).where(CheckResult.job_run_id == run_id)).scalars():
                    db.delete(row)
                run = db.get(JobRun, run_id)
                if run is not None:
                    db.delete(run)
            job_id = created.get("job_id")
            if job_id is not None:
                for child in db.execute(select(JobRun).where(JobRun.job_id == job_id)).scalars():
                    db.delete(child)
                for link in db.execute(select(JobHostModel).where(JobHostModel.job_id == job_id)).scalars():
                    db.delete(link)
                job = db.get(Job, job_id)
                if job is not None:
                    db.delete(job)
            if created.get("host_id"):
                host = db.get(Host, created["host_id"])
                if host is not None:
                    db.delete(host)
            if created.get("profile_id"):
                profile = db.get(ProfileModel, created["profile_id"])
                if profile is not None:
                    for script in db.execute(
                        select(CheckScriptModel).where(CheckScriptModel.profile_id == profile.id)
                    ).scalars():
                        for rule in db.execute(
                            select(InterpreterRule).where(InterpreterRule.check_script_id == script.id)
                        ).scalars():
                            db.delete(rule)
                        db.delete(script)
                    db.delete(profile)
            if created.get("cred_id"):
                cred = db.get(Credential, created["cred_id"])
                if cred is not None:
                    db.delete(cred)
            db.commit()
        delete_relay_agent(engine, agent_id)
        engine.dispose()
