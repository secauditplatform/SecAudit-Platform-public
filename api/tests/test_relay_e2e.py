"""End-to-end relay protocol test against the real database (R&D §3.3.1).

Seeds a zoned host + job, launches a run through the operator API, pulls the
job as a relay would, pushes JSONL results, and verifies the run finalizes
with the same counters and statuses the central worker produces.
"""

import base64
import io
import uuid
import zipfile

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import (
    CheckResult,
    Credential,
    CredentialType,
    Host,
    Job,
    JobHost,
    UserRole,
)
from secaudit_core.enums import CheckStatus, ExecutionType, ScriptKind
from secaudit_core.models import CheckScript, InterpreterRule, JobRun, Profile
from secaudit_core.relay_crypto import unwrap_relay_secret
from secaudit_core.secrets import encrypt_secret

from tests.relay_helpers import delete_relay_agent, post_signed_relay, seed_relay_agent

USER = "admin"
ZONE = "dmz-e2e"
RELAY_TOKEN = "e2e-relay-token"
RELAY_SIGNING_KEY = "e2e-relay-signing-key"


@pytest.fixture()
def admin_headers(client):
    token = create_local_token(USER, [UserRole.ADMIN.value], local_source="fixture")
    return {"Authorization": f"Bearer {token}"}


def test_zone_run_full_protocol(client, admin_headers, tmp_path):

    package_dir = tmp_path / "e2e-package"
    package_dir.mkdir()
    (package_dir / "description.json").write_text("{}", encoding="utf-8")
    (package_dir / "audit.sh").write_text(
        'echo \'{"tech_name": "R1", "status": "pass", "message": "ok"}\'\n',
        encoding="utf-8",
    )

    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    created: dict = {}
    run_id = None
    agent_id = seed_relay_agent(engine, zone=ZONE, token=RELAY_TOKEN, signing_key=RELAY_SIGNING_KEY)
    try:
        with Session(engine) as db:
            cred = Credential(
                name=f"relay-e2e-cred-{suffix}",
                credential_type=CredentialType.SSH_PASSWORD,
                username="root",
                encrypted_secret=encrypt_secret("s3cret", settings),
            )
            db.add(cred)
            db.flush()
            host = Host(
                name=f"relay-e2e-h-{suffix}",
                hostname=f"relay-e2e-{suffix}.example.test",
                os_type="linux",
                zone=ZONE,
                credential_id=cred.id,
                is_active=True,
            )
            db.add(host)
            db.flush()
            profile = Profile(profile_name=f"relay-e2e-profile-{suffix}", package_path=str(package_dir))
            db.add(profile)
            db.flush()
            job = Job(
                name=f"relay-e2e-job-{suffix}",
                profile_id=profile.id,
                execution_type=ExecutionType.SSH,
                is_active=True,
            )
            db.add(job)
            db.flush()
            db.add(JobHost(job_id=job.id, host_id=host.id))
            script = CheckScript(
                profile_id=profile.id,
                name="audit",
                script_file="audit.sh",
                execution_type=ExecutionType.SSH,
                script_kind=ScriptKind.AUDIT,
            )
            db.add(script)
            db.flush()
            db.add(
                InterpreterRule(
                    check_script_id=script.id,
                    regex="R1",
                    tech_name="R1",
                    extraction_type="SINGLE",
                )
            )
            db.commit()
            created.update(host_id=host.id, job_id=job.id, cred_id=cred.id, profile_id=profile.id)

        # 1. Operator launches the job: every target is zoned → run waits for the relay.
        launch = client.post(f"/api/v1/jobs/{created['job_id']}/run", headers=admin_headers)
        assert launch.status_code == 201, launch.text
        run = launch.json()
        run_id = run["id"]
        assert run["zone"] == ZONE

        # 2. Relay pulls the run and gets a self-contained payload.
        pull = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": ZONE},
            token=RELAY_TOKEN,
            signing_key=RELAY_SIGNING_KEY,
        )
        assert pull.status_code == 200, pull.text
        payload = pull.json()
        assert payload["run_id"] == run_id
        assert payload["zone"] == ZONE
        assert [h["id"] for h in payload["hosts"]] == [created["host_id"]]
        assert payload["hosts"][0]["secret"] != "s3cret"
        assert unwrap_relay_secret(RELAY_SIGNING_KEY, payload["hosts"][0]["secret"]) == "s3cret"
        assert payload["hosts"][0]["username"] == "root"
        assert payload["scripts"][0]["script_file"] == "audit.sh"
        rules = payload["interpreter_rules"].get("audit.sh") or []
        assert {"tech_name": "R1", "regex": "R1", "extraction_type": "SINGLE"} in rules
        package = zipfile.ZipFile(io.BytesIO(base64.b64decode(payload["package_zip_b64"])))
        assert "audit.sh" in package.namelist()

        # A second pull finds nothing: the run was claimed.
        second = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": ZONE},
            token=RELAY_TOKEN,
            signing_key=RELAY_SIGNING_KEY,
        )
        assert second.status_code == 200 and second.json() is None

        # 3. Relay pushes JSONL results and finishes.
        push = post_signed_relay(
            client,
            "/api/v1/relay/results",
            {
                "run_id": run_id,
                "zone": ZONE,
                "results": [
                    {
                        "host_id": created["host_id"],
                        "rule_tech_name": "R1",
                        "status": "pass",
                        "message": "ok",
                    }
                ],
                "finished": True,
            },
            token=RELAY_TOKEN,
            signing_key=RELAY_SIGNING_KEY,
        )
        assert push.status_code == 200, push.text
        assert push.json()["status"] == "completed"

        # 4. The run looks like any central run: status and check results.
        detail = client.get(f"/api/v1/jobs/runs/{run_id}", headers=admin_headers)
        assert detail.status_code == 200
        assert detail.json()["status"] == "completed"

        with Session(engine) as db:
            rows = list(
                db.execute(select(CheckResult).where(CheckResult.job_run_id == run_id)).scalars()
            )
            assert len(rows) == 1
            assert rows[0].rule_tech_name == "R1"
            assert rows[0].status == CheckStatus.PASS
            run_row = db.get(JobRun, run_id)
            assert run_row.pass_count == 1

        # 5. Finished run is not handed out again.
        again = post_signed_relay(
            client,
            "/api/v1/relay/pull",
            {"zone": ZONE},
            token=RELAY_TOKEN,
            signing_key=RELAY_SIGNING_KEY,
        )
        assert again.json() is None
    finally:
        delete_relay_agent(engine, agent_id)
        with Session(engine) as db:
            job_id = created.get("job_id")
            if run_id is not None:
                for row in db.execute(
                    select(CheckResult).where(CheckResult.job_run_id == run_id)
                ).scalars():
                    db.delete(row)
                job_run = db.get(JobRun, run_id)
                if job_run is not None:
                    db.delete(job_run)
            if job_id is not None:
                for child in db.execute(
                    select(JobRun).where(JobRun.job_id == job_id)
                ).scalars():
                    db.delete(child)
                for link in db.execute(
                    select(JobHost).where(JobHost.job_id == job_id)
                ).scalars():
                    db.delete(link)
                job = db.get(Job, job_id)
                if job is not None:
                    db.delete(job)
            if created.get("host_id"):
                host = db.get(Host, created["host_id"])
                if host is not None:
                    db.delete(host)
            if created.get("profile_id"):
                profile = db.get(Profile, created["profile_id"])
                if profile is not None:
                    script_ids = list(
                        db.execute(
                            select(CheckScript.id).where(CheckScript.profile_id == profile.id)
                        ).scalars()
                    )
                    if script_ids:
                        for rule in db.execute(
                            select(InterpreterRule).where(
                                InterpreterRule.check_script_id.in_(script_ids)
                            )
                        ).scalars():
                            db.delete(rule)
                    for script in db.execute(
                        select(CheckScript).where(CheckScript.profile_id == profile.id)
                    ).scalars():
                        db.delete(script)
                    db.delete(profile)
            if created.get("cred_id"):
                cred = db.get(Credential, created["cred_id"])
                if cred is not None:
                    db.delete(cred)
            db.commit()
        engine.dispose()
