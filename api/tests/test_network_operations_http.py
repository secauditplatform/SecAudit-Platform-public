"""HTTP network config upload/list and remediation config generate/download."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import Job, JobScope, JobStatus, RemediationJob, RemediationRun
from secaudit_core.enums import ExecutionType, NetworkVendor
from secaudit_core.models import NetworkDeviceConfig, NetworkRemediationConfig, Profile


def test_network_config_upload_list_generate_download(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"net-http-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        job = Job(
            name=f"net-job-{suffix}",
            profile_id=profile.id,
            scope=JobScope.NETWORK,
            is_active=True,
        )
        rem = RemediationJob(
            name=f"net-rem-{suffix}",
            profile_id=profile.id,
            execution_type=ExecutionType.SSH,
            scope=JobScope.NETWORK,
            is_active=True,
        )
        db.add_all([job, rem])
        db.flush()
        run = RemediationRun(remediation_job_id=rem.id, status=JobStatus.COMPLETED)
        db.add(run)
        db.commit()
        ids = {
            "profile_id": profile.id,
            "job_id": job.id,
            "rem_id": rem.id,
            "run_id": run.id,
        }

    try:
        uploaded = client.post(
            f"/api/v1/network/jobs/{ids['job_id']}/configs/upload",
            headers=admin_headers,
            files={"file": ("cisco-running.cfg", b"hostname edge-1\n", "text/plain")},
        )
        assert uploaded.status_code == 201, uploaded.text
        listed = client.get(f"/api/v1/network/jobs/{ids['job_id']}/configs", headers=admin_headers)
        assert listed.status_code == 200, listed.text
        assert listed.json()[0]["filename"] == "cisco-running.cfg"

        generated = client.post(
            f"/api/v1/network/remediations/runs/{ids['run_id']}/configs/generate",
            headers=admin_headers,
            json={
                "vendor": NetworkVendor.CISCO_IOS.value,
                "hostname": "edge-1",
                "commands": ["interface Gi0/1", "shutdown"],
            },
        )
        assert generated.status_code == 201, generated.text
        config_id = generated.json()["id"]
        downloaded = client.get(
            f"/api/v1/network/remediations/runs/{ids['run_id']}/configs/{config_id}/download",
            headers=admin_headers,
        )
        assert downloaded.status_code == 200, downloaded.text
        assert downloaded.text
    finally:
        with Session(engine) as db:
            for row in db.query(NetworkDeviceConfig).filter(NetworkDeviceConfig.job_id == ids["job_id"]):
                db.delete(row)
            for row in db.query(NetworkRemediationConfig).filter(
                NetworkRemediationConfig.remediation_run_id == ids["run_id"]
            ):
                db.delete(row)
            run = db.get(RemediationRun, ids["run_id"])
            if run is not None:
                db.delete(run)
            rem = db.get(RemediationJob, ids["rem_id"])
            if rem is not None:
                db.delete(rem)
            job = db.get(Job, ids["job_id"])
            if job is not None:
                db.delete(job)
            profile = db.get(Profile, ids["profile_id"])
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
