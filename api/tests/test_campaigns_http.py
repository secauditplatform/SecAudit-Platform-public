"""HTTP finding campaign create, update, remediate gate, and delete."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from sqlalchemy import select

from secaudit_core.models import Profile, Rule


def test_finding_campaign_http_crud(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"camp-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.flush()
        db.add(Rule(profile_id=profile.id, tech_name="R-CAMP", title="Campaign rule"))
        db.commit()
        profile_id = profile.id

    campaign_id = None
    try:
        created = client.post(
            "/api/v1/finding-campaigns",
            headers=admin_headers,
            json={"profile_id": profile_id, "rule_tech_name": "R-CAMP", "scope_site": "dc1"},
        )
        assert created.status_code == 201, created.text
        campaign_id = created.json()["id"]

        listed = client.get("/api/v1/finding-campaigns", headers=admin_headers)
        assert listed.status_code == 200, listed.text
        assert any(item["id"] == campaign_id for item in listed.json()["items"])

        patched = client.patch(
            f"/api/v1/finding-campaigns/{campaign_id}",
            headers=admin_headers,
            json={"status": "in_progress", "scope_environment": "lab"},
        )
        assert patched.status_code == 200, patched.text
        assert patched.json()["status"] == "in_progress"

        remediate = client.post(
            f"/api/v1/finding-campaigns/{campaign_id}/remediate",
            headers=admin_headers,
            json={},
        )
        assert remediate.status_code == 409, remediate.text
    finally:
        if campaign_id is not None:
            deleted = client.delete(
                f"/api/v1/finding-campaigns/{campaign_id}",
                headers=admin_headers,
            )
            assert deleted.status_code == 204, deleted.text
        with Session(engine) as db:
            for rule in db.execute(select(Rule).where(Rule.profile_id == profile_id)).scalars():
                db.delete(rule)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
