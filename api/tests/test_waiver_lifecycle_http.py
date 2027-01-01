"""HTTP waiver reject, approve, renew, reopen, revoke, history, and CSV export."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.auth import create_local_token
from app.core.config import settings
from app.models import UserRole
from secaudit_core.models import ComplianceWaiver, Profile


def _headers(username: str, role: UserRole) -> dict[str, str]:
    token = create_local_token(username, [role.value], local_source="fixture")
    return {"Authorization": f"Bearer {token}"}


def test_waiver_reject_renew_reopen_revoke_and_export(client):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        profile = Profile(profile_name=f"waiver-life-{suffix}", package_path="/tmp/unused")
        db.add(profile)
        db.commit()
        profile_id = profile.id

    operator = _headers("waiver-operator", UserRole.OPERATOR)
    admin = _headers("waiver-admin", UserRole.ADMIN)
    waiver_id = None
    try:
        created = client.post(
            "/api/v1/waivers",
            headers=operator,
            json={
                "profile_id": profile_id,
                "rule_tech_name": "R1",
                "reason": "Need a temporary exception",
            },
        )
        assert created.status_code == 201, created.text
        waiver_id = created.json()["id"]
        assert created.json()["status"] == "pending"

        rejected = client.post(
            f"/api/v1/waivers/{waiver_id}/reject",
            headers=admin,
            json={"reason": "Not justified"},
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json()["status"] == "rejected"

        created = client.post(
            "/api/v1/waivers",
            headers=operator,
            json={
                "profile_id": profile_id,
                "rule_tech_name": "R2",
                "reason": "Second request",
            },
        )
        assert created.status_code == 201, created.text
        waiver_id = created.json()["id"]

        approved = client.post(
            f"/api/v1/waivers/{waiver_id}/approve",
            headers=admin,
            json={"change_ticket": "CHG-9"},
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "approved"

        expires = (datetime.now(UTC) + timedelta(days=14)).isoformat()
        renewed = client.post(
            f"/api/v1/waivers/{waiver_id}/renew",
            headers=admin,
            json={"expires_at": expires},
        )
        assert renewed.status_code == 200, renewed.text

        history = client.get(f"/api/v1/waivers/{waiver_id}/history", headers=admin)
        assert history.status_code == 200, history.text
        assert any(item["action"].startswith("waiver.") for item in history.json())

        exported = client.get("/api/v1/waivers/export.csv", headers=admin)
        assert exported.status_code == 200, exported.text
        assert "R2" in exported.text

        reopened = client.post(f"/api/v1/waivers/{waiver_id}/reopen", headers=admin)
        assert reopened.status_code == 200, reopened.text
        assert reopened.json()["status"] == "pending"

        approved = client.post(
            f"/api/v1/waivers/{waiver_id}/approve",
            headers=admin,
            json={"change_ticket": "CHG-10"},
        )
        assert approved.status_code == 200, approved.text

        revoked = client.post(f"/api/v1/waivers/{waiver_id}/revoke", headers=admin)
        assert revoked.status_code == 200, revoked.text
        assert revoked.json()["status"] == "revoked"
    finally:
        with Session(engine) as db:
            if waiver_id is not None:
                row = db.get(ComplianceWaiver, waiver_id)
                if row is not None:
                    db.delete(row)
            leftovers = db.query(ComplianceWaiver).filter(ComplianceWaiver.profile_id == profile_id).all()
            for row in leftovers:
                db.delete(row)
            profile = db.get(Profile, profile_id)
            if profile is not None:
                db.delete(profile)
            db.commit()
        engine.dispose()
