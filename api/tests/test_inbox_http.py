"""HTTP inbox list, mark read, read-all, and clear."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import InboxNotification, InboxNotificationRead


def test_inbox_list_read_and_clear(client, admin_headers):
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        row = InboxNotification(
            event_type="run_completed",
            dedupe_key=f"inbox-test-{suffix}",
            job_name=f"inbox-job-{suffix}",
            run_id=1,
            href="/jobs",
        )
        db.add(row)
        db.commit()
        notification_id = row.id

    try:
        listed = client.get("/api/v1/inbox", headers=admin_headers)
        assert listed.status_code == 200, listed.text
        body = listed.json()
        assert any(item["id"] == notification_id for item in body["items"])
        assert body["unread"] >= 1

        marked = client.post(f"/api/v1/inbox/{notification_id}/read", headers=admin_headers)
        assert marked.status_code == 204

        after_one = client.get("/api/v1/inbox", headers=admin_headers)
        item = next(entry for entry in after_one.json()["items"] if entry["id"] == notification_id)
        assert item["read"] is True

        read_all = client.post("/api/v1/inbox/read-all", headers=admin_headers)
        assert read_all.status_code == 204

        cleared = client.post("/api/v1/inbox/clear", headers=admin_headers)
        assert cleared.status_code == 204
        empty = client.get("/api/v1/inbox", headers=admin_headers)
        assert all(entry["id"] != notification_id for entry in empty.json()["items"])

        missing = client.post("/api/v1/inbox/999999/read", headers=admin_headers)
        assert missing.status_code == 404
    finally:
        with Session(engine) as db:
            for row in db.query(InboxNotificationRead).filter(
                InboxNotificationRead.notification_id == notification_id
            ):
                db.delete(row)
            stored = db.get(InboxNotification, notification_id)
            if stored is not None:
                db.delete(stored)
            db.commit()
        engine.dispose()
