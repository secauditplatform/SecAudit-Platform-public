import pytest

from secaudit_core.enums import JobStatus, NotificationChannelType, NotificationEventType
from secaudit_core.models import NotificationChannel
from secaudit_core.notifications import (
    _channel_matches,
    build_run_notification_payload,
    build_test_payload,
    deliver_to_channel,
    events_for_terminal_status,
)


def test_events_for_terminal_status_failed():
    assert events_for_terminal_status(JobStatus.FAILED) == [NotificationEventType.RUN_FAILED.value]


def test_events_for_terminal_status_completed():
    assert events_for_terminal_status(JobStatus.COMPLETED) == [NotificationEventType.RUN_COMPLETED.value]


def test_events_for_terminal_status_dispatch():
    assert events_for_terminal_status(JobStatus.FAILED, source="dispatch") == [
        NotificationEventType.DISPATCH_FAILED.value
    ]


def test_events_for_terminal_status_stale():
    events = events_for_terminal_status(JobStatus.FAILED, source="stale")
    assert NotificationEventType.RUN_STALE.value in events
    assert NotificationEventType.RUN_FAILED.value in events


def test_channel_matches_active_subscription():
    channel = NotificationChannel(
        id=1,
        name="ops",
        channel_type=NotificationChannelType.SLACK,
        is_active=True,
        events=[NotificationEventType.RUN_FAILED.value],
    )
    assert _channel_matches(channel, [NotificationEventType.RUN_FAILED.value]) is True
    assert _channel_matches(channel, [NotificationEventType.RUN_COMPLETED.value]) is False


def test_channel_matches_inactive():
    channel = NotificationChannel(
        id=1,
        name="ops",
        channel_type=NotificationChannelType.SLACK,
        is_active=False,
        events=[NotificationEventType.RUN_FAILED.value],
    )
    assert _channel_matches(channel, [NotificationEventType.RUN_FAILED.value]) is False


def test_build_run_notification_payload_contains_link():
    payload = build_run_notification_payload(
        trigger_events=[NotificationEventType.RUN_FAILED.value],
        run_kind="job",
        run_id=42,
        job_id=7,
        job_name="Linux audit",
        status=JobStatus.FAILED.value,
        error_message="boom",
        frontend_base_url="http://localhost:5173",
    )
    assert payload["run_url"] == "http://localhost:5173/jobs?run=42"
    assert payload["job_name"] == "Linux audit"
    assert payload["error_message"] == "boom"


def test_deliver_webhook_channel_posts_json(monkeypatch):
    captured: dict = {}

    class _Response:
        def raise_for_status(self):
            return None

    def _fake_post(url, json=None, headers=None, timeout=None, content=None, **_kwargs):
        import json as _json

        captured["url"] = url
        captured["json"] = json if content is None else _json.loads(content)
        captured["headers"] = headers
        return _Response()

    monkeypatch.setattr("secaudit_core.notifications.httpx.post", _fake_post)
    channel = NotificationChannel(
        id=1,
        name="hook",
        channel_type=NotificationChannelType.WEBHOOK,
        is_active=True,
        events=[NotificationEventType.RUN_FAILED.value],
        encrypted_secret="encrypted",
    )

    class _Settings:
        secret_key = "test-key"
        frontend_base_url = "http://localhost:5173"

    monkeypatch.setattr(
        "secaudit_core.notifications.decrypt_secret",
        lambda _token, _key: "https://example.com/hook",
    )
    monkeypatch.setattr(
        "secaudit_core.url_safety.socket.getaddrinfo",
        lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 443))],
    )

    payload = build_test_payload(_Settings())
    deliver_to_channel(channel, payload, _Settings())
    assert captured["url"] == "https://example.com/hook"
    assert captured["json"]["job_name"] == "SecAudit test notification"


def test_deliver_per_job_webhook_posts_json(monkeypatch):
    captured: dict = {}

    class _Response:
        def raise_for_status(self):
            return None

    def _fake_post(url, json=None, headers=None, timeout=30.0, content=None, **_kwargs):
        import json as _json

        captured["url"] = url
        captured["json"] = json if content is None else _json.loads(content)
        return _Response()

    monkeypatch.setattr("secaudit_core.notifications.httpx.post", _fake_post)
    monkeypatch.setattr(
        "secaudit_core.notifications.decrypt_secret",
        lambda _token, _key: "https://example.com/job-hook",
    )
    monkeypatch.setattr(
        "secaudit_core.url_safety.socket.getaddrinfo",
        lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 443))],
    )

    from secaudit_core.models import Job

    class _Settings:
        secret_key = "test-key"

    job = Job(
        id=7,
        name="Linux audit",
        webhook_enabled=True,
        encrypted_webhook_url="encrypted",
        webhook_events=[NotificationEventType.RUN_FAILED.value],
    )

    class _Session:
        def get(self, model, job_id):
            assert job_id == 7
            return job

        def execute(self, _stmt):
            return self

        def scalar_one_or_none(self):
            return None

        def add(self, _row):
            return None

        def flush(self):
            return None

    payload = build_run_notification_payload(
        trigger_events=[NotificationEventType.RUN_FAILED.value],
        run_kind="job",
        run_id=42,
        job_id=7,
        job_name="Linux audit",
        status=JobStatus.FAILED.value,
    )

    from secaudit_core.notifications import deliver_per_job_webhook

    result = deliver_per_job_webhook(_Session(), payload, _Settings())
    assert result["sent"] == 1
    assert captured["url"] == "https://example.com/job-hook"
    assert captured["json"]["run_id"] == 42


def test_prepare_telegram_channel_normalizes_token_and_chat():
    from secaudit_core.notifications import prepare_telegram_channel

    token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
    config, stored = prepare_telegram_channel(
        {"chat_id": " -1001234567890 ", "bot_token": "should-drop"},
        f"https://api.telegram.org/bot{token}/sendMessage",
        has_stored_secret=False,
    )
    assert config == {"chat_id": "-1001234567890"}
    assert stored == token


def test_prepare_telegram_channel_requires_token_and_chat():
    from secaudit_core.notifications import prepare_telegram_channel

    with pytest.raises(ValueError, match="chat ID is required"):
        prepare_telegram_channel({}, None, has_stored_secret=False)
    with pytest.raises(ValueError, match="bot token is required"):
        prepare_telegram_channel({"chat_id": "@secaudit_ops"}, None, has_stored_secret=False)
    with pytest.raises(ValueError, match="bot token is invalid"):
        prepare_telegram_channel({"chat_id": "42"}, "not-a-token", has_stored_secret=False)


def test_deliver_telegram_posts_send_message(monkeypatch):
    captured: dict = {}
    token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"

    class _Response:
        is_success = True

        def json(self):
            return {"ok": True}

    def _fake_post(url, json=None, timeout=None, **_kwargs):
        captured["url"] = url
        captured["json"] = json
        return _Response()

    monkeypatch.setattr("secaudit_core.notifications.httpx.post", _fake_post)
    monkeypatch.setattr(
        "secaudit_core.notifications.decrypt_secret",
        lambda _token, _settings: token,
    )
    channel = NotificationChannel(
        id=1,
        name="ops-telegram",
        channel_type=NotificationChannelType.TELEGRAM,
        is_active=True,
        events=[NotificationEventType.RUN_FAILED.value],
        config_json={"chat_id": "-1001234567890"},
        encrypted_secret="encrypted",
    )

    class _Settings:
        secret_key = "test-key"
        frontend_base_url = "http://localhost:5173"

    deliver_to_channel(channel, build_test_payload(_Settings()), _Settings())
    assert captured["url"] == f"https://api.telegram.org/bot{token}/sendMessage"
    assert captured["json"]["chat_id"] == -1001234567890
    assert "SecAudit test notification" in captured["json"]["text"]
    assert token not in captured["json"]["text"]


def test_deliver_telegram_hides_token_on_transport_error(monkeypatch):
    import httpx

    token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"

    def _fake_post(url, **_kwargs):
        raise httpx.ConnectError(f"connection failed for {url}")

    monkeypatch.setattr("secaudit_core.notifications.httpx.post", _fake_post)
    monkeypatch.setattr(
        "secaudit_core.notifications.decrypt_secret",
        lambda _token, _settings: token,
    )
    channel = NotificationChannel(
        id=1,
        name="ops-telegram",
        channel_type=NotificationChannelType.TELEGRAM,
        is_active=True,
        events=[NotificationEventType.RUN_FAILED.value],
        config_json={"chat_id": "@secaudit_ops"},
        encrypted_secret="encrypted",
    )

    class _Settings:
        secret_key = "test-key"
        frontend_base_url = "http://localhost:5173"

    with pytest.raises(httpx.HTTPError) as exc_info:
        deliver_to_channel(channel, build_test_payload(_Settings()), _Settings())
    assert token not in str(exc_info.value)


def test_notifications_router_requires_auth():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        response = client.get("/api/v1/notifications")
    assert response.status_code == 401
