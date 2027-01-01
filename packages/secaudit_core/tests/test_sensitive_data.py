import json

from secaudit_core.audit_flow_state import append_audit_flow_log
from secaudit_core.sensitive_data import REDACTED, redact_live_log_frame, redact_sensitive

_SECRET = "SuperSecretBanner"
_PASSPHRASE = "keyboard-cat"
_BEARER = "banner-token-value"
_BOT = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
_KEY_BODY = "not-a-real-private-key-body"


def _banner() -> str:
    return "\n".join(
        [
            "Nmap scan report for 10.0.0.8",
            "22/tcp open ssh OpenSSH 8.9 (protocol 2.0)",
            f"Service Info: password: {_SECRET}",
            f"passphrase={_PASSPHRASE}",
            f"Authorization: Bearer {_BEARER}",
            f"https://api.telegram.org/bot{_BOT}/sendMessage",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            _KEY_BODY,
            "-----END OPENSSH PRIVATE KEY-----",
            "OS: Linux",
        ]
    )


def test_redact_strips_banner_secrets_and_keeps_nmap_lines():
    redacted = redact_sensitive(_banner())
    assert isinstance(redacted, str)
    for secret in (_SECRET, _PASSPHRASE, _BEARER, _BOT, _KEY_BODY):
        assert secret not in redacted
    assert "Nmap scan report for 10.0.0.8" in redacted
    assert "22/tcp open ssh OpenSSH 8.9 (protocol 2.0)" in redacted
    assert "OS: Linux" in redacted
    assert REDACTED in redacted


def test_redact_live_log_frame_hides_secret_from_ws_payload():
    raw = json.dumps(
        {
            "audit_flow_run_id": 9,
            "level": "info",
            "message": _banner(),
            "timestamp": "2026-10-08T00:00:00+00:00",
        }
    )
    frame = redact_live_log_frame(raw)
    for secret in (_SECRET, _PASSPHRASE, _BEARER, _BOT, _KEY_BODY):
        assert secret not in frame
    payload = json.loads(frame)
    assert "Nmap scan report for 10.0.0.8" in payload["message"]
    assert payload["audit_flow_run_id"] == 9


def test_append_audit_flow_log_redacts_before_store(monkeypatch):
    stored: dict[str, str] = {}

    class _Client:
        def publish(self, _channel: str, payload: str) -> None:
            stored["publish"] = payload

        def lpush(self, _key: str, payload: str) -> None:
            stored["list"] = payload

        def expire(self, *_args: object) -> None:
            return None

    monkeypatch.setattr("secaudit_core.audit_flow_state.sync_redis", lambda *_a, **_k: _Client())
    append_audit_flow_log("redis://example", 3, f"nmap banner password: {_SECRET}\n22/tcp open ssh")
    assert _SECRET not in stored["publish"]
    assert _SECRET not in stored["list"]
    assert "22/tcp open ssh" in stored["list"]
    assert "nmap banner" in stored["list"]
