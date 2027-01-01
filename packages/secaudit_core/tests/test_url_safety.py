"""Tests for outbound webhook/SIEM URL SSRF controls."""

from __future__ import annotations

import pytest

from secaudit_core.url_safety import UnsafeOutboundURLError, validate_outbound_webhook_url


def test_allows_https_public_literal(monkeypatch):
    monkeypatch.setattr(
        "secaudit_core.url_safety.socket.getaddrinfo",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("no DNS for literal IP")),
    )
    assert (
        validate_outbound_webhook_url("https://8.8.8.8/hook")
        == "https://8.8.8.8/hook"
    )


def test_rejects_http_in_strict_mode():
    with pytest.raises(UnsafeOutboundURLError, match="https"):
        validate_outbound_webhook_url("http://example.com/hook", allow_http=False)


def test_rejects_loopback_and_metadata():
    with pytest.raises(UnsafeOutboundURLError):
        validate_outbound_webhook_url("https://127.0.0.1/hook")
    with pytest.raises(UnsafeOutboundURLError):
        validate_outbound_webhook_url("https://169.254.169.254/latest")
    with pytest.raises(UnsafeOutboundURLError):
        validate_outbound_webhook_url("https://localhost/hook")


def test_rejects_private_by_default():
    with pytest.raises(UnsafeOutboundURLError):
        validate_outbound_webhook_url("https://10.0.0.5/hook")


def test_allows_private_when_enabled():
    assert (
        validate_outbound_webhook_url("https://10.0.0.5/hook", allow_private=True)
        == "https://10.0.0.5/hook"
    )


def test_rejects_userinfo():
    with pytest.raises(UnsafeOutboundURLError, match="credentials"):
        validate_outbound_webhook_url("https://user:pass@example.com/hook")
