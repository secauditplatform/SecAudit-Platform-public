from __future__ import annotations

from starlette.requests import Request

from app.core.client_ip import client_ip


def _request(peer: str, headers: dict[str, str] | None = None) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [
                (key.lower().encode(), value.encode())
                for key, value in (headers or {}).items()
            ],
            "client": (peer, 12345),
        }
    )


def test_forwarded_headers_are_ignored_without_trusted_proxies(monkeypatch):
    monkeypatch.setattr("app.core.client_ip.settings.trusted_proxies", "")

    request = _request("203.0.113.10", {"x-forwarded-for": "1.2.3.4", "x-real-ip": "5.6.7.8"})

    assert client_ip(request) == "203.0.113.10"


def test_trusted_proxy_uses_first_untrusted_hop(monkeypatch):
    monkeypatch.setattr("app.core.client_ip.settings.trusted_proxies", "10.0.0.0/8")

    request = _request("10.0.0.5", {"x-forwarded-for": "198.51.100.7, 10.0.0.5"})

    assert client_ip(request) == "198.51.100.7"


def test_all_trusted_chain_uses_leftmost(monkeypatch):
    monkeypatch.setattr("app.core.client_ip.settings.trusted_proxies", "10.0.0.0/8")

    request = _request("10.0.0.5", {"x-forwarded-for": "10.0.0.9, 10.0.0.5"})

    assert client_ip(request) == "10.0.0.9"


def test_untrusted_peer_cannot_spoof_forwarded_chain(monkeypatch):
    monkeypatch.setattr("app.core.client_ip.settings.trusted_proxies", "10.0.0.0/8")

    request = _request("198.51.100.20", {"x-forwarded-for": "1.2.3.4"})

    assert client_ip(request) == "198.51.100.20"


def test_real_ip_only_from_trusted_proxy(monkeypatch):
    monkeypatch.setattr("app.core.client_ip.settings.trusted_proxies", "10.0.0.0/8")

    trusted = _request("10.0.0.5", {"x-real-ip": "198.51.100.8"})
    untrusted = _request("198.51.100.20", {"x-real-ip": "198.51.100.8"})

    assert client_ip(trusted) == "198.51.100.8"
    assert client_ip(untrusted) == "198.51.100.20"


def test_invalid_forwarded_entries_fall_back_to_peer(monkeypatch):
    monkeypatch.setattr("app.core.client_ip.settings.trusted_proxies", "10.0.0.0/8")

    request = _request("10.0.0.5", {"x-forwarded-for": "not-an-ip"})

    assert client_ip(request) == "10.0.0.5"
