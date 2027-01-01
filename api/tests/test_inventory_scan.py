import socket

import pytest

from app.services.inventory_scan import validate_nmap_flags, validate_scan_target
from secaudit_core.inventory_scan import (
    bracket_ipv6_host,
    expand_scan_target,
    host_name_for_ip,
    nmap_calls_for_target,
)


def test_validate_scan_target_accepts_ip():
    assert validate_scan_target("192.168.1.10") == "192.168.1.10"


def test_validate_scan_target_accepts_cidr():
    assert validate_scan_target("10.0.0.0/24") == "10.0.0.0/24"


def test_validate_scan_target_rejects_oversized_cidr():
    with pytest.raises(ValueError, match="Network too large"):
        validate_scan_target("10.0.0.0/8")


def test_validate_scan_target_respects_custom_prefix_limit():
    assert validate_scan_target("10.0.0.0/16", max_prefix_len=16) == "10.0.0.0/16"
    with pytest.raises(ValueError, match="maximum allowed is /20"):
        validate_scan_target("10.0.0.0/16", max_prefix_len=20)
    with pytest.raises(ValueError, match="maximum allowed is /8"):
        # Absolute floor still applies even if caller asks for /4.
        validate_scan_target("10.0.0.0/4", max_prefix_len=4)


def test_validate_scan_target_rejects_empty():
    with pytest.raises(ValueError, match="1–256"):
        validate_scan_target("   ")


def test_validate_scan_target_accepts_hostname():
    assert validate_scan_target("host.example.com") == "host.example.com"


def test_validate_scan_target_rejects_loopback_and_metadata():
    with pytest.raises(ValueError, match="not allowed"):
        validate_scan_target("127.0.0.1")
    with pytest.raises(ValueError, match="not allowed"):
        validate_scan_target("169.254.169.254")
    with pytest.raises(ValueError, match="not allowed"):
        validate_scan_target("169.254.0.0/24")
    with pytest.raises(ValueError, match="not allowed"):
        validate_scan_target("localhost")


def test_validate_scan_target_accepts_single_ipv6():
    assert validate_scan_target("2001:0db8:0000::1") == "2001:db8::1"


def test_validate_scan_target_rejects_ipv6_prefix():
    with pytest.raises(ValueError, match="IPv6 network too large"):
        validate_scan_target("2001:db8::/64")
    with pytest.raises(ValueError, match="IPv6 network too large"):
        expand_scan_target("2001:db8::/32")


def test_nmap_calls_mark_ipv6_literal():
    assert nmap_calls_for_target("2001:db8::1") == [(["-6"], ["2001:db8::1"])]


def test_nmap_calls_keep_ipv4_hostname(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET, 0, 0, "", ("192.0.2.10", 0))],
    )
    assert nmap_calls_for_target("v4.example") == [([], ["v4.example"])]


def test_nmap_calls_pass_aaaa_as_address(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET6, 0, 0, "", ("2001:db8::5", 0, 0, 0)),
            (socket.AF_INET, 0, 0, "", ("192.0.2.5", 0)),
        ],
    )
    assert nmap_calls_for_target("dual.example") == [
        ([], ["192.0.2.5"]),
        (["-6"], ["2001:db8::5"]),
    ]


def test_nmap_calls_reject_hostname_used_as_a_network(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET6, 0, 0, "", (f"2001:db8::{index}", 0, 0, 0)) for index in range(1, 20)
        ],
    )
    with pytest.raises(ValueError, match="too many addresses"):
        nmap_calls_for_target("wide.example")


def test_bracket_ipv6_host_for_winrm_url():
    assert bracket_ipv6_host("2001:db8::1") == "[2001:db8::1]"
    assert bracket_ipv6_host("192.0.2.1") == "192.0.2.1"
    assert bracket_ipv6_host("host.example") == "host.example"


def test_host_name_for_ipv6_keeps_every_group():
    assert host_name_for_ip("2001:db8:1:2:3:4:5:6", None) == "discovered-2001-db8-1-2-3-4-5-6"


def test_validate_nmap_flags_accepts_safe_flags():
    assert validate_nmap_flags("-sn -F") == ["-sn", "-F"]


def test_validate_nmap_flags_rejects_script_injection():
    with pytest.raises(ValueError, match="not allowed"):
        validate_nmap_flags("--script vuln")


def test_validate_nmap_flags_rejects_shell_metacharacters():
    with pytest.raises(ValueError, match="invalid characters"):
        validate_nmap_flags("-sn; rm -rf /")
