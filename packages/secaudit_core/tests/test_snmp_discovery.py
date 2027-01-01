import pytest

from secaudit_core.snmp_discovery import (
    SnmpDiscoveryError,
    platform_hint,
    safe_snmp_error,
    snmp_addresses,
)


def test_snmp_addresses_expands_small_cidr():
    addresses = snmp_addresses("10.1.2.0/30", max_prefix_len=20)
    assert addresses == ["10.1.2.1", "10.1.2.2"]


def test_snmp_addresses_rejects_wide_prefix():
    with pytest.raises(ValueError, match="maximum allowed is /20"):
        snmp_addresses("10.0.0.0/16", max_prefix_len=20)


def test_snmp_addresses_rejects_wide_ipv6_prefix():
    with pytest.raises(ValueError, match="IPv6 network too large"):
        snmp_addresses("2001:db8::/64")


def test_snmp_addresses_expands_tight_ipv6_prefix():
    addresses = snmp_addresses("2001:db8::/127")
    assert addresses == ["2001:db8::", "2001:db8::1"]


def test_snmp_addresses_accepts_single_ipv6():
    assert snmp_addresses("2001:db8::10") == ["2001:db8::10"]


def test_snmp_addresses_rejects_loopback():
    with pytest.raises(ValueError, match="not allowed"):
        snmp_addresses("127.0.0.1")


def test_platform_hint_keeps_descr_and_object_id():
    hint = platform_hint("Cisco IOS Software, Version 15.2", "1.3.6.1.4.1.9.1.1")
    assert hint is not None
    assert "Cisco IOS Software" in hint
    assert "1.3.6.1.4.1.9.1.1" in hint


def test_safe_snmp_error_strips_community_and_v3_key():
    text = safe_snmp_error(
        "timeout talking to 10.0.0.5 with public and PrivKey99",
        "public",
        "PrivKey99",
    )
    assert "public" not in text
    assert "PrivKey99" not in text
    assert "[REDACTED]" in text
