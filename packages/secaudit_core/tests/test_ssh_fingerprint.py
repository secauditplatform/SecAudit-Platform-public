"""Tests for ssh-keyscan host validation."""

from __future__ import annotations

import pytest

from secaudit_core.ssh_fingerprint import validate_ssh_scan_host


def test_accepts_hostname_and_ip():
    assert validate_ssh_scan_host("host.example.com") == "host.example.com"
    assert validate_ssh_scan_host("10.1.2.3") == "10.1.2.3"


def test_rejects_flag_injection():
    with pytest.raises(ValueError, match="-"):
        validate_ssh_scan_host("-p")
    with pytest.raises(ValueError, match="invalid characters"):
        validate_ssh_scan_host("host;id")
