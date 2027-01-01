"""Normalize WinRM auth and network device transport names."""

from __future__ import annotations

WINRM_AUTH_METHODS = ("ntlm", "kerberos", "credssp")
NETWORK_TRANSPORTS = ("cli", "netconf", "restconf", "rest")


def normalize_winrm_auth(value: str | None) -> str:
    cleaned = (value or "ntlm").strip().lower()
    if cleaned not in WINRM_AUTH_METHODS:
        raise ValueError("winrm_auth must be one of: ntlm, kerberos, credssp")
    return cleaned


def normalize_network_transport(value: str | None) -> str:
    cleaned = (value or "cli").strip().lower()
    if cleaned in {"", "netmiko", "ssh"}:
        return "cli"
    if cleaned not in NETWORK_TRANSPORTS:
        raise ValueError("network_transport must be one of: cli, netconf, restconf, rest")
    return cleaned
