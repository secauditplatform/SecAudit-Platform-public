"""Paramiko, WinRM, and Netmiko connection setup shared by probes and network checks.

Preflight, AuditFlow, and network execution keep their own commands and results.
Only the transport open lives here, so host-key pinning and certificate checks
stay in one place.
"""

from __future__ import annotations

from io import StringIO
from typing import Any


def load_paramiko_pkey(private_key: str, passphrase: str | None, classes: tuple[type, ...]):
    """Return the first key class that accepts the PEM, or None."""
    for loader in classes:
        try:
            return loader.from_private_key(StringIO(private_key), password=passphrase)
        except Exception:
            continue
    return None


def add_known_hosts(client, text: str, *, extra_names: tuple[str, ...] = ()) -> int:
    """Install OpenSSH known_hosts lines on a Paramiko client. Returns keys added."""
    import paramiko

    loaded = 0
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            entry = paramiko.hostkeys.HostKeyEntry.from_line(line)
        except Exception:
            continue
        if entry is None or entry.key is None:
            continue
        names = list(entry.hostnames)
        for extra in extra_names:
            if extra and extra not in names:
                names.append(extra)
        for name in names:
            client.get_host_keys().add(name, entry.key.get_name(), entry.key)
            loaded += 1
    return loaded


def open_winrm(endpoint: str, username: str, password: str, *, validation: str):
    """NTLM WinRM session. `validation` is the platform certificate mode."""
    import winrm

    return winrm.Session(
        endpoint,
        auth=(username, password),
        transport="ntlm",
        server_cert_validation=validation,
    )


def open_netmiko(
    *,
    device_type: str,
    host: str,
    port: int,
    username: str,
    password: str | None = None,
    timeout: int = 8,
    auth_timeout: int | None = None,
    banner_timeout: int | None = None,
    **extra: Any,
):
    """Open a Netmiko session. Probe callers pass auth_timeout; command runs pass key files."""
    from netmiko import ConnectHandler

    params: dict[str, Any] = {
        "device_type": device_type,
        "host": host,
        "port": port,
        "username": username,
        "timeout": timeout,
        "conn_timeout": timeout,
    }
    if password is not None:
        params["password"] = password
    if auth_timeout is not None:
        params["auth_timeout"] = auth_timeout
    if banner_timeout is not None:
        params["banner_timeout"] = banner_timeout
    params.update(extra)
    return ConnectHandler(**params)
