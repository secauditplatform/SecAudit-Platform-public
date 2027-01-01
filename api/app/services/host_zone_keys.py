"""Pin SSH host keys when a host is placed in an execution zone."""

from __future__ import annotations

from fastapi import HTTPException

from app.core.blocking import run_blocking
from app.core.config import settings
from app.models import Host
from secaudit_core.ssh_fingerprint import scan_ssh_host_key

SSH_ZONE_OS_TYPES = frozenset(
    {
        "linux",
        "unix",
        "freebsd",
        "openbsd",
        "netbsd",
        "dragonfly",
        "solaris",
        "illumos",
        "aix",
        "hpux",
        "hp-ux",
        "sunos",
        "macos",
        "darwin",
    }
)


async def pin_host_key_for_zone(host: Host) -> None:
    zone = (host.zone or "").strip()
    if not zone:
        return
    os_type = (host.os_type or "linux").strip().lower()
    if os_type not in SSH_ZONE_OS_TYPES:
        return
    if (host.ssh_known_hosts_entry or "").strip():
        return
    try:
        fingerprint, known_hosts_entry = await run_blocking(
            scan_ssh_host_key,
            host.hostname.strip(),
            host.port,
            timeout=settings.blocking_io_timeout_seconds,
        )
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="SSH fingerprint scan timed out") from exc
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot enable zone without a pinned SSH host key: {exc}",
        ) from exc
    host.ssh_host_key_fingerprint = fingerprint
    host.ssh_known_hosts_entry = known_hosts_entry
