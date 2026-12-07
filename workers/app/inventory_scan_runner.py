"""Sync inventory scan execution (Celery worker)."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine, func, or_, select
from sqlalchemy.orm import Session, sessionmaker

from secaudit_core.enums import CredentialType
from secaudit_core.inventory_scan import (
    NMAP_PORT_SCAN_ARGS,
    ScanCancelledError,
    decode_nmap_flags,
    host_name_for_ip,
    infer_host_defaults,
    nmap_address_groups,
    nmap_calls_for_target,
    parse_nmap_discovery_xml,
    parse_nmap_port_scan_xml,
)
from secaudit_core.inventory_scan_state import (
    clear_scan_pid,
    clear_scan_state,
    is_scan_cancelled,
    set_scan_pid,
)
from secaudit_core.models import Credential, Host, InventoryScan, InventoryScanResult, JobStatus
from secaudit_core.network_vendor_registry import infer_vendor_from_snmp, os_family_for
from secaudit_core.run_state import (
    claim_pending_run,
    release_running_run_for_retry,
    transition_running_run,
)
from secaudit_core.transient import is_transient_error, reraise_if_transient
from secaudit_core.secrets import decrypt_secret
from secaudit_core.settings import SecAuditSettings
from secaudit_core.snmp_discovery import platform_hint, safe_snmp_error, snmp_addresses

from app.snmp_probe import probe_snmp_addresses
from app.audit_flow_runner import NMAP_WALL_TIMEOUT

# Small chunks so the UI sees hosts/ports after each batch instead of only at the end.
PORT_SCAN_CHUNK_SIZE = 8


class InventoryScanFailed(RuntimeError):
    """Permanent inventory-scan failure. Celery records it in the dead-letter queue."""


def _surface_inventory_scan_failure(session_factory, scan_id: int, exc: BaseException, *, error_message: str) -> None:
    """Persist the scan outcome, then let Celery see the error.

    A transient failure goes back to PENDING and is re-raised so autoretry can
    claim the same scan. A permanent failure is stored as FAILED and re-raised
    so the task lands in the dead-letter queue. Cancellation is left untouched.
    """
    message = (error_message or str(exc) or "Inventory scan failed")[:2000]
    if is_transient_error(exc):
        with session_factory() as db:
            released = release_running_run_for_retry(db, InventoryScan, scan_id)
        if released:
            reraise_if_transient(exc)
        return
    with session_factory() as db:
        recorded = transition_running_run(
            db,
            InventoryScan,
            scan_id,
            JobStatus.FAILED,
            error_message=message,
        )
    if recorded:
        raise InventoryScanFailed(message) from None


def _is_scan_active(db: Session, scan_id: int) -> bool:
    scan = db.get(InventoryScan, scan_id)
    return scan is not None and scan.status == JobStatus.RUNNING


def _run_nmap_sync(
    args: list[str],
    scan_id: int,
    redis_url: str,
    *,
    poll_interval: float = 0.5,
) -> tuple[str, str]:
    """Run nmap and return (xml_text, stderr).

    Both XML and stderr are written to temp files. Using PIPE for either stream
    deadlocks once the OS pipe buffer fills (common on /24 discovery/port scans
    when nmap emits progress on stderr).
    """
    if is_scan_cancelled(redis_url, scan_id):
        raise ScanCancelledError()

    xml_path: str | None = None
    stderr_path: str | None = None
    stderr_handle = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=f"secaudit-nmap-{scan_id}-",
            suffix=".xml",
            delete=False,
        ) as handle:
            xml_path = handle.name

        stderr_handle = tempfile.NamedTemporaryFile(
            prefix=f"secaudit-nmap-{scan_id}-",
            suffix=".err",
            delete=False,
            mode="w+b",
        )
        stderr_path = stderr_handle.name

        proc = subprocess.Popen(
            ["nmap", *args, "-oX", xml_path],
            stdout=subprocess.DEVNULL,
            stderr=stderr_handle,
        )
        set_scan_pid(redis_url, scan_id, proc.pid)
        # Same wall-clock budget as AuditFlow scans — nmap itself has no deadline.
        wall_deadline = time.monotonic() + NMAP_WALL_TIMEOUT
        try:
            while proc.poll() is None:
                if time.monotonic() >= wall_deadline:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    raise RuntimeError(f"nmap timed out after {NMAP_WALL_TIMEOUT}s")
                if is_scan_cancelled(redis_url, scan_id):
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    raise ScanCancelledError()
                time.sleep(poll_interval)

            returncode = proc.wait()
            stderr_handle.flush()
            stderr = Path(stderr_path).read_text(encoding="utf-8", errors="replace")
            xml_text = Path(xml_path).read_text(encoding="utf-8", errors="replace")
            if returncode not in (0,) and not xml_text.strip():
                raise RuntimeError(stderr.strip() or f"nmap exited with code {returncode}")
            return xml_text, stderr
        finally:
            clear_scan_pid(redis_url, scan_id)
    finally:
        if stderr_handle is not None:
            try:
                stderr_handle.close()
            except OSError:
                pass
        for path in (xml_path, stderr_path):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass


def _persist_discovered_hosts(
    db: Session,
    scan: InventoryScan,
    discovered: list[dict],
) -> None:
    """Write discovery hits immediately so the UI can show hosts before port scan finishes."""
    existing = {
        row.ip_address
        for row in db.execute(
            select(InventoryScanResult).where(InventoryScanResult.scan_id == scan.id)
        ).scalars()
    }
    for entry in discovered:
        ip = entry["ip"]
        if ip in existing:
            continue
        db.add(
            InventoryScanResult(
                scan_id=scan.id,
                ip_address=ip,
                resolved_hostname=entry.get("hostname"),
                host_id=None,
                open_ports=None,
                is_active=False,
            )
        )
    scan.hosts_found = len(discovered)
    db.commit()


def _identity_keys(ip: str, resolved_hostname: str | None) -> list[str]:
    """Normalized identity keys used to detect an already-known host."""
    keys: list[str] = []
    for raw in (ip, resolved_hostname):
        if not raw:
            continue
        value = raw.strip()
        if not value:
            continue
        lowered = value.lower()
        if lowered not in keys:
            keys.append(lowered)
    return keys


def _find_existing_host(
    db: Session,
    *,
    owner_sub: str | None,
    ip: str,
    resolved_hostname: str | None,
    ssh_fingerprint: str | None = None,
) -> Host | None:
    """Find a reusable host for this scan owner (or legacy unowned host).

    Prefers stable asset identities (SSH fingerprint, …), then IP / DNS against
    Host.hostname / Host.name. Other owners' hosts are never linked.
    """
    from secaudit_core.asset_identity import find_host_by_identities, retarget_host_address

    by_identity = find_host_by_identities(
        db, owner_sub=owner_sub, ssh_fingerprint=ssh_fingerprint
    )
    if by_identity is not None:
        retarget_host_address(by_identity, ip)
        return by_identity

    keys = _identity_keys(ip, resolved_hostname)
    if not keys:
        return None

    identity_match = or_(
        func.lower(Host.hostname).in_(keys),
        func.lower(Host.name).in_(keys),
    )
    if owner_sub is None:
        owner_match = Host.owner_sub.is_(None)
    else:
        owner_match = or_(Host.owner_sub == owner_sub, Host.owner_sub.is_(None))

    candidates = list(
        db.execute(select(Host).where(identity_match, owner_match).limit(20)).scalars()
    )
    if not candidates:
        return None

    same_owner = [host for host in candidates if host.owner_sub == owner_sub]
    if same_owner:
        return same_owner[0]
    return candidates[0]


def _apply_port_info_chunk(
    db: Session,
    scan: InventoryScan,
    chunk_ips: list[str],
    port_info_by_ip: dict,
) -> int:
    """Update result rows for a port-scan chunk and create Host rows for open ports.

    Already-known hosts (same owner / legacy unowned) are linked and not re-created.
    """
    rows = list(
        db.execute(
            select(InventoryScanResult).where(
                InventoryScanResult.scan_id == scan.id,
                InventoryScanResult.ip_address.in_(chunk_ips),
            )
        ).scalars()
    )
    by_ip = {row.ip_address: row for row in rows}
    hosts_created = 0

    for ip in chunk_ips:
        row = by_ip.get(ip)
        if row is None:
            continue
        port_entry = port_info_by_ip.get(ip)
        if port_entry and port_entry.get("hostname"):
            row.resolved_hostname = port_entry["hostname"]
        open_ports = port_entry["open_ports"] if port_entry else []
        row.open_ports = json.dumps(open_ports)
        row.is_active = bool(open_ports)

        if not open_ports:
            continue
        if row.host_id is not None:
            continue

        existing = _find_existing_host(
            db,
            owner_sub=scan.owner_sub,
            ip=ip,
            resolved_hostname=row.resolved_hostname,
        )
        if existing:
            # Claim legacy unowned hosts for the scan initiator.
            if existing.owner_sub is None and scan.owner_sub is not None:
                existing.owner_sub = scan.owner_sub
            row.host_id = existing.id
            continue

        default_port, os_type = infer_host_defaults(open_ports)
        created = Host(
            name=host_name_for_ip(ip, row.resolved_hostname),
            hostname=ip,
            port=default_port,
            os_type=os_type,
            is_active=True,
            owner_sub=scan.owner_sub,
        )
        db.add(created)
        db.flush()
        hosts_created += 1
        row.host_id = created.id

    scan.hosts_created = (scan.hosts_created or 0) + hosts_created
    db.commit()
    return hosts_created


def _demo_mode_enabled() -> bool:
    return os.environ.get("DEMO_MODE", "").strip().lower() in {"1", "true", "yes", "on"}


def _apply_snmp_hits(db: Session, scan: InventoryScan, hits: list) -> None:
    """Write SNMP replies into the same inventory rows nmap uses.

    A reply creates or links a host. It does not record interface ports and
    does not set a compliance status.
    """
    discovered = []
    hints: dict[str, str | None] = {}
    vendors: dict[str, object] = {}
    for hit in hits:
        name = (hit.sys_name or "").strip()[:256] or None
        discovered.append({"ip": hit.ip, "hostname": name})
        hints[hit.ip] = platform_hint(hit.sys_descr, hit.sys_object_id)
        vendor = infer_vendor_from_snmp(hit.sys_descr, hit.sys_object_id)
        if vendor is not None:
            vendors[hit.ip] = vendor
    _persist_discovered_hosts(db, scan, discovered)
    rows = list(
        db.execute(select(InventoryScanResult).where(InventoryScanResult.scan_id == scan.id)).scalars()
    )
    hosts_created = 0
    for row in rows:
        row.open_ports = "[]"
        row.is_active = True
        row.platform_hint = hints.get(row.ip_address)
        vendor = vendors.get(row.ip_address)
        if row.host_id is not None:
            host = db.get(Host, row.host_id)
            if host is not None and vendor is not None and host.network_vendor is None:
                host.network_vendor = vendor
                host.os_family = host.os_family or os_family_for(vendor)
            continue
        existing = _find_existing_host(
            db,
            owner_sub=scan.owner_sub,
            ip=row.ip_address,
            resolved_hostname=row.resolved_hostname,
        )
        if existing:
            if existing.owner_sub is None and scan.owner_sub is not None:
                existing.owner_sub = scan.owner_sub
            if vendor is not None and existing.network_vendor is None:
                existing.network_vendor = vendor
                existing.os_family = existing.os_family or os_family_for(vendor)
            row.host_id = existing.id
            continue
        created = Host(
            name=host_name_for_ip(row.ip_address, row.resolved_hostname),
            hostname=row.ip_address,
            port=22,
            os_type="network",
            is_active=True,
            owner_sub=scan.owner_sub,
            network_vendor=vendor,
            os_family=os_family_for(vendor) if vendor else None,
        )
        db.add(created)
        db.flush()
        hosts_created += 1
        row.host_id = created.id
    scan.hosts_created = (scan.hosts_created or 0) + hosts_created
    db.commit()


def _run_snmp_scan_sync(scan_id: int, *, database_url: str, redis_url: str) -> None:
    engine = create_engine(database_url)
    SessionLocal = sessionmaker(bind=engine)
    secrets: list[str] = []
    try:
        with SessionLocal() as db:
            if not claim_pending_run(db, InventoryScan, scan_id):
                return
            if _demo_mode_enabled():
                raise RuntimeError("SNMP discovery is disabled in demo mode")
            scan = db.get(InventoryScan, scan_id)
            if scan is None:
                return
            target = scan.target
            port = int(scan.snmp_port or 161)
            credential = db.get(Credential, scan.credential_id) if scan.credential_id else None
            if credential is None or credential.credential_type not in (
                CredentialType.SNMP_V2C,
                CredentialType.SNMP_V3,
            ):
                raise RuntimeError("SNMP discovery requires an SNMP credential")
            settings = SecAuditSettings()
            secret = decrypt_secret(credential.encrypted_secret, settings)
            secrets.append(secret)
            priv = None
            if credential.encrypted_key_passphrase:
                priv = decrypt_secret(credential.encrypted_key_passphrase, settings)
                secrets.append(priv)
            version = "v2c" if credential.credential_type == CredentialType.SNMP_V2C else "v3"
            username = credential.username
            auth_protocol = credential.service_username
            priv_protocol = credential.snmp_priv_protocol
        addresses = snmp_addresses(target, max_prefix_len=8)
        report = probe_snmp_addresses(
            addresses,
            version=version,
            port=port,
            community=secret if version == "v2c" else None,
            username=username,
            auth_protocol=auth_protocol,
            auth_key=secret if version == "v3" else None,
            priv_protocol=priv_protocol,
            priv_key=priv,
            cancelled=lambda: is_scan_cancelled(redis_url, scan_id),
        )
        with SessionLocal() as db:
            scan = db.get(InventoryScan, scan_id)
            if not scan or scan.status == JobStatus.CANCELLED:
                return
            if report.hits:
                _apply_snmp_hits(db, scan, report.hits)
            elif report.rejected and not report.timeouts:
                raise RuntimeError("SNMP credentials were rejected")
            transition_running_run(db, InventoryScan, scan_id, JobStatus.COMPLETED)
    except ScanCancelledError:
        with SessionLocal() as db:
            scan = db.get(InventoryScan, scan_id)
            if scan:
                transition_running_run(
                    db,
                    InventoryScan,
                    scan_id,
                    JobStatus.CANCELLED,
                    error_message="Cancelled by user",
                )
    except Exception as exc:
        _surface_inventory_scan_failure(
            SessionLocal,
            scan_id,
            exc,
            error_message=safe_snmp_error(str(exc), *secrets),
        )
    finally:
        clear_scan_state(redis_url, scan_id)


def run_inventory_scan_sync(scan_id: int, *, database_url: str, redis_url: str) -> None:
    """Execute inventory scan synchronously (called from Celery worker)."""
    engine = create_engine(database_url)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as db:
        scan = db.get(InventoryScan, scan_id)
        method = scan.method if scan is not None else "nmap"
    if method == "snmp":
        _run_snmp_scan_sync(scan_id, database_url=database_url, redis_url=redis_url)
        return

    with SessionLocal() as db:
        if not claim_pending_run(db, InventoryScan, scan_id):
            return
        scan = db.get(InventoryScan, scan_id)
        target = scan.target
        nmap_flags = scan.nmap_flags

    try:
        flags_data = decode_nmap_flags(nmap_flags)

        calls = nmap_calls_for_target(target)
        if flags_data.get("mode") == "custom":
            custom_args = flags_data.get("flags", [])
            discovered: list[dict] = []
            port_info_by_ip: dict = {}
            seen_ips: set[str] = set()
            errors: list[str] = []
            for flags, concrete in calls:
                scan_out, scan_err = _run_nmap_sync(
                    [*custom_args, *flags, *concrete], scan_id, redis_url
                )
                with SessionLocal() as db:
                    if not _is_scan_active(db, scan_id):
                        return
                if not scan_out.strip():
                    errors.append(scan_err.strip() or "nmap scan produced no output")
                    continue
                for entry in parse_nmap_discovery_xml(scan_out):
                    if entry["ip"] not in seen_ips:
                        seen_ips.add(entry["ip"])
                        discovered.append(entry)
                port_info_by_ip.update(parse_nmap_port_scan_xml(scan_out))
            if not discovered and not port_info_by_ip and errors:
                raise RuntimeError(errors[0])
            if not discovered and port_info_by_ip:
                discovered = [
                    {"ip": info["ip"], "hostname": info["hostname"]}
                    for info in port_info_by_ip.values()
                ]
            with SessionLocal() as db:
                scan = db.get(InventoryScan, scan_id)
                if not scan or scan.status == JobStatus.CANCELLED:
                    return
                _persist_discovered_hosts(db, scan, discovered)
                if discovered:
                    _apply_port_info_chunk(
                        db,
                        scan,
                        [entry["ip"] for entry in discovered],
                        port_info_by_ip,
                    )
                transition_running_run(
                    db, InventoryScan, scan_id, JobStatus.COMPLETED
                )
            return

        discovery_args = flags_data.get("discovery", ["-sn"])
        port_scan_args = flags_data.get("port_scan", list(NMAP_PORT_SCAN_ARGS))

        discovered = []
        seen_ips = set()
        errors = []
        for flags, concrete in calls:
            discovery_out, discovery_err = _run_nmap_sync(
                [*discovery_args, *flags, *concrete], scan_id, redis_url
            )
            with SessionLocal() as db:
                if not _is_scan_active(db, scan_id):
                    return
            if not discovery_out.strip():
                errors.append(discovery_err.strip() or "nmap discovery produced no output")
                continue
            for entry in parse_nmap_discovery_xml(discovery_out):
                if entry["ip"] not in seen_ips:
                    seen_ips.add(entry["ip"])
                    discovered.append(entry)
        if not discovered and errors:
            raise RuntimeError(errors[0])

        with SessionLocal() as db:
            scan = db.get(InventoryScan, scan_id)
            if not scan or scan.status == JobStatus.CANCELLED:
                return
            _persist_discovered_hosts(db, scan, discovered)

        if discovered:
            port_targets = [entry["ip"] for entry in discovered]
            for family_flags, family_targets in nmap_address_groups(port_targets):
                for offset in range(0, len(family_targets), PORT_SCAN_CHUNK_SIZE):
                    chunk = family_targets[offset : offset + PORT_SCAN_CHUNK_SIZE]
                    port_out, port_err = _run_nmap_sync(
                        [*port_scan_args, *family_flags, *chunk],
                        scan_id,
                        redis_url,
                    )
                    with SessionLocal() as db:
                        if not _is_scan_active(db, scan_id):
                            return
                    if not port_out.strip():
                        raise RuntimeError(port_err.strip() or "nmap port scan produced no output")
                    chunk_ports = parse_nmap_port_scan_xml(port_out)
                    with SessionLocal() as db:
                        scan = db.get(InventoryScan, scan_id)
                        if not scan or scan.status == JobStatus.CANCELLED:
                            return
                        _apply_port_info_chunk(db, scan, chunk, chunk_ports)

        with SessionLocal() as db:
            scan = db.get(InventoryScan, scan_id)
            if not scan or scan.status == JobStatus.CANCELLED:
                return
            transition_running_run(db, InventoryScan, scan_id, JobStatus.COMPLETED)
    except ScanCancelledError:
        with SessionLocal() as db:
            scan = db.get(InventoryScan, scan_id)
            if scan:
                transition_running_run(
                    db,
                    InventoryScan,
                    scan_id,
                    JobStatus.CANCELLED,
                    error_message="Cancelled by user",
                )
    except Exception as exc:
        _surface_inventory_scan_failure(SessionLocal, scan_id, exc, error_message=str(exc))
    finally:
        clear_scan_state(redis_url, scan_id)
