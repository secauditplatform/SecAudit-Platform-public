"""Read-only inventory connectors: FreeIPA, ALD Pro, NetBox, Proxmox, vSphere.

The remote system is a source of host names and power state. Nothing is written
back, and virtual machines are never powered on or off from here.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from secaudit_core.asset_identity import (
    find_host_by_identities,
    retarget_host_address,
    upsert_asset_identity,
)
from secaudit_core.enums import AssetIdentityKind
from secaudit_core.models import Host

CONNECTOR_KINDS = ("freeipa", "aldpro", "netbox", "proxmox", "vsphere")
POWERED_OFF = "powered_off"
POWERED_ON = "on"
IMPORT_LIMIT = 5000
_TIMEOUT = 30.0
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_OFF_STATUSES = frozenset(
    {"offline", "failed", "decommissioning", "stopped", "powered_off", "poweredoff", "suspended"}
)


class InventoryConnectorError(Exception):
    """Safe to show to an operator. Never includes the secret."""


@dataclass
class ConnectorBind:
    kind: str
    base_url: str
    username: str
    secret: str = field(repr=False)
    verify_tls: bool = True


@dataclass
class InventoryAsset:
    external_id: str
    name: str
    hostname: str | None = None
    mac: str | None = None
    machine_id: str | None = None
    os_type: str | None = None
    site: str | None = None
    powered_off: bool | None = None


@dataclass
class ConnectorProbeResult:
    assets: int
    sample: list[str]
    truncated: bool = False


@dataclass
class InventoryImportCounts:
    found: int = 0
    created: int = 0
    updated: int = 0
    matched: int = 0


def normalize_connector_kind(kind: str) -> str:
    cleaned = (kind or "").strip().lower().replace("-", "").replace("_", "")
    aliases = {
        "freeipa": "freeipa",
        "ipa": "freeipa",
        "aldpro": "aldpro",
        "ald": "aldpro",
        "netbox": "netbox",
        "proxmox": "proxmox",
        "pve": "proxmox",
        "vsphere": "vsphere",
        "vcenter": "vsphere",
    }
    mapped = aliases.get(cleaned)
    if mapped is None:
        raise ValueError("kind must be one of: freeipa, aldpro, netbox, proxmox, vsphere")
    return mapped


def normalize_connector_url(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned or len(cleaned) > 512:
        raise ValueError("URL must be 1–512 characters")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("URL must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    host = parsed.hostname
    if not host:
        raise ValueError("URL host is required")
    if host.lower() in {"localhost", "metadata.google.internal"}:
        raise ValueError(f"URL host is not allowed: {host}")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and (
        literal.is_loopback or literal.is_link_local or literal.is_multicast or literal.is_unspecified
    ):
        raise ValueError(f"URL host is not allowed: {host}")
    return cleaned


def _address(value: str | None) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    if "/" in text:
        text = text.split("/", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if _HOSTNAME_RE.match(text):
        return text[:256]
    return None


def _first_str(value: Any) -> str | None:
    if isinstance(value, list):
        for item in value:
            text = _first_str(item)
            if text:
                return text
        return None
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _status_off(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, dict):
        value = value.get("value") or value.get("label")
    text = str(value).strip().lower().replace(" ", "_").replace("-", "_")
    if not text:
        return None
    return text in _OFF_STATUSES


def parse_ipa_hosts(payload: dict) -> list[InventoryAsset]:
    result = payload.get("result") if isinstance(payload, dict) else None
    rows = []
    if isinstance(result, dict):
        rows = result.get("result") or []
    elif isinstance(result, list):
        rows = result
    assets: list[InventoryAsset] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        fqdn = _first_str(row.get("fqdn"))
        if not fqdn:
            continue
        hostname = _address(_first_str(row.get("ip_address")) or fqdn)
        assets.append(
            InventoryAsset(
                external_id=fqdn.lower(),
                name=fqdn.split(".", 1)[0][:128],
                hostname=hostname,
                mac=_first_str(row.get("macaddress")),
            )
        )
    return assets


def parse_netbox_devices(rows: list) -> list[InventoryAsset]:
    assets: list[InventoryAsset] = []
    for row in rows:
        if not isinstance(row, dict) or row.get("id") is None:
            continue
        name = _first_str(row.get("name")) or f"device-{row['id']}"
        primary = row.get("primary_ip") or row.get("primary_ip4") or row.get("primary_ip6") or {}
        address = primary.get("address") if isinstance(primary, dict) else None
        site = row.get("site")
        site_name = site.get("name") if isinstance(site, dict) else None
        assets.append(
            InventoryAsset(
                external_id=f"device:{row['id']}",
                name=name[:128],
                hostname=_address(address) or _address(name),
                machine_id=_first_str(row.get("serial")),
                site=_first_str(site_name),
                powered_off=_status_off(row.get("status")),
            )
        )
    return assets


def parse_netbox_vms(rows: list) -> list[InventoryAsset]:
    assets: list[InventoryAsset] = []
    for row in rows:
        if not isinstance(row, dict) or row.get("id") is None:
            continue
        name = _first_str(row.get("name")) or f"vm-{row['id']}"
        primary = row.get("primary_ip") or row.get("primary_ip4") or row.get("primary_ip6") or {}
        address = primary.get("address") if isinstance(primary, dict) else None
        site = row.get("site")
        site_name = site.get("name") if isinstance(site, dict) else None
        assets.append(
            InventoryAsset(
                external_id=f"vm:{row['id']}",
                name=name[:128],
                hostname=_address(address) or _address(name),
                site=_first_str(site_name),
                powered_off=_status_off(row.get("status")),
            )
        )
    return assets


def parse_proxmox_resources(rows: list) -> list[InventoryAsset]:
    assets: list[InventoryAsset] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        kind = str(row.get("type") or "")
        if kind not in {"qemu", "lxc"}:
            continue
        vmid = row.get("vmid")
        if vmid is None:
            continue
        name = _first_str(row.get("name")) or f"{kind}-{vmid}"
        assets.append(
            InventoryAsset(
                external_id=f"{kind}:{vmid}",
                name=name[:128],
                hostname=_address(name),
                powered_off=_status_off(row.get("status")),
            )
        )
    return assets


def parse_vsphere_vms(rows: list) -> list[InventoryAsset]:
    assets: list[InventoryAsset] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        vm_id = _first_str(row.get("vm") or row.get("vm_id"))
        name = _first_str(row.get("name"))
        if not vm_id or not name:
            continue
        assets.append(
            InventoryAsset(
                external_id=vm_id,
                name=name[:128],
                hostname=_address(name),
                powered_off=_status_off(row.get("power_state")),
            )
        )
    return assets


def _client(bind: ConnectorBind) -> httpx.Client:
    return httpx.Client(
        base_url=bind.base_url,
        timeout=_TIMEOUT,
        verify=bind.verify_tls,
        follow_redirects=False,
    )


def _raise_http(response: httpx.Response, action: str) -> None:
    if response.is_success:
        return
    raise InventoryConnectorError(f"{action} failed ({response.status_code})")


def _fetch_ipa(bind: ConnectorBind) -> list[InventoryAsset]:
    if not bind.username or not bind.secret:
        raise InventoryConnectorError("Username and password are required")
    with _client(bind) as client:
        login = client.post(
            "/ipa/session/login_password",
            data={"user": bind.username, "password": bind.secret},
            headers={"Referer": f"{bind.base_url}/ipa", "Content-Type": "application/x-www-form-urlencoded"},
        )
        _raise_http(login, "Directory login")
        found = client.post(
            "/ipa/session/json",
            json={
                "method": "host_find",
                "params": [[], {"all": False, "sizelimit": IMPORT_LIMIT, "pkey_only": False}],
                "id": 0,
            },
            headers={"Referer": f"{bind.base_url}/ipa", "Content-Type": "application/json"},
        )
        _raise_http(found, "Host search")
        try:
            payload = found.json()
        except ValueError as exc:
            raise InventoryConnectorError("Host search returned invalid JSON") from exc
        if payload.get("error"):
            raise InventoryConnectorError("Host search was rejected")
        return parse_ipa_hosts(payload)


def _netbox_pages(client: httpx.Client, path: str, headers: dict[str, str]) -> list:
    rows: list = []
    url: str | None = path
    while url and len(rows) < IMPORT_LIMIT:
        response = client.get(url, headers=headers)
        _raise_http(response, "NetBox list")
        try:
            payload = response.json()
        except ValueError as exc:
            raise InventoryConnectorError("NetBox returned invalid JSON") from exc
        chunk = payload.get("results") if isinstance(payload, dict) else payload
        if not isinstance(chunk, list):
            raise InventoryConnectorError("NetBox list has an unexpected shape")
        rows.extend(chunk)
        nxt = payload.get("next") if isinstance(payload, dict) else None
        url = nxt if isinstance(nxt, str) and nxt else None
        if url and url.startswith(str(client.base_url)):
            url = url[len(str(client.base_url)) :]
    return rows[:IMPORT_LIMIT]


def _fetch_netbox(bind: ConnectorBind) -> list[InventoryAsset]:
    if not bind.secret:
        raise InventoryConnectorError("API token is required")
    headers = {"Authorization": f"Token {bind.secret}", "Accept": "application/json"}
    with _client(bind) as client:
        devices = _netbox_pages(client, "/api/dcim/devices/?limit=200", headers)
        vms = _netbox_pages(client, "/api/virtualization/virtual-machines/?limit=200", headers)
    return (parse_netbox_devices(devices) + parse_netbox_vms(vms))[:IMPORT_LIMIT]


def _proxmox_headers(bind: ConnectorBind, client: httpx.Client) -> dict[str, str]:
    username = (bind.username or "").strip()
    if "!" in username:
        return {"Authorization": f"PVEAPIToken={username}={bind.secret}"}
    if not username or not bind.secret:
        raise InventoryConnectorError("Username and password are required")
    ticket = client.post(
        "/api2/json/access/ticket",
        data={"username": username, "password": bind.secret},
    )
    _raise_http(ticket, "Proxmox login")
    try:
        data = ticket.json().get("data") or {}
    except ValueError as exc:
        raise InventoryConnectorError("Proxmox login returned invalid JSON") from exc
    cookie = data.get("ticket")
    csrf = data.get("CSRFPreventionToken")
    if not cookie:
        raise InventoryConnectorError("Proxmox login did not return a ticket")
    headers = {"Cookie": f"PVEAuthCookie={cookie}"}
    if csrf:
        headers["CSRFPreventionToken"] = str(csrf)
    return headers


def _proxmox_guest_ip(client: httpx.Client, headers: dict[str, str], node: str, kind: str, vmid: Any) -> str | None:
    path = f"/api2/json/nodes/{node}/{kind}/{vmid}/agent/network-get-interfaces"
    if kind == "lxc":
        path = f"/api2/json/nodes/{node}/lxc/{vmid}/interfaces"
    try:
        response = client.get(path, headers=headers)
    except httpx.HTTPError:
        return None
    if not response.is_success:
        return None
    try:
        payload = response.json().get("data")
    except ValueError:
        return None
    rows = payload.get("result") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        return None
    for row in rows:
        if not isinstance(row, dict):
            continue
        addresses = row.get("ip-addresses") or row.get("inet")
        if isinstance(addresses, str):
            found = _address(addresses)
            if found and not found.startswith("127."):
                return found
        if isinstance(addresses, list):
            for item in addresses:
                raw = item.get("ip-address") if isinstance(item, dict) else item
                found = _address(str(raw) if raw else None)
                if found and not str(found).startswith("127."):
                    return found
    return None


def _fetch_proxmox(bind: ConnectorBind) -> list[InventoryAsset]:
    with _client(bind) as client:
        headers = _proxmox_headers(bind, client)
        response = client.get("/api2/json/cluster/resources?type=vm", headers=headers)
        _raise_http(response, "Proxmox inventory")
        try:
            rows = response.json().get("data") or []
        except ValueError as exc:
            raise InventoryConnectorError("Proxmox inventory returned invalid JSON") from exc
        assets = parse_proxmox_resources(rows if isinstance(rows, list) else [])
        by_id = {asset.external_id: asset for asset in assets}
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            kind = str(row.get("type") or "")
            vmid = row.get("vmid")
            node = _first_str(row.get("node"))
            asset = by_id.get(f"{kind}:{vmid}")
            if asset is None or not node or asset.powered_off:
                continue
            guest_ip = _proxmox_guest_ip(client, headers, node, kind, vmid)
            if guest_ip:
                asset.hostname = guest_ip
        return assets[:IMPORT_LIMIT]


def _vsphere_guest_ip(client: httpx.Client, headers: dict[str, str], vm_id: str) -> str | None:
    try:
        response = client.get(f"/api/vcenter/vm/{vm_id}/guest/identity", headers=headers)
    except httpx.HTTPError:
        return None
    if not response.is_success:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    return _address(_first_str(payload.get("ip_address"))) or _address(_first_str(payload.get("host_name")))


def _fetch_vsphere(bind: ConnectorBind) -> list[InventoryAsset]:
    if not bind.username or not bind.secret:
        raise InventoryConnectorError("Username and password are required")
    with _client(bind) as client:
        session = client.post("/api/session", auth=(bind.username, bind.secret))
        _raise_http(session, "vSphere login")
        token = session.json() if session.headers.get("content-type", "").startswith("application/json") else session.text
        if isinstance(token, str):
            token = token.strip().strip('"')
        if not token:
            raise InventoryConnectorError("vSphere login did not return a session")
        headers = {"vmware-api-session-id": str(token)}
        listed = client.get("/api/vcenter/vm", headers=headers)
        _raise_http(listed, "vSphere inventory")
        try:
            rows = listed.json()
        except ValueError as exc:
            raise InventoryConnectorError("vSphere inventory returned invalid JSON") from exc
        assets = parse_vsphere_vms(rows if isinstance(rows, list) else [])
        for asset in assets:
            if asset.powered_off:
                continue
            guest_ip = _vsphere_guest_ip(client, headers, asset.external_id)
            if guest_ip:
                asset.hostname = guest_ip
        return assets[:IMPORT_LIMIT]


def fetch_assets(bind: ConnectorBind) -> list[InventoryAsset]:
    kind = normalize_connector_kind(bind.kind)
    bind = ConnectorBind(
        kind=kind,
        base_url=normalize_connector_url(bind.base_url),
        username=(bind.username or "").strip(),
        secret=bind.secret,
        verify_tls=bind.verify_tls,
    )
    try:
        if kind in {"freeipa", "aldpro"}:
            return _fetch_ipa(bind)
        if kind == "netbox":
            return _fetch_netbox(bind)
        if kind == "proxmox":
            return _fetch_proxmox(bind)
        return _fetch_vsphere(bind)
    except InventoryConnectorError:
        raise
    except httpx.HTTPError as exc:
        raise InventoryConnectorError("Inventory source could not be reached") from exc


def probe_connector(bind: ConnectorBind) -> ConnectorProbeResult:
    assets = fetch_assets(bind)
    sample = [asset.name for asset in assets[:5]]
    return ConnectorProbeResult(assets=len(assets), sample=sample, truncated=len(assets) >= IMPORT_LIMIT)


def _owner_clause(owner_sub: str | None):
    if owner_sub is None:
        return Host.owner_sub.is_(None)
    return or_(Host.owner_sub == owner_sub, Host.owner_sub.is_(None))


def _find_by_name(db: Session, asset: InventoryAsset, owner_sub: str | None) -> Host | None:
    keys = [key for key in (asset.hostname, asset.name) if key]
    if not keys:
        return None
    lowered = [key.strip().lower() for key in keys]
    rows = list(
        db.execute(
            select(Host).where(
                _owner_clause(owner_sub),
                Host.is_ephemeral.is_(False),
                or_(Host.hostname.in_(keys), Host.name.in_(keys)),
            )
        ).scalars()
    )
    for host in rows:
        if host.hostname.lower() in lowered or host.name.lower() in lowered:
            return host
    return None


def _identities_for(kind: str, asset: InventoryAsset) -> dict[AssetIdentityKind, str]:
    identities: dict[AssetIdentityKind, str] = {
        AssetIdentityKind.EXTERNAL_ID: f"{kind}:{asset.external_id}",
    }
    if asset.mac:
        identities[AssetIdentityKind.MAC] = asset.mac
    if asset.machine_id:
        identities[AssetIdentityKind.MACHINE_ID] = asset.machine_id
    return identities


def apply_inventory_assets(
    db: Session,
    assets: list[InventoryAsset],
    *,
    kind: str,
    owner_sub: str | None,
) -> InventoryImportCounts:
    kind = normalize_connector_kind(kind)
    counts = InventoryImportCounts(found=len(assets))
    for asset in assets:
        identities = _identities_for(kind, asset)
        host = find_host_by_identities(db, owner_sub=owner_sub, identities=identities)
        created = False
        if host is None:
            host = _find_by_name(db, asset, owner_sub)
        if host is None:
            address = asset.hostname
            if not address:
                continue
            host = Host(
                name=asset.name[:128],
                hostname=address,
                port=22,
                os_type=asset.os_type,
                site=asset.site,
                is_active=True,
                owner_sub=owner_sub,
            )
            db.add(host)
            db.flush()
            created = True
            counts.created += 1
        changed = False
        if not created:
            if asset.hostname and retarget_host_address(host, asset.hostname):
                changed = True
            if asset.site and not (host.site or "").strip():
                host.site = asset.site
                changed = True
            if host.owner_sub is None and owner_sub is not None:
                host.owner_sub = owner_sub
                changed = True
        if asset.powered_off is True and host.power_state != POWERED_OFF:
            host.power_state = POWERED_OFF
            changed = True
        elif asset.powered_off is False and host.power_state != POWERED_ON:
            host.power_state = POWERED_ON
            changed = True
        if not created:
            if changed:
                counts.updated += 1
            else:
                counts.matched += 1
        for ident_kind, value in identities.items():
            try:
                upsert_asset_identity(db, host_id=host.id, kind=ident_kind, value=value)
            except ValueError:
                continue
    db.flush()
    return counts
