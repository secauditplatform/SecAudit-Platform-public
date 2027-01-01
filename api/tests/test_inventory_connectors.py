"""Inventory connectors: parsers, identity merge, powered-off skip, API secrets."""

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from secaudit_core.enums import AssetIdentityKind
from secaudit_core.hosts import load_active_hosts
from secaudit_core.inventory_connectors import (
    InventoryAsset,
    apply_inventory_assets,
    normalize_connector_url,
    parse_ipa_hosts,
    parse_netbox_vms,
    parse_proxmox_resources,
    parse_vsphere_vms,
)
from secaudit_core.models import AssetIdentity, Host


def test_parse_connector_payloads():
    ipa = parse_ipa_hosts(
        {"result": {"result": [{"fqdn": ["app.ipa.local"], "ip_address": ["10.0.0.8"]}]}}
    )
    assert ipa[0].hostname == "10.0.0.8"
    assert ipa[0].external_id == "app.ipa.local"

    vms = parse_netbox_vms(
        [
            {
                "id": 7,
                "name": "db-01",
                "status": {"value": "offline"},
                "primary_ip": {"address": "10.0.0.9/24"},
            }
        ]
    )
    assert vms[0].powered_off is True
    assert vms[0].hostname == "10.0.0.9"

    proxmox = parse_proxmox_resources(
        [{"type": "qemu", "vmid": 101, "name": "web", "status": "stopped"}]
    )
    assert proxmox[0].external_id == "qemu:101"
    assert proxmox[0].powered_off is True

    vsphere = parse_vsphere_vms([{"vm": "vm-12", "name": "app", "power_state": "POWERED_ON"}])
    assert vsphere[0].powered_off is False


def test_connector_url_rejects_loopback():
    try:
        normalize_connector_url("https://127.0.0.1/netbox")
    except ValueError as exc:
        assert "not allowed" in str(exc)
    else:
        raise AssertionError("loopback URL must be rejected")
    assert normalize_connector_url("https://netbox.lab.local/") == "https://netbox.lab.local"


def test_create_inventory_source_hides_secret(client, auth_headers):
    created = client.post(
        "/api/v1/inventory-sources/sources",
        headers=auth_headers,
        json={
            "name": "Lab NetBox",
            "kind": "netbox",
            "base_url": "https://netbox.lab.local",
            "secret": "nb-secret-token",
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["has_secret"] is True
    assert "nb-secret-token" not in created.text
    assert "encrypted_secret" not in body
    source_id = body["id"]

    listed = client.get("/api/v1/inventory-sources/sources", headers=auth_headers)
    assert listed.status_code == 200
    assert any(item["id"] == source_id for item in listed.json())

    rejected = client.post(
        "/api/v1/inventory-sources/sources",
        headers=auth_headers,
        json={
            "name": "Bad",
            "kind": "netbox",
            "base_url": "https://127.0.0.1",
            "secret": "nb-secret-token",
        },
    )
    assert rejected.status_code == 422
    assert "nb-secret-token" not in rejected.text

    deleted = client.delete(f"/api/v1/inventory-sources/sources/{source_id}", headers=auth_headers)
    assert deleted.status_code == 204


async def _commit_only(db, *, outbox_id, pending_entity):
    await db.commit()
    await db.refresh(pending_entity)


def test_inventory_source_probe_sync_and_list(client, auth_headers, monkeypatch):
    monkeypatch.setattr("app.api.v1.routers.inventory_sources.commit_and_try_dispatch", _commit_only)
    monkeypatch.setattr(
        "app.api.v1.routers.inventory_sources.probe_connector",
        lambda _bind: type("Probe", (), {"assets": 1, "sample": ["vm-1"], "truncated": False})(),
    )
    created = client.post(
        "/api/v1/inventory-sources/sources",
        headers=auth_headers,
        json={
            "name": "Lab NetBox sync",
            "kind": "netbox",
            "base_url": "https://netbox.lab.local",
            "secret": "nb-secret-token",
        },
    )
    assert created.status_code == 201, created.text
    source_id = created.json()["id"]
    try:
        probed = client.post(
            "/api/v1/inventory-sources/sources/test",
            headers=auth_headers,
            json={
                "source_id": source_id,
                "kind": "netbox",
                "base_url": "https://netbox.lab.local",
            },
        )
        assert probed.status_code == 200, probed.text
        started = client.post(
            f"/api/v1/inventory-sources/sources/{source_id}/sync",
            headers=auth_headers,
        )
        assert started.status_code == 201, started.text
        listed = client.get("/api/v1/inventory-sources/syncs", headers=auth_headers)
        assert listed.status_code == 200, listed.text
        assert any(item["id"] == started.json()["id"] for item in listed.json())
    finally:
        client.delete(f"/api/v1/inventory-sources/sources/{source_id}", headers=auth_headers)


def test_identity_merge_and_powered_off_skip_runs():
    from app.core.config import settings

    engine = create_engine(settings.database_url_sync)
    SessionLocal = sessionmaker(bind=engine)
    marker = "inv-conn-merge.lab"
    with SessionLocal() as db:
        existing = db.execute(select(Host).where(Host.hostname == marker)).scalars().all()
        for host in existing:
            db.delete(host)
        db.commit()

        host = Host(name="known-vm", hostname=marker, port=22, is_active=True)
        db.add(host)
        db.flush()
        host_id = host.id
        db.add(
            AssetIdentity(
                host_id=host_id,
                kind=AssetIdentityKind.EXTERNAL_ID,
                value="netbox:vm:42",
            )
        )
        db.commit()

        counts = apply_inventory_assets(
            db,
            [
                InventoryAsset(
                    external_id="vm:42",
                    name="known-vm",
                    hostname="10.9.9.42",
                    powered_off=True,
                )
            ],
            kind="netbox",
            owner_sub=None,
        )
        db.commit()
        assert counts.created == 0
        merged = db.get(Host, host_id)
        assert merged is not None
        assert merged.hostname == "10.9.9.42"
        assert merged.power_state == "powered_off"
        twins = db.execute(select(Host).where(Host.name == "known-vm")).scalars().all()
        assert len(twins) == 1

        runnable = load_active_hosts(db, [host_id])
        assert runnable == []

        apply_inventory_assets(
            db,
            [
                InventoryAsset(
                    external_id="vm:42",
                    name="known-vm",
                    hostname="10.9.9.42",
                    powered_off=False,
                )
            ],
            kind="netbox",
            owner_sub=None,
        )
        db.commit()
        restored = db.get(Host, host_id)
        assert restored is not None
        assert restored.power_state == "on"
        assert [item.id for item in load_active_hosts(db, [host_id])] == [host_id]

        db.delete(restored)
        db.commit()
