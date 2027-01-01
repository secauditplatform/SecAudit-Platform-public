"""Import hosts from a read-only inventory connector."""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from secaudit_core.inventory_connectors import (
    ConnectorBind,
    InventoryConnectorError,
    apply_inventory_assets,
    fetch_assets,
)
from secaudit_core.models import InventorySource, InventorySourceSync, JobStatus
from secaudit_core.run_state import claim_pending_run, release_running_run_for_retry, transition_running_run
from secaudit_core.secrets import decrypt_secret
from secaudit_core.settings import SecAuditSettings
from secaudit_core.transient import is_transient_error, reraise_if_transient


def run_inventory_source_sync(sync_id: int, *, database_url: str, settings: SecAuditSettings) -> None:
    engine = create_engine(database_url)
    session_local = sessionmaker(bind=engine)
    bind: ConnectorBind | None = None
    owner_sub: str | None = None
    kind = ""

    with session_local() as db:
        if not claim_pending_run(db, InventorySourceSync, sync_id):
            return
        sync = db.get(InventorySourceSync, sync_id)
        if sync is None:
            return
        source = db.get(InventorySource, sync.source_id)
        if source is None or not source.is_active:
            _fail(db, sync_id, "Inventory source is missing or disabled")
            return
        try:
            secret = decrypt_secret(source.encrypted_secret, settings)
        except Exception:
            _fail(db, sync_id, "Stored secret could not be read")
            return
        bind = ConnectorBind(
            kind=source.kind,
            base_url=source.base_url,
            username=source.username or "",
            secret=secret,
            verify_tls=source.verify_tls,
        )
        owner_sub = sync.owner_sub
        kind = source.kind

    assert bind is not None
    try:
        assets = fetch_assets(bind)
    except InventoryConnectorError as exc:
        with session_local() as db:
            _fail(db, sync_id, str(exc))
        return
    except Exception as exc:
        message = (str(exc).strip() or "Inventory sync failed")[:2000]
        with session_local() as db:
            if is_transient_error(exc) and release_running_run_for_retry(db, InventorySourceSync, sync_id):
                sync = db.get(InventorySourceSync, sync_id)
                if sync is not None:
                    sync.error_message = message
                    db.commit()
                reraise_if_transient(exc)
                return
            _fail(db, sync_id, message)
        raise RuntimeError(message) from exc

    with session_local() as db:
        sync = db.get(InventorySourceSync, sync_id)
        if sync is None or sync.status != JobStatus.RUNNING:
            return
        counts = apply_inventory_assets(db, assets, kind=kind, owner_sub=owner_sub)
        sync.hosts_found = counts.found
        sync.hosts_created = counts.created
        sync.hosts_updated = counts.updated
        sync.hosts_matched = counts.matched
        db.commit()
        transition_running_run(db, InventorySourceSync, sync_id, JobStatus.COMPLETED)


def _fail(db, sync_id: int, message: str) -> None:
    transition_running_run(db, InventorySourceSync, sync_id, JobStatus.FAILED, error_message=message)
