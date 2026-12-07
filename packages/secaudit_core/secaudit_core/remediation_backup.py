"""Store and restore encrypted remediation backups."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

from secaudit_core.secrets import decrypt_secret, encrypt_secret
from secaudit_core.settings import SecAuditSettings


def store_backup_bytes(
    payload: bytes,
    *,
    settings: SecAuditSettings,
    run_id: int,
    host_id: int,
    path_key: str,
) -> tuple[str | None, str | None, str, int]:
    """Encrypt payload. Small → DB blob; large → ciphertext file. Returns blob, ref, sha, size."""
    digest = hashlib.sha256(payload).hexdigest()
    size = len(payload)
    max_bytes = max(64 * 1024, int(getattr(settings, "remediation_backup_max_bytes", 2 * 1024 * 1024)))
    if size > max_bytes:
        raise ValueError(f"Backup exceeds {max_bytes} bytes for {path_key}")
    token = encrypt_secret(base64.b64encode(payload).decode("ascii"), settings)
    # Prefer DB under 256 KiB; otherwise write ciphertext beside profiles volume.
    if size <= 256 * 1024:
        return token, None, digest, size
    root = Path(getattr(settings, "remediation_backups_path", "/data/profiles/remediation_backups"))
    folder = root / str(run_id) / str(host_id)
    folder.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^\w.\-]+", "_", path_key)[:180] or "blob"
    ref = folder / f"{digest[:16]}_{safe}.bin"
    ref.write_text(token, encoding="utf-8")
    return None, str(ref), digest, size


def load_backup_bytes(
    *,
    encrypted_blob: str | None,
    storage_ref: str | None,
    settings: SecAuditSettings,
) -> bytes:
    token = encrypted_blob
    if not token and storage_ref:
        token = Path(storage_ref).read_text(encoding="utf-8")
    if not token:
        raise ValueError("Backup artifact is empty")
    return base64.b64decode(decrypt_secret(token, settings))


def ticket_envs(settings: SecAuditSettings) -> set[str]:
    raw = getattr(settings, "remediation_require_ticket_envs", "prod") or ""
    return {part.strip().lower() for part in raw.split(",") if part.strip()}
