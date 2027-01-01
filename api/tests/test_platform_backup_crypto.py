"""AES backup helpers round-trip a file and reject a short archive."""

import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve()
CANDIDATES = [
    HERE.parents[1] / "platform_backup.py",
    Path("/opt/secaudit/platform_backup.py"),
]
BACKUP_PATH = next(path for path in CANDIDATES if path.is_file())
SPEC = importlib.util.spec_from_file_location("platform_backup", BACKUP_PATH)
backup = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(backup)


def test_encrypt_decrypt_roundtrip(tmp_path):
    src = tmp_path / "plain.bin"
    enc = tmp_path / "plain.bin.enc"
    out = tmp_path / "plain.out"
    src.write_bytes(b"secaudit-backup-payload")
    backup.encrypt_file(src, enc, "correct-horse-battery")
    assert enc.read_bytes().startswith(backup.MAGIC)
    backup.decrypt_file(enc, out, "correct-horse-battery")
    assert out.read_bytes() == b"secaudit-backup-payload"


def test_decrypt_rejects_truncated_file(tmp_path):
    bad = tmp_path / "short.enc"
    bad.write_bytes(b"nope")
    with pytest.raises(SystemExit, match="too small"):
        backup.decrypt_file(bad, tmp_path / "out", "phrase")


def test_passphrase_required(monkeypatch):
    monkeypatch.delenv("SECAUDIT_BACKUP_PASSPHRASE", raising=False)
    with pytest.raises(SystemExit, match="SECAUDIT_BACKUP_PASSPHRASE"):
        backup.passphrase()
