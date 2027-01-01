"""Dedicated secrets key (former R&D 3.2.4): independence from SECRET_KEY,
rotation fallback chain, dev file fallback and the production requirement."""

import stat

import pytest
from secaudit_core.security import validate_production_secrets_backend
from secaudit_core.secrets import decrypt_secret, encrypt_secret
from secaudit_core.secrets_backend import resolve_secrets_key
from secaudit_core.settings import SecAuditSettings


def test_secrets_key_is_independent_from_secret_key():
    """Rotating SECRET_KEY (token signing) must not touch encrypted secrets."""
    before = SecAuditSettings(secret_key="alpha-signing", secrets_key="rotate-me-1")
    after = SecAuditSettings(secret_key="beta-signing", secrets_key="rotate-me-1")
    token = encrypt_secret("db-password", before)
    assert decrypt_secret(token, after) == "db-password"


def test_previous_key_decrypts_during_rotation():
    old = SecAuditSettings(secret_key="signing", secrets_key="old-key")
    token = encrypt_secret("value", old)
    new = SecAuditSettings(
        secret_key="signing", secrets_key="new-key", secrets_key_previous="old-key"
    )
    assert decrypt_secret(token, new) == "value"


def test_legacy_secret_key_derivation_still_decrypts(tmp_path):
    """Blobs written before the split decrypt via the final legacy fallback.

    The key file points at an unwritable location so resolve_secrets_key
    cannot produce a file-based material and the backend falls back to the
    legacy SECRET_KEY derivation, exactly like a pre-upgrade installation.
    """
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    key_file = locked / "secrets.key"
    legacy = SecAuditSettings(
        app_env="development", secret_key="legacy-derivation", secrets_key="", secrets_key_file=str(key_file)
    )
    token = encrypt_secret("value", legacy)
    migrated = SecAuditSettings(
        app_env="production", secret_key="legacy-derivation", secrets_key="new-key", secrets_key_file=str(key_file)
    )
    assert decrypt_secret(token, migrated) == "value"


def test_undecryptable_token_raises():
    settings = SecAuditSettings(secret_key="signing", secrets_key="key-a")
    token = encrypt_secret("value", settings)
    stranger = SecAuditSettings(secret_key="signing", secrets_key="key-b")
    with pytest.raises(ValueError):
        decrypt_secret(token, stranger)


def test_production_requires_secrets_key_when_fernet():
    common = dict(
        app_env="production",
        secrets_backend="fernet",
        secrets_fernet_allowed_in_production=True,
        vault_addr=None,
        vault_token=None,
        vault_token_file=None,
        aws_kms_key_id=None,
    )
    with pytest.raises(RuntimeError, match="SECRETS_KEY"):
        validate_production_secrets_backend(**common, secrets_key="")
    validate_production_secrets_backend(**common, secrets_key="present")  # does not raise


def test_dev_file_fallback_generates_reuses_and_locks_down(tmp_path):
    key_file = tmp_path / "secrets.key"
    settings = SecAuditSettings(
        app_env="development", secrets_key="", secrets_key_file=str(key_file)
    )
    material = resolve_secrets_key(settings)
    assert material
    assert key_file.exists()
    assert key_file.read_text(encoding="utf-8").strip() == material
    mode = stat.S_IMODE(key_file.stat().st_mode)
    assert mode & 0o077 == 0, "key file must not be group/world accessible"
    assert resolve_secrets_key(settings) == material  # stable across calls


def test_production_without_secrets_key_resolves_empty():
    settings = SecAuditSettings(
        app_env="production", secrets_key="", secrets_key_file="/tmp/qa-should-not-exist"
    )
    assert resolve_secrets_key(settings) == ""
