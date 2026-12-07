from secaudit_core.secrets_backend import (
    AWS_KMS_PREFIX,
    FERNET_PREFIX,
    VAULT_PREFIX,
    create_secrets_backend,
    decrypt_with_fallback,
)
from secaudit_core.settings import SecAuditSettings

_ENCRYPTED_PREFIXES = (FERNET_PREFIX, VAULT_PREFIX, AWS_KMS_PREFIX)


def encrypt_secret(plain: str, settings: SecAuditSettings) -> str:
    return create_secrets_backend(settings).encrypt(plain)


def decrypt_secret(token: str, settings: SecAuditSettings) -> str:
    return decrypt_with_fallback(token, settings)


def decrypt_stored_text(value: str | None, settings: SecAuditSettings) -> str:
    """Decrypt envelope ciphertext; legacy plaintext passes through."""
    if not value:
        return ""
    if value.startswith(_ENCRYPTED_PREFIXES):
        return decrypt_secret(value, settings)
    try:
        return decrypt_secret(value, settings)
    except ValueError:
        return value
