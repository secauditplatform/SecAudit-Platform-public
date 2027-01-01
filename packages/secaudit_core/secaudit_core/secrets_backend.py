"""Pluggable secrets backends for data-at-rest encryption (BYO-KMS / Vault)."""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
from abc import ABC, abstractmethod
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from cryptography.fernet import Fernet, InvalidToken

if TYPE_CHECKING:
    from secaudit_core.settings import SecAuditSettings

logger = logging.getLogger(__name__)

FERNET_PREFIX = "fernet:"
VAULT_PREFIX = "vault:"
AWS_KMS_PREFIX = "awskms:"


class SecretsBackendKind(str, Enum):
    FERNET = "fernet"
    VAULT = "vault"
    AWS_KMS = "aws_kms"


class SecretsBackend(ABC):
    @abstractmethod
    def encrypt(self, plain: str) -> str: ...

    @abstractmethod
    def decrypt(self, token: str) -> str: ...


def _fernet_from_secret_key(secret_key: str) -> Fernet:
    digest = hashlib.sha256(secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))

def resolve_secrets_key(settings: "SecAuditSettings") -> str:
    """Primary key material for the Fernet backend (former R&D 3.2.4).

    SECRETS_KEY wins. Outside production a random per-installation key is kept
    in secrets_key_file with 0600; production must set SECRETS_KEY explicitly
    (the startup validator refuses otherwise). Unresolvable returns an empty
    string and the caller falls back to the legacy SECRET_KEY derivation.
    """
    if settings.secrets_key:
        return settings.secrets_key
    if settings.app_env == "production":
        return ""
    path = Path(settings.secrets_key_file)
    try:
        if path.is_file():
            material = path.read_text(encoding="utf-8").strip()
            if material:
                return material
        path.parent.mkdir(parents=True, exist_ok=True)
        material = secrets.token_urlsafe(48)
        path.write_text(material, encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return material
    except OSError:
        logger.warning(
            "SECRETS_KEY file %s is unavailable; falling back to SECRET_KEY derivation",
            path,
        )
        return ""


class FernetSecretsBackend(SecretsBackend):
    def __init__(self, secret_key: str) -> None:
        self._fernet = _fernet_from_secret_key(secret_key)

    def encrypt(self, plain: str) -> str:
        token = self._fernet.encrypt(plain.encode()).decode()
        return f"{FERNET_PREFIX}{token}"

    def decrypt(self, token: str) -> str:
        payload = token[len(FERNET_PREFIX) :] if token.startswith(FERNET_PREFIX) else token
        try:
            return self._fernet.decrypt(payload.encode()).decode()
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt credential") from exc


class VaultTransitSecretsBackend(SecretsBackend):
    def __init__(
        self,
        *,
        addr: str,
        token: str,
        mount: str = "transit",
        key: str = "secaudit",
        timeout: float = 10.0,
    ) -> None:
        self._addr = addr.rstrip("/")
        self._token = token
        self._mount = mount.strip("/")
        self._key = key
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {"X-Vault-Token": self._token}

    def encrypt(self, plain: str) -> str:
        url = f"{self._addr}/v1/{self._mount}/encrypt/{self._key}"
        payload = {"plaintext": base64.b64encode(plain.encode()).decode()}
        with httpx.Client(timeout=self._timeout) as client:
            response = client.post(url, json=payload, headers=self._headers())
            response.raise_for_status()
            ciphertext = response.json()["data"]["ciphertext"]
        return f"{VAULT_PREFIX}{ciphertext}"

    def decrypt(self, token: str) -> str:
        ciphertext = token[len(VAULT_PREFIX) :] if token.startswith(VAULT_PREFIX) else token
        url = f"{self._addr}/v1/{self._mount}/decrypt/{self._key}"
        with httpx.Client(timeout=self._timeout) as client:
            response = client.post(
                url,
                json={"ciphertext": ciphertext},
                headers=self._headers(),
            )
            response.raise_for_status()
            plaintext_b64 = response.json()["data"]["plaintext"]
        return base64.b64decode(plaintext_b64).decode()


class AwsKmsSecretsBackend(SecretsBackend):
    def __init__(self, *, key_id: str, region: str) -> None:
        self._key_id = key_id
        self._region = region

    def _client(self):
        import boto3

        return boto3.client("kms", region_name=self._region)

    def encrypt(self, plain: str) -> str:
        response = self._client().encrypt(
            KeyId=self._key_id,
            Plaintext=plain.encode(),
        )
        blob = base64.b64encode(response["CiphertextBlob"]).decode()
        return f"{AWS_KMS_PREFIX}{blob}"

    def decrypt(self, token: str) -> str:
        blob_b64 = token[len(AWS_KMS_PREFIX) :] if token.startswith(AWS_KMS_PREFIX) else token
        response = self._client().decrypt(CiphertextBlob=base64.b64decode(blob_b64))
        return response["Plaintext"].decode()


def resolve_vault_token(settings: SecAuditSettings) -> str | None:
    if settings.vault_token_file:
        try:
            return Path(settings.vault_token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError("Unable to read VAULT_TOKEN_FILE.") from exc
    return settings.vault_token


def create_secrets_backend(settings: SecAuditSettings) -> SecretsBackend:
    kind = settings.secrets_backend_effective
    if kind == SecretsBackendKind.FERNET:
        # An unresolvable key falls back to the legacy SECRET_KEY derivation
        # so pre-upgrade behaviour is preserved until the key is configured.
        return FernetSecretsBackend(resolve_secrets_key(settings) or settings.secret_key)
    if kind == SecretsBackendKind.VAULT:
        token = resolve_vault_token(settings)
        if not settings.vault_addr or not token:
            raise RuntimeError("Vault secrets backend requires VAULT_ADDR and VAULT_TOKEN (or VAULT_TOKEN_FILE).")
        return VaultTransitSecretsBackend(
            addr=settings.vault_addr,
            token=token,
            mount=settings.vault_transit_mount,
            key=settings.vault_transit_key,
        )
    if kind == SecretsBackendKind.AWS_KMS:
        key_id = settings.aws_kms_key_id
        if not key_id:
            raise RuntimeError("AWS KMS secrets backend requires AWS_KMS_KEY_ID.")
        region = settings.aws_kms_region_effective
        return AwsKmsSecretsBackend(key_id=key_id, region=region)
    raise RuntimeError(f"Unsupported secrets backend: {kind}")


def decrypt_with_fallback(token: str, settings: SecAuditSettings) -> str:
    """Decrypt using envelope prefix; legacy Fernet blobs without prefix stay supported."""
    if token.startswith(VAULT_PREFIX):
        backend = VaultTransitSecretsBackend(
            addr=settings.vault_addr or "",
            token=resolve_vault_token(settings) or "",
            mount=settings.vault_transit_mount,
            key=settings.vault_transit_key,
        )
        return backend.decrypt(token)
    if token.startswith(AWS_KMS_PREFIX):
        backend = AwsKmsSecretsBackend(
            key_id=settings.aws_kms_key_id or "",
            region=settings.aws_kms_region_effective,
        )
        return backend.decrypt(token)
    candidates = [resolve_secrets_key(settings)]
    candidates.extend(
        material.strip()
        for material in (settings.secrets_key_previous or "").split(",")
        if material.strip()
    )
    candidates.append(settings.secret_key)
    last_error: ValueError | None = None
    for material in candidates:
        if not material:
            continue
        try:
            return FernetSecretsBackend(material).decrypt(token)
        except ValueError as exc:
            last_error = exc
    raise last_error or ValueError("Failed to decrypt credential")
