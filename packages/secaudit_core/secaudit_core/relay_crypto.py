"""HMAC signing and secret wrapping for execution-zone relay agents."""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

RELAY_SECRET_FIELDS = ("secret", "key_passphrase", "become_password")


def hash_relay_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sign_relay_body(signing_key: str, body: bytes) -> str:
    return hmac.new(signing_key.encode("utf-8"), body, hashlib.sha256).hexdigest()


def relay_signature_matches(signing_key: str, body: bytes, provided: str) -> bool:
    expected = sign_relay_body(signing_key, body)
    got = (provided or "").strip().lower()
    if len(got) != len(expected):
        return False
    return hmac.compare_digest(got, expected)


def _fernet(signing_key: str) -> Fernet:
    digest = hashlib.sha256(signing_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def wrap_relay_secret(signing_key: str, plaintext: str | None) -> str | None:
    if plaintext is None:
        return None
    return _fernet(signing_key).encrypt(plaintext.encode("utf-8")).decode("ascii")


def unwrap_relay_secret(signing_key: str, token: str | None) -> str | None:
    if token is None:
        return None
    try:
        return _fernet(signing_key).decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise ValueError("Relay secret could not be unwrapped") from exc


def wrap_relay_host_secrets(signing_key: str, host: dict) -> dict:
    wrapped = dict(host)
    for field in RELAY_SECRET_FIELDS:
        if wrapped.get(field):
            wrapped[field] = wrap_relay_secret(signing_key, wrapped[field])
    return wrapped


def unwrap_relay_host_secrets(signing_key: str, host: dict) -> dict:
    opened = dict(host)
    for field in RELAY_SECRET_FIELDS:
        if opened.get(field):
            opened[field] = unwrap_relay_secret(signing_key, opened[field])
    return opened
