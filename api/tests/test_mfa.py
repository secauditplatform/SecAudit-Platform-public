from unittest.mock import AsyncMock

import pyotp
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api.v1.routers import auth as auth_router
from app.core.auth import (
    LOCAL_MFA_CHALLENGE_TYPE,
    LOCAL_TOKEN_TYPE,
    create_mfa_challenge_token,
    decode_mfa_challenge_token,
    create_local_token,
)
from app.core.config import settings
from app.core.passwords import hash_password
from app.models import User, UserRole
from app.services import mfa as mfa_service

_SECRET = "JBSWY3DPEHPK3PXP"


def _db_user(
    *,
    username: str = "alice",
    password: str = "correct-horse-battery",
    mfa_enabled: bool = False,
    recovery_hashes: list[str] | None = None,
) -> User:
    user = User(
        id=1,
        username=username,
        email=f"{username}@example.test",
        hashed_password=hash_password(password),
        role=UserRole.OPERATOR,
        is_active=True,
    )
    user.mfa_enabled = mfa_enabled
    user.totp_secret_encrypted = None
    user.mfa_recovery_codes_json = recovery_hashes
    return user


class _Result:
    def __init__(self, user: User | None):
        self._user = user

    def scalar_one_or_none(self) -> User | None:
        return self._user


class _Session:
    """Minimal AsyncSession stand-in for unit-style router tests."""

    def __init__(self, user: User | None = None):
        self._user = user
        self.added: list[User] = []
        self.flushed = 0

    async def execute(self, *_args, **_kwargs) -> _Result:
        return _Result(self._user)

    def add(self, obj) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        self.flushed += 1


def _request():
    return type("R", (), {"headers": {}, "client": None})()


@pytest.fixture(autouse=True)
def _mfa_settings():
    original = {
        "auth_enabled": settings.auth_enabled,
        "local_auth_enabled": settings.local_auth_enabled,
        "local_auth_rate_limit_enabled": settings.local_auth_rate_limit_enabled,
        "demo_mode": settings.demo_mode,
        "auth_idle_timeout_seconds": settings.auth_idle_timeout_seconds,
    }
    settings.auth_enabled = True
    settings.local_auth_enabled = True
    settings.local_auth_rate_limit_enabled = False
    settings.demo_mode = False
    settings.auth_idle_timeout_seconds = 0
    yield
    for key, value in original.items():
        setattr(settings, key, value)


# --- TOTP primitives ---


def test_verify_totp_accepts_current_code_for_known_secret():
    code = pyotp.TOTP(_SECRET).now()
    assert mfa_service.verify_totp(_SECRET, code) is True


def test_verify_totp_rejects_wrong_and_malformed_codes():
    assert mfa_service.verify_totp(_SECRET, "000000") is False
    assert mfa_service.verify_totp(_SECRET, "") is False
    assert mfa_service.verify_totp(_SECRET, "abcdef") is False
    assert mfa_service.verify_totp("", "123456") is False


def test_generate_totp_secret_is_usable_base32():
    secret = mfa_service.generate_totp_secret()
    assert len(secret) >= 16
    assert mfa_service.verify_totp(secret, pyotp.TOTP(secret).now()) is True


def test_build_otpauth_uri_encodes_issuer_and_account():
    uri = mfa_service.build_otpauth_uri("alice", _SECRET)
    assert uri.startswith("otpauth://totp/SecAudit%3Aalice?")
    assert f"secret={_SECRET}" in uri
    assert "issuer=SecAudit" in uri
    assert "period=30" in uri


# --- Challenge token ---


def test_mfa_challenge_token_roundtrip():
    token = create_mfa_challenge_token("alice")
    assert decode_mfa_challenge_token(token) == "alice"


def test_mfa_challenge_token_rejects_access_token():
    access = create_local_token("alice", [UserRole.OPERATOR.value], local_source="database")
    assert decode_mfa_challenge_token(access) is None


def test_access_token_decoder_rejects_challenge_token():
    from jose import jwt

    token = create_mfa_challenge_token("alice")
    payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    assert payload["typ"] == LOCAL_MFA_CHALLENGE_TYPE
    assert auth_router._decode_local_refresh_token(token) is None


# --- Recovery codes ---


def test_generate_recovery_codes_are_unique_and_readable():
    codes = mfa_service.generate_recovery_codes(8)
    assert len(codes) == 8
    assert len(set(codes)) == 8
    for code in codes:
        assert "-" in code
        assert set(code.replace("-", "")) <= set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")


def test_recovery_code_is_consumed_once():
    codes = mfa_service.generate_recovery_codes(3)
    user = _db_user(mfa_enabled=True, recovery_hashes=mfa_service.hash_recovery_codes(codes))
    db = _Session(user)

    assert mfa_service.verify_and_consume_recovery_code(user, codes[0], db) is True
    assert len(user.mfa_recovery_codes_json) == 2
    assert mfa_service.verify_and_consume_recovery_code(user, codes[0], db) is False
    assert len(user.mfa_recovery_codes_json) == 2


def test_recovery_code_matching_ignores_case_and_dashes():
    codes = mfa_service.generate_recovery_codes(1)
    user = _db_user(mfa_enabled=True, recovery_hashes=mfa_service.hash_recovery_codes(codes))
    db = _Session(user)
    mangled = f"  {codes[0].lower().replace('-', '')}  "

    assert mfa_service.verify_and_consume_recovery_code(user, mangled, db) is True


def test_recovery_code_rejects_unknown_code():
    user = _db_user(
        mfa_enabled=True,
        recovery_hashes=mfa_service.hash_recovery_codes(mfa_service.generate_recovery_codes(2)),
    )
    db = _Session(user)
    assert mfa_service.verify_and_consume_recovery_code(user, "AAAAA-AAAAA", db) is False
    assert len(user.mfa_recovery_codes_json) == 2


def test_clear_mfa_wipes_all_fields():
    user = _db_user(mfa_enabled=True, recovery_hashes=["hash"])
    user.totp_secret_encrypted = "cipher"
    mfa_service.clear_mfa(user)
    assert user.mfa_enabled is False
    assert user.totp_secret_encrypted is None
    assert user.mfa_recovery_codes_json is None


# --- Login flow ---


@pytest.mark.asyncio
async def test_local_login_returns_challenge_when_mfa_enabled(monkeypatch: pytest.MonkeyPatch):
    user = _db_user(mfa_enabled=True)

    async def _auth(_db, _username, _password):
        return user

    monkeypatch.setattr(auth_router, "_authenticate_db_user", _auth)
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    response = await auth_router.local_login(
        auth_router.LocalLoginRequest(username="alice", password="correct-horse-battery"),
        request=_request(),
        db=_Session(user),
    )

    assert response.mfa_required is True
    assert response.access_token is None
    assert response.refresh_token is None
    assert decode_mfa_challenge_token(response.mfa_token) == "alice"


@pytest.mark.asyncio
async def test_local_login_issues_tokens_when_mfa_disabled(monkeypatch: pytest.MonkeyPatch):
    user = _db_user(mfa_enabled=False)

    async def _auth(_db, _username, _password):
        return user

    monkeypatch.setattr(auth_router, "_authenticate_db_user", _auth)
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    response = await auth_router.local_login(
        auth_router.LocalLoginRequest(username="alice", password="correct-horse-battery"),
        request=_request(),
        db=_Session(user),
    )

    assert response.mfa_required is False
    assert response.mfa_token is None
    assert response.access_token


@pytest.mark.asyncio
async def test_mfa_verify_issues_tokens_for_valid_totp(monkeypatch: pytest.MonkeyPatch):
    from jose import jwt

    user = _db_user(mfa_enabled=True)
    user.totp_secret_encrypted = "encrypted-secret"
    monkeypatch.setattr(mfa_service, "decrypt_totp_secret", lambda _enc: _SECRET)
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    response = await auth_router.verify_mfa(
        auth_router.MfaVerifyRequest(
            mfa_token=create_mfa_challenge_token("alice"),
            code=pyotp.TOTP(_SECRET).now(),
        ),
        request=_request(),
        db=_Session(user),
    )

    payload = jwt.decode(response.access_token, settings.secret_key, algorithms=["HS256"])
    assert payload["typ"] == LOCAL_TOKEN_TYPE
    assert payload["preferred_username"] == "alice"
    assert response.mfa_required is False


@pytest.mark.asyncio
async def test_mfa_verify_accepts_recovery_code_and_consumes_it(monkeypatch: pytest.MonkeyPatch):
    codes = mfa_service.generate_recovery_codes(2)
    user = _db_user(mfa_enabled=True, recovery_hashes=mfa_service.hash_recovery_codes(codes))
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    response = await auth_router.verify_mfa(
        auth_router.MfaVerifyRequest(mfa_token=create_mfa_challenge_token("alice"), code=codes[1]),
        request=_request(),
        db=_Session(user),
    )

    assert response.access_token
    assert len(user.mfa_recovery_codes_json) == 1


@pytest.mark.asyncio
async def test_mfa_verify_rejects_bad_code(monkeypatch: pytest.MonkeyPatch):
    user = _db_user(mfa_enabled=True)
    user.totp_secret_encrypted = "encrypted-secret"
    monkeypatch.setattr(mfa_service, "decrypt_totp_secret", lambda _enc: _SECRET)
    logged = AsyncMock()
    monkeypatch.setattr(auth_router, "log_audit_event", logged)

    with pytest.raises(HTTPException) as exc:
        await auth_router.verify_mfa(
            auth_router.MfaVerifyRequest(
                mfa_token=create_mfa_challenge_token("alice"),
                code="000000",
            ),
            request=_request(),
            db=_Session(user),
        )

    assert exc.value.status_code == 401
    assert logged.await_args.kwargs["outcome"] == "failed"
    assert logged.await_args.kwargs["action"] == "auth.mfa_verify"


@pytest.mark.asyncio
async def test_mfa_verify_rejects_non_challenge_token():
    access = create_local_token("alice", [UserRole.OPERATOR.value], local_source="database")
    with pytest.raises(HTTPException) as exc:
        await auth_router.verify_mfa(
            auth_router.MfaVerifyRequest(mfa_token=access, code="123456"),
            request=_request(),
            db=_Session(None),
        )
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_mfa_verify_rejects_user_without_mfa():
    user = _db_user(mfa_enabled=False)
    with pytest.raises(HTTPException) as exc:
        await auth_router.verify_mfa(
            auth_router.MfaVerifyRequest(
                mfa_token=create_mfa_challenge_token("alice"),
                code="123456",
            ),
            request=_request(),
            db=_Session(user),
        )
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_mfa_endpoints_reject_non_database_local_users():
    from app.core.auth import AuthUser

    sso_user = AuthUser(sub="sso:alice", username="alice", roles=["operator"], auth_mode="sso")
    with pytest.raises(HTTPException) as exc:
        await auth_router._require_mfa_capable_user(_Session(None), sso_user)
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_mfa_confirm_enables_and_returns_recovery_codes(monkeypatch: pytest.MonkeyPatch):
    from app.core.auth import AuthUser

    user = _db_user(mfa_enabled=False)
    db = _Session(user)
    db.refresh = AsyncMock()
    monkeypatch.setattr(mfa_service, "load_pending_secret", AsyncMock(return_value=_SECRET))
    monkeypatch.setattr(mfa_service, "discard_pending_secret", AsyncMock())
    monkeypatch.setattr(mfa_service, "encrypt_totp_secret", lambda secret: f"enc:{secret}")
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    actor = AuthUser(
        sub="local:alice",
        username="alice",
        roles=[UserRole.OPERATOR.value],
        auth_mode="local",
        local_source="database",
    )
    response = await auth_router.confirm_mfa_setup(
        auth_router.MfaConfirmRequest(code=pyotp.TOTP(_SECRET).now()),
        request=_request(),
        db=db,
        user=actor,
    )

    assert user.mfa_enabled is True
    assert user.totp_secret_encrypted == f"enc:{_SECRET}"
    assert len(response.recovery_codes) == settings.local_auth_mfa_recovery_code_count
    assert len(user.mfa_recovery_codes_json) == len(response.recovery_codes)
    # Only hashes are persisted.
    assert all(code not in user.mfa_recovery_codes_json for code in response.recovery_codes)


@pytest.mark.asyncio
async def test_mfa_disable_requires_password_and_code(monkeypatch: pytest.MonkeyPatch):
    from app.core.auth import AuthUser

    codes = mfa_service.generate_recovery_codes(1)
    user = _db_user(mfa_enabled=True, recovery_hashes=mfa_service.hash_recovery_codes(codes))
    db = _Session(user)
    monkeypatch.setattr(mfa_service, "discard_pending_secret", AsyncMock())
    monkeypatch.setattr(auth_router, "log_audit_event", AsyncMock())

    actor = AuthUser(
        sub="local:alice",
        username="alice",
        roles=[UserRole.OPERATOR.value],
        auth_mode="local",
        local_source="database",
    )

    with pytest.raises(HTTPException) as exc:
        await auth_router.disable_mfa(
            auth_router.MfaDisableRequest(password="wrong", code=codes[0]),
            request=_request(),
            db=db,
            user=actor,
        )
    assert exc.value.status_code == 401
    assert user.mfa_enabled is True

    await auth_router.disable_mfa(
        auth_router.MfaDisableRequest(password="correct-horse-battery", code=codes[0]),
        request=_request(),
        db=db,
        user=actor,
    )
    assert user.mfa_enabled is False
    assert user.totp_secret_encrypted is None


# --- Endpoint auth ---


def test_mfa_status_requires_authentication(client: TestClient):
    assert client.get("/api/v1/auth/mfa/status").status_code == 401


def test_mfa_setup_requires_authentication(client: TestClient):
    assert client.post("/api/v1/auth/mfa/setup").status_code == 401


def test_mfa_confirm_requires_authentication(client: TestClient):
    response = client.post("/api/v1/auth/mfa/confirm", json={"code": "123456"})
    assert response.status_code == 401


def test_mfa_disable_requires_authentication(client: TestClient):
    response = client.post("/api/v1/auth/mfa/disable", json={"password": "x", "code": "123456"})
    assert response.status_code == 401


def test_admin_mfa_reset_requires_admin_role(client: TestClient, operator_headers: dict[str, str]):
    response = client.post("/api/v1/users/1/mfa/reset", headers=operator_headers)
    assert response.status_code == 403
