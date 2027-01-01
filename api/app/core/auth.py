import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import Depends, HTTPException, Request, WebSocket, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from app.core.config import settings
from secaudit_core.enums import UserRole
from secaudit_core.rbac import normalize_roles

logger = logging.getLogger(__name__)
bearer_scheme = HTTPBearer(auto_error=False)

_jwks_cache: dict | None = None
_jwks_cache_fetched_at: float = 0.0
_jwks_cache_lock = asyncio.Lock()
_JWKS_CACHE_TTL_SECONDS = 300
WS_AUTH_TIMEOUT_SECONDS = 10.0
LOCAL_TOKEN_TYPE = "local"
LOCAL_REFRESH_TOKEN_TYPE = "local_refresh"
LOCAL_MFA_CHALLENGE_TYPE = "local_mfa_challenge"


@dataclass
class LocalTokenPair:
    access_token: str
    refresh_token: str


@dataclass
class AuthUser:
    sub: str
    username: str
    roles: list[str]
    auth_mode: str = "unknown"
    local_source: str | None = None
    scopes: list[str] | None = None
    token_version: int = 0
    access_sites: tuple[str, ...] = ()
    access_environments: tuple[str, ...] = ()
    access_tags: tuple[str, ...] = ()
    mfa_enabled: bool = False

    def has_role(self, *roles: UserRole | str) -> bool:
        allowed = {r.value if isinstance(r, UserRole) else r for r in roles}
        return bool(set(self.roles) & allowed) or UserRole.ADMIN.value in self.roles

    def has_scope(self, *scopes: str) -> bool:
        if not scopes:
            return False
        held = set(self.scopes or [])
        return bool(held & set(scopes))


def create_local_token(
    username: str,
    roles: list[str],
    *,
    local_source: str | None = None,
    jti: str | None = None,
    token_version: int = 0,
) -> str:
    now = datetime.now(UTC)
    ttl = settings.local_auth_token_ttl_seconds
    payload: dict = {
        "sub": f"local:{username}",
        "preferred_username": username,
        "realm_access": {"roles": roles},
        "typ": LOCAL_TOKEN_TYPE,
        "local_source": local_source,
        "ver": int(token_version or 0),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
    }
    if jti:
        payload["jti"] = jti
    return jwt.encode(
        payload,
        settings.secret_key,
        algorithm="HS256",
    )


def create_local_refresh_token(
    username: str,
    roles: list[str],
    *,
    local_source: str | None = None,
    jti: str | None = None,
    token_version: int = 0,
) -> str:
    now = datetime.now(UTC)
    ttl = settings.local_auth_refresh_token_ttl_seconds
    payload: dict = {
        "sub": f"local:{username}",
        "preferred_username": username,
        "realm_access": {"roles": roles},
        "typ": LOCAL_REFRESH_TOKEN_TYPE,
        "local_source": local_source,
        "ver": int(token_version or 0),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
    }
    if jti:
        payload["jti"] = jti
    return jwt.encode(
        payload,
        settings.secret_key,
        algorithm="HS256",
    )


def create_local_token_pair(
    username: str,
    roles: list[str],
    *,
    local_source: str | None = None,
    jti: str | None = None,
    token_version: int = 0,
) -> LocalTokenPair:
    return LocalTokenPair(
        access_token=create_local_token(
            username,
            roles,
            local_source=local_source,
            jti=jti,
            token_version=token_version,
        ),
        refresh_token=create_local_refresh_token(
            username,
            roles,
            local_source=local_source,
            jti=jti,
            token_version=token_version,
        ),
    )


def create_mfa_challenge_token(username: str) -> str:
    """Short-lived proof that the password step succeeded; carries no roles."""
    now = datetime.now(UTC)
    ttl = settings.local_auth_mfa_challenge_ttl_seconds
    payload = {
        "sub": f"local:{username}",
        "preferred_username": username,
        "typ": LOCAL_MFA_CHALLENGE_TYPE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=max(30, ttl))).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_mfa_challenge_token(token: str) -> str | None:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None
    if payload.get("typ") != LOCAL_MFA_CHALLENGE_TYPE:
        return None
    username = payload.get("preferred_username")
    return username if isinstance(username, str) and username else None


def extract_local_token_jti(token: str) -> str | None:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None
    jti = payload.get("jti")
    return jti if isinstance(jti, str) and jti else None


def _decode_local_refresh_token(token: str) -> AuthUser | None:
    if not settings.local_auth_enabled:
        return None
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None

    if payload.get("typ") != LOCAL_REFRESH_TOKEN_TYPE:
        return None

    realm_access = payload.get("realm_access", {})
    roles = normalize_roles(realm_access.get("roles", []))
    username = payload.get("preferred_username") or payload.get("sub", "unknown")
    return AuthUser(
        sub=payload.get("sub", ""),
        username=username,
        roles=roles,
        auth_mode="local",
        local_source=payload.get("local_source"),
        token_version=int(payload.get("ver") or 0),
    )


def refresh_local_tokens(
    refresh_token: str,
    current_roles: list[str],
    *,
    local_source: str | None = None,
    token_version: int | None = None,
) -> LocalTokenPair:
    user = _decode_local_refresh_token(refresh_token)
    if not user or not user.username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
    return create_local_token_pair(
        user.username,
        current_roles,
        local_source=local_source or user.local_source,
        jti=str(uuid.uuid4()),
        token_version=user.token_version if token_version is None else token_version,
    )


def _decode_local_token(token: str) -> AuthUser | None:
    if not settings.local_auth_enabled:
        return None
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None

    if payload.get("typ") != LOCAL_TOKEN_TYPE:
        return None

    realm_access = payload.get("realm_access", {})
    roles = normalize_roles(realm_access.get("roles", []))
    username = payload.get("preferred_username") or payload.get("sub", "unknown")
    return AuthUser(
        sub=payload.get("sub", ""),
        username=username,
        roles=roles,
        auth_mode="local",
        local_source=payload.get("local_source"),
        token_version=int(payload.get("ver") or 0),
    )


async def _fetch_jwks() -> dict:
    timeout = httpx.Timeout(10.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.get(settings.keycloak_jwks_url)
        response.raise_for_status()
        return response.json()


async def _get_jwks(*, force_refresh: bool = False) -> dict:
    global _jwks_cache, _jwks_cache_fetched_at
    now = time.monotonic()
    stale = _jwks_cache is None or (now - _jwks_cache_fetched_at) > _JWKS_CACHE_TTL_SECONDS
    if force_refresh or stale:
        async with _jwks_cache_lock:
            now = time.monotonic()
            stale = (
                _jwks_cache is None
                or (now - _jwks_cache_fetched_at) > _JWKS_CACHE_TTL_SECONDS
            )
            if force_refresh or stale:
                _jwks_cache = await _fetch_jwks()
                _jwks_cache_fetched_at = time.monotonic()
    assert _jwks_cache is not None
    return _jwks_cache


def _decode_keycloak_token_with_jwks(token: str, jwks: dict) -> AuthUser:
    header = jwt.get_unverified_header(token)
    token_alg = header.get("alg")
    allowed_algs = settings.keycloak_jwt_algorithms_list
    if not token_alg or token_alg not in allowed_algs:
        raise JWTError("Unsupported JWT algorithm")

    key = next((k for k in jwks["keys"] if k["kid"] == header.get("kid")), None)
    if not key:
        raise JWTError("Invalid token key")

    payload = jwt.decode(
        token,
        key,
        algorithms=allowed_algs,
        audience=settings.keycloak_audience,
        issuer=settings.keycloak_issuer_url,
        options={"verify_aud": True, "verify_iss": True},
    )

    realm_access = payload.get("realm_access", {})
    roles = normalize_roles(realm_access.get("roles", []))
    username = (
        payload.get("preferred_username")
        or payload.get("username")
        or payload.get("email")
        or payload.get("sub", "unknown")
    )
    from secaudit_core.access_scope import scope_from_labels

    labels = [str(item) for item in roles]
    groups = payload.get("groups") or []
    if isinstance(groups, list):
        labels.extend(str(item) for item in groups)
    access = scope_from_labels(labels)
    return AuthUser(
        sub=payload.get("sub", ""),
        username=username,
        roles=roles,
        auth_mode="sso",
        access_sites=access.sites,
        access_environments=access.environments,
        access_tags=access.tags,
    )


async def _decode_keycloak_token(token: str) -> AuthUser:
    try:
        return _decode_keycloak_token_with_jwks(token, await _get_jwks())
    except JWTError:
        try:
            return _decode_keycloak_token_with_jwks(
                token, await _get_jwks(force_refresh=True)
            )
        except JWTError as exc:
            raise HTTPException(status_code=401, detail="Invalid token") from exc


async def _decode_token(token: str) -> AuthUser:
    local_user = _decode_local_token(token)
    if local_user:
        return local_user

    try:
        return await _decode_keycloak_token(token)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc


def _synthetic_admin_when_auth_disabled() -> AuthUser:
    if not settings.allow_auth_disabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "AUTH_ENABLED=false requires ALLOW_AUTH_DISABLED=true "
                "(synthetic admin bypass is locked)"
            ),
        )
    return AuthUser(
        sub="anonymous",
        username="anonymous",
        roles=[UserRole.ADMIN.value],
        auth_mode="disabled",
    )


async def _enforce_local_access_token(token: str, user: AuthUser) -> AuthUser:
    """Revocation, token-version and optional live DB revalidation for local access tokens."""
    from app.services.auth_sessions import is_auth_token_revoked

    jti = extract_local_token_jti(token)
    if jti and await is_auth_token_revoked(jti):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")

    if user.local_source not in (None, "database"):
        return user

    from sqlalchemy import select

    try:
        from app.core.database import async_session
    except ImportError:
        logger.warning("local user revalidation unavailable: database driver missing")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User validation unavailable",
        ) from None
    from app.models import User

    async with async_session() as db:
        result = await db.execute(select(User).where(User.username == user.username))
        db_user = result.scalar_one_or_none()
        if not db_user or not db_user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive")
        current_version = int(db_user.token_version or 0)
        if int(user.token_version or 0) != current_version:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")
        access_sites = tuple(db_user.access_sites or [])
        access_environments = tuple(db_user.access_environments or [])
        access_tags = tuple(db_user.access_tags or [])
        if not settings.local_auth_revalidate_user:
            return AuthUser(
                sub=user.sub,
                username=user.username,
                roles=user.roles,
                auth_mode="local",
                local_source=user.local_source,
                scopes=user.scopes,
                token_version=current_version,
                access_sites=access_sites,
                access_environments=access_environments,
                access_tags=access_tags,
                mfa_enabled=bool(db_user.mfa_enabled),
            )
        role = db_user.role.value
        return AuthUser(
            sub=f"local:{db_user.username}",
            username=db_user.username,
            roles=[role],
            auth_mode="local",
            local_source="database",
            token_version=current_version,
            access_sites=access_sites,
            access_environments=access_environments,
            access_tags=access_tags,
            mfa_enabled=bool(db_user.mfa_enabled),
        )


_MFA_ENROLLMENT_PATHS = frozenset(
    {
        "/api/v1/auth/mfa/status",
        "/api/v1/auth/mfa/setup",
        "/api/v1/auth/mfa/confirm",
        "/api/v1/auth/logout",
        "/api/v1/auth/refresh",
    }
)


def mfa_required_for_roles(roles: list[str]) -> bool:
    held = {role.lower() for role in roles}
    # Lab and platform admins keep password-only sign-in; the policy applies to other listed roles.
    if UserRole.ADMIN.value in held:
        return False
    required = {
        item.strip().lower()
        for item in (settings.local_auth_mfa_required_roles or "").split(",")
        if item.strip()
    }
    return bool(required & held)


def _enforce_mfa_enrollment(request: Request | None, user: AuthUser) -> None:
    if settings.demo_mode or user.auth_mode != "local":
        return
    if user.local_source not in (None, "database"):
        return
    if not mfa_required_for_roles(user.roles) or user.mfa_enabled:
        return
    if request is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA enrollment required",
        )
    path = request.url.path.rstrip("/") or "/"
    if path in _MFA_ENROLLMENT_PATHS:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="MFA enrollment required",
    )


async def get_current_user(
    request: Request = None,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthUser:
    if not settings.auth_enabled:
        return _synthetic_admin_when_auth_disabled()

    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    raw = credentials.credentials
    if raw.startswith("sa_"):
        from app.core.database import async_session
        from app.services.api_keys import resolve_api_key_user
        from app.services.rate_limit import enforce_rate_limit

        async with async_session() as db:
            user, row = await resolve_api_key_user(db, raw)
        if request is not None:
            await enforce_rate_limit(
                request,
                scope="api_key",
                max_attempts=settings.api_key_rate_limit_max_attempts,
                window_seconds=settings.api_key_rate_limit_window_seconds,
                username=f"key:{row.id}",
            )
        return user

    user = await _decode_token(raw)
    if settings.demo_mode and user.auth_mode == "local":
        from app.services.demo_sessions import touch_demo_session

        jti = extract_local_token_jti(raw)
        if jti:
            await touch_demo_session(jti, ttl_seconds=settings.demo_session_idle_seconds)
    elif user.auth_mode == "local":
        from app.services.auth_sessions import auth_idle_enabled, touch_auth_session

        user = await _enforce_local_access_token(raw, user)
        jti = extract_local_token_jti(raw)
        if jti and auth_idle_enabled():
            await touch_auth_session(jti)
        _enforce_mfa_enrollment(request, user)
    return user


def require_roles(*roles: UserRole):
    async def checker(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if user.has_role(*roles, UserRole.ADMIN):
            return user
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    return checker


def require_roles_or_scopes(*roles: UserRole, scopes: list[str]):
    """Allow human roles or an API key that holds any of the given scopes."""

    async def checker(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if user.has_role(*roles, UserRole.ADMIN):
            return user
        if user.auth_mode == "api_key" and user.has_scope(*scopes):
            return user
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    return checker


async def resolve_ws_user(
    token: str | None,
    *,
    live_revalidate: bool = True,
) -> AuthUser | None:
    """Decode a WS bearer token.

    ``live_revalidate=False`` is for the DB-less console sandbox: JWT signature
    and expiry still apply, but Redis revocation / Postgres is_active checks are
    skipped. The API already performed those before proxying.
    """
    if not settings.auth_enabled:
        try:
            return _synthetic_admin_when_auth_disabled()
        except HTTPException:
            return None

    if not token:
        return None

    try:
        user = await _decode_token(token)
    except HTTPException:
        return None

    if not live_revalidate:
        return user

    if settings.demo_mode and user.auth_mode == "local":
        from app.services.demo_sessions import touch_demo_session

        jti = extract_local_token_jti(token)
        if jti:
            try:
                await touch_demo_session(jti, ttl_seconds=settings.demo_session_idle_seconds)
            except HTTPException:
                return None
    elif user.auth_mode == "local":
        from app.services.auth_sessions import auth_idle_enabled, touch_auth_session

        try:
            user = await _enforce_local_access_token(token, user)
        except HTTPException:
            return None
        jti = extract_local_token_jti(token)
        if jti and auth_idle_enabled():
            try:
                await touch_auth_session(jti)
            except HTTPException:
                return None
    return user

async def authenticate_websocket(websocket: WebSocket) -> tuple[AuthUser | None, str | None]:
    """Accept WebSocket and authenticate via first JSON auth frame (not query string)."""
    await websocket.accept()
    if not settings.auth_enabled:
        try:
            return _synthetic_admin_when_auth_disabled(), None
        except HTTPException:
            return None, None

    try:
        raw = await asyncio.wait_for(
            websocket.receive_text(),
            timeout=WS_AUTH_TIMEOUT_SECONDS,
        )
        data = json.loads(raw)
    except (asyncio.TimeoutError, json.JSONDecodeError, TypeError):
        return None, None

    if data.get("type") != "auth":
        return None, None

    token = data.get("token")
    if not isinstance(token, str) or not token.strip():
        return None, None

    user = await resolve_ws_user(token.strip())
    return user, token.strip()
