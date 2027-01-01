from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthUser, require_roles
from app.core.config import settings
from app.core.database import get_db
from app.models import UserRole
from app.core.secrets import encrypt_secret
from app.models import Credential, CredentialType, Host
from app.schemas import CredentialCreate, CredentialProbeRequest, CredentialRead, CredentialUpdate, PreflightProbeResponse
from secaudit_core.snmp_discovery import SnmpDiscoveryError, normalize_auth_protocol, normalize_priv_protocol
from app.services.audit_flow import sweep_orphaned_ephemeral_credentials
from app.services.audit_log import log_audit_event
from app.services.object_rbac import (
    apply_credential_list_scope,
    assert_can_access,
    assert_credential_visible,
    assign_owner,
)

router = APIRouter()


_ALLOWED_BECOME = frozenset({"sudo", "doas", "su", "dzdo"})


def _normalize_winrm_auth(value: str | None) -> str:
    from secaudit_core.transports import normalize_winrm_auth

    try:
        return normalize_winrm_auth(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _normalize_become_method(value: str | None) -> str | None:
    method = (value or "").strip().lower() or None
    if method is None:
        return None
    if method not in _ALLOWED_BECOME:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported become_method (allowed: {', '.join(sorted(_ALLOWED_BECOME))})",
        )
    return method


def _credential_to_read(credential: Credential) -> CredentialRead:
    return CredentialRead(
        id=credential.id,
        name=credential.name,
        credential_type=credential.credential_type,
        username=credential.username,
        service_username=credential.service_username,
        become_method=credential.become_method,
        become_username=credential.become_username,
        snmp_priv_protocol=credential.snmp_priv_protocol,
        winrm_auth=credential.winrm_auth or "ntlm",
        description=credential.description,
        has_service_secret=bool(credential.encrypted_service_secret),
        has_become_password=bool(credential.encrypted_become_secret),
        created_at=credential.created_at,
    )


def _apply_snmp_credential_fields(credential: Credential, data) -> None:
    """Store SNMPv3 auth/priv protocol names. Secrets stay in the encrypted columns."""
    kind = credential.credential_type
    if kind not in (CredentialType.SNMP_V2C, CredentialType.SNMP_V3):
        return
    try:
        if kind == CredentialType.SNMP_V2C:
            credential.username = None
            credential.service_username = None
            credential.snmp_priv_protocol = None
            credential.encrypted_key_passphrase = None
            return
        if not (credential.username or "").strip():
            raise SnmpDiscoveryError("SNMPv3 requires a username")
        credential.service_username = normalize_auth_protocol(
            data.service_username if data.service_username is not None else credential.service_username
        )
        credential.snmp_priv_protocol = normalize_priv_protocol(
            data.snmp_priv_protocol if data.snmp_priv_protocol is not None else credential.snmp_priv_protocol
        )
        if credential.snmp_priv_protocol and not credential.encrypted_key_passphrase:
            raise SnmpDiscoveryError("SNMPv3 privacy protocol requires a privacy password")
    except SnmpDiscoveryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("", response_model=list[CredentialRead])
async def list_credentials(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> list[CredentialRead]:
    await sweep_orphaned_ephemeral_credentials(db)
    stmt = apply_credential_list_scope(
        select(Credential).where(Credential.is_ephemeral.is_(False)).order_by(Credential.name),
        user,
    )
    result = await db.execute(stmt)
    items = [_credential_to_read(c) for c in result.scalars().all()]
    await log_audit_event(
        db,
        request,
        user,
        action="credential.metadata.view",
        resource_type="credential",
        metadata={"result_count": len(items)},
    )
    return items


@router.post("", response_model=CredentialRead, status_code=201)
async def create_credential(
    data: CredentialCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> CredentialRead:
    existing = await db.execute(select(Credential).where(Credential.name == data.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Credential with this name already exists")

    credential = Credential(
        name=data.name,
        credential_type=data.credential_type,
        username=data.username,
        encrypted_secret=encrypt_secret(data.secret, settings),
        encrypted_key_passphrase=(
            encrypt_secret(data.key_passphrase, settings) if data.key_passphrase else None
        ),
        service_username=data.service_username,
        encrypted_service_secret=(
            encrypt_secret(data.service_secret, settings) if data.service_secret else None
        ),
        become_method=_normalize_become_method(data.become_method),
        become_username=(data.become_username or "").strip() or None,
        encrypted_become_secret=(
            encrypt_secret(data.become_password, settings) if data.become_password else None
        ),
        description=data.description,
        snmp_priv_protocol=data.snmp_priv_protocol,
        winrm_auth=_normalize_winrm_auth(data.winrm_auth),
    )
    _apply_snmp_credential_fields(credential, data)
    assign_owner(credential, user)
    db.add(credential)
    await db.flush()
    await db.refresh(credential)
    await log_audit_event(
        db,
        request,
        user,
        action="credential.create",
        resource_type="credential",
        resource_id=credential.id,
        resource_name=credential.name,
    )
    return _credential_to_read(credential)


@router.get("/{credential_id}", response_model=CredentialRead)
async def get_credential(
    credential_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> CredentialRead:
    credential = await assert_credential_visible(db, user, credential_id)
    await log_audit_event(
        db,
        request,
        user,
        action="credential.metadata.view",
        resource_type="credential",
        resource_id=credential.id,
        resource_name=credential.name,
    )
    return _credential_to_read(credential)


@router.patch("/{credential_id}", response_model=CredentialRead)
async def update_credential(
    credential_id: int,
    data: CredentialUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> CredentialRead:
    credential = await assert_credential_visible(db, user, credential_id)
    assert_can_access(user, credential.owner_sub, detail="Credential not found")

    if data.name is not None and data.name != credential.name:
        existing = await db.execute(select(Credential).where(Credential.name == data.name))
        if existing.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Credential with this name already exists")
        credential.name = data.name

    if data.credential_type is not None:
        credential.credential_type = data.credential_type
    if data.username is not None:
        credential.username = data.username
    if data.description is not None:
        credential.description = data.description
    if data.secret:
        credential.encrypted_secret = encrypt_secret(data.secret, settings)
    if data.key_passphrase is not None:
        credential.encrypted_key_passphrase = (
            encrypt_secret(data.key_passphrase, settings) if data.key_passphrase else None
        )
    if data.service_username is not None:
        credential.service_username = data.service_username or None
    if data.service_secret is not None:
        credential.encrypted_service_secret = (
            encrypt_secret(data.service_secret, settings) if data.service_secret else None
        )
    fields_set = data.model_fields_set
    if "become_method" in fields_set:
        credential.become_method = _normalize_become_method(data.become_method)
    if "become_username" in fields_set:
        credential.become_username = (data.become_username or "").strip() or None
    if "become_password" in fields_set:
        credential.encrypted_become_secret = (
            encrypt_secret(data.become_password, settings) if data.become_password else None
        )
    if data.snmp_priv_protocol is not None:
        credential.snmp_priv_protocol = data.snmp_priv_protocol or None
    if "winrm_auth" in fields_set:
        credential.winrm_auth = _normalize_winrm_auth(data.winrm_auth)
    _apply_snmp_credential_fields(credential, data)

    await db.flush()
    await db.refresh(credential)
    await log_audit_event(
        db,
        request,
        user,
        action="credential.update",
        resource_type="credential",
        resource_id=credential.id,
        resource_name=credential.name,
    )
    return _credential_to_read(credential)


@router.post("/{credential_id}/preflight", response_model=PreflightProbeResponse)
async def preflight_credential(
    credential_id: int,
    data: CredentialProbeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> PreflightProbeResponse:
    """Probe a credential against a concrete host (TCP + auth)."""
    from app.services.object_rbac import assert_can_access as _assert_host
    from app.services.preflight import dispatch_host_probe

    credential = await assert_credential_visible(db, user, credential_id)
    assert_can_access(user, credential.owner_sub, detail="Credential not found")
    host = await db.get(Host, data.host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    _assert_host(user, host.owner_sub, detail="Host not found")

    payload = await dispatch_host_probe(data.host_id, credential_id)
    await log_audit_event(
        db,
        request,
        user,
        action="credential.preflight",
        resource_type="credential",
        resource_id=credential.id,
        resource_name=credential.name,
        metadata={"ok": payload.get("ok"), "host_id": data.host_id},
    )
    return PreflightProbeResponse.model_validate(payload)


@router.delete("/{credential_id}", status_code=204)
async def delete_credential(
    credential_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: AuthUser = Depends(require_roles(UserRole.OPERATOR, UserRole.ADMIN)),
) -> None:
    credential = await assert_credential_visible(db, user, credential_id)
    assert_can_access(user, credential.owner_sub, detail="Credential not found")

    linked_hosts = await db.execute(select(Host).where(Host.credential_id == credential_id))
    for host in linked_hosts.scalars().all():
        host.credential_id = None

    credential_name = credential.name
    await db.delete(credential)
    await log_audit_event(
        db,
        request,
        user,
        action="credential.delete",
        resource_type="credential",
        resource_id=credential_id,
        resource_name=credential_name,
    )
