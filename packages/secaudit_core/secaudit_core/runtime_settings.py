"""Redis overrides for a few ops knobs editable from the admin System health tab."""

from __future__ import annotations

from secaudit_core.redis_client import sync_redis

RETENTION_DAYS_KEY = "secaudit:settings:job_run_retention_days"
REMEDIATION_APPROVAL_REQUIRED_KEY = "secaudit:settings:remediation_approval_required"


def get_job_run_retention_days(redis_url: str, *, env_default: int) -> int:
    client = sync_redis(redis_url, decode_responses=True)
    try:
        raw = client.get(RETENTION_DAYS_KEY)
    finally:
        client.close()
    if raw is None or raw == "":
        return max(0, int(env_default))
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return max(0, int(env_default))


def set_job_run_retention_days(redis_url: str, days: int) -> int:
    value = max(0, int(days))
    client = sync_redis(redis_url, decode_responses=True)
    try:
        client.set(RETENTION_DAYS_KEY, str(value))
    finally:
        client.close()
    return value


def get_remediation_approval_required(redis_url: str, *, env_default: bool) -> bool:
    """Four-eyes switch. No override, or an unreachable Redis, means the env default (fail closed)."""
    try:
        client = sync_redis(redis_url, decode_responses=True)
        try:
            raw = client.get(REMEDIATION_APPROVAL_REQUIRED_KEY)
        finally:
            client.close()
    except Exception:
        return env_default
    if raw is None or raw == "":
        return env_default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def set_remediation_approval_required(redis_url: str, required: bool) -> bool:
    value = bool(required)
    client = sync_redis(redis_url, decode_responses=True)
    try:
        client.set(REMEDIATION_APPROVAL_REQUIRED_KEY, "1" if value else "0")
    finally:
        client.close()
    return value
