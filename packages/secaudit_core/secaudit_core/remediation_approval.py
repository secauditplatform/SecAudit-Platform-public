"""Four-eyes approval of remediation runs: the gate, the states, and shared queries."""

from __future__ import annotations

from sqlalchemy import Exists, exists

from secaudit_core.enums import JobScope
from secaudit_core.models import RemediationApproval, RemediationRun
from secaudit_core.runtime_settings import get_remediation_approval_required

APPROVAL_PENDING = "pending"
APPROVAL_APPROVED = "approved"
APPROVAL_REJECTED = "rejected"


def approval_envs(settings) -> set[str]:
    raw = getattr(settings, "remediation_require_approval_envs", "prod") or ""
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def approval_required(settings) -> bool:
    """Whether the four-eyes gate is on: System-settings override, else the environment list."""
    env_default = bool(approval_envs(settings))
    redis_url = getattr(settings, "redis_url", "") or ""
    if not redis_url:
        return env_default
    return get_remediation_approval_required(redis_url, env_default=env_default)


def remediation_needs_approval(job, hosts, settings) -> bool:
    """A change touching an approval environment needs a second admin.

    Dry-runs and network jobs (snapshot download only) change nothing on the host. With auth
    disabled there is one synthetic admin, so there is no second pair of eyes to ask. Only the
    API has ``auth_enabled``: the worker serves no users and always enforces the gate.
    """
    if job.check_mode or job.scope == JobScope.NETWORK or not getattr(settings, "auth_enabled", True):
        return False
    envs = approval_envs(settings)
    if not any((host.environment or "").strip().lower() in envs for host in hosts):
        return False
    return approval_required(settings)


def pending_approval_exists() -> Exists:
    """EXISTS clause for a pending approval of the outer ``RemediationRun`` row."""
    return exists().where(
        RemediationApproval.remediation_run_id == RemediationRun.id,
        RemediationApproval.status == APPROVAL_PENDING,
    )
