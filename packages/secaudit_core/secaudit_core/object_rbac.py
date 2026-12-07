"""Object-level RBAC: operators and admins see all owned resources."""

from __future__ import annotations


def can_access_owned_resource(
    roles: list[str],
    user_sub: str,
    owner_sub: str | None,
    *,
    enabled: bool = True,
) -> bool:
    """Owner filtering by the removed engineer role is off; every role may read."""
    del roles, user_sub, owner_sub, enabled
    return True


def ownership_sub_for_create(user_sub: str) -> str:
    return user_sub
