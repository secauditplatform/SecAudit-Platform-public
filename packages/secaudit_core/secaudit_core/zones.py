"""Execution zones (R&D §3.3.1): zone grouping shared by the API and the workers.

A zone is a plain label on ``hosts.zone``. Targets carrying a label never run on
the central worker: the API hands them to the zone relay through ``/relay/pull``.
Mixed targets split — the central run keeps the unzoned hosts, every zone gets
its own pending run for the relay to claim.
"""

from __future__ import annotations

import re
from collections import defaultdict

from secaudit_core.profile_packages import rule_identity_keys

CENTRAL: str | None = None
ZONE_SUBSET_KIND = "zone"


def plan_zone_groups(host_zones: dict[int, str | None]) -> dict[str | None, list[int]]:
    """Group host ids by zone label; ``None`` = central worker."""
    groups: dict[str | None, list[int]] = defaultdict(list)
    for host_id, zone in host_zones.items():
        groups[(zone or "").strip() or CENTRAL].append(int(host_id))
    for members in groups.values():
        members.sort()
    return dict(groups)


def split_plan(
    host_zones: dict[int, str | None],
) -> tuple[list[int], dict[str, list[int]]]:
    """Return ``(central_host_ids, {zone: host_ids})``; empty lists are dropped."""
    groups = plan_zone_groups(host_zones)
    central = groups.pop(CENTRAL, [])
    return central, {zone: ids for zone, ids in sorted(groups.items()) if ids}


def zone_rules_env(allowed: set[str] | list[str] | None) -> dict[str, str] | None:
    """SECAUDIT_RULES for remote scripts; None means run every unit.

    Mirrors the worker's allowlist env so relay-side scripts see the same gates.
    """
    if allowed is None:
        return None
    names = set(allowed)
    if not names:
        return {"SECAUDIT_RULES": "__NONE__"}
    tokens: list[str] = []
    seen: set[str] = set()
    for name in sorted(names):
        keys = rule_identity_keys(name)
        pick = next(
            (k for k in keys if re.fullmatch(r"RULE\d+", k, flags=re.IGNORECASE)),
            keys[0] if keys else name,
        )
        if pick and pick not in seen:
            seen.add(pick)
            tokens.append(pick)
    if not tokens:
        return None
    return {"SECAUDIT_RULES": ",".join(tokens)}
