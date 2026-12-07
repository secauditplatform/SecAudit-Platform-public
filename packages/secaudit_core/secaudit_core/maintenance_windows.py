"""Evaluate weekly maintenance windows for remediation gates."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo


def _parse_hhmm(value: str) -> tuple[int, int]:
    parts = (value or "00:00").strip().split(":")
    hour = int(parts[0]) if parts and parts[0].isdigit() else 0
    minute = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    return max(0, min(23, hour)), max(0, min(59, minute))


def validate_hhmm(value: str) -> bool:
    """Strict H:MM / HH:MM for schema validators; runtime parsing stays lenient."""
    parts = (value or "").strip().split(":")
    if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
        return False
    hour, minute = int(parts[0]), int(parts[1])
    return hour <= 23 and minute <= 59


def validate_tz(value: str) -> bool:
    try:
        ZoneInfo((value or "").strip())
        return True
    except Exception:
        return False


def _days(raw: str) -> set[int]:
    out: set[int] = set()
    for part in (raw or "").split(","):
        part = part.strip()
        if part.isdigit():
            day = int(part)
            if 0 <= day <= 6:
                out.add(day)
    return out


def window_allows_now(window: Any, *, now: datetime | None = None) -> bool:
    """True when `now` falls inside the weekly local window."""
    if not getattr(window, "enabled", True):
        return True
    tz_name = getattr(window, "tz", None) or "UTC"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo("UTC")
    moment = (now or datetime.now(tz)).astimezone(tz)
    # Python weekday: Mon=0 .. Sun=6 — matches our storage.
    days = _days(getattr(window, "days_of_week", "0,1,2,3,4"))
    start_h, start_m = _parse_hhmm(getattr(window, "start_time", "00:00"))
    end_h, end_m = _parse_hhmm(getattr(window, "end_time", "23:59"))
    minutes = moment.hour * 60 + moment.minute
    start = start_h * 60 + start_m
    end = end_h * 60 + end_m
    if start <= end:
        return moment.weekday() in days and start <= minutes <= end
    # Overnight window, e.g. Fri 22:00–06:00: inside on the start day after
    # `start`, or on the next day before `end` (the window spills into it).
    if minutes >= start:
        return moment.weekday() in days
    if minutes <= end:
        return (moment.weekday() - 1) % 7 in days
    return False


def matching_windows(windows: list[Any], *, site: str | None, environment: str | None) -> list[Any]:
    """Windows that apply to this host (null site/env = wildcard)."""
    site_key = (site or "").strip().lower() or None
    env_key = (environment or "").strip().lower() or None
    matched: list[Any] = []
    for window in windows:
        if not getattr(window, "enabled", True):
            continue
        win_site = (getattr(window, "site", None) or "").strip().lower() or None
        win_env = (getattr(window, "environment", None) or "").strip().lower() or None
        if win_site and win_site != site_key:
            continue
        if win_env and win_env != env_key:
            continue
        matched.append(window)
    return matched


def remediation_blocked_by_windows(
    windows: list[Any],
    hosts: list[Any],
    *,
    now: datetime | None = None,
) -> str | None:
    """
    If any enabled window matches a host and `now` is outside it → block message.
    No matching windows → allow (open calendar).
    """
    for host in hosts:
        site = getattr(host, "site", None)
        environment = getattr(host, "environment", None)
        applicable = matching_windows(windows, site=site, environment=environment)
        if not applicable:
            continue
        if any(window_allows_now(window, now=now) for window in applicable):
            continue
        name = getattr(host, "name", None) or getattr(host, "hostname", None) or "host"
        return f"Remediation blocked: outside maintenance window for {name}"
    return None
