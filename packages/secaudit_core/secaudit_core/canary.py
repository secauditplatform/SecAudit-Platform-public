"""Split a remediation host list into canary waves.

Wave 1 is every host in the given environment, or the first host when the
environment is empty. Wave 2 is ``second_percent`` of what remains. Wave 3 is
the rest. The next wave stays closed when the error share is above the stop line.
"""

from __future__ import annotations


def split_canary_waves(
    hosts: list[tuple[int, str | None]],
    *,
    environment: str | None,
    second_percent: int,
) -> list[list[int]]:
    ordered = sorted((int(host_id), env) for host_id, env in hosts)
    if not ordered:
        return []
    env = (environment or "").strip()
    if env:
        first = [host_id for host_id, host_env in ordered if (host_env or "") == env]
        rest = [host_id for host_id, host_env in ordered if (host_env or "") != env]
        if not first:
            return []
    else:
        first = [ordered[0][0]]
        rest = [host_id for host_id, _env in ordered[1:]]
    waves = [first]
    if not rest:
        return waves
    percent = min(100, max(0, int(second_percent)))
    if percent <= 0 or percent >= 100:
        waves.append(rest)
        return waves
    take = max(1, (len(rest) * percent + 99) // 100)
    waves.append(rest[:take])
    if rest[take:]:
        waves.append(rest[take:])
    return waves


def wave_over_threshold(error_hosts: int, wave_hosts: int, stop_percent: int) -> bool:
    """True when the error share is strictly above the stop line."""
    if wave_hosts <= 0:
        return False
    return int(error_hosts) * 100 > int(stop_percent) * int(wave_hosts)


def next_wave_hosts(plan: list[list[int]] | None, wave_index: int | None) -> list[int] | None:
    if not plan or not wave_index or wave_index < 1 or wave_index >= len(plan):
        return None
    nxt = plan[wave_index]
    return list(nxt) if nxt else None
