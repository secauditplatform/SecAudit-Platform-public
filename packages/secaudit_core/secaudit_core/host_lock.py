"""Cross-JobRun Redis lock so two workers do not share one host session."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from typing import TYPE_CHECKING

from secaudit_core.beat_lock import release_beat_lock
from secaudit_core.redis_client import sync_redis

if TYPE_CHECKING:
    from redis import Redis

logger = logging.getLogger(__name__)

# Compare token, then push the TTL out again. Non-owners get a 0 return.
_EXTEND_SCRIPT = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("expire", KEYS[1], ARGV[2])
else
    return 0
end
"""


def host_lock_key(host_id: int) -> str:
    return f"host_lock:{int(host_id)}"


def acquire_host_lock(
    redis_url: str,
    host_id: int,
    *,
    ttl_seconds: int = 1800,
    wait_seconds: float = 30.0,
    poll_interval: float = 0.5,
    should_abort: Callable[[], bool] | None = None,
) -> tuple[Redis | None, str | None]:
    """Acquire ``host_lock:{host_id}``, queuing up to ``wait_seconds`` for a free slot."""
    key = host_lock_key(host_id)
    client = sync_redis(redis_url, decode_responses=True)
    token = str(uuid.uuid4())
    ttl = max(1, int(ttl_seconds))
    deadline = time.monotonic() + max(0.0, float(wait_seconds))
    announced = False
    # A live holder renews every ttl/3, so the key stays near a full TTL.
    stale_below = ttl - max(1, ttl // 3) - 30
    while True:
        if client.set(key, token, nx=True, ex=ttl):
            return client, token
        remaining = client.ttl(key)
        if isinstance(remaining, int) and 0 < remaining < stale_below:
            logger.warning("Dropping stale host lock %s (%ss left, holder is gone)", key, remaining)
            client.delete(key)
            continue
        if not announced:
            logger.info("Waiting for host lock %s", key)
            announced = True
        if should_abort and should_abort():
            client.close()
            return None, None
        if time.monotonic() >= deadline:
            client.close()
            return None, None
        time.sleep(max(0.05, float(poll_interval)))


def extend_host_lock(
    client: Redis,
    host_id: int,
    token: str,
    *,
    ttl_seconds: int = 1800,
) -> bool:
    """Extend the TTL of a lock we still own. Returns False once ownership is lost."""
    return bool(
        client.eval(_EXTEND_SCRIPT, 1, host_lock_key(host_id), token, max(1, int(ttl_seconds)))
    )


def release_host_lock(
    client: Redis | None,
    host_id: int,
    token: str | None,
) -> None:
    release_beat_lock(client, host_lock_key(host_id), token)
