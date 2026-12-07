import json
import logging
from datetime import UTC, datetime
from threading import Lock

import redis
from secaudit_core.redis_client import sync_redis
from secaudit_core.sensitive_data import redact_sensitive
from secaudit_core.settings import SecAuditSettings

logger = logging.getLogger(__name__)
_settings = SecAuditSettings()

# One connection per URL instead of a fresh client for every log line.
_redis_clients: dict[str, redis.Redis] = {}
_redis_clients_lock = Lock()


def _redis_client() -> redis.Redis:
    url = _settings.redis_url
    with _redis_clients_lock:
        client = _redis_clients.get(url)
        if client is None:
            client = sync_redis(url, settings=_settings, decode_responses=True)
            _redis_clients[url] = client
        return client


def _safe_message(message: str) -> str:
    redacted = redact_sensitive(message)
    return redacted if isinstance(redacted, str) else str(redacted)


def _publish_log(key_prefix: str, channel: str, list_key: str, run_id: int, payload: str) -> None:
    try:
        client = _redis_client()
        client.publish(channel, payload)
        client.lpush(list_key, payload)
        client.ltrim(list_key, 0, max(1, _settings.job_log_max_entries) - 1)
        client.expire(list_key, _settings.job_log_ttl_seconds)
    except Exception:
        logger.exception("Failed to publish %s log for run %s", key_prefix, run_id)


def publish_job_log(job_run_id: int, message: str, level: str = "info") -> None:
    payload = json.dumps(
        {
            "job_run_id": job_run_id,
            "level": level,
            "message": _safe_message(message),
            "timestamp": datetime.now(UTC).isoformat(),
        }
    )
    _publish_log("job", f"job_run:{job_run_id}", f"job_run_logs:{job_run_id}", job_run_id, payload)


def publish_audit_flow_log(run_id: int, message: str, level: str = "info") -> None:
    payload = json.dumps(
        {
            "audit_flow_run_id": run_id,
            "level": level,
            "message": _safe_message(message),
            "timestamp": datetime.now(UTC).isoformat(),
        }
    )
    _publish_log(
        "AuditFlow",
        f"audit_flow_run:{run_id}",
        f"audit_flow_run_logs:{run_id}",
        run_id,
        payload,
    )


def publish_remediation_log(remediation_run_id: int, message: str, level: str = "info") -> None:
    payload = json.dumps(
        {
            "remediation_run_id": remediation_run_id,
            "level": level,
            "message": _safe_message(message),
            "timestamp": datetime.now(UTC).isoformat(),
        }
    )
    _publish_log(
        "remediation",
        f"remediation_run:{remediation_run_id}",
        f"remediation_run_logs:{remediation_run_id}",
        remediation_run_id,
        payload,
    )
