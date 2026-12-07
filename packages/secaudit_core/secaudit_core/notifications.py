"""Outbound notifications for job/remediation run events."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import smtplib
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from secaudit_core.celery_dispatch import send_task
from secaudit_core.enums import JobStatus, NotificationChannelType, NotificationEventType
from secaudit_core.models import NotificationChannel, NotificationDelivery
from secaudit_core.notification_templates import (
    EVENTS,
    KINDS,
    event_label,
    kind_label,
    line,
    normalize_locale,
)
from secaudit_core.secrets import decrypt_secret
from secaudit_core.settings import SecAuditSettings
from secaudit_core.sensitive_data import redact_sensitive

logger = logging.getLogger(__name__)

DEFAULT_WEBHOOK_EVENTS = [
    NotificationEventType.RUN_COMPLETED.value,
    NotificationEventType.RUN_FAILED.value,
]

RUN_KIND_LABELS = dict(KINDS["en"])

_TELEGRAM_API_ROOT = "https://api.telegram.org"
_TELEGRAM_BOT_TOKEN_RE = re.compile(r"\d{6,16}:[A-Za-z0-9_-]{30,64}")
_TELEGRAM_CHAT_ID_RE = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")
_TELEGRAM_MESSAGE_LIMIT = 4000

EVENT_LABELS = dict(EVENTS["en"])


def events_for_terminal_status(
    status: JobStatus | str,
    *,
    source: str = "finished",
) -> list[str]:
    value = status.value if isinstance(status, JobStatus) else str(status)
    if source == "dispatch":
        return [NotificationEventType.DISPATCH_FAILED.value]
    if source == "stale":
        return [
            NotificationEventType.RUN_STALE.value,
            NotificationEventType.RUN_FAILED.value,
        ]
    if value == JobStatus.FAILED.value:
        return [NotificationEventType.RUN_FAILED.value]
    if value == JobStatus.COMPLETED.value:
        return [NotificationEventType.RUN_COMPLETED.value]
    return []


def build_run_notification_payload(
    *,
    trigger_events: list[str],
    run_kind: str,
    run_id: int,
    job_id: int | None,
    job_name: str,
    status: str,
    error_message: str | None = None,
    owner_sub: str | None = None,
    frontend_base_url: str = "http://localhost:5173",
) -> dict[str, Any]:
    path_by_kind = {
        "job": f"/jobs?run={run_id}",
        "remediation": f"/remediation?run={run_id}",
        "inventory": f"/hosts",
    }
    path = path_by_kind.get(run_kind, "/")
    base = frontend_base_url.rstrip("/")
    return {
        "trigger_events": trigger_events,
        "event_label": EVENT_LABELS.get(trigger_events[0], trigger_events[0]) if trigger_events else "Event",
        "run_kind": run_kind,
        "run_kind_label": RUN_KIND_LABELS.get(run_kind, run_kind),
        "run_id": run_id,
        "job_id": job_id,
        "job_name": job_name,
        "status": status,
        "error_message": error_message,
        "owner_sub": owner_sub,
        "run_url": f"{base}{path}",
    }


def enqueue_run_notification(
    *,
    broker_url: str,
    settings: SecAuditSettings,
    trigger_events: list[str],
    run_kind: str,
    run_id: int,
    job_id: int | None,
    job_name: str,
    status: str,
    error_message: str | None = None,
    owner_sub: str | None = None,
) -> None:
    if not settings.notifications_enabled or not trigger_events:
        return
    payload = build_run_notification_payload(
        trigger_events=trigger_events,
        run_kind=run_kind,
        run_id=run_id,
        job_id=job_id,
        job_name=job_name,
        status=status,
        error_message=error_message,
        owner_sub=owner_sub,
        frontend_base_url=settings.frontend_base_url,
    )
    try:
        send_task(
            "app.tasks.maintenance.send_notification",
            [payload],
            broker_url=broker_url,
            queue="maintenance",
        )
    except Exception:
        logger.error("Failed to enqueue notification for run %s", run_id, exc_info=True)


def build_platform_notification_payload(
    *,
    trigger_events: list[str],
    status: str,
    summary: str,
    detail: str | None = None,
    age_seconds: float | None = None,
    max_age_seconds: int | None = None,
    frontend_base_url: str = "http://localhost:5173",
    template: str | None = None,
    template_values: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from datetime import UTC, datetime

    event = trigger_events[0] if trigger_events else "platform_event"
    audit_action = (
        "worker.heartbeat_stale"
        if event == NotificationEventType.WORKER_HEARTBEAT_STALE.value
        else "worker.heartbeat_recovered"
        if event == NotificationEventType.WORKER_HEARTBEAT_RECOVERED.value
        else f"platform.{event}"
    )
    outcome = "failed" if status == "failed" else "success"
    metadata: dict[str, Any] = {}
    if age_seconds is not None:
        metadata["heartbeat_age_seconds"] = round(age_seconds, 2)
    if max_age_seconds is not None:
        metadata["max_age_seconds"] = max_age_seconds
    if detail:
        metadata["detail"] = detail

    base = frontend_base_url.rstrip("/")
    return {
        "payload_type": "platform",
        "trigger_events": trigger_events,
        "event_label": EVENT_LABELS.get(event, event),
        "status": status,
        "summary": summary,
        "error_message": detail if status == "failed" else None,
        "detail": detail,
        "age_seconds": age_seconds,
        "max_age_seconds": max_age_seconds,
        "template": template,
        "template_values": template_values or {},
        "run_url": f"{base}/settings?tab=notifications",
        "audit": {
            "id": None,
            "timestamp": datetime.now(UTC).isoformat(),
            "actor_username": "system",
            "actor_roles": ["system"],
            "action": audit_action,
            "resource_type": "celery_worker",
            "resource_id": "heartbeat",
            "resource_name": "Celery worker heartbeat",
            "outcome": outcome,
            "ip_address": None,
            "user_agent": None,
            "metadata": metadata,
        },
    }


def enqueue_platform_notification(
    *,
    broker_url: str,
    settings: SecAuditSettings,
    trigger_events: list[str],
    status: str,
    summary: str,
    detail: str | None = None,
    age_seconds: float | None = None,
    max_age_seconds: int | None = None,
    template: str | None = None,
    template_values: dict[str, Any] | None = None,
) -> None:
    if not settings.notifications_enabled or not trigger_events:
        return
    payload = build_platform_notification_payload(
        trigger_events=trigger_events,
        status=status,
        summary=summary,
        detail=detail,
        age_seconds=age_seconds,
        max_age_seconds=max_age_seconds,
        frontend_base_url=settings.frontend_base_url,
        template=template,
        template_values=template_values,
    )
    try:
        send_task(
            "app.tasks.maintenance.send_notification",
            [payload],
            broker_url=broker_url,
            queue="maintenance",
        )
    except Exception:
        logger.error("Failed to enqueue platform notification %s", trigger_events, exc_info=True)


def _message_locale(payload: dict[str, Any]) -> str:
    return normalize_locale(payload.get("_locale"))


def _format_message(payload: dict[str, Any]) -> tuple[str, str]:
    locale = _message_locale(payload)
    events = payload.get("trigger_events") or []
    code = str(events[0]) if events else ""
    label = event_label(locale, code) if code else str(payload.get("event_label") or "Notification")
    title = line(locale, "title", event=label)
    if payload.get("payload_type") == "platform":
        lines = []
        template = payload.get("template")
        if template:
            lines.append(line(locale, str(template), **(payload.get("template_values") or {})))
        elif payload.get("summary"):
            lines.append(str(payload["summary"]))
        elif payload.get("age_seconds") is None and payload.get("max_age_seconds") is None:
            lines.append(label)
        if payload.get("detail"):
            lines.append(line(locale, "detail", detail=payload["detail"]))
        age = payload.get("age_seconds")
        max_age = payload.get("max_age_seconds")
        if age is None and max_age is not None:
            lines.append(line(locale, "heartbeat_missing", max_age=max_age))
        elif age is not None and max_age is not None:
            lines.append(line(locale, "heartbeat_both", age=int(age), max_age=max_age))
        elif age is not None:
            lines.append(line(locale, "heartbeat_age", age=int(age)))
        if payload.get("run_url"):
            lines.append(line(locale, "open", url=payload["run_url"]))
        return title, "\n".join(lines)

    kind = kind_label(locale, str(payload.get("run_kind") or ""))
    if kind == str(payload.get("run_kind") or "") and payload.get("run_kind_label"):
        kind = str(payload["run_kind_label"])
    lines = [
        line(locale, "run", kind=kind, run_id=payload.get("run_id")),
        line(locale, "job", job=payload.get("job_name") or "—"),
        line(locale, "status", status=payload.get("status") or "—"),
    ]
    if payload.get("error_message"):
        lines.append(line(locale, "error", error=payload["error_message"]))
    if payload.get("run_url"):
        lines.append(line(locale, "open", url=payload["run_url"]))
    return title, "\n".join(lines)


def _public_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if not str(key).startswith("_")}


def _hmac_secret(settings: SecAuditSettings) -> str | None:
    secret = str(getattr(settings, "notification_webhook_hmac_secret", "") or "").strip()
    return secret or None


def notification_delivery_key(payload: dict[str, Any]) -> str:
    audit = payload.get("audit") if isinstance(payload.get("audit"), dict) else {}
    raw = "|".join(
        [
            str(payload.get("payload_type") or "run"),
            ",".join(str(event) for event in (payload.get("trigger_events") or [])),
            str(payload.get("run_id") or ""),
            str(payload.get("job_id") or ""),
            str(payload.get("status") or ""),
            str(audit.get("timestamp") or ""),
            str(audit.get("action") or ""),
        ]
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:40]


def _already_delivered(db: Session, target_key: str, delivery_key: str) -> bool:
    row = db.execute(
        select(NotificationDelivery.id)
        .where(
            NotificationDelivery.target_key == target_key,
            NotificationDelivery.delivery_key == delivery_key,
            NotificationDelivery.status == "sent",
        )
        .limit(1)
    ).scalar_one_or_none()
    return row is not None


def _record_delivery(
    db: Session,
    *,
    channel_id: int | None,
    target_key: str,
    delivery_key: str,
    status: str,
    error_message: str | None = None,
) -> None:
    db.add(
        NotificationDelivery(
            channel_id=channel_id,
            target_key=target_key,
            delivery_key=delivery_key,
            status=status,
            error_message=(error_message[:500] if error_message else None),
        )
    )
    db.flush()


def _channel_matches(channel: NotificationChannel, trigger_events: list[str]) -> bool:
    if not channel.is_active:
        return False
    subscribed = set(channel.events or [])
    return bool(subscribed.intersection(trigger_events))


def _channel_owner_matches(channel: NotificationChannel, payload: dict[str, Any]) -> bool:
    """Scope delivery: platform/audit → platform channels only; runs → owner or platform."""
    payload_type = payload.get("payload_type", "run")
    channel_owner = channel.owner_sub
    if payload_type in {"audit", "platform", "compliance"}:
        return channel_owner is None
    run_owner = payload.get("owner_sub")
    if channel_owner is None:
        return True
    return run_owner is not None and channel_owner == run_owner


def _job_webhook_matches(job, trigger_events: list[str]) -> bool:
    if not job or not getattr(job, "webhook_enabled", False):
        return False
    if not getattr(job, "encrypted_webhook_url", None):
        return False
    subscribed = set(job.webhook_events or DEFAULT_WEBHOOK_EVENTS)
    return bool(subscribed.intersection(trigger_events))


def deliver_per_job_webhook(db: Session, payload: dict[str, Any], settings: SecAuditSettings) -> dict[str, Any]:
    from secaudit_core.models import Job, RemediationJob

    trigger_events = payload.get("trigger_events") or []
    job_id = payload.get("job_id")
    run_kind = payload.get("run_kind")
    if not job_id or payload.get("payload_type") in {"audit", "platform", "compliance"}:
        return {"sent": 0, "errors": []}

    if run_kind == "job":
        job = db.get(Job, job_id)
    elif run_kind == "remediation":
        job = db.get(RemediationJob, job_id)
    else:
        return {"sent": 0, "errors": []}

    if not _job_webhook_matches(job, trigger_events):
        return {"sent": 0, "errors": []}

    url = decrypt_secret(job.encrypted_webhook_url, settings)
    target_key = f"job:{run_kind}:{job_id}"
    delivery_key = notification_delivery_key(payload)
    if _already_delivered(db, target_key, delivery_key):
        return {"sent": 0, "errors": [], "skipped": 1}
    try:
        _deliver_webhook(url, _public_payload(payload), hmac_secret=_hmac_secret(settings))
        _record_delivery(
            db,
            channel_id=None,
            target_key=target_key,
            delivery_key=delivery_key,
            status="sent",
        )
        return {"sent": 1, "errors": []}
    except Exception as exc:
        safe_error = redact_sensitive(str(exc))
        _record_delivery(
            db,
            channel_id=None,
            target_key=target_key,
            delivery_key=delivery_key,
            status="failed",
            error_message=safe_error,
        )
        logger.warning(
            "Per-job webhook delivery failed for %s job %s: %s",
            run_kind,
            job_id,
            safe_error,
        )
        result: dict[str, Any] = {"sent": 0, "errors": [safe_error]}
        if isinstance(exc, httpx.HTTPError):
            result["http_error"] = exc
        return result


def _resolve_webhook_url(channel: NotificationChannel, settings: SecAuditSettings) -> str | None:
    if channel.encrypted_secret:
        return decrypt_secret(channel.encrypted_secret, settings)
    config = channel.config_json or {}
    url = config.get("webhook_url")
    return str(url) if url else None


def _normalize_email_recipients(raw: object) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    if isinstance(raw, (list, tuple, set)):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def _deliver_email(channel: NotificationChannel, payload: dict[str, Any], settings: SecAuditSettings) -> None:
    config = channel.config_json or {}
    recipients = _normalize_email_recipients(config.get("to_addresses"))
    if not recipients:
        raise ValueError("Email channel has no recipients")

    smtp_host = (config.get("smtp_host") or settings.smtp_host or "").strip()
    if not smtp_host:
        raise ValueError(
            "SMTP host is not configured. Set SMTP_HOST in .env or smtp_host on the channel."
        )

    smtp_port = int(config.get("smtp_port") or settings.smtp_port or 587)
    smtp_user = config.get("smtp_user") or settings.smtp_user
    smtp_password = None
    if channel.encrypted_secret:
        smtp_password = decrypt_secret(channel.encrypted_secret, settings)
    elif settings.smtp_password:
        smtp_password = settings.smtp_password

    from_address = config.get("from_address") or settings.smtp_from or smtp_user
    if not from_address:
        raise ValueError("SMTP from address is not configured")

    subject, body = _format_message(payload)
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = from_address
    message["To"] = ", ".join(recipients)
    message.set_content(body)

    use_tls = config.get("use_tls")
    if use_tls is None:
        use_tls = settings.smtp_use_tls
    use_tls = bool(use_tls)

    with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as smtp:
        if use_tls:
            smtp.starttls()
        if smtp_user and smtp_password:
            smtp.login(str(smtp_user), str(smtp_password))
        elif smtp_user and not smtp_password:
            raise ValueError("SMTP user is set but password is missing")
        smtp.send_message(message)


def _deliver_webhook(
    url: str,
    body: dict[str, Any],
    headers: dict[str, str] | None = None,
    *,
    hmac_secret: str | None = None,
) -> None:
    from secaudit_core.settings import SecAuditSettings
    from secaudit_core.url_safety import validate_outbound_webhook_url

    settings = SecAuditSettings()
    safe_url = validate_outbound_webhook_url(
        url,
        allow_http=settings.app_env.strip().lower() != "production",
        allow_private=settings.outbound_webhooks_allow_private,
    )
    # Receivers verify this exact byte string, not a re-serialized body.
    encoded = json.dumps(body, separators=(",", ":"), sort_keys=True, default=str).encode()
    request_headers = {"Content-Type": "application/json"}
    if headers:
        request_headers.update({str(key): str(value) for key, value in headers.items()})
    if hmac_secret:
        digest = hmac.new(hmac_secret.encode(), encoded, hashlib.sha256).hexdigest()
        request_headers["X-SecAudit-Signature"] = f"sha256={digest}"
    response = httpx.post(
        safe_url,
        content=encoded,
        headers=request_headers,
        timeout=30.0,
        follow_redirects=False,
    )
    response.raise_for_status()


def _deliver_slack(channel: NotificationChannel, payload: dict[str, Any], settings: SecAuditSettings) -> None:
    url = _resolve_webhook_url(channel, settings)
    if not url:
        raise ValueError("Slack webhook URL is not configured")
    title, text = _format_message(payload)
    body = {
        "text": title,
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": title}},
            {"type": "section", "text": {"type": "mrkdwn", "text": text.replace("\n", "\n")}},
        ],
    }
    _deliver_webhook(url, body, hmac_secret=_hmac_secret(settings))


def _deliver_teams(channel: NotificationChannel, payload: dict[str, Any], settings: SecAuditSettings) -> None:
    url = _resolve_webhook_url(channel, settings)
    if not url:
        raise ValueError("Teams webhook URL is not configured")
    title, text = _format_message(payload)
    theme_color = "C9190B" if payload.get("status") == JobStatus.FAILED.value else "06C"
    body = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": theme_color,
        "summary": title,
        "sections": [
            {
                "activityTitle": title,
                "text": text,
            }
        ],
    }
    _deliver_webhook(url, body, hmac_secret=_hmac_secret(settings))


def normalize_telegram_chat_id(raw: object) -> str:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Telegram chat ID is required")
    if not _TELEGRAM_CHAT_ID_RE.fullmatch(text):
        raise ValueError("Telegram chat ID is invalid")
    return text


def normalize_telegram_bot_token(secret: str) -> str:
    text = (secret or "").strip()
    url_match = re.fullmatch(
        r"https://api\.telegram\.org/bot(\d{6,16}:[A-Za-z0-9_-]{30,64})(?:/sendMessage)?/?",
        text,
    )
    token = url_match.group(1) if url_match else text
    if not _TELEGRAM_BOT_TOKEN_RE.fullmatch(token):
        raise ValueError("Telegram bot token is invalid")
    return token


def prepare_telegram_channel(
    config_json: dict | None,
    secret: str | None,
    *,
    has_stored_secret: bool,
) -> tuple[dict, str | None]:
    """Validate a Telegram channel and return config plus the token to store.

    The bot token is never kept in ``config_json``. An empty secret keeps the
    already stored token when ``has_stored_secret`` is true.
    """
    config = dict(config_json or {})
    config["chat_id"] = normalize_telegram_chat_id(config.get("chat_id"))
    for key in ("bot_token", "token", "telegram_token"):
        config.pop(key, None)

    raw_secret = (secret or "").strip()
    if raw_secret:
        return config, normalize_telegram_bot_token(raw_secret)
    if not has_stored_secret:
        raise ValueError("Telegram bot token is required")
    return config, None


def _telegram_chat_id_for_api(chat_id: str) -> str | int:
    if chat_id.startswith("@"):
        return chat_id
    return int(chat_id)


def _deliver_telegram(channel: NotificationChannel, payload: dict[str, Any], settings: SecAuditSettings) -> None:
    if not channel.encrypted_secret:
        raise ValueError("Telegram bot token is not configured")
    token = normalize_telegram_bot_token(decrypt_secret(channel.encrypted_secret, settings))
    chat_id = normalize_telegram_chat_id((channel.config_json or {}).get("chat_id"))
    title, text = _format_message(payload)
    message = f"{title}\n\n{text}"
    if len(message) > _TELEGRAM_MESSAGE_LIMIT:
        message = message[: _TELEGRAM_MESSAGE_LIMIT - 1] + "…"

    try:
        response = httpx.post(
            f"{_TELEGRAM_API_ROOT}/bot{token}/sendMessage",
            json={
                "chat_id": _telegram_chat_id_for_api(chat_id),
                "text": message,
                "disable_web_page_preview": True,
            },
            timeout=30.0,
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        # The request URL contains the bot token; retries must not log it.
        message = redact_sensitive(str(exc)).replace(token, "[REDACTED]")
        raise httpx.HTTPError(message) from None

    if response.is_success:
        return

    description = ""
    try:
        body = response.json()
        if isinstance(body, dict):
            description = str(body.get("description") or "")
    except ValueError:
        description = ""
    description = description.replace(token, "[REDACTED]")[:200]
    detail = description or f"HTTP {response.status_code}"
    if response.status_code >= 500:
        raise httpx.HTTPError(f"Telegram API error: {detail}")
    raise ValueError(f"Telegram API error: {detail}")


def _deliver_generic_webhook(channel: NotificationChannel, payload: dict[str, Any], settings: SecAuditSettings) -> None:
    url = _resolve_webhook_url(channel, settings)
    if not url:
        raise ValueError("Webhook URL is not configured")
    config = channel.config_json or {}
    headers = config.get("headers") if isinstance(config.get("headers"), dict) else None
    _deliver_webhook(
        url,
        _public_payload(payload),
        headers=headers,
        hmac_secret=_hmac_secret(settings),
    )


def _channel_locale(channel: NotificationChannel) -> str:
    config = channel.config_json if isinstance(channel.config_json, dict) else {}
    return normalize_locale(config.get("locale"))


def deliver_to_channel(channel: NotificationChannel, payload: dict[str, Any], settings: SecAuditSettings) -> None:
    payload = {**payload, "_locale": _channel_locale(channel)}
    if channel.channel_type == NotificationChannelType.EMAIL:
        _deliver_email(channel, payload, settings)
        return
    if channel.channel_type == NotificationChannelType.SLACK:
        _deliver_slack(channel, payload, settings)
        return
    if channel.channel_type == NotificationChannelType.TEAMS:
        _deliver_teams(channel, payload, settings)
        return
    if channel.channel_type == NotificationChannelType.TELEGRAM:
        _deliver_telegram(channel, payload, settings)
        return
    if channel.channel_type == NotificationChannelType.WEBHOOK:
        _deliver_generic_webhook(channel, payload, settings)
        return
    raise ValueError(f"Unsupported channel type: {channel.channel_type}")


def deliver_notifications(db: Session, payload: dict[str, Any], settings: SecAuditSettings) -> dict[str, Any]:
    from secaudit_core.siem_export import deliver_siem_to_channel

    trigger_events = payload.get("trigger_events") or []
    payload_type = payload.get("payload_type", "run")
    channels = db.execute(select(NotificationChannel).order_by(NotificationChannel.name)).scalars().all()
    sent = 0
    skipped = 0
    errors: list[str] = []
    http_error: httpx.HTTPError | None = None
    delivery_key = notification_delivery_key(payload)

    for channel in channels:
        if not _channel_matches(channel, trigger_events):
            skipped += 1
            continue
        if not _channel_owner_matches(channel, payload):
            skipped += 1
            continue
        siem_native = payload_type in {"audit", "compliance"}
        if (
            payload_type == "compliance"
            and channel.channel_type == NotificationChannelType.SIEM
        ):
            from secaudit_core.siem_export import channel_accepts_siem_mode

            if not channel_accepts_siem_mode(channel, payload):
                skipped += 1
                continue
        if siem_native and channel.channel_type != NotificationChannelType.SIEM:
            skipped += 1
            continue
        if payload_type == "platform" and channel.channel_type == NotificationChannelType.SIEM:
            if not payload.get("audit"):
                skipped += 1
                continue
        elif not siem_native and channel.channel_type == NotificationChannelType.SIEM:
            skipped += 1
            continue
        target_key = f"channel:{channel.id}"
        if _already_delivered(db, target_key, delivery_key):
            skipped += 1
            continue
        try:
            if channel.channel_type == NotificationChannelType.SIEM:
                siem_payload = (
                    payload
                    if siem_native
                    else {
                        "payload_type": "audit",
                        "trigger_events": trigger_events,
                        "audit": payload["audit"],
                    }
                )
                deliver_siem_to_channel(channel, siem_payload, settings)
            else:
                deliver_to_channel(channel, payload, settings)
            _record_delivery(
                db,
                channel_id=channel.id,
                target_key=target_key,
                delivery_key=delivery_key,
                status="sent",
            )
            sent += 1
        except Exception as exc:
            safe_error = redact_sensitive(str(exc))
            _record_delivery(
                db,
                channel_id=channel.id,
                target_key=target_key,
                delivery_key=delivery_key,
                status="failed",
                error_message=safe_error,
            )
            logger.warning(
                "Notification delivery failed for channel %s (%s): %s",
                channel.name,
                channel.channel_type.value,
                safe_error,
            )
            errors.append(f"{channel.name}: {safe_error}")
            if isinstance(exc, httpx.HTTPError):
                http_error = exc

    if payload_type not in {"audit", "platform", "compliance"}:
        job_webhook_result = deliver_per_job_webhook(db, payload, settings)
        sent += job_webhook_result["sent"]
        skipped += int(job_webhook_result.get("skipped") or 0)
        errors.extend(job_webhook_result["errors"])
        if http_error is None and isinstance(job_webhook_result.get("http_error"), httpx.HTTPError):
            http_error = job_webhook_result["http_error"]

    db.commit()
    if http_error is not None:
        raise http_error
    return {"sent": sent, "skipped": skipped, "errors": errors}


def build_test_payload(settings: SecAuditSettings) -> dict[str, Any]:
    return build_run_notification_payload(
        trigger_events=[NotificationEventType.RUN_FAILED.value],
        run_kind="job",
        run_id=0,
        job_id=None,
        job_name="SecAudit test notification",
        status=JobStatus.FAILED.value,
        error_message="This is a test message from SecAudit.",
        frontend_base_url=settings.frontend_base_url,
    )
