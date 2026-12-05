"""Alertas para desarrolladores con cooldown en memoria por proceso."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import smtplib
import ssl
import time
from collections.abc import Awaitable, Mapping
from email.message import EmailMessage
from typing import Any

import httpx

ALERT_COOLDOWN_SECONDS = 60.0

logger = logging.getLogger(__name__)
_alert_lock = asyncio.Lock()
_last_alert_at: float | None = None


def _env_flag(name: str, default: bool = False) -> bool:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    return raw_value.strip().lower() in {"1", "true", "yes", "on"}


def _recipients() -> list[str]:
    raw_emails = os.getenv("DEV_ALERT_EMAILS", "")
    return [
        email.strip()
        for email in raw_emails.replace(";", ",").split(",")
        if email.strip()
    ]


def _single_line(value: str, limit: int = 160) -> str:
    cleaned = " ".join(value.splitlines()).strip()
    return cleaned[:limit] or "UNKNOWN"


def _send_smtp_alert(
    recipients: list[str],
    attack_type: str,
    diagnosis: str,
    details: Mapping[str, Any],
) -> None:
    """Envío síncrono aislado; debe invocarse mediante asyncio.to_thread."""
    host = os.getenv("SMTP_HOST", "localhost")
    use_ssl = _env_flag("SMTP_USE_SSL")
    port = int(os.getenv("SMTP_PORT", "465" if use_ssl else "587"))
    username = os.getenv("SMTP_USERNAME", "")
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("SMTP_FROM_EMAIL") or username or "hermes-iam@localhost"
    timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))

    message = EmailMessage()
    message["Subject"] = f"[Hermes-IAM] Ataque: {_single_line(attack_type)}"
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content(
        "Hermes-IAM ha detectado un evento de riesgo.\n\n"
        f"Tipo de ataque: {attack_type}\n"
        f"Diagnóstico: {diagnosis}\n\n"
        "Detalles:\n"
        f"{json.dumps(details, ensure_ascii=False, indent=2, default=str)}\n"
    )

    smtp_class = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    if use_ssl:
        smtp_client = smtp_class(
            host,
            port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        smtp_client = smtp_class(host, port, timeout=timeout)

    with smtp_client as smtp:
        if not use_ssl and _env_flag("SMTP_USE_TLS", default=True):
            smtp.starttls(context=ssl.create_default_context())
        if username:
            smtp.login(username, password)
        smtp.send_message(message, from_addr=sender, to_addrs=recipients)


async def _send_webhook_alert(url: str, payload: Mapping[str, Any]) -> None:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        response = await client.post(url, json=dict(payload))
        response.raise_for_status()


async def notify_developers_attack(
    attack_type: str,
    diagnosis: str,
    details: Mapping[str, Any] | None = None,
) -> bool:
    """Notifica por webhook y/o SMTP; devuelve si algún canal tuvo éxito.

    Los avisos correctos quedan suprimidos durante 60 segundos por proceso. Si
    todos los canales fallan no se activa el cooldown, permitiendo reintentos.
    """
    global _last_alert_at

    recipients = _recipients()
    webhook_url = os.getenv("DEV_ALERT_WEBHOOK_URL", "").strip()
    if not recipients and not webhook_url:
        logger.warning("No hay canales DEV_ALERT configurados para la alerta.")
        return False

    event_details = dict(details or {})
    async with _alert_lock:
        now = time.monotonic()
        if (
            _last_alert_at is not None
            and now - _last_alert_at < ALERT_COOLDOWN_SECONDS
        ):
            return False

        deliveries: list[tuple[str, Awaitable[None]]] = []
        if webhook_url:
            payload = {
                "attack_type": attack_type,
                "diagnosis": diagnosis,
                "details": event_details,
            }
            deliveries.append(("webhook", _send_webhook_alert(webhook_url, payload)))
        if recipients:
            deliveries.append(
                (
                    "smtp",
                    asyncio.to_thread(
                        _send_smtp_alert,
                        recipients,
                        attack_type,
                        diagnosis,
                        event_details,
                    ),
                )
            )

        outcomes = await asyncio.gather(
            *(delivery for _, delivery in deliveries),
            return_exceptions=True,
        )
        dispatched = False
        for (channel, _), outcome in zip(deliveries, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                logger.error(
                    "No se pudo enviar la alerta por %s: %s",
                    channel,
                    outcome,
                )
            else:
                dispatched = True

        if dispatched:
            _last_alert_at = time.monotonic()
        return dispatched


__all__ = ["ALERT_COOLDOWN_SECONDS", "notify_developers_attack"]
