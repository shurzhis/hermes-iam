"""Alertas para desarrolladores con cooldown en memoria por proceso."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections.abc import Awaitable, Mapping
from typing import Any

import httpx

ALERT_COOLDOWN_SECONDS = 60.0

logger = logging.getLogger(__name__)
_alert_lock = asyncio.Lock()
_last_alert_at: float | None = None


def _has_telegram_channel() -> bool:
    return bool(
        os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        and os.getenv("TELEGRAM_CHAT_ID", "").strip()
    )


def _has_gmail_channel() -> bool:
    return bool(
        os.getenv("GMAIL_USER", "").strip()
        and os.getenv("GMAIL_APP_PASSWORD", "").strip()
    )


async def _send_developer_alert(subject: str, body: str) -> None:
    """Delega Telegram/Gmail en ``iam.notifier`` fuera del event loop."""
    from iam.notifier import notify_developer

    result = await asyncio.to_thread(notify_developer, subject, body)
    if not (result.get("telegram") or result.get("gmail")):
        raise RuntimeError(
            "notify_developer no pudo enviar la alerta por Telegram ni Gmail."
        )


def _single_line(value: str, limit: int = 160) -> str:
    cleaned = " ".join(value.splitlines()).strip()
    return cleaned[:limit] or "UNKNOWN"


async def _send_webhook_alert(url: str, payload: Mapping[str, Any]) -> None:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        response = await client.post(url, json=dict(payload))
        response.raise_for_status()


async def notify_developers_attack(
    attack_type: str,
    diagnosis: str,
    details: Mapping[str, Any] | None = None,
) -> bool:
    """Notifica por webhook y/o Telegram/Gmail; devuelve si hubo éxito.

    Los canales Telegram/Gmail se delegan en ``iam.notifier.notify_developer``
    (Telegram + Gmail SMTP_SSL 465). Los avisos correctos quedan suprimidos
    durante 60 segundos por proceso. Si todos los canales fallan no se activa
    el cooldown, permitiendo reintentos.
    """
    global _last_alert_at

    webhook_url = os.getenv("DEV_ALERT_WEBHOOK_URL", "").strip()
    developer_channels = _has_telegram_channel() or _has_gmail_channel()
    if not webhook_url and not developer_channels:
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
        if developer_channels:
            subject = f"[Hermes-IAM] Ataque: {_single_line(attack_type)}"
            body = (
                "Hermes-IAM ha detectado un evento de riesgo.\n\n"
                f"Tipo de ataque: {attack_type}\n"
                f"Diagnóstico: {diagnosis}\n\n"
                "Detalles:\n"
                f"{json.dumps(event_details, ensure_ascii=False, indent=2, default=str)}"
            )
            deliveries.append(("developer", _send_developer_alert(subject, body)))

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
