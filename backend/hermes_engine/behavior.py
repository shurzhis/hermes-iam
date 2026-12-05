"""Codificación de comportamiento y distancia coseno, sin acoplamiento a modelos."""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from pgvector.django import CosineDistance

BEHAVIOR_VECTOR_DIMENSIONS = 384
_CLI_MARKERS = (
    "curl/",
    "wget/",
    "python-requests",
    "python-httpx",
    "aiohttp/",
    "hermes-cli",
    "powershell/",
)
_BROWSER_MARKERS = ("mozilla/", "chrome/", "firefox/", "safari/", "edg/")


def _first_value(payload: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = payload.get(key)
        if value is not None and value != "":
            return value
    return None


def _hour_fraction(payload: Mapping[str, Any]) -> float:
    raw_hour = _first_value(payload, "hour", "login_hour")
    if raw_hour is not None:
        hour = float(raw_hour)
        if not math.isfinite(hour) or not 0 <= hour < 24:
            raise ValueError("hour debe estar en el intervalo [0, 24).")
        return hour

    timestamp = payload.get("timestamp")
    if timestamp is None:
        moment = datetime.now().astimezone()
    elif isinstance(timestamp, datetime):
        moment = timestamp
    elif isinstance(timestamp, (int, float)):
        moment = datetime.fromtimestamp(timestamp).astimezone()
    elif isinstance(timestamp, str):
        moment = datetime.fromisoformat(timestamp.strip().replace("Z", "+00:00"))
    else:
        raise TypeError("timestamp debe ser datetime, texto ISO 8601 o epoch.")

    return moment.hour + moment.minute / 60 + moment.second / 3600


def _enabled(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def normalize_l2(vector: Sequence[float]) -> list[float]:
    """Convierte un vector de 384 dimensiones a norma euclídea uno."""
    values = [float(component) for component in vector]
    if len(values) != BEHAVIOR_VECTOR_DIMENSIONS:
        raise ValueError(
            f"Se esperaban {BEHAVIOR_VECTOR_DIMENSIONS} dimensiones; "
            f"se recibieron {len(values)}."
        )
    if not all(math.isfinite(component) for component in values):
        raise ValueError("El vector contiene valores no finitos.")

    norm = math.sqrt(math.fsum(component * component for component in values))
    if norm == 0:
        raise ValueError("No se puede normalizar un vector cero.")
    return [component / norm for component in values]


def build_behavior_vector(payload: Mapping[str, Any]) -> list[float]:
    """Construye un vector determinista de comportamiento con norma L2 uno.

    Las diez primeras posiciones contienen cuatro octetos IPv4 escalados,
    red local, Linux, navegador, CLI y la hora cíclica (seno/coseno). Las 374
    posiciones restantes se reservan para mantener compatibilidad con el
    VectorField de 384 dimensiones sin introducir embeddings no deterministas.
    """
    vector = [0.0] * BEHAVIOR_VECTOR_DIMENSIONS

    raw_ip = _first_value(payload, "source_ip", "simulated_ip", "ip")
    try:
        address = ipaddress.ip_address(str(raw_ip).strip()) if raw_ip else None
    except ValueError:
        address = None

    if isinstance(address, ipaddress.IPv4Address):
        vector[:4] = [octet / 255.0 for octet in address.packed]
    if address is not None:
        vector[4] = float(
            address.is_private or address.is_loopback or address.is_link_local
        )

    user_agent = str(
        _first_value(payload, "user_agent", "simulated_ua", "ua") or ""
    ).lower()
    platform = str(_first_value(payload, "platform", "os") or "").lower()
    client_text = f"{user_agent} {platform}"

    is_cli = _enabled(payload.get("is_cli")) or any(
        marker in client_text for marker in _CLI_MARKERS
    )
    is_browser = not is_cli and any(
        marker in client_text for marker in _BROWSER_MARKERS
    )
    vector[5] = float("linux" in client_text)
    vector[6] = float(is_browser)
    vector[7] = float(is_cli)

    hour_angle = 2 * math.pi * _hour_fraction(payload) / 24
    vector[8] = math.sin(hour_angle)
    vector[9] = math.cos(hour_angle)

    return normalize_l2(vector)


def cosine_distance(left: Sequence[float], right: Sequence[float]) -> float:
    """Calcula distancia coseno local; 0 indica la misma orientación."""
    normalized_left = normalize_l2(left)
    normalized_right = normalize_l2(right)
    similarity = math.fsum(
        a * b for a, b in zip(normalized_left, normalized_right, strict=True)
    )
    similarity = max(-1.0, min(1.0, similarity))
    return 1.0 - similarity


def cosine_distance_expression(
    field_name: str,
    vector: Sequence[float],
) -> CosineDistance:
    """Crea la expresión pgvector sin conocer ni importar el modelo Django."""
    if not field_name:
        raise ValueError("field_name es obligatorio.")
    return CosineDistance(field_name, normalize_l2(vector))


def annotate_cosine_distance(
    queryset: Any,
    vector: Sequence[float],
    *,
    field_name: str,
    annotation_name: str = "behavior_distance",
) -> Any:
    """Devuelve un queryset anotado y ordenado por distancia comportamental."""
    expression = cosine_distance_expression(field_name, vector)
    return queryset.annotate(**{annotation_name: expression}).order_by(annotation_name)


__all__ = [
    "BEHAVIOR_VECTOR_DIMENSIONS",
    "annotate_cosine_distance",
    "build_behavior_vector",
    "cosine_distance",
    "cosine_distance_expression",
    "normalize_l2",
]
