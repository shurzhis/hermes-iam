"""Utilidades HTTP compartidas por los routers de ``iam``."""

from django.http import HttpRequest


def client_ip(request: HttpRequest) -> str | None:
    """
    IP de origen del cliente: primer salto de ``X-Forwarded-For`` o
    ``REMOTE_ADDR``. Devuelve ``None`` si no se puede determinar.
    """
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return request.META.get("REMOTE_ADDR") or None


__all__ = ["client_ip"]
