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


def get_client_ip(request: HttpRequest) -> str | None:
    """
    IP de origen del cliente confiando en ``X-Forwarded-For`` solo detrás de
    un proxy local.

    La primera IP de ``HTTP_X_FORWARDED_FOR`` se usa únicamente cuando la
    conexión directa proviene de loopback (``REMOTE_ADDR == "127.0.0.1"``);
    en cualquier otro caso se devuelve ``REMOTE_ADDR`` para no permitir que
    un cliente remoto falsifique su origen.
    """
    remote_addr = request.META.get("REMOTE_ADDR") or None
    if remote_addr == "127.0.0.1":
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return remote_addr


async def is_ip_banned(ip_address: str | None) -> bool:
    """``True`` si la IP está registrada como bloqueo activo en ``BannedIP``."""
    if not ip_address:
        return False
    from iam.models import BannedIP

    return await BannedIP.objects.filter(
        ip_address=ip_address, is_active=True
    ).aexists()


__all__ = ["client_ip", "get_client_ip", "is_ip_banned"]
