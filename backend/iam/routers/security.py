"""Endpoints de gestión de IPs bloqueadas (``BannedIP``)."""

from __future__ import annotations

from django.http import HttpRequest
from ninja import Router
from ninja.errors import HttpError

from iam.models import BannedIP
from iam.notifier import coords_for_location
from iam.schemas import BannedIPOut

router = Router(tags=["security"])


@router.get("/security/banned-ips", response=list[BannedIPOut])
async def list_banned_ips(request: HttpRequest) -> list[BannedIPOut]:
    """Lista las IPs con bloqueo activo, más recientes primero."""
    items: list[BannedIPOut] = []
    async for banned in BannedIP.objects.filter(is_active=True):
        lat, lon = coords_for_location(banned.country, banned.city)
        items.append(
            BannedIPOut(
                ip_address=banned.ip_address,
                country=banned.country,
                city=banned.city,
                isp=banned.isp,
                lat=lat,
                lon=lon,
                reason=banned.reason,
                risk_score=banned.risk_score,
                banned_at=banned.banned_at,
                is_active=banned.is_active,
            )
        )
    return items


@router.delete("/security/banned-ips/{ip_address}")
async def delete_banned_ip(request: HttpRequest, ip_address: str) -> dict:
    """Elimina el bloqueo de ``ip_address``. Devuelve 404 si no existía."""
    deleted, _ = await BannedIP.objects.filter(ip_address=ip_address).adelete()
    if not deleted:
        raise HttpError(404, "IP no encontrada en la lista de bloqueo.")
    return {"deleted": True, "ip_address": ip_address}


__all__ = ["router"]
