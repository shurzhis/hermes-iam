"""
Middleware CORS para el frontend de desarrollo (Vite, http://localhost:5173).

Implementación propia y mínima (dual sync/async, patrón de
``django.contrib.auth.middleware.RemoteUserMiddleware``) porque
``django-cors-headers`` no está en ``pyproject.toml`` y está prohibido añadir
dependencias. Orígenes configurables vía ``settings.CORS_ALLOWED_ORIGINS``
(coma-separados en la variable de entorno ``CORS_ALLOWED_ORIGINS``).
"""

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.conf import settings
from django.http import HttpRequest, HttpResponse

_ALLOWED_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
_ALLOWED_HEADERS = "Authorization, Content-Type, X-Api-Key, X-Api-Token, X-Admin-Token, X-Auth-Token"


class HermesCorsMiddleware:
    sync_capable = True
    async_capable = True

    def __init__(self, get_response):
        self.get_response = get_response
        self.is_async = iscoroutinefunction(get_response)
        if self.is_async:
            markcoroutinefunction(self)
        self.allowed_origins = frozenset(getattr(settings, "CORS_ALLOWED_ORIGINS", ()))

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if self.is_async:
            return self.__acall__(request)
        preflight = self._preflight_response(request)
        if preflight is not None:
            return preflight
        response = self.get_response(request)
        self._apply_cors_headers(request, response)
        return response

    async def __acall__(self, request: HttpRequest) -> HttpResponse:
        preflight = self._preflight_response(request)
        if preflight is not None:
            return preflight
        response = await self.get_response(request)
        self._apply_cors_headers(request, response)
        return response

    def _preflight_response(self, request: HttpRequest) -> HttpResponse | None:
        """Corta el OPTIONS de preflight SOLO para orígenes permitidos."""
        if request.method != "OPTIONS":
            return None
        origin = request.headers.get("Origin", "")
        if origin not in self.allowed_origins:
            return None
        if not request.headers.get("Access-Control-Request-Method"):
            return None
        response = HttpResponse(status=204)
        self._set_cors_headers(response, origin)
        return response

    def _apply_cors_headers(self, request: HttpRequest, response: HttpResponse) -> None:
        origin = request.headers.get("Origin", "")
        if origin in self.allowed_origins:
            self._set_cors_headers(response, origin)

    @staticmethod
    def _set_cors_headers(response: HttpResponse, origin: str) -> None:
        response["Access-Control-Allow-Origin"] = origin
        response["Access-Control-Allow-Methods"] = _ALLOWED_METHODS
        response["Access-Control-Allow-Headers"] = _ALLOWED_HEADERS
        response["Access-Control-Max-Age"] = "86400"
        response["Vary"] = "Origin"


__all__ = ["HermesCorsMiddleware"]
