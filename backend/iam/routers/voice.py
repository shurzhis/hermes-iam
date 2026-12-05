"""POST /voice/transcribe (alias /api/iam/voice/transcribe) — voz a texto.

Recibe audio por ``multipart/form-data`` (campo ``audio``) y lo transcribe
con Groq Whisper (``whisper-large-v3-turbo``, ``language="es"``) usando la
llave de entorno ``GROQ_API_KEY``. Devuelve ``{"text": str}``.

Reglas duras:

- El archivo NUNCA se guarda: se lee a memoria (``UploadedFile.read`` vía
  ``asyncio.to_thread`` para no bloquear el event loop), viaja a Groq por
  ``httpx`` y se descarta. No hay telemetría ni hallazgos: la transcripción
  no es un evento del contrato ``evaluate_iam_event``.
- Se valida el tipo (``audio/*`` y contenedores de grabación) y el tamaño
  (límite de 25 MB de Groq) ANTES de emitir tráfico.
- Sin ``GROQ_API_KEY`` el servicio responde 503 (no configurado); los
  fallos de red o respuestas no válidas de Groq se degradan a 502 sin
  propagar detalles del proveedor.
"""

from __future__ import annotations

import asyncio
import logging
import os

import httpx
from django.http import HttpRequest
from ninja import File, Router, UploadedFile
from ninja.errors import HttpError

from iam.schemas import VoiceTranscribeOut

logger = logging.getLogger(__name__)

router = Router()

#: API de transcripciones de Groq (compatible con OpenAI).
_GROQ_TRANSCRIPTIONS_URL = "https://api.groq.com/openai/v1/audio/transcriptions"
_GROQ_MODEL = "whisper-large-v3-turbo"
_GROQ_LANGUAGE = "es"

#: Límite de tamaño de audio de Groq (25 MB).
_MAX_AUDIO_BYTES = 25 * 1024 * 1024
#: La transcripción de un archivo grande puede tardar; conexión rápida,
#: lectura generosa.
_REQUEST_TIMEOUT = httpx.Timeout(90.0, connect=10.0)

#: Contenedores de grabación admitidos además de ``audio/*`` (MediaRecorder
#: y equivalentes envían así sus blobs).
_EXTRA_ALLOWED_CONTENT_TYPES = frozenset(
    {"video/mp4", "video/webm", "application/ogg"}
)

#: Extensiones que Groq/OpenAI saben decodificar por el nombre del archivo.
_AUDIO_EXTENSIONS = frozenset(
    {".webm", ".wav", ".mp3", ".m4a", ".mp4", ".ogg", ".opus", ".flac", ".aac"}
)

#: Filename de respaldo cuando el cliente manda un blob sin extensión:
#: el formato se deduce del Content-Type.
_CONTENT_TYPE_FILENAME = {
    "audio/webm": "audio.webm",
    "audio/wav": "audio.wav",
    "audio/x-wav": "audio.wav",
    "audio/wave": "audio.wav",
    "audio/mpeg": "audio.mp3",
    "audio/mp3": "audio.mp3",
    "audio/mp4": "audio.m4a",
    "audio/x-m4a": "audio.m4a",
    "audio/m4a": "audio.m4a",
    "audio/ogg": "audio.ogg",
    "audio/flac": "audio.flac",
    "audio/x-flac": "audio.flac",
    "audio/aac": "audio.aac",
    "application/ogg": "audio.ogg",
    "video/webm": "audio.webm",
    "video/mp4": "audio.mp4",
}


def _groq_filename(upload_name: str | None, content_type: str) -> str | None:
    """Filename con extensión decodificable: la del cliente o la mapeada."""
    name = (upload_name or "").strip()
    if name:
        stem, extension = os.path.splitext(name)
        if stem and extension.lower() in _AUDIO_EXTENSIONS:
            return name
    return _CONTENT_TYPE_FILENAME.get(content_type)


async def _groq_transcribe(
    content: bytes, filename: str, content_type: str
) -> str:
    """Transcribe ``content`` con Groq Whisper y devuelve el texto plano.

    Lee ``GROQ_API_KEY`` en cada llamada (nunca en import time, para que el
    arranque no dependa de la variable). Falla como ``HttpError`` 503/502,
    sin propagar detalles del proveedor hacia el cliente.
    """
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        raise HttpError(503, "Servicio de voz no configurado: falta GROQ_API_KEY.")

    files = {
        "file": (filename, content, content_type or "application/octet-stream")
    }
    data = {"model": _GROQ_MODEL, "language": _GROQ_LANGUAGE}
    try:
        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT) as client:
            response = await client.post(
                _GROQ_TRANSCRIPTIONS_URL,
                files=files,
                data=data,
                headers={"Authorization": f"Bearer {api_key}"},
            )
    except httpx.HTTPError as exc:
        logger.warning("Fallo de red hacia Groq Whisper: %s", exc)
        raise HttpError(
            502, "No se pudo contactar al servicio de transcripción."
        ) from exc

    if response.status_code != 200:
        logger.warning(
            "Groq Whisper respondió HTTP %s para el audio recibido.",
            response.status_code,
        )
        raise HttpError(
            502,
            f"El servicio de transcripción respondió HTTP {response.status_code}.",
        )
    try:
        text = response.json().get("text")
    except ValueError as exc:
        raise HttpError(
            502, "Respuesta inválida del servicio de transcripción."
        ) from exc
    if not isinstance(text, str):
        raise HttpError(502, "Respuesta inválida del servicio de transcripción.")
    return text


@router.post(
    "/api/iam/voice/transcribe",
    response=VoiceTranscribeOut,
    include_in_schema=False,
)
@router.post(
    "/voice/transcribe",
    response=VoiceTranscribeOut,
    summary="Transcribir audio a texto (Groq Whisper)",
    description=(
        "Recibe multipart/form-data con el campo `audio` y lo transcribe "
        "con Groq Whisper (whisper-large-v3-turbo, language='es') usando "
        "GROQ_API_KEY. Responde {\"text\": str}. El archivo nunca se "
        "guarda: se lee en memoria, viaja a Groq y se descarta; tampoco se "
        "persiste telemetría. Sin GROQ_API_KEY responde 503."
    ),
)
async def transcribe(
    request: HttpRequest, audio: UploadedFile = File(...)
) -> VoiceTranscribeOut:
    content_type = (audio.content_type or "").strip().lower()
    if content_type and not (
        content_type.startswith("audio/")
        or content_type in _EXTRA_ALLOWED_CONTENT_TYPES
    ):
        raise HttpError(
            422,
            f"El campo 'audio' debe ser un archivo de audio (recibido: {content_type}).",
        )
    filename = _groq_filename(audio.name, content_type)
    if filename is None:
        raise HttpError(
            422,
            "No se pudo determinar el formato del audio: aporta un filename "
            "con extensión de audio o un Content-Type de audio.",
        )

    # Corte temprano por tamaño sin leer el contenido.
    size = getattr(audio, "size", None)
    if size is not None and size > _MAX_AUDIO_BYTES:
        raise HttpError(413, "El audio supera el límite de 25 MB de Groq.")

    # Lectura íntegra en memoria (nunca a disco) y liberación del upload.
    try:
        content = await asyncio.to_thread(audio.read)
        if not content:
            raise HttpError(422, "El archivo de audio está vacío.")
        if len(content) > _MAX_AUDIO_BYTES:
            raise HttpError(413, "El audio supera el límite de 25 MB de Groq.")
        text = await _groq_transcribe(content, filename, content_type)
    finally:
        await asyncio.to_thread(audio.close)

    return VoiceTranscribeOut(text=text)


__all__ = ["router"]
