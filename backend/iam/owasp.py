"""
Soporte vectorial de conocimiento OWASP para ``iam`` (RAG ligero con pgvector).

Contenido del módulo:

- Dataset canónico: los 10 controles del **OWASP Top 10:2025** (A01:2025 a
  A10:2025) y los 10 del **OWASP Top 10 for LLM Applications 2026**
  (LLM01:2026 a LLM10:2026), con descripciones y guías de remediación
  concretas. Se siembran con ``python manage.py seed_owasp``.
- ``build_text_embedding`` / ``build_weighted_embedding``: generador
  **determinista** de embeddings de texto de 384 dimensiones basado en
  feature hashing con BLAKE2b (unigramas y bigramas, acumulación positiva).
  Reutiliza la infraestructura determinista de ``hermes_engine.behavior``
  (``normalize_l2`` y el paquete de anotación ``annotate_cosine_distance``)
  mediante import perezoso, con un fallback local idéntico si el motor no
  está disponible — el mismo patrón resiliente de
  ``iam.engine_client.build_user_embedding``.
- ``build_chunk_embedding``: composición por secciones ponderadas para los
  controles del dataset (identidad y keywords pesan más que descripción y
  guía, y el cuerpo largo solo aporta unigramas), lo que maximiza la señal
  discriminatoria frente al ruido de colisiones del hashing.
- ``search_owasp_context``: búsqueda semántica sobre
  ``OwaspKnowledgeChunk.embedding`` ordenada por ``CosineDistance``.

El embedding NUNCA depende de redes ni LLMs: el mismo texto produce
siempre el mismo vector (reproducible entre procesos, entornos y
despliegues), en línea con la filosofía de
``hermes_engine/behavior.py``.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple, TypedDict

from pgvector.django import CosineDistance

logger = logging.getLogger(__name__)

#: Dimensionalidad del embedding de conocimiento. Coincide con el generador
#: determinista del proyecto (``hermes_engine.behavior.BEHAVIOR_VECTOR_DIMENSIONS``).
OWASP_EMBEDDING_DIMENSIONS = 384

#: Nombre oficial del estándar web (valor del campo ``standard``).
STANDARD_WEB_2025 = "OWASP Top 10:2025"

#: Nombre oficial del estándar para aplicaciones LLM.
STANDARD_LLM_2026 = "OWASP Top 10 for LLM Applications 2026"

#: Estándar de las vulnerabilidades explotadas sincronizadas desde CISA KEV
#: (``python manage.py sync_threat_intel`` / POST /threat-intel/sync).
STANDARD_CISA_KEV = "CISA KEV"

# ---------------------------------------------------------------------------
# Generador determinista de embeddings de texto (384 dimensiones).
# ---------------------------------------------------------------------------

#: Tokens admitidos: secuencias alfanuméricas de 2+ caracteres.
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")

#: Palabras funcionales ES/EN que no discriminan entre controles.
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was",
        "were", "you", "your", "not", "any", "can", "will", "into", "than",
        "then", "when", "must", "all", "its", "has", "have", "been", "of",
        "or", "as", "an", "is", "it", "be", "on", "at", "we", "by", "no",
        "un", "si", "ya", "tras", "cada", "solo", "todo", "todos", "toda",
        "todas", "otro", "otra", "their", "there", "also", "may", "might",
        "should", "would", "could", "does", "did", "done", "que", "de",
        "la", "el", "en", "los", "las", "del", "por", "con", "para",
        "como", "es", "son", "se", "su", "sus", "lo", "al", "una", "uno",
        "unas", "unos", "mas", "muy", "sin", "entre", "sobre",
    }
)

#: Peso de los unigramas y de los bigramas en la acumulación de features.
_UNIGRAM_WEIGHT = 1.0
_BIGRAM_WEIGHT = 1.5

#: Pesos por sección al vectorizar un control del dataset. La identidad
#: (código + estándar + título) y las keywords son señal CURADA y pesan más;
#: descripción y guía aportan vocabulario de consulta, pero son texto largo
#: que diluye el vector y multiplica las colisiones intra-documento, así que
#: pesan mucho menos.
_SECTION_WEIGHT_IDENTITY = 1.5
_SECTION_WEIGHT_KEYWORDS = 1.5
_SECTION_WEIGHT_BODY = 0.4

#: Un token del cuerpo (descripción/guía) solo se indexa si aparece en los
#: cuerpos de como máximo este número de controles: los términos comunes
#: del corpus (``datos``, ``seguridad``, ``modelo``...) no discriminan entre
#: controles y solo elevan el suelo de colisiones sobre 384 slots.
_MAX_BODY_DOCUMENT_FREQUENCY = 6

# Cache del import perezoso de hermes_engine.behavior (None = no probado,
# False = no disponible; ver ``iam.engine_client``).
_behavior_module: Any = None
_behavior_unavailable = False


def _load_behavior_module() -> Any:
    """Devuelve ``hermes_engine.behavior`` o ``None`` (import perezoso, cacheado)."""
    global _behavior_module, _behavior_unavailable
    if _behavior_module is not None:
        return _behavior_module
    if _behavior_unavailable:
        return None
    try:
        from hermes_engine import behavior
    except ImportError:
        _behavior_unavailable = True
        logger.warning(
            "hermes_engine.behavior no está disponible; iam.owasp usa su "
            "fallback local determinista de normalización y distancia."
        )
        return None
    _behavior_module = behavior
    return behavior


def _normalize_l2(vector: Sequence[float]) -> list[float]:
    """
    Norma euclídea uno. Reutiliza ``hermes_engine.behavior.normalize_l2``
    (el mismo del generador determinista de 384 dimensiones del proyecto);
    si el motor no está disponible o su dimensionalidad divergió, aplica un
    fallback local con matemática idéntica.
    """
    values = [float(component) for component in vector]
    behavior = _load_behavior_module()
    if behavior is not None and len(values) == OWASP_EMBEDDING_DIMENSIONS:
        try:
            return behavior.normalize_l2(values)
        except (ValueError, TypeError):
            logger.warning(
                "normalize_l2 del motor rechazó el vector; se normaliza "
                "localmente en iam.owasp."
            )
    norm = math.sqrt(math.fsum(component * component for component in values))
    if norm == 0.0:
        raise ValueError("No se puede normalizar un vector cero.")
    return [component / norm for component in values]


def _tokens(text: str) -> list[str]:
    """
    Tokeniza: minúsculas, sin acentos (NFKD), sin palabras funcionales.

    Además pliega plurales (``agentes`` → ``agente``, ``pipelines`` →
    ``pipeline``): el desplegado es determinista y se aplica a ambos lados
    (consulta y control), así que las variantes morfológicas más comunes
    ES/EN colisionan en el mismo slot del embedding.
    """
    decomposed = unicodedata.normalize("NFKD", text.lower())
    plain = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return [
        token[:-1] if token.endswith("s") and len(token) > 3 else token
        for token in _TOKEN_RE.findall(plain)
        if token not in _STOPWORDS
    ]


class EmbeddingSection(NamedTuple):
    """
    Sección de texto ponderada para ``build_weighted_embedding``.

    - ``text``:       contenido a vectorizar;
    - ``weight``:     multiplicador de la contribución de sus features;
    - ``use_bigrams``: si añade bigramas (frases). Se desactiva para cuerpos
      largos (descripción/guía): aportan vocabulario de consulta sin
      multiplicar el ruido de colisiones del hashing;
    - ``max_df``:     si se define, descarta los tokens presentes en los
      cuerpos de más de ``max_df`` controles del dataset (poda de términos
      comunes del corpus; ver ``_body_document_frequencies``);
    - ``phrase_separator``: si se define, el texto se parte en frases y los
      bigramas SOLO se forman dentro de cada frase. Evita bigramas basura
      en las fronteras (``modeling modelado``) que ocupan slots con peso
      pleno de keyword y envenenan colisiones arbitrarias;
    - ``restrict_to_vocabulary``: si es ``True``, descarta los tokens que
      el dataset no indexa (ver ``_indexed_vocabulary``). Se activa solo
      para CONSULTAS: token fuera de vocabulario = ruido puro.
    """

    text: str
    weight: float = 1.0
    use_bigrams: bool = True
    max_df: int | None = None
    phrase_separator: str | None = None
    restrict_to_vocabulary: bool = False


def build_weighted_embedding(sections: Sequence[EmbeddingSection]) -> list[float]:
    """
    Embedding **determinista** de 384 dimensiones desde secciones ponderadas.

    Técnica base: feature hashing con BLAKE2b sobre unigramas (peso 1.0) y
    bigramas (peso 1.5) de cada sección, con **acumulación positiva** en el
    slot ``digest % 384``. La acumulación sin signo es deliberada para
    ranking sobre un corpus fijo:

    - una coincidencia genuina (query y control comparten término) NUNCA
      puede cancelarse por colisión intra-documento, como sí ocurre con el
      truco clásico de signos;
    - las colisiones añaden un suelo positivo casi uniforme entre controles,
      que desplaza las similitudes pero preserva el orden por señal.

    El vector final se normaliza a norma L2 uno con la misma función del
    generador determinista del proyecto (``hermes_engine.behavior.normalize_l2``).

    Garantías:

    - determinista: sin red, sin LLM, sin semillas aleatorias de proceso
      (BLAKE2b, nunca ``hash()`` nativo que se sala por proceso);
    - total: cualquier entrada (incluso vacía o solo símbolos) produce un
      vector válido de norma uno y 384 dimensiones.
    """
    dimensions = OWASP_EMBEDDING_DIMENSIONS
    vector = [0.0] * dimensions

    for section in sections:
        weight = float(section.weight)
        if weight == 0.0:
            continue
        if section.phrase_separator is None:
            segments = [str(section.text)]
        else:
            segments = [
                segment
                for segment in str(section.text).split(section.phrase_separator)
                if segment.strip()
            ]
        for segment in segments:
            tokens = _tokens(segment)
            if not tokens:
                continue
            if section.restrict_to_vocabulary:
                vocabulary = _indexed_vocabulary()
                tokens = [token for token in tokens if token in vocabulary]
                if not tokens:
                    continue
            if section.max_df is not None:
                frequencies = _body_document_frequencies()
                tokens = [
                    token
                    for token in tokens
                    if frequencies.get(token, 0) <= section.max_df
                ]
                if not tokens:
                    continue
            features: list[tuple[str, float]] = [
                (token, _UNIGRAM_WEIGHT) for token in tokens
            ]
            if section.use_bigrams:
                features.extend(
                    (f"{left} {right}", _BIGRAM_WEIGHT)
                    for left, right in zip(tokens, tokens[1:])
                )
            for feature, base_weight in features:
                digest = hashlib.blake2b(
                    feature.encode("utf-8"), digest_size=16
                ).digest()
                index = int.from_bytes(digest[:8], "big") % dimensions
                vector[index] += base_weight * weight

    if not any(vector):
        # Entrada sin tokens reconocibles (p. ej. solo símbolos): masa
        # determinista en una única dimensión para garantizar vector no nulo.
        joined = "\n".join(str(section.text) for section in sections)
        digest = hashlib.blake2b(joined.encode("utf-8"), digest_size=16).digest()
        vector[int.from_bytes(digest[:8], "big") % dimensions] = 1.0

    return _normalize_l2(vector)


def build_text_embedding(text: str) -> list[float]:
    """
    Embedding **determinista** de 384 dimensiones para texto libre.

    Caso uniforme de ``build_weighted_embedding``: todo el texto con peso
    1.0 y bigramas activados. Es la puerta de entrada para vectorizar
    texto arbitrario sin conocimiento del dataset.
    """
    return build_weighted_embedding([EmbeddingSection(str(text), 1.0, True)])


def build_query_embedding(text: str) -> list[float]:
    """
    Embedding determinista para una CONSULTA contra la base OWASP.

    Como ``build_text_embedding``, pero restringido al vocabulario indexado
    (``_indexed_vocabulary``): un token que ningún control indexa no puede
    aportar señal, solo ruido de colisiones, así que se elimina antes de
    normalizar y la norma de la consulta se concentra en los términos que
    sí discriminan.
    """
    return build_weighted_embedding(
        [EmbeddingSection(str(text), 1.0, True, None, None, True)]
    )


# ---------------------------------------------------------------------------
# Dataset canónico OWASP (fuente de seed_owasp).
# ---------------------------------------------------------------------------


class OwaspChunkData(TypedDict):
    """Estructura de cada control del dataset (``keywords`` solo alimenta el embedding)."""

    code: str
    standard: str
    title: str
    description: str
    remediation_guide: str
    keywords: tuple[str, ...]


OWASP_TOP_10_2025: tuple[OwaspChunkData, ...] = (
    {
        "code": "A01:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Broken Access Control",
        "description": (
            "Los usuarios actúan fuera de los permisos previstos: acceso a "
            "recursos ajenos por identificador predecible (IDOR), escalada "
            "de privilegios, CORS abierto, endpoints administrativos sin "
            "autenticación o claims de rol manipulados en el JWT. El fallo "
            "de fondo es confiar en datos del cliente para decisiones de "
            "autorización."
        ),
        "remediation_guide": (
            "- Aplica denegación por defecto (default deny) en cada endpoint "
            "de Django Ninja: valida sesión y rol en el servidor, nunca solo "
            "en el frontend.\n"
            "- Verifica la propiedad de cada objeto en la propia consulta "
            "(filtra por user_id) en lugar de confiar en el pk que envía el "
            "cliente (mitiga IDOR).\n"
            "- Valida los claims del JWT en el servidor con PyJWT y "
            "algoritmos fijos (HS256); nunca aceptes roles declarados por el "
            "cliente.\n"
            "- Añade tests automatizados de autorización por rol (anónimo, "
            "básico, admin) para cada endpoint expuesto.\n"
            "- Monitorea ráfagas de 403/404 con la misma identidad o IP: son "
            "sondeos de control de acceso y deben disparar alertas."
        ),
        "keywords": (
            "broken access control",
            "control de acceso",
            "idor",
            "privilege escalation",
            "escalada de privilegios",
            "authorization",
            "autorizacion",
            "default deny",
            "cors",
            "jwt role",
        ),
    },
    {
        "code": "A02:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Security Misconfiguration",
        "description": (
            "La aplicación se despliega con configuración insegura: DEBUG "
            "activo en producción, SECRET_KEY por defecto, credenciales de "
            "BD o buckets sin rotar, endpoints de documentación expuestos, "
            "cabeceras de seguridad ausentes o permisos excesivos en "
            "servicios. Cada cambio no auditado amplía la superficie de "
            "ataque."
        ),
        "remediation_guide": (
            "- Separa la configuración por entorno y revísala en CI: "
            "DEBUG=False, ALLOWED_HOSTS explícitos y credenciales solo desde "
            "variables de entorno o un gestor de secretos.\n"
            "- Deshabilita o protege con autenticación los endpoints de "
            "documentación y diagnóstico en producción.\n"
            "- Añade cabeceras de seguridad (HSTS, X-Content-Type-Options, "
            "CSP) desde middleware y rechaza métodos HTTP innecesarios.\n"
            "- Ejecuta reglas de configuración con Semgrep y Gitleaks en CI "
            "para detectar secretos commiteados y defaults peligrosos.\n"
            "- Aplica menor privilegio a las credenciales de infraestructura "
            "(BD, S3, usuarios IAM) y rótalas con periodicidad definida."
        ),
        "keywords": (
            "security misconfiguration",
            "configuracion insegura",
            "hardening",
            "debug true",
            "secret key",
            "default credentials",
            "cabeceras de seguridad",
            "hsts",
            "csp",
        ),
    },
    {
        "code": "A03:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Software Supply Chain Failures",
        "description": (
            "La cadena de suministro compromete la aplicación: dependencias "
            "con CVEs conocidos, paquetes typosquatting, imágenes base "
            "alteradas, pipelines CI/CD con tokens sobre-permisionados o "
            "artefactos desplegados sin verificación de integridad. El código "
            "propio puede ser correcto y quedar comprometido por un eslabón "
            "externo."
        ),
        "remediation_guide": (
            "- Bloquea versiones exactas con lockfile (uv.lock) y audita "
            "dependencias en cada build (pip-audit / uv audit / Dependabot).\n"
            "- Genera un SBOM (CycloneDX) por release y firma los artefactos "
            "de despliegue, verificando su hash en producción.\n"
            "- Minimiza y expira los tokens del pipeline CI/CD; prohibido el "
            "uso de credenciales de largo plazo en runners.\n"
            "- Verifica checksums de imágenes base y paquetes antes de "
            "instalarlos; usa registros espejo privados para dependencias "
            "críticas.\n"
            "- Pasa cada actualización mayor de dependencia por tests de "
            "regresión antes de promoverla a producción."
        ),
        "keywords": (
            "software supply chain",
            "cadena de suministro",
            "dependency confusion",
            "typosquatting",
            "sbom",
            "cve",
            "lockfile",
            "ci cd",
            "artifact signing",
        ),
    },
    {
        "code": "A04:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Cryptographic Failures",
        "description": (
            "Los datos sensibles circulan o reposan sin protección "
            "criptográfica adecuada: TLS ausente u obsoleto, algoritmos "
            "rotos (MD5, SHA1, DES), claves y secretos hardcodeados en el "
            "repositorio, contraseñas sin hash adaptativo o IVs reutilizados "
            "en cifrado simétrico."
        ),
        "remediation_guide": (
            "- Exige TLS 1.2+ en todos los saltos con HSTS activo; rechaza "
            "conexiones HTTP en el borde.\n"
            "- Usa hashes adaptativos para contraseñas (Argon2/bcrypt; en "
            "Django configura PASSWORD_HASHERS) y nunca cifrado reversible.\n"
            "- Cifra en reposo los campos sensibles con AES-GCM e IV único "
            "por mensaje; gestiona las claves en un KMS/Vault, nunca en el "
            "código.\n"
            "- Detecta secretos commiteados con Gitleaks/Semgrep en "
            "pre-commit y CI, y rótalos de inmediato si se filtran.\n"
            "- Elimina algoritmos y longitudes de clave obsoletos (MD5, "
            "SHA1, DES, RSA menores a 2048 bits) de todo el stack."
        ),
        "keywords": (
            "cryptographic failures",
            "fallos criptograficos",
            "cifrado",
            "encryption",
            "hash",
            "argon2",
            "bcrypt",
            "aes gcm",
            "kms",
            "secrets hardcoded",
            "iv reuse",
        ),
    },
    {
        "code": "A05:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Injection",
        "description": (
            "Datos no confiables se interpretan como código: SQL/NoSQL, "
            "comandos de SO, LDAP, plantillas o XSS en el navegador. Un "
            "input malicioso viaja desde formularios, APIs o incluso "
            "respuestas de LLM hasta un intérprete sin parametrizar."
        ),
        "remediation_guide": (
            "- Usa SIEMPRE consultas parametrizadas: ORM de Django o "
            "placeholders explícitos; prohibido concatenar cadenas en raw "
            "SQL.\n"
            "- Valida y acota la entrada en la frontera con esquemas "
            "Pydantic (Django Ninja) y tipos estrictos.\n"
            "- Ejecuta Semgrep con reglas de inyección (raw SQL, os.system, "
            "eval, format sobre cadenas) en cada push antes de mergear.\n"
            "- Escapa la salida según contexto en las plantillas y añade CSP "
            "como segunda barrera frente a XSS.\n"
            "- Invoca procesos del SO con listas de argumentos y "
            "shell=False; nunca pases input del usuario a comandos "
            "interpretables."
        ),
        "keywords": (
            "injection",
            "inyeccion",
            "inyección SQL",
            "sql injection",
            "xss",
            "command injection",
            "nosql",
            "parametrized queries",
            "sqlmap",
            "semgrep rules",
            # Vocabulario de código: los snippets auditados (Semgrep, chat,
            # sync KEV) se escriben en código, no en prosa; estos tokens
            # curados hacen que una consulta como "SELECT cursor.execute"
            # colisione con este control en el vocabulario indexado.
            "SELECT",
            "cursor.execute",
            "subprocess",
        ),
    },
    {
        "code": "A06:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Insecure Design",
        "description": (
            "El diseño del producto no considera amenazas: flujos de negocio "
            "sin límites (cupones reutilizables, reembolsos encadenados), "
            "ausencia de límites de confianza entre componentes o falta de "
            "historias de abuso. No es un bug de implementación: el código "
            "puede ser correcto y el diseño, explotable."
        ),
        "remediation_guide": (
            "- Modela amenazas (STRIDE) por épica y documenta los límites "
            "de confianza y los datos que cruzan cada frontera.\n"
            "- Escribe historias de abuso junto a cada historia de usuario y "
            "deriva controles concretos: límites, estados, idempotencia.\n"
            "- Diseña fail-safe: ante error o excepción el sistema debe "
            "terminar en el estado más seguro (bloquear la operación, no "
            "permitirla).\n"
            "- Añade validaciones de negocio del lado servidor (importe "
            "máximo, frecuencia, unicidad) que no dependan del cliente.\n"
            "- Revisa el diseño en PRs de arquitectura con checklist de "
            "seguridad antes de implementarlo."
        ),
        "keywords": (
            "insecure design",
            "diseno inseguro",
            "threat modeling",
            "modelado de amenazas",
            "stride",
            "abuse cases",
            "historias de abuso",
            "fail safe",
            "trust boundaries",
            "business logic",
            "reembolsos encadenados",
            "limites de negocio",
            "flujos de negocio abusables",
        ),
    },
    {
        "code": "A07:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Authentication Failures",
        "description": (
            "La gestión de identidades falla: MFA ausente, contraseñas por "
            "defecto o filtradas, sin límite de intentos (credential "
            "stuffing), sesiones y JWT sin revocación efectiva o "
            "recuperación de cuentas explotable. Los atacantes automatizan "
            "estos fallos a escala industrial con listas de credenciales "
            "robadas."
        ),
        "remediation_guide": (
            "- Exige MFA resistente a phishing (WebAuthn/TOTP) al menos para "
            "cuentas administradoras y operaciones sensibles.\n"
            "- Aplica límites de intentos con bloqueo progresivo por cuenta "
            "e IP; detecta credential stuffing (múltiples fallos sobre "
            "múltiples cuentas).\n"
            "- Emite JWT con exp corto (15 min), jti único y lista de "
            "revocación; revoca sesiones activas al detectar compromiso.\n"
            "- Compara contraseñas nuevas contra listas de filtraciones "
            "(API de haveibeenpwned o dataset local) y prohíbe las más "
            "comunes.\n"
            "- Haz la recuperación de cuenta con tokens de un solo uso de "
            "vida corta y notifica siempre al canal secundario."
        ),
        "keywords": (
            "authentication failures",
            "fallos de autenticacion",
            "mfa",
            "2fa",
            "credential stuffing",
            "robo de credenciales",
            "brute force",
            "fuerza bruta",
            "session revocation",
            "revocacion de sesiones",
            "rotar jwt",
            "jwt exp",
            "password policy",
            # Vocabulario de código: un JWT pegado en un snippet o en el chat
            # declara su cabecera tal cual; "alg: none" tokeniza a
            # unigrama "alg" + bigrama "alg none" contra este control.
            "alg: none",
        ),
    },
    {
        "code": "A08:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Software or Data Integrity Failures",
        "description": (
            "Código o datos se actualizan sin verificar su integridad: "
            "pipelines que despliegan artefactos no firmados, auto-updates "
            "sin verificación, deserialización insegura de objetos o "
            "clientes cuyos datos se asumen confiables sin validación. El "
            "atacante altera algo en tránsito o reposo y la aplicación lo "
            "ejecuta o acepta."
        ),
        "remediation_guide": (
            "- Firma todos los artefactos de build y verifica la firma "
            "antes de desplegar (cosign/sigstore o checksums verificados).\n"
            "- Trata los datos del cliente como no confiables: valida "
            "esquema y versión en cada payload antes de procesarlo.\n"
            "- Prohíbe la deserialización nativa (pickle/marshal) sobre "
            "datos externos; usa JSON con esquema estricto.\n"
            "- Aplica Subresource Integrity (SRI) a los assets web de "
            "terceros.\n"
            "- Despliega de forma gradual (canary) con verificación "
            "automática de integridad y rollback rápido."
        ),
        "keywords": (
            "integrity failures",
            "integridad",
            "deserialization",
            "deserializacion",
            "pickle",
            "unsigned artifacts",
            "artefactos sin firmar",
            "pipeline integridad",
            "auto update",
            "actualizaciones sin verificar",
            "sri",
            "subresource integrity",
        ),
    },
    {
        "code": "A09:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Security Logging and Alerting Failures",
        "description": (
            "Los eventos de seguridad no se registran, no se correlacionan "
            "o no generan alertas: auditoría ausente, logs sin retención "
            "suficiente, alertas que nadie atiende o logs que filtran "
            "secretos. Sin telemetría no hay detección ni forense, y los "
            "ataques avanzados pasan desapercibidos durante meses."
        ),
        "remediation_guide": (
            "- Registra con estructura los eventos clave (login, fallo de "
            "auth, cambio de rol, acceso al honeypot, ráfagas de 403) con "
            "correlation-id e identidad, IP y user-agent.\n"
            "- Nunca escribas secretos, tokens completos ni PII en logs: "
            "enmascara antes de emitir.\n"
            "- Configura alertas accionables en tiempo real (umbral de "
            "fallos por IP/usuario, uso de honeytokens) y ensáyalas con "
            "drills Purple Team.\n"
            "- Retén la telemetría de seguridad al menos 90 días y protégela "
            "frente a borrado (append-only/WORM).\n"
            "- Correlaciona la telemetría entre capas (app, BD, nube, SSH) "
            "en una línea de tiempo única por incidente."
        ),
        "keywords": (
            "logging failures",
            "alerting failures",
            "telemetria",
            "telemetry",
            "siem",
            "audit log",
            "auditoria",
            "retention",
            "correlation id",
            "honeypot",
            "missing logs",
        ),
    },
    {
        "code": "A10:2025",
        "standard": STANDARD_WEB_2025,
        "title": "Mishandling of Exceptional Conditions",
        "description": (
            "Los errores se gestionan mal: stack traces filtrados al "
            "cliente, excepciones que dejan estado inconsistente (sin "
            "rollback), controles de seguridad que fallan abierto o errores "
            "de dependencias ignorados. El atacante provoca excepciones "
            "deliberadas para sondear el sistema o desactivar controles."
        ),
        "remediation_guide": (
            "- Falla cerrado: si un control de seguridad (auth, "
            "autorización, motor de riesgo) lanza excepción, niega la "
            "operación y registra el incidente.\n"
            "- Devuelve errores genéricos al cliente (sin stack traces ni "
            "detalle interno) y loguea el detalle real con correlation-id.\n"
            "- Usa transacciones atómicas para operaciones multi-paso: "
            "cualquier excepción debe dejar la BD en estado consistente.\n"
            "- Añade timeouts y manejo explícito para cada dependencia "
            "externa (LLM, HTTP, BD) con degradación controlada.\n"
            "- Haz error-injection testing en staging para validar que las "
            "rutas de excepción son seguras."
        ),
        "keywords": (
            "exception handling",
            "excepciones",
            "fail open",
            "fail closed",
            "error handling",
            "stack trace",
            "rollback",
            "transacciones",
            "chaos engineering",
        ),
    },
)

OWASP_TOP_10_LLM_2026: tuple[OwaspChunkData, ...] = (
    {
        "code": "LLM01:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Prompt Injection",
        "description": (
            "Entrada del usuario (o contenido recuperado por RAG, "
            "respuestas de herramientas MCP y páginas web) altera el "
            "comportamiento del LLM: pisa las instrucciones del sistema, "
            "extrae secretos del contexto o fuerza llamadas a herramientas "
            "no previstas. La inyección puede ser directa (prompt del "
            "usuario) o indirecta (documento malicioso que el modelo lee)."
        ),
        "remediation_guide": (
            "- Separa instrucciones de datos: marca el contenido no "
            "confiable con delimitadores explícitos y trátalo siempre como "
            "dato, nunca como orden.\n"
            "- Restringe las herramientas disponibles (MCP/APIs) con "
            "allow-list y privilegios mínimos por caso de uso.\n"
            "- Valida la intención y la salida del LLM antes de ejecutar "
            "cualquier acción con efecto; humano en el loop para operaciones "
            "destructivas.\n"
            "- Filtra y detecta jailbreaks en la entrada y monitorea "
            "desviaciones de intención en la salida.\n"
            "- Aísla cada sesión de agente con presupuesto de pasos "
            "(recursion limit) para cortar cascadas de inyección encadenada."
        ),
        "keywords": (
            "prompt injection",
            "inyeccion de prompts",
            "jailbreak",
            "chatbot",
            "system prompt override",
            "ignora instrucciones del sistema",
            "pisa instrucciones",
            "indirect prompt injection",
            "herramientas no previstas",
            "rag instruction hijacking",
            "tool abuse",
            "mcp tools",
        ),
    },
    {
        "code": "LLM02:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Sensitive Information Disclosure",
        "description": (
            "El sistema LLM expone datos confidenciales en sus respuestas, "
            "logs o embeddings: PII de otros usuarios, secretos de "
            "infraestructura, claves API incluidas en el contexto o datos "
            "propietarios del negocio. Un pipeline sin minimización "
            "convierte el chat en un canal de fuga."
        ),
        "remediation_guide": (
            "- Minimiza el contexto: enmascara PII y secretos ANTES de "
            "enviar datos al modelo y no incluyas credenciales en prompts o "
            "system prompts.\n"
            "- Aplica DLP a la salida del LLM (detecta patrones de "
            "secretos/PII) y bloquea o redacta antes de responder.\n"
            "- Aísla los datos por tenant/usuario en la memoria y en el "
            "índice vectorial para evitar filtración cruzada.\n"
            "- Nunca loguees prompts crudos con datos sensibles; aplica las "
            "mismas máscaras que a la entrada.\n"
            "- Rota de inmediato cualquier secreto que haya podido alcanzar "
            "el contexto del modelo."
        ),
        "keywords": (
            "sensitive information disclosure",
            "fuga de datos",
            "data leakage",
            "pii",
            "secrets exposure",
            "dlp",
            "context minimization",
            "data masking",
            "enmascaramiento",
        ),
    },
    {
        "code": "LLM03:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Excessive Agency",
        "description": (
            "El sistema agéntico tiene demasiada autonomía, permisos o "
            "herramientas: puede ejecutar acciones destructivas de forma "
            "autónoma (borrar datos, desplegar, gastar) porque se le "
            "concedió acceso excesivo sin confirmación. Cuanta más agencia "
            "sin control, mayor el impacto de un prompt injection o de un "
            "error del modelo."
        ),
        "remediation_guide": (
            "- Concede privilegios mínimos al token/identidad del agente y "
            "usa allow-list de acciones en lugar de deny-list.\n"
            "- Exige confirmación humana para toda acción irreversible "
            "(borrado, transferencia, despliegue, gasto).\n"
            "- Limita el alcance y los parámetros de cada herramienta "
            "MCP/API expuesta al modelo.\n"
            "- Ejecuta las acciones del agente en sandbox con presupuesto de "
            "tiempo, dinero y pasos por sesión.\n"
            "- Registra y audita cada acción del agente con identidad, "
            "entrada y resultado para permitir reversión."
        ),
        "keywords": (
            "excessive agency",
            "agente autonomo",
            "autonomous agent",
            "least privilege",
            "human in the loop",
            "confirmacion humana",
            "tool permissions",
            "sandbox",
            "destructive actions",
        ),
    },
    {
        "code": "LLM04:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Supply Chain",
        "description": (
            "La cadena de suministro del sistema LLM introduce riesgos "
            "propios: modelos y pesos descargados de fuentes no verificadas, "
            "datasets o plugins comprometidos, paquetes del ecosistema LLM "
            "con typosquatting o gateways manipulados. Un eslabón alterado "
            "controla el comportamiento del modelo."
        ),
        "remediation_guide": (
            "- Descarga modelos y datasets solo de fuentes verificadas y "
            "valida hash/firma antes de cargarlos.\n"
            "- Genera AI-BOM (modelo, versión, datos, gateways) por release "
            "y mantén un inventario vivo de componentes de IA.\n"
            "- Audita plugins, conectores y MCP servers antes de "
            "integrarlos: revisa código, permisos y procedencia.\n"
            "- Pinea versiones de las librerías LLM (openai, langgraph, "
            "httpx) con lockfile y ejecuta SCA en CI.\n"
            "- Evalúa modelos y pesos externos en entornos controlados antes "
            "de promoverlos a producción."
        ),
        "keywords": (
            "llm supply chain",
            "cadena de suministro llm",
            "model weights",
            "ai bom",
            "plugin audit",
            "typosquatting llm",
            "model provenance",
            "gateway",
            "huggingface",
            "descargar modelos sin verificar",
            "descarga modelos sin verificar hash",
            "weights tampering",
        ),
    },
    {
        "code": "LLM05:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Data and Model Poisoning",
        "description": (
            "Los datos de entrenamiento, fine-tuning o el índice RAG se "
            "envenenan para introducir backdoors o sesgos operables: un "
            "documento malicioso indexado hace que el modelo responda con "
            "payloads inyectados en el momento adecuado. La integridad del "
            "pipeline de datos es un requisito de seguridad, no solo de "
            "calidad."
        ),
        "remediation_guide": (
            "- Registra procedencia y valida integridad (hash por shard) de "
            "todo dataset de entrenamiento, fine-tuning o ingesta RAG.\n"
            "- Pasa por cuarentena y revisión humana los datos externos "
            "antes de indexarlos o entrenar con ellos.\n"
            "- Evalúa el modelo con datasets adversariales y red teaming "
            "antes de cada promoción y tras cada reentrenamiento.\n"
            "- Monitorea drift de calidad y respuestas fuera de "
            "distribución para detectar comportamientos implantados.\n"
            "- Separa y versiona los datos por fuente/tenant para limitar "
            "el radio de un envenenamiento."
        ),
        "keywords": (
            "data poisoning",
            "model poisoning",
            "envenenamiento",
            "backdoor",
            "rag poisoning",
            "training data integrity",
            "fine tuning",
            "dataset quarantine",
            "adversarial evaluation",
            "drift",
        ),
    },
    {
        "code": "LLM06:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Unbounded Consumption",
        "description": (
            "La aplicación permite consumo ilimitado de recursos: bucles de "
            "agentes, respuestas infinitas, llamadas recursivas entre "
            "modelos o spam de prompts que derivan en denegación de servicio "
            "económico y facturas imprevistas. El atacante no necesita "
            "romper nada: basta con hacer que el sistema se consuma a sí "
            "mismo."
        ),
        "remediation_guide": (
            "- Aplica rate limits por usuario, IP y API key sobre los "
            "endpoints LLM y el copiloto conversacional.\n"
            "- Establece presupuesto por sesión: límite de tokens, de pasos "
            "de agente (recursion limit de LangGraph), de tiempo y de "
            "coste.\n"
            "- Corta respuestas excesivamente largas y fija timeouts en "
            "cada llamada al modelo y a las herramientas.\n"
            "- Cachea respuestas equivalentes y degrada con mensajería "
            "controlada al agotar la cuota.\n"
            "- Alerta sobre picos de consumo por identidad: son el primer "
            "indicio de abuso o DoS económico."
        ),
        "keywords": (
            "unbounded consumption",
            "consumo ilimitado",
            "dos economico",
            "rate limiting",
            "cuotas",
            "token budget",
            "recursion limit",
            "resource exhaustion",
            "bucles de agentes",
            "coste descontrolado",
            "respuestas infinitas",
            "denegacion de servicio",
        ),
    },
    {
        "code": "LLM07:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Misinformation",
        "description": (
            "El LLM genera contenido incorrecto, fabricado o desactualizado "
            "con total confianza: alucinaciones presentadas como hechos, "
            "citas inexistentes o datos de negocio erróneos. Cuando alguien "
            "decide en base a esa salida, la equivocación se convierte en "
            "incidente de seguridad, legal o reputacional."
        ),
        "remediation_guide": (
            "- Ancla las respuestas en RAG con fuentes verificables y "
            "exige citación de la evidencia usada.\n"
            "- Valida la salida contra datos de referencia en dominios "
            "críticos (salud, legal, finanzas) y bloquea afirmaciones no "
            "verificables.\n"
            "- Añade disclaimers y no delegues la decisión final en el "
            "modelo: el humano decide, el LLM sugiere.\n"
            "- Mide groundedness/factuality en evaluación continua (golden "
            "datasets) y en cada cambio de modelo o prompt.\n"
            "- Fecha y versiona el conocimiento recuperado para evitar "
            "respuestas con datos obsoletos."
        ),
        "keywords": (
            "misinformation",
            "desinformacion",
            "hallucination",
            "alucinaciones",
            "datos inventados",
            "citas falsas",
            "citas inexistentes",
            "contenido fabricado",
            "rag grounding",
            "factuality",
            "fact checking",
            "fake citations",
            "confabulation",
            "groundedness",
        ),
    },
    {
        "code": "LLM08:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Hidden Context Exposure",
        "description": (
            "El contexto oculto del sistema se filtra o reconstruye: system "
            "prompts con instrucciones y datos sensibles, razonamiento "
            "intermedio (chain-of-thought) accesible, memoria de sesión de "
            "otros usuarios o datos de prompts previos extraídos con "
            "consultas diseñadas. Lo que el modelo sabe acaba siendo "
            "visible."
        ),
        "remediation_guide": (
            "- No pongas secretos ni datos críticos en el system prompt: "
            "trátalo como información pública filtrable.\n"
            "- Minimiza el contexto sensible por turno y sanea la memoria "
            "entre sesiones y entre tenants.\n"
            "- No expongas ni persistas el razonamiento intermedio del "
            "modelo como parte de la respuesta o de logs accesibles.\n"
            "- Prueba la extracción con canarios: inserta marcadores únicos "
            "en el contexto y alerta si el modelo los devuelve.\n"
            "- Monitoriza patrones de consulta orientados a extraer el "
            "contexto (repetición y reformulación de las mismas preguntas)."
        ),
        "keywords": (
            "hidden context exposure",
            "system prompt leakage",
            "fuga del system prompt",
            "chain of thought leakage",
            "context extraction",
            "memoria de sesion",
            "canary markers",
            "razonamiento intermedio",
            "prompt leaking",
        ),
    },
    {
        "code": "LLM09:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Vector and Embedding Weaknesses",
        "description": (
            "El pipeline vectorial (ingesta, índice pgvector, búsqueda) se "
            "trata como infraestructura sin controles: documentos maliciosos "
            "con instrucciones ocultas se indexan, el índice mezcla datos de "
            "varios tenants permitiendo filtración por similitud o el vector "
            "store queda accesible sin autenticación. RAG sin control es "
            "una puerta trasera al modelo."
        ),
        "remediation_guide": (
            "- Valida y sanea cada documento antes de indexarlo: elimina "
            "instrucciones embebidas y marca el contenido como dato.\n"
            "- Aísla por tenant/usuario las colecciones y filtra por scope "
            "en cada búsqueda de similitud (nunca sobre índices ajenos).\n"
            "- Protege el vector store con la misma política de acceso que "
            "la BD: autenticación, menor privilegio y sin endpoints "
            "abiertos.\n"
            "- Registra hash de los documentos indexados y audita la ingesta "
            "para detectar alteraciones del índice.\n"
            "- Monitoriza consultas de similitud anómalas (barridos masivos "
            "de vecinos) y aplica rate limits sobre la búsqueda."
        ),
        "keywords": (
            "vector and embedding weaknesses",
            "vector store",
            "pgvector",
            "rag index",
            "embeddings poisoning",
            "tenant isolation",
            "filtros de scope",
            "similaridad cruzada",
            "vector database",
            "indice vectorial",
        ),
    },
    {
        "code": "LLM10:2026",
        "standard": STANDARD_LLM_2026,
        "title": "Improper Output Handling",
        "description": (
            "La salida del LLM fluye directamente a intérpretes o al "
            "navegador sin validar: respuestas renderizadas como HTML/JS "
            "(XSS), markdown inyectado al DOM, llamadas a herramientas que "
            "construyen SQL o comandos del SO, o URLs generadas por el "
            "modelo que se solicitan sin filtro (SSRF). El modelo escribe lo "
            "que el atacante diseñó."
        ),
        "remediation_guide": (
            "- Trata TODA salida del LLM como entrada no confiable: valida, "
            "sanea y estructura antes de usarla.\n"
            "- Nunca interpolés la respuesta del modelo en SQL, shell o "
            "código: pásala por esquemas Pydantic y consultas "
            "parametrizadas.\n"
            "- Sanea markdown/HTML generado (allow-list de etiquetas y "
            "atributos) antes de renderizarlo en el frontend.\n"
            "- Valida las URLs que genera el modelo antes de solicitarlas: "
            "esquema, host y puerto permitidos (mitiga SSRF).\n"
            "- Usa CSP estricta en las vistas que renderizan contenido "
            "generado por IA, como capa extra frente a XSS."
        ),
        "keywords": (
            "improper output handling",
            "salida del llm",
            "xss from llm",
            "markdown sanitization",
            "markdown inyectado",
            "scripts en el dom",
            "renderizar contenido generado",
            "dompurify",
            "ssrf",
            "tool calling validation",
            "output validation",
            "schema validation pydantic",
        ),
    },
)

#: Dataset completo que siembra ``seed_owasp`` (20 controles).
OWASP_KNOWLEDGE_DATASET: tuple[OwaspChunkData, ...] = (
    OWASP_TOP_10_2025 + OWASP_TOP_10_LLM_2026
)


#: Frecuencia documental (en cuerpos del dataset) cacheada en el proceso.
_body_df_cache: dict[str, int] | None = None

#: Vocabulario indexado (identidad + keywords + cuerpos podados) cacheado.
_vocabulary_cache: frozenset[str] | None = None


def _indexed_vocabulary() -> frozenset[str]:
    """
    Tokens que realmente ocupan slots en los embeddings de los controles.

    = tokens de las secciones CURADAS (identidad + keywords, sin poda) más
    los tokens de los CUERPOS que sobreviven la poda por frecuencia
    documental (df <= ``_MAX_BODY_DOCUMENT_FREQUENCY``). Determinista.

    ``search_owasp_context`` restringe la consulta a este vocabulario: un
    token que ningún control indexa no puede aportar señal, solo ruido de
    colisiones, y al eliminarlo la norma de la consulta se concentra en los
    términos que sí discriminan.
    """
    global _vocabulary_cache
    if _vocabulary_cache is None:
        frequencies = _body_document_frequencies()
        vocabulary: set[str] = set()
        for entry in OWASP_KNOWLEDGE_DATASET:
            identity = " ".join(
                part
                for part in (
                    entry.get("code", ""),
                    entry.get("standard", ""),
                    entry.get("title", ""),
                )
                if part
            )
            vocabulary.update(_tokens(identity))
            vocabulary.update(_tokens(" ".join(entry.get("keywords", ()))))
            body = f"{entry.get('description', '')} {entry.get('remediation_guide', '')}"
            vocabulary.update(
                token
                for token in _tokens(body)
                if frequencies.get(token, 0) <= _MAX_BODY_DOCUMENT_FREQUENCY
            )
        _vocabulary_cache = frozenset(vocabulary)
    return _vocabulary_cache


def _body_document_frequencies() -> dict[str, int]:
    """
    Número de controles cuyo cuerpo (descripción + guía) contiene cada token.

    Se calcula sobre el dataset constante del módulo, por lo que es
    determinista e idéntica en cualquier proceso. Se usa para podar los
    términos comunes del corpus de los cuerpos antes de vectorizar (ver
    ``EmbeddingSection.max_df``).
    """
    global _body_df_cache
    if _body_df_cache is None:
        frequencies: dict[str, int] = {}
        for entry in OWASP_KNOWLEDGE_DATASET:
            body = f"{entry.get('description', '')} {entry.get('remediation_guide', '')}"
            for token in set(_tokens(body)):
                frequencies[token] = frequencies.get(token, 0) + 1
        _body_df_cache = frequencies
    return _body_df_cache


def build_chunk_embedding(entry: Mapping[str, Any]) -> list[float]:
    """
    Embedding determinista de un control del dataset (secciones ponderadas).

    Composición:

    - identidad (código + estándar + título) con peso 1.5: es el vocabulario
      con el que se formulan las consultas típicas (``LLM09 pgvector``,
      ``inyección SQL``, ``access control``); bigramas activados;
    - keywords de referencia ES/EN con peso 1.5 (solo alimentan el embedding,
      no se persisten en el modelo); bigramas activados;
    - descripción y guía de remediación con peso 0.4, SOLO unigramas y SOLO
      tokens distintivos del corpus (df <= 6, ver
      ``_MAX_BODY_DOCUMENT_FREQUENCY``): aportan vocabulario de consulta
      sin multiplicar el ruido de colisiones del hashing sobre 384 slots.

    Identidad y keywords se parten por frases (``phrase_separator``): los
    bigramas se forman dentro de cada frase, nunca a través de fronteras.
    """
    identity = "\n".join(
        part
        for part in (
            str(entry.get("code", "")),
            str(entry.get("standard", "")),
            str(entry.get("title", "")),
        )
        if part
    )
    keywords = "\n".join(entry.get("keywords", ()))
    return build_weighted_embedding(
        (
            EmbeddingSection(
                identity, _SECTION_WEIGHT_IDENTITY, True, None, "\n"
            ),
            EmbeddingSection(
                keywords, _SECTION_WEIGHT_KEYWORDS, True, None, "\n"
            ),
            EmbeddingSection(
                str(entry.get("description", "")),
                _SECTION_WEIGHT_BODY,
                False,
                _MAX_BODY_DOCUMENT_FREQUENCY,
            ),
            EmbeddingSection(
                str(entry.get("remediation_guide", "")),
                _SECTION_WEIGHT_BODY,
                False,
                _MAX_BODY_DOCUMENT_FREQUENCY,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Búsqueda semántica (CosineDistance sobre pgvector).
# ---------------------------------------------------------------------------


def _annotate_distance(queryset: Any, vector: Sequence[float]) -> Any:
    """
    Anota el queryset con ``distance`` (CosineDistance) y lo ordena.

    Reutiliza ``hermes_engine.behavior.annotate_cosine_distance`` cuando el
    motor está disponible; si no, aplica la expresión pgvector directamente
    (misma semántica: normaliza el vector y ordena ascendente).
    """
    behavior = _load_behavior_module()
    if behavior is not None:
        try:
            return behavior.annotate_cosine_distance(
                queryset,
                vector,
                field_name="embedding",
                annotation_name="distance",
            )
        except (ValueError, TypeError):
            logger.warning(
                "annotate_cosine_distance del motor rechazó el vector; se "
                "anota con CosineDistance directo en iam.owasp."
            )
    return (
        queryset.annotate(distance=CosineDistance("embedding", list(vector)))
        .order_by("distance")
    )


def search_owasp_context(query_text: str, top_k: int = 2) -> list[dict]:
    """
    Búsqueda semántica sobre la base de conocimiento OWASP.

    Vectoriza ``query_text`` con el generador determinista de 384
    dimensiones (restringido al vocabulario indexado), lo compara contra
    ``OwaspKnowledgeChunk.embedding`` por ``CosineDistance`` y devuelve los
    ``top_k`` controles más cercanos (distancia menor = más relevante),
    cada uno como::

        {
            "code":              "A05:2025",
            "standard":          "OWASP Top 10:2025",
            "title":             "Injection",
            "description":       "...",
            "remediation_guide": "...",
            "distance":          0.42,   # CosineDistance; 0 = idéntico
        }

    Comportamiento:

    - ``query_text`` vacío o solo espacios -> ``[]`` (sin criterio de
      búsqueda);
    - ``top_k < 1`` o no entero -> ``ValueError``;
    - si la tabla está vacía -> ``[]``.
    """
    if not isinstance(query_text, str):
        raise TypeError("query_text debe ser str.")
    if not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k debe ser un entero mayor o igual que 1.")
    query = query_text.strip()
    if not query:
        return []

    # Import perezoso: evita el ciclo iam.models <-> iam.owasp en arranque.
    from iam.models import OwaspKnowledgeChunk

    query_vector = build_query_embedding(query)
    queryset = _annotate_distance(OwaspKnowledgeChunk.objects.all(), query_vector)
    rows = queryset.values(
        "code",
        "standard",
        "title",
        "description",
        "remediation_guide",
        "distance",
    )[:top_k]

    return [
        {
            "code": row["code"],
            "standard": row["standard"],
            "title": row["title"],
            "description": row["description"],
            "remediation_guide": row["remediation_guide"],
            "distance": float(row["distance"]),
        }
        for row in rows
    ]


__all__ = [
    "OWASP_EMBEDDING_DIMENSIONS",
    "OWASP_KNOWLEDGE_DATASET",
    "OWASP_TOP_10_2025",
    "OWASP_TOP_10_LLM_2026",
    "STANDARD_CISA_KEV",
    "STANDARD_LLM_2026",
    "STANDARD_WEB_2025",
    "EmbeddingSection",
    "build_chunk_embedding",
    "build_query_embedding",
    "build_text_embedding",
    "build_weighted_embedding",
    "search_owasp_context",
]
