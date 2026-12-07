"""
Modelos de datos de Hermes-IAM (app ``iam``).

Cuatro modelos principales, alineados con el contrato de integración de
``CONTRACTS.md`` (``evaluate_iam_event``) para que ``hermes_engine`` pueda
persistir telemetría y hallazgos sin ambigüedad:

- ``User``                 : usuario personalizado (AUTH_USER_MODEL) con
                             embedding de comportamiento (pgvector, 8 dims).
- ``TelemetryLog``         : un registro por cada evento evaluado por el motor
                             (LOGIN / HONEYPOT / CODE_AUDIT / API_AUDIT /
                             AWS_AUDIT / CLOUD_AUDIT / LINUX_AUDIT /
                             AD_AUDIT) con la decisión resultante.
- ``SecurityFinding``     : hallazgo de seguridad creado cuando el motor detecta
                             un ataque o una anomalía relevante.
- ``OwaspKnowledgeChunk`` : fragmento de conocimiento de seguridad (OWASP
                              Top 10:2025, Top 10 LLM 2026, CISA KEV y NIST
                              NVD Critical) con embedding determinista
                              (pgvector, 384 dims) para búsqueda semántica.

Todas las operaciones del ORM desde código ``async`` deben usar los métodos
asíncronos: ``aget``, ``acreate``, ``aupdate``, ``afilter``, ``asave``.
"""

from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.db import models
from pgvector.django import HnswIndex, VectorField

from iam.owasp import (
    OWASP_EMBEDDING_DIMENSIONS,
    STANDARD_CISA_KEV,
    STANDARD_LLM_2026,
    STANDARD_WEB_2025,
)

#: Estándar de los CVEs críticos sincronizados desde NIST NVD API v2.0
#: (``python manage.py sync_threat_intel`` / POST /threat-intel/sync).
STANDARD_NVD_CRITICAL = "NIST NVD Critical"


class User(AbstractUser):
    """
    Usuario de identidad con perfil de riesgo y embedding de comportamiento.

    Hereda de ``AbstractUser``: ``username``, ``password`` (hash),
    ``first_name``, ``last_name``, ``is_staff``, ``is_active``,
    ``is_superuser``, ``last_login``, ``date_joined``.
    ``email`` se redeclara como único.
    """

    email = models.EmailField(unique=True)

    #: Embedding de comportamiento del usuario (pgvector, 8 dimensiones).
    #: ``None`` hasta que se observe suficiente telemetría de login.
    #: Comparación con distancia coseno (ver índice HNSW en Meta).
    behavior_embedding = VectorField(dimensions=8, null=True, blank=True)

    #: Puntuación de riesgo actual (0.0 = sin riesgo, 100.0 = riesgo máximo).
    risk_score = models.FloatField(default=0.0)

    #: Si el usuario tiene MFA habilitado (la decisión ``REQUIRE_MFA`` del
    #: motor la exige cuando el riesgo lo justifica).
    mfa_enabled = models.BooleanField(default=False)

    class Meta:
        indexes = [
            HnswIndex(
                name='user_behavior_hnsw_idx',
                fields=['behavior_embedding'],
                m=16,
                ef_construction=64,
                opclasses=['vector_cosine_ops'],
            ),
        ]

    def __str__(self) -> str:
        return f"{self.username} (risk={self.risk_score:.1f})"


class TelemetryLog(models.Model):
    """Telemetría de un evento IAM evaluado por ``hermes_engine``."""

    class EventType(models.TextChoices):
        """Tipos de evento del contrato ``evaluate_iam_event``."""

        LOGIN = 'LOGIN', 'Login'
        HONEYPOT = 'HONEYPOT', 'Honeypot'
        CODE_AUDIT = 'CODE_AUDIT', 'Code audit'
        API_AUDIT = 'API_AUDIT', 'API audit'
        AWS_AUDIT = 'AWS_AUDIT', 'AWS audit'
        CLOUD_AUDIT = 'CLOUD_AUDIT', 'Multi-cloud audit'
        LINUX_AUDIT = 'LINUX_AUDIT', 'Linux audit'
        AD_AUDIT = 'AD_AUDIT', 'Active Directory audit'
        PHISHING = 'PHISHING', 'Phishing'

    class Decision(models.TextChoices):
        """Decisiones de retorno del contrato ``evaluate_iam_event``."""

        ALLOW = 'ALLOW', 'Allow'
        REQUIRE_MFA = 'REQUIRE_MFA', 'Require MFA'
        BLOCK_AND_REVOKE = 'BLOCK_AND_REVOKE', 'Block and revoke'

    #: Usuario implicado en el evento (``None`` para eventos anónimos,
    #: p. ej. un hit de honeypot sin sesión identificada).
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='telemetry_logs',
    )

    #: Tipo de evento evaluado (ver ``EventType``).
    event_type = models.CharField(max_length=20, choices=EventType.choices, db_index=True)

    #: Payload crudo del evento enviado al motor (JSONB en PostgreSQL).
    payload = models.JSONField(default=dict, blank=True)

    #: IP de origen del evento (IPv4/IPv6), si aplica.
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)

    #: User-Agent reportado por el cliente, si aplica.
    user_agent = models.TextField(blank=True, default='')

    #: ``risk_score`` retornado por ``evaluate_iam_event``.
    risk_score = models.FloatField(default=0.0)

    #: ``decision`` retornado por ``evaluate_iam_event``.
    decision = models.CharField(
        max_length=20, choices=Decision.choices, default=Decision.ALLOW, db_index=True
    )

    #: ``attack_detected`` retornado por ``evaluate_iam_event``.
    attack_detected = models.BooleanField(default=False)

    #: Momento de creación del registro (se asigna automáticamente).
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self) -> str:
        return f"[{self.timestamp:%Y-%m-%d %H:%M:%S}] {self.event_type} -> {self.decision}"


class SecurityFinding(models.Model):
    """Hallazgo de seguridad persistido cuando el motor detecta un ataque."""

    class Severity(models.TextChoices):
        """Severidad del hallazgo."""

        LOW = 'LOW', 'Low'
        MEDIUM = 'MEDIUM', 'Medium'
        HIGH = 'HIGH', 'High'
        CRITICAL = 'CRITICAL', 'Critical'

    #: Usuario implicado (``None`` si el hallazgo no está ligado a un usuario).
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='security_findings',
    )

    #: Registro de telemetría que originó el hallazgo, si existe.
    telemetry_log = models.ForeignKey(
        TelemetryLog,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='findings',
    )

    #: Tipo de evento que originó el hallazgo (mismas choices que TelemetryLog).
    event_type = models.CharField(
        max_length=20, choices=TelemetryLog.EventType.choices, db_index=True
    )

    #: ``attack_type`` retornado por ``evaluate_iam_event`` (etiqueta libre,
    #: p. ej. ``credential_stuffing``, ``jwt_alg_none``, ``privilege_escalation``).
    attack_type = models.CharField(max_length=100, db_index=True)

    #: Severidad asignada al hallazgo (ver ``Severity``).
    severity = models.CharField(
        max_length=10, choices=Severity.choices, default=Severity.LOW, db_index=True
    )

    #: ``risk_score`` del evento que originó el hallazgo.
    risk_score = models.FloatField(default=0.0)

    #: ``ai_diagnosis`` retornado por ``evaluate_iam_event``.
    ai_diagnosis = models.TextField(blank=True, default='')

    #: ``remediation`` retornado por ``evaluate_iam_event`` (``None`` si no hay).
    remediation = models.TextField(null=True, blank=True)

    #: IP de origen del ataque (IPv4/IPv6), si aplica.
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)

    #: ``alert_dispatched``: si la alerta ya fue enviada (webhook/email).
    alert_dispatched = models.BooleanField(default=False)

    #: Ciclo de vida del hallazgo (triage manual desde el panel).
    is_resolved = models.BooleanField(default=False)
    resolved_at = models.DateTimeField(null=True, blank=True)

    #: Momento de creación del registro (se asigna automáticamente).
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self) -> str:
        return f"[{self.severity}] {self.attack_type or 'finding'} #{self.pk}"


class OwaspKnowledgeChunk(models.Model):
    """
    Fragmento de conocimiento de seguridad indexado para búsqueda semántica
    (RAG).

    Un registro por control del OWASP Top 10:2025 o del OWASP Top 10 for
    LLM Applications 2026, por vulnerabilidad explotada del catálogo CISA
    KEV o por CVE crítico reciente de NIST NVD
    (``python manage.py sync_threat_intel`` / POST /threat-intel/sync).
    El embedding se genera de forma **determinista**
    (``iam.owasp.build_text_embedding``, 384 dimensiones) para que el mismo
    contenido produzca siempre el mismo vector sin depender de LLMs ni
    redes; se siembra con ``python manage.py seed_owasp`` y se consulta con
    ``iam.owasp.search_owasp_context`` (orden por ``CosineDistance``).
    """

    class Standard(models.TextChoices):
        """Estándares de seguridad indexados en la base de conocimiento."""

        WEB_2025 = STANDARD_WEB_2025, STANDARD_WEB_2025
        LLM_2026 = STANDARD_LLM_2026, STANDARD_LLM_2026
        CISA_KEV = STANDARD_CISA_KEV, STANDARD_CISA_KEV
        NVD_CRITICAL = STANDARD_NVD_CRITICAL, STANDARD_NVD_CRITICAL

    #: Código del control (clave natural, p. ej. ``A01:2025`` o ``LLM01:2026``).
    code = models.CharField(max_length=20, unique=True)

    #: Estándar al que pertenece el control (ver ``Standard``).
    standard = models.CharField(
        max_length=60, choices=Standard.choices, db_index=True
    )

    #: Título oficial del control (p. ej. ``Broken Access Control``).
    title = models.CharField(max_length=255)

    #: Descripción del riesgo en lenguaje claro.
    description = models.TextField()

    #: Guía de remediación concreta y accionable.
    remediation_guide = models.TextField()

    #: Embedding determinista de 384 dimensiones (pgvector, CosineDistance).
    embedding = VectorField(dimensions=OWASP_EMBEDDING_DIMENSIONS)

    class Meta:
        ordering = ['code']
        indexes = [
            HnswIndex(
                name='owasp_chunk_embedding_hnsw_idx',
                fields=['embedding'],
                m=16,
                ef_construction=64,
                opclasses=['vector_cosine_ops'],
            ),
        ]

    def __str__(self) -> str:
        return f"{self.code} {self.title}"


class BannedIP(models.Model):
    """IP bloqueada por el motor, con enriquecimiento geográfico y de red."""

    #: Dirección IP (IPv4/IPv6) bloqueada. Clave natural única.
    ip_address = models.GenericIPAddressField(unique=True)

    #: País de origen resuelto por geolocalización.
    country = models.CharField(max_length=100, default='Unknown')

    #: Ciudad de origen resuelta por geolocalización.
    city = models.CharField(max_length=100, default='Unknown')

    #: Proveedor de servicios de Internet asociado a la IP.
    isp = models.CharField(max_length=255, default='Unknown')

    #: Motivo del bloqueo (p. ej. ``brute_force``, ``honeypot_hit``).
    reason = models.TextField(blank=True, default='')

    #: Puntuación de riesgo que motivó el bloqueo (0.0 - 100.0).
    risk_score = models.FloatField(default=0.0)

    #: Momento en que se registró el bloqueo (se asigna automáticamente).
    banned_at = models.DateTimeField(auto_now_add=True, db_index=True)

    #: Si el bloqueo sigue vigente (permite desbloqueos sin perder historial).
    is_active = models.BooleanField(default=True, db_index=True)

    class Meta:
        ordering = ['-banned_at']

    def __str__(self) -> str:
        return f"{self.ip_address} ({self.country}/{self.city}) active={self.is_active}"
