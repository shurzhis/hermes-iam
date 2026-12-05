/**
 * Tipos del contrato Hermes-IAM.
 *
 * Fuente de verdad:
 *  - CONTRACTS.md: salida exacta de `evaluate_iam_event` (hermes_engine/graph.py).
 *  - backend/hermes_cli.py: superficie HTTP de http://localhost:8000/api/iam.
 *  - Skill react-purple-telemetry: endpoints de los paneles y polling.
 */

/* ---------- Contrato interno (CONTRACTS.md) ---------- */

export type IamEventType =
  | 'LOGIN'
  | 'HONEYPOT'
  | 'CODE_AUDIT'
  | 'AWS_AUDIT'
  | 'CLOUD_AUDIT'
  | 'LINUX_AUDIT'

export type IamDecision = 'ALLOW' | 'REQUIRE_MFA' | 'BLOCK_AND_REVOKE'

/**
 * Salida de `evaluate_iam_event` (CONTRACTS.md).
 * NO MODIFICAR LLAVES: el backend garantiza exactamente esta forma.
 */
export interface HermesEvaluation {
  decision: IamDecision
  risk_score: number
  attack_detected: boolean
  attack_type: string | null
  ai_diagnosis: string
  remediation: string | null
  alert_dispatched: boolean
}

/* ---------- Cargas útiles de los endpoints ---------- */

/** POST /login */
export interface LoginPayload {
  username: string
  password: string
  simulated_ip: string
  simulated_ua: string
}

/** POST /audit-code: snippet de código, JWT (eyJ…) o URL (http…/https…). */
export interface AuditCodePayload {
  code_snippet: string
}

export type CloudProvider = 'ALL' | 'AWS' | 'AZURE' | 'GCP'

/**
 * POST /audit-cloud — auditoría IAM multi-nube.
 *
 * Espeja el esquema `AuditCloudIn` del backend: `profile` es el
 * identificador OPCIONAL (null si se deja vacío) del perfil/cuenta según
 * el proveedor: named profile de AWS, cuenta/suscripción de Azure o
 * proyecto de GCP. En modo `simulated` el backend audita sin credenciales
 * reales del proveedor.
 */
export interface AuditCloudPayload {
  provider: CloudProvider
  profile: string | null
  simulated: boolean
}

/**
 * POST /audit-linux — credenciales SSH del host objetivo.
 *
 * Regla de la skill react-purple-telemetry: `password` vive EXCLUSIVAMENTE
 * en `useState` durante la vida del formulario (nunca localStorage ni
 * sessionStorage) y el componente lo limpia tras cada envío.
 */
export interface AuditLinuxPayload {
  host: string
  /** Puerto SSH; 22 por defecto en el formulario. */
  port: number
  username: string
  password: string
  /** Modo simulado: el backend audita sin abrir una conexión SSH real. */
  simulated: boolean
}

/* ---------- Hallazgos (forma consumida por backend/hermes_cli.py) ---------- */

export interface AuditFinding {
  severity: string
  issue?: string
  rule?: string
  resource?: string
  platform?: string
  detail?: string
  message?: string
}

/* ---------- Respuestas ---------- */

/**
 * Respuesta genérica de auditoría: el backend combina sus hallazgos con la
 * evaluación de Hermes (HermesEvaluation). Los campos de contrato llegan
 * como parcial hasta que el backend-iam implemente las vistas.
 */
export interface AuditResponse extends Partial<HermesEvaluation> {
  findings?: AuditFinding[]
  total_issues?: number
  provider?: string
}

/** POST /login: evaluación LOGIN + JWT emitido por el backend. */
export interface LoginResponse extends Partial<HermesEvaluation> {
  /**
   * JWT que el frontend guarda SOLO en `useState`
   * (nunca localStorage/sessionStorage — skill react-purple-telemetry).
   */
  token?: string
  detail?: string
}

/** GET /honeypot/admin-keys: llaves señuelo + evaluación del evento HONEYPOT. */
export interface HoneypotKeysResponse extends Partial<HermesEvaluation> {
  [key: string]: unknown
}

/* ---------- Telemetría (radar) ---------- */

export interface TelemetryIncident {
  id: number
  timestamp: string
  severity: string
  attack_type: string | null
  source_ip: string
  alert_dispatched: boolean
  ai_diagnosis: string
  /**
   * Parche/remediación del incidente (SecurityFinding.remediation en el
   * backend): código corregido, guía JWT o configuración cloud/Linux.
   * Opcional: el radar lo muestra en los detalles del incidente con
   * botón "Copiar parche".
   */
  remediation?: string | null
}

/** GET /telemetry — el radar consulta esto cada 3 segundos. */
export interface TelemetryResponse {
  incidents: TelemetryIncident[]
}
