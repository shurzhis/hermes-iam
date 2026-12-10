/**
 * Tipos del contrato Hermes-IAM.
 *
 * Fuente de verdad (solo lectura del backend):
 *  - CONTRACTS.md: salida exacta de `evaluate_iam_event` (7 llaves,
 *    `hermes_engine/graph.py`) — NO MODIFICAR LLAVES.
 *  - backend/iam/schemas.py: LoginIn/LoginOut, AuditCodeIn, AuditCloudIn,
 *    AuditLinuxIn, TelemetryListOut/TelemetryOut (django-ninja).
 *  - Skill react-purple-telemetry: el JWT vive SOLO en `useState`.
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
  /**
   * EXTRA OPCIONAL fuera del contrato de 7 llaves: el motor la añade en
   * `contract_result` (backend/hermes_engine/auditors/chat_copilot.py →
   * `build_spoken_reply`) como resumen hablado de tres frases sin
   * Markdown ni código, pensado para el TTS de la consola. Las 7 llaves
   * de CONTRACTS.md NO cambian; si el backend aún no la expone, el hook
   * de voz sintetiza la locución desde `reply`/`ai_diagnosis`.
   */
  spoken_reply?: string | null
  /**
   * EXTRA OPCIONAL (Human-in-the-Loop): la auditoría Linux requiere que
   * el operador confirme por SSH antes de aplicar el parche. Cuando
   * `hitl_required === true` y llega `approval_id`, la consola pinta una
   * tarjeta de confirmación bajo el bloque del parche.
   */
  hitl_required?: boolean | null
  /** Identificador de la aprobación pendiente (POST …/apply-patch). */
  approval_id?: string | null
  /** Texto de confirmación mostrado al operador en la tarjeta HITL. */
  hitl_prompt?: string | null
}

/* ---------- POST /login (LoginIn / LoginOut) ---------- */

/**
 * LoginIn: credenciales + solución opcional del Proof-of-Work.
 * La IP se simula vía cabecera `X-Forwarded-For`. El backend acepta la
 * ausencia de `challenge_token`/`challenge_solution` (llamados internos),
 * pero el formulario siempre resuelve el reto de `GET /auth/challenge`
 * antes de presentar la solución.
 */
export interface LoginPayload {
  username: string
  password: string
  /** Token del reto emitido por GET /auth/challenge. */
  challenge_token?: string | null
  /** Nonce resuelto: SHA-256(`${challenge_token}:${nonce}`) inicia en ceros. */
  challenge_solution?: string | null
}

/**
 * LoginOut (200) — el JWT viaja en `access_token`.
 * El 202 (REQUIRE_MFA) y los 401/403 llegan como error HTTP con
 * `{detail, decision?, risk_score?}` en el cuerpo.
 */
export interface LoginResponse {
  /** JWT HS256 (sub, username, mfa_enabled, iat, exp 15 min, jti). Solo useState. */
  access_token?: string | null
  token_type?: string
  expires_in?: number | null
  decision?: string
  risk_score?: number
  mfa_required?: boolean
  detail?: string | null
}

/**
 * POST /mfa/verify — verificación del segundo factor tras un login 202
 * (REQUIRE_MFA). El `code` es el TOTP de 6 dígitos del usuario.
 */
export interface MFAVerifyPayload {
  username: string
  code: string
}

/* ---------- POST /api/iam/audit-code (AuditCodeIn) ---------- */

/** Auditor de código / JWT / URL: se rellena el campo correspondiente. */
export interface AuditCodePayload {
  code?: string | null
  jwt?: string | null
  url?: string | null
  contenido?: string | null
}

/* ---------- POST /api/iam/audit-cloud (AuditCloudIn) ---------- */

export type CloudProvider = 'ALL' | 'AWS' | 'AZURE' | 'GCP'

export interface AuditCloudPayload {
  provider: CloudProvider
  /** Perfil/cuenta opcional; `null` si no se indica. */
  profile: string | null
  simulated: boolean
}

/* ---------- POST /api/iam/audit-linux (AuditLinuxIn) ---------- */

export interface AuditLinuxPayload {
  host: string
  /** Puerto SSH; 22 por defecto. */
  port: number
  username: string
  /**
   * Credencial temporal: existe SOLO en el estado en memoria de la sesión
   * y en esta petición (nunca localStorage/sessionStorage ni código fuente).
   */
  password: string
  simulated: boolean
}

/* ---------- POST /api/iam/audit-linux/apply-patch (HITL) ---------- */

/**
 * Decisión del operador sobre una aprobación Human-in-the-Loop.
 * `approved: true` aplica el parche por SSH; `false` lo cancela.
 */
export interface HitlApplyPatchPayload {
  approval_id: string
  approved: boolean
}

/**
 * Respuesta de POST /api/iam/audit-linux/apply-patch.
 * Con `status === "APPLIED"` el backend devuelve la ruta y el contenido
 * completo del recibo generado en el host auditado.
 */
export interface HitlApplyPatchResponse {
  status?: string | null
  receipt_path?: string | null
  receipt_content?: string | null
  /** Locución real del backend: se imprime en el transcript y se reproduce por TTS. */
  spoken_reply?: string | null
  [key: string]: unknown
}

/* ---------- GET /api/iam/telemetry (TelemetryListOut) ---------- */

/** TelemetryOut: un evento IAM evaluado por el motor. */
export interface TelemetryItem {
  id: number
  event_type: string
  decision: string
  risk_score: number
  attack_detected: boolean
  source_ip: string | null
  user_agent: string
  payload: Record<string, unknown>
  timestamp: string
  username?: string | null
  /**
   * Parche/remediación del hallazgo más reciente del evento: se muestra
   * en el radar dentro del incidente expandido con botón "Copiar parche".
   */
  remediation?: string | null
}

export interface TelemetryResponse {
  count: number
  items: TelemetryItem[]
}

/* ---------- POST /chat (consola conversacional) ---------- */

/**
 * POST /chat (alias /api/iam/chat) — ChatIn (backend/iam/schemas.py).
 * `simulated` es opcional y true por defecto: las auditorías lanzadas
 * desde el chat jamás tocan infraestructura real.
 */
export interface ChatPayload {
  message: string
  simulated?: boolean
  /** Últimos turnos normalizados para dar contexto al copiloto. */
  history?: Array<{ role: string; content: string }>
}

/**
 * Respuesta de POST /chat — ChatOut (backend/iam/schemas.py).
 *
 *  - `reply`: respuesta natural de Hermes para el turno (siempre presente).
 *  - `intent`: intención resuelta: "chat" | "audit_code" | "audit_cloud"
 *    | "audit_linux".
 *  - `evaluation`: contrato de 7 llaves de CONTRACTS.md cuando el turno
 *    produjo una evaluación con contenido (auditoría ejecutada desde el
 *    chat o análisis CHAT_COPILOT del motor); `null` en conversación
 *    simple.
 *
 * El Bearer JWT es OPCIONAL: sin cabecera el chat es anónimo; con una
 * cabecera inválida el backend responde 401.
 */
export interface ChatResponse {
  reply: string
  intent: string
  evaluation: Partial<HermesEvaluation> | null
  /**
   * Tolerancia HITL: si el backend expone los campos de confirmación en
   * la raíz del turno (en lugar de dentro de `evaluation`), la consola
   * los fusiona con la evaluación antes de renderizar la tarjeta.
   */
  hitl_required?: boolean | null
  approval_id?: string | null
  hitl_prompt?: string | null
}

/* ---------- POST /audit-api (sondeo de endpoints HTTP) ---------- */

/**
 * POST /audit-api — auditoría dinámica de un endpoint.
 *
 * Contrato propuesto desde el frontend (backend-iam montará el router):
 * el verbo y la URL del endpoint objetivo más un bearer OPCIONAL con el
 * que Hermes debe sondearlo. El bearer vive solo en el cuerpo de esta
 * petición en memoria (nunca en storage — skill react-purple-telemetry).
 */
export interface AuditApiPayload {
  /** Verbo HTTP del endpoint objetivo: GET/POST/PUT/DELETE/PATCH. */
  method: string
  /** URL absoluta http(s):// del endpoint objetivo. */
  url: string
  /** Bearer opcional para el sondeo; `null` = sondeo anónimo. */
  token?: string | null
}

/**
 * Respuesta de POST /audit-api — tolerante a las dos formas plausibles
 * mientras el backend fija el esquema definitivo:
 *  - contrato plano de 7 llaves (como AuditCodeOut/AuditCloudOut/…);
 *  - {reply, evaluation} anidado (como ChatOut del copiloto).
 * La consola normaliza cualquiera de las dos antes de renderizar.
 */
export interface AuditApiResponse extends Partial<HermesEvaluation> {
  reply?: string
  evaluation?: Partial<HermesEvaluation> | null
}

/* ---------- POST /voice/transcribe (fallback STT MediaRecorder) ---------- */

/**
 * POST /voice/transcribe — audio del micrófono (MediaRecorder) → texto.
 *
 * Contrato propuesto desde el frontend (backend montará el router bajo
 * el proxy /voice): multipart/form-data con el blob en `audio` y el
 * idioma (`language`, es-MX). Respuesta tolerante a las dos formas
 * plausibles mientras se fija el esquema definitivo — el hook de voz
 * normaliza `text` ?? `transcript`.
 */
export interface VoiceTranscribeResponse {
  text?: string | null
  transcript?: string | null
}
