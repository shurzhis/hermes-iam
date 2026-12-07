/**
 * Cliente HTTP tipado hacia la API Hermes-IAM.
 *
 * Rutas RELATIVAS servidas por el proxy de Vite (vite.config.ts →
 * http://127.0.0.1:8000), lo que evita CORS por completo y permite enviar
 * cabeceras propias que el middleware CORS del backend no lista
 * (p. ej. `X-Forwarded-For` para la IP simulada del login).
 *
 * Espejo exacto del montaje real (backend/core/urls.py + backend/iam/api.py):
 *  - POST /login                      · raíz, LoginIn {username, password}
 *  - GET  /honeypot/admin-keys        · raíz, señuelo: SIEMPRE responde 403
 *  - GET  /api/iam/telemetry          · alias del radar; Bearer requerido
 *  - POST /api/iam/audit-code        · code | jwt | url | contenido
 *  - POST /api/iam/audit-cloud       · provider/profile/simulated
 *  - POST /api/iam/audit-linux        · host/port/username/password/simulated
 *  - POST /chat                       · copiloto conversacional (alias
 *                                       /api/iam/chat; ChatOut en types.ts)
 *  - POST /audit-api                  · sondeo de endpoints HTTP (router
 *                                       aún no desplegado: la consola
 *                                       reintenta vía /chat si responde
 *                                       404/405/501)
 *  - POST /voice/transcribe           · audio MediaRecorder → texto
 *                                       (fallback STT en navegadores sin
 *                                       SpeechRecognition, p. ej. Firefox
 *                                       Linux; el hook de voz reporta el
 *                                       fallo si el router no existe)
 *
 * Reglas de la skill react-purple-telemetry:
 *  - El JWT NO se persiste: llega por parámetro y se guarda en `useState`.
 *  - El radar llama `getTelemetry` cada 3 s usando `signal` para la
 *    limpieza en `useEffect`.
 */
import type {
  AuditApiPayload,
  AuditApiResponse,
  AuditCloudPayload,
  AuditCodePayload,
  AuditLinuxPayload,
  ChatPayload,
  ChatResponse,
  HermesEvaluation,
  HitlApplyPatchPayload,
  HitlApplyPatchResponse,
  LoginPayload,
  LoginResponse,
  MFAVerifyPayload,
  TelemetryResponse,
  VoiceTranscribeResponse,
} from './types'

/** Honeytoken canario por defecto del señuelo (HONEYPOT_CANARY_TOKEN). */
export const HONEYTOKEN_CANARY = 'htk_live_aws_root_9f8a7b6c5d4e'

/** Estado HTTP que indica que POST /chat aún no existe en el backend. */
export const CHAT_UNAVAILABLE_STATUSES: ReadonlySet<number> = new Set([404, 405, 501])

const ENDPOINTS = {
  login: '/login',
  mfaVerify: '/mfa/verify',
  honeypot: '/honeypot/admin-keys',
  telemetry: '/api/iam/telemetry',
  auditCode: '/api/iam/audit-code',
  auditCloud: '/api/iam/audit-cloud',
  auditLinux: '/api/iam/audit-linux',
  auditLinuxApplyPatch: '/api/iam/audit-linux/apply-patch',
  auditApi: '/audit-api',
  chat: '/chat',
  remediate: '/remediate',
  voiceTranscribe: '/voice/transcribe',
  phishingGmail: '/security/phishing/scan-gmail',
  phishingFile: '/security/phishing/scan-file',
} as const

/** Opciones comunes de cada llamada HTTP. */
export interface RequestOptions {
  /** JWT en memoria (`useState`). Se envía como `Authorization: Bearer …`. */
  token?: string | null
  /** Señal de cancelación para el polling del radar en `useEffect`. */
  signal?: AbortSignal
  /**
   * IP simulada de origen: viaja como `X-Forwarded-For`, que es justo la
   * cabecera que `iam/utils.client_ip` lee (primer salto). Si se omite,
   * el backend usa la IP real de la conexión.
   */
  simulatedIp?: string | null
  /** Honeytoken canario del señuelo: viaja como `X-Api-Key`. */
  canaryToken?: string | null
}

/** Fallo tipado: HTTP != 2xx (status real) o backend inalcanzable (status 0). */
export class HermesApiError extends Error {
  readonly status: number
  readonly payload: unknown

  constructor(message: string, status: number, payload: unknown, options?: ErrorOptions) {
    super(message, options)
    this.name = 'HermesApiError'
    this.status = status
    this.payload = payload
  }
}

/**
 * `detail` legible del cuerpo de error de django-ninja:
 * string (`{"detail": "…"}`) o lista de validación 422
 * (`{"detail": [{msg: "…"}, …]}`).
 */
function extractDetail(payload: unknown): string | undefined {
  if (typeof payload !== 'object' || payload === null || !('detail' in payload)) {
    return undefined
  }
  const detail = (payload as { detail: unknown }).detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const messages = detail.map((item) => {
      if (typeof item === 'object' && item !== null && 'msg' in item) {
        return String((item as { msg: unknown }).msg)
      }
      return JSON.stringify(item)
    })
    return messages.join(' · ')
  }
  return undefined
}

/** Mensaje legible para cualquier fallo de `hermesApi`. */
export function toApiErrorMessage(error: unknown): string {
  if (error instanceof HermesApiError) return error.message
  return 'error inesperado al contactar con hermes-iam'
}

/**
 * Correo analizado por POST /security/phishing/scan-gmail.
 * Los indicadores (URLs, hashes, adjuntos) pueden venir como string o
 * como objeto; la consola normaliza ambas formas.
 */
export interface PhishingEmail {
  subject?: string
  from?: string
  sender?: string
  date?: string
  verdict?: string
  classification?: string
  status?: string
  risk?: string
  risk_level?: string
  /** Puntaje 0-100 del motor de phishing. */
  risk_score?: number
  /** Dictamen binario del backend: true = PHISHING / SOSPECHOSO. */
  has_risk?: boolean
  /** Motivos legibles del dictamen (URLs, adjuntos, ingeniería social…). */
  reasons?: string[]
  /** Hallazgos individuales con su propio `risk_score` y `reasons`. */
  findings?: unknown[]
  urls?: unknown[]
  hashes?: unknown[]
  attachments?: unknown[]
  indicators?: unknown[]
  /** Alerta de Gmail despachada para este correo. */
  notified?: boolean
  notification?: Record<string, unknown>
  [key: string]: unknown
}

/** Respuesta del escaneo de Gmail (campos opcionales según el motor). */
export interface PhishingGmailScanResponse {
  spoken_reply?: string
  emails?: PhishingEmail[]
  results?: PhishingEmail[]
  messages?: PhishingEmail[]
  analyzed?: number
  count?: number
  [key: string]: unknown
}

/** Respuesta del escaneo de un archivo (SHA-256 + dictamen VirusTotal). */
export interface PhishingFileScanResponse {
  spoken_reply?: string
  sha256?: string
  sha_256?: string
  hash?: string
  file_hash?: string
  verdict?: string
  status?: string
  malicious?: number
  suspicious?: number
  total?: number
  detections?: number
  engines?: number
  virustotal?: Record<string, unknown>
  vt?: Record<string, unknown>
  report?: Record<string, unknown>
  [key: string]: unknown
}

type Method = 'GET' | 'POST'

async function request<T>(
  method: Method,
  path: string,
  body?: unknown,
  options: RequestOptions = {},
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (options.token) headers.Authorization = `Bearer ${options.token}`
  if (options.canaryToken) headers['X-Api-Key'] = options.canaryToken
  if (options.simulatedIp && options.simulatedIp.trim().length > 0) {
    headers['X-Forwarded-For'] = options.simulatedIp.trim()
  }
  /**
   * Con FormData el navegador fija Content-Type (multipart + boundary):
   * jamás se fuerza `application/json` sobre un cuerpo multipart.
   */
  if (body !== undefined && !(body instanceof FormData)) {
    headers['Content-Type'] = 'application/json'
  }

  let response: Response
  try {
    response = await fetch(path, {
      method,
      headers,
      body:
        body === undefined ? null : body instanceof FormData ? body : JSON.stringify(body),
      signal: options.signal,
    })
  } catch (cause) {
    throw new HermesApiError(`hermes-iam inalcanzable (${method} ${path})`, 0, null, { cause })
  }

  const text = await response.text()
  let payload: unknown = null
  if (text.length > 0) {
    try {
      payload = JSON.parse(text)
    } catch {
      payload = text
    }
  }

  if (!response.ok) {
    throw new HermesApiError(
      extractDetail(payload) ?? `HTTP ${response.status} en ${method} ${path}`,
      response.status,
      payload,
    )
  }

  return payload as T
}

/** Superficie HTTP de la API (espejo de backend/iam/api.py). */
export const hermesApi = {
  /**
   * POST /login — LoginIn {username, password}.
   * La IP simulada viaja como X-Forwarded-For; la respuesta 200 trae el
   * JWT en `access_token` (202 = REQUIRE_MFA, sin token).
   */
  login(payload: LoginPayload, options: RequestOptions = {}): Promise<LoginResponse> {
    return request('POST', ENDPOINTS.login, payload, options)
  },

  /**
   * POST /mfa/verify — verifica el segundo factor tras el 202
   * (REQUIRE_MFA) de /login. Devuelve el JWT en `access_token` cuando el
   * TOTP es válido; 401 si el código es incorrecto o expiró. La IP
   * simulada viaja igualmente como X-Forwarded-For.
   */
  verifyMfa(payload: MFAVerifyPayload, options: RequestOptions = {}): Promise<LoginResponse> {
    return request('POST', ENDPOINTS.mfaVerify, payload, options)
  },

  /**
   * GET /honeypot/admin-keys — señuelo Purple Team.
   * Responde 403 SIEMPRE (antes registra telemetría + hallazgo), por lo
   * que esta promesa NUNCA resuelve: el llamador captura el 403 esperado.
   * Sin Bearer: simula al atacante usando la llave canaria exfiltrada.
   */
  getHoneypotKeys(options: RequestOptions = {}): Promise<never> {
    return request('GET', ENDPOINTS.honeypot, undefined, options) as Promise<never>
  },

  /** POST /api/iam/audit-code — auditoría de código, JWT (eyJ…) o URL. */
  auditCode(payload: AuditCodePayload, options: RequestOptions = {}): Promise<HermesEvaluation> {
    return request('POST', ENDPOINTS.auditCode, payload, options)
  },

  /** POST /api/iam/audit-cloud — postura IAM multi-nube (ALL/AWS/AZURE/GCP). */
  auditCloud(payload: AuditCloudPayload, options: RequestOptions = {}): Promise<HermesEvaluation> {
    return request('POST', ENDPOINTS.auditCloud, payload, options)
  },

  /**
   * POST /api/iam/audit-linux — identidades de un host Linux vía SSH.
   * La contraseña vive solo en el cuerpo de esta petición en memoria.
   */
  auditLinux(payload: AuditLinuxPayload, options: RequestOptions = {}): Promise<HermesEvaluation> {
    return request('POST', ENDPOINTS.auditLinux, payload, options)
  },

  /**
   * POST /api/iam/audit-linux/apply-patch — confirma (o cancela) la
   * aprobación Human-in-the-Loop de una auditoría Linux. Envía
   * `{ approval_id, approved }` con el Bearer en memoria; con
   * `status === "APPLIED"` devuelve el recibo (`receipt_path` +
   * `receipt_content`) que la consola vuelca en el transcript.
   */
  applyLinuxPatch(
    payload: HitlApplyPatchPayload,
    options: RequestOptions = {},
  ): Promise<HitlApplyPatchResponse> {
    return request('POST', ENDPOINTS.auditLinuxApplyPatch, payload, options)
  },

  /** GET /api/iam/telemetry — incidentes del radar (polling cada 3 s). */
  getTelemetry(limit: number, options: RequestOptions = {}): Promise<TelemetryResponse> {
    return request(
      'GET',
      `${ENDPOINTS.telemetry}?limit=${encodeURIComponent(String(limit))}`,
      undefined,
      options,
    )
  },

  /**
   * POST /audit-api — sondeo dinámico de un endpoint HTTP.
   *
   * Contrato propuesto en src/api/types.ts: {method, url, token?} → el
   * backend-iam montará el router con el contrato de 7 llaves (o la
   * forma {reply, evaluation} del copiloto; la consola normaliza ambas).
   * Mientras no exista (404/405/501), la consola reintenta la orden vía
   * POST /chat, que hoy resuelve la auditoría de URLs con audit-code.
   */
  auditApi(payload: AuditApiPayload, options: RequestOptions = {}): Promise<AuditApiResponse> {
    return request('POST', ENDPOINTS.auditApi, payload, options)
  },

  /**
   * POST /chat — consola conversacional con Hermes.
   * Real: backend/iam/routers/chat.py (alias /api/iam/chat). ChatIn
   * {message, simulated} → ChatOut {reply, intent, evaluation} donde
   * evaluation es el contrato de 7 llaves o null (chat simple). Bearer
   * opcional. Si el endpoint responde 404/405/501 (backend sin el router
   * desplegado), la consola enruta localmente (src/chat/intent.ts).
   */
  chat(payload: ChatPayload, options: RequestOptions = {}): Promise<ChatResponse> {
    return request('POST', ENDPOINTS.chat, payload, options)
  },

  /**
   * POST /remediate — aplica una remediación confirmada sobre un hallazgo.
   *
   * Normaliza el cuerpo antes de enviarlo: `target_type` cae en
   * "linux_ssh", `params` envuelve la remediación cuando no se detalla y
   * `finding_id` viaja como `null` si no se indica. Bearer opcional, en
   * memoria como el resto de llamadas (nunca storage).
   */
  remediate(
    payload: {
      target_type?: string
      params?: Record<string, unknown>
      remediation?: string
      confirm: boolean
      finding_id?: number
    },
    options: RequestOptions = {},
  ): Promise<unknown> {
    return request(
      'POST',
      ENDPOINTS.remediate,
      {
        target_type: payload.target_type ?? 'linux_ssh',
        params: payload.params ?? { remediation: payload.remediation ?? '' },
        confirm: payload.confirm,
        finding_id: payload.finding_id ?? null,
      },
      options,
    )
  },

  /**
   * POST /voice/transcribe — audio grabado (MediaRecorder) → texto.
   *
   * multipart/form-data: el blob de audio en `audio` (webm/ogg/m4a según
   * el códec del navegador) y el idioma en `language` (es-MX). Se usa
   * cuando el navegador NO expone SpeechRecognition (p. ej. Firefox
   * Linux): el texto reconocido vuelve como orden de la consola. Bearer
   * opcional, en memoria como siempre (nunca storage).
   */
  transcribeVoice(
    blob: Blob,
    language: string,
    options: RequestOptions = {},
  ): Promise<VoiceTranscribeResponse> {
    const form = new FormData()
    const ext = blob.type.includes('mp4') ? 'm4a' : blob.type.includes('ogg') ? 'ogg' : 'webm'
    form.append('audio', blob, `grabacion.${ext}`)
    form.append('language', language)
    return request('POST', ENDPOINTS.voiceTranscribe, form, options)
  },

  /**
   * POST /security/phishing/scan-gmail — escanea el buzón de Gmail en
   * busca de URLs, hashes y adjuntos maliciosos. Devuelve `spoken_reply`
   * para el TTS y la lista de correos con su dictamen.
   */
  scanPhishingGmail(
    options: RequestOptions = {},
  ): Promise<PhishingGmailScanResponse> {
    return request('POST', ENDPOINTS.phishingGmail, {}, options)
  },

  /**
   * POST /security/phishing/scan-file — sube un archivo (multipart) y
   * devuelve su SHA-256 junto al dictamen de VirusTotal y `spoken_reply`.
   * Con FormData el navegador fija el Content-Type (boundary incluido).
   */
  scanPhishingFile(
    file: File,
    options: RequestOptions = {},
  ): Promise<PhishingFileScanResponse> {
    const form = new FormData()
    form.append('file', file, file.name)
    return request('POST', ENDPOINTS.phishingFile, form, options)
  },
}
