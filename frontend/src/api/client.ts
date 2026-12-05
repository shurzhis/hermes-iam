/**
 * Cliente HTTP tipado hacia la API Hermes-IAM.
 *
 * Contrato: http://localhost:8000/api/iam
 *  - Superficie idéntica a `backend/hermes_cli.py`.
 *  - Formas de respuesta según CONTRACTS.md (`src/api/types.ts`).
 *
 * Reglas de la skill react-purple-telemetry:
 *  - El JWT NO se persiste aquí: llega por parámetro (guárdalo en `useState`).
 *  - El radar llamará `getTelemetry` cada 3 s usando `signal` para la
 *    limpieza en `useEffect`.
 */
import type {
  AuditCloudPayload,
  AuditCodePayload,
  AuditLinuxPayload,
  AuditResponse,
  HoneypotKeysResponse,
  LoginPayload,
  LoginResponse,
  TelemetryResponse,
} from './types'

export const HERMES_API_BASE_URL = 'http://localhost:8000/api/iam'

/** Opciones comunes de cada llamada HTTP. */
export interface RequestOptions {
  /** JWT en memoria (`useState`). Se envía como `Authorization: Bearer …`. */
  token?: string | null
  /** Señal de cancelación para el polling del radar en `useEffect`. */
  signal?: AbortSignal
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

/** Mensaje legible para cualquier fallo de `hermesApi`. */
export function toApiErrorMessage(error: unknown): string {
  if (error instanceof HermesApiError) return error.message
  return 'Error inesperado al contactar con Hermes-IAM'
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
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  let response: Response
  try {
    response = await fetch(`${HERMES_API_BASE_URL}${path}`, {
      method,
      headers,
      body: body === undefined ? null : JSON.stringify(body),
      signal: options.signal,
    })
  } catch (cause) {
    throw new HermesApiError(`Hermes-IAM inalcanzable (${method} ${path})`, 0, null, { cause })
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
    const detail =
      typeof payload === 'object' && payload !== null && 'detail' in payload
        ? String((payload as { detail: unknown }).detail)
        : undefined
    throw new HermesApiError(
      detail ?? `HTTP ${response.status} en ${method} ${path}`,
      response.status,
      payload,
    )
  }

  return payload as T
}

/** Superficie HTTP de `/api/iam` (espejo de `backend/hermes_cli.py`). */
export const hermesApi = {
  /** POST /login — evaluación LOGIN con IP/UA simulados. */
  login(payload: LoginPayload, options: RequestOptions = {}): Promise<LoginResponse> {
    return request('POST', '/login', payload, options)
  },

  /** GET /honeypot/admin-keys — dispara el evento HONEYPOT (botón rojo). */
  getHoneypotKeys(options: RequestOptions = {}): Promise<HoneypotKeysResponse> {
    return request('GET', '/honeypot/admin-keys', undefined, options)
  },

  /** POST /audit-code — código, JWT (eyJ…) o URL (http…/https…). */
  auditCode(payload: AuditCodePayload, options: RequestOptions = {}): Promise<AuditResponse> {
    return request('POST', '/audit-code', payload, options)
  },

  /**
   * POST /audit-cloud — postura IAM multi-nube (ALL/AWS/AZURE/GCP).
   * Perfil/cuenta opcional + modo simulado; el JWT actual del useState
   * se envía como `Authorization: Bearer …`.
   */
  auditCloud(payload: AuditCloudPayload, options: RequestOptions = {}): Promise<AuditResponse> {
    return request('POST', '/audit-cloud', payload, options)
  },

  /**
   * POST /audit-linux — postura de identidades de un host Linux vía SSH.
   * La credencial viaja solo en el cuerpo de esta petición; el JWT actual
   * se envía como `Authorization: Bearer …`.
   */
  auditLinux(
    payload: AuditLinuxPayload,
    options: RequestOptions = {},
  ): Promise<AuditResponse> {
    return request('POST', '/audit-linux', payload, options)
  },

  /** GET /telemetry — incidentes para el radar (polling cada 3 s). */
  getTelemetry(options: RequestOptions = {}): Promise<TelemetryResponse> {
    return request('GET', '/telemetry', undefined, options)
  },
}
