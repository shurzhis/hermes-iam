/**
 * Enrutador local de intents para la consola de chat.
 *
 * Se usa EXCLUSIVAMENTE como puente cuando POST /chat aún no existe en el
 * backend (responde 404/405/501, ver CHAT_UNAVAILABLE_STATUSES). Detecta
 * de forma DETERMINISTA qué endpoint real de Hermes-IAM resuelve la orden
 * escrita en lenguaje natural:
 *
 *  1. mensaje con un JWT embebido (eyJ…) → POST /api/iam/audit-code {jwt}
 *  2. mensaje que ES una URL              → POST /api/iam/audit-code {url}
 *  3. fragmento de código o comando       → POST /api/iam/audit-code {code}
 *  4. orden en prosa con URL embebida
 *     («audita el endpoint GET http://…») → POST /api/iam/audit-code {url}
 *  5. palabras clave aws/azure/gcp/nube  → POST /api/iam/audit-cloud (simulado)
 *  6. palabras clave ssh/linux           → POST /api/iam/audit-linux (simulado)
 *     («ssh real» se reserva a ChatConsole, que usa el endpoint directo)
 *
 * Las órdenes que mencionan el honeytoken/señuelo NO se enrutan aquí: el
 * disparo canónico es el GET directo al señuelo (`mentionsHoneypot` lo
 * detecta y la consola ejecuta `GET /honeypot/admin-keys`).
 *
 * Cuando el backend monte POST /chat, este módulo deja de usarse.
 */
import { hermesApi } from '../api/client'
import type { RequestOptions } from '../api/client'
import type { CloudProvider, HermesEvaluation } from '../api/types'

/** Un JWT compacto: tres segmentos base64url separados por puntos. */
const JWT_RE = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/

/** URL suelta: el mensaje completo ES la URL. */
const URL_EXACT_RE = /^https?:\/\/\S+$/i

/** URL embebida en una orden en prosa («audita el endpoint GET http://…»). */
const URL_EMBEDDED_RE = /https?:\/\/[^\s<>"']+/i

/** Marcas de código fuente o de comandos de shell. */
const CODE_HINTS: readonly string[] = [
  '{',
  '};',
  'def ',
  'import ',
  'from ',
  'function',
  '=>',
  'eval(',
  'exec(',
  'SELECT ',
  '<script',
  '<?php',
  '#!/',
  'sudo ',
  'curl ',
  'aws ',
  '$(',
]

/** Proveedor concreto de nube mencionado en la orden. */
const CLOUD_KEYWORDS: readonly { re: RegExp; provider: CloudProvider }[] = [
  { re: /\bazure\b/i, provider: 'AZURE' },
  { re: /\bgcp\b|\bgoogle\s*cloud\b/i, provider: 'GCP' },
  { re: /\baws\b|\bamazon\b/i, provider: 'AWS' },
]

/** Nube sin proveedor concreto. */
const CLOUD_GENERIC_RE = /\b(nube|cloud|multi-?nube)\b/i

/** Auditoría de host Linux vía SSH. */
const SSH_RE = /\b(ssh|linux)\b/i
const REAL_SSH_RE = /\breal\b/i
const HOST_RE = /(?:host|servidor)\s+([A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])/i
const PORT_RE = /puerto\s+(\d+)(?=\s|$)/i
const USER_RE = /(?:usuario|user)\s+(\w+)/i
const SSH_HOST_PATTERN = String.raw`(?:\d{1,3}(?:\.\d{1,3}){3}|localhost|[a-z][a-z0-9.-]*)`
const COMPACT_SSH_TARGET_RE = new RegExp(
  String.raw`(?:^|\s)(?:([a-z_][a-z0-9_-]*)@)?(${SSH_HOST_PATTERN})?:(\d+)(?=\s|$)`,
  'i',
)
const COMPACT_SSH_USER_HOST_RE = new RegExp(
  String.raw`(?:^|\s)([a-z_][a-z0-9_-]*)@(${SSH_HOST_PATTERN})(?=\s|$)`,
  'i',
)
const BARE_REAL_SSH_HOST_RE = new RegExp(
  String.raw`\breal\s+(${SSH_HOST_PATTERN})(?=\s|$)`,
  'i',
)

/** Menciones del señuelo en lenguaje natural. */
const HONEYPOT_RE = /\b(honeytoken|honeypot|señuelo|senuelo|canario)\b/i

/** Credencial sintética: solo se usa en LINUX_AUDIT simulado. */
const SIMULATED_SSH_PASSWORD = 'hermes-simulada'
const DEFAULT_SSH_HOST = '203.0.113.10'
const DEFAULT_SSH_PORT = 22
const DEFAULT_SSH_USER = 'deploy'

/** Destino local de demostración; la contraseña siempre la aporta el operador. */
export const REAL_SSH_DEFAULTS = {
  host: '127.0.0.1',
  port: 2223,
  username: 'root',
} as const

export interface RealSshTarget {
  host: string
  port: number
  username: string
}

/** Solo una mención explícita de «SSH real» puede saltarse el modo simulado. */
export function isRealSshOrder(message: string): boolean {
  return SSH_RE.test(message) && REAL_SSH_RE.test(message)
}

/**
 * Extrae `root@127.0.0.1:2223`, `127.0.0.1:2223`, `:2223` o la forma en
 * prosa «host … puerto … usuario …». Nunca extrae contraseñas del chat.
 */
export function parseRealSshTarget(message: string): RealSshTarget | null {
  if (!isRealSshOrder(message)) return null
  const text = message.trim()
  const compactTarget = text.match(COMPACT_SSH_TARGET_RE)
  const compactUserHost = text.match(COMPACT_SSH_USER_HOST_RE)
  const bareHost = text.match(BARE_REAL_SSH_HOST_RE)
  const host =
    text.match(HOST_RE)?.[1] ??
    compactTarget?.[2] ??
    compactUserHost?.[2] ??
    bareHost?.[1] ??
    REAL_SSH_DEFAULTS.host
  const username =
    text.match(USER_RE)?.[1] ??
    compactTarget?.[1] ??
    compactUserHost?.[1] ??
    REAL_SSH_DEFAULTS.username
  const portText = text.match(PORT_RE)?.[1] ?? compactTarget?.[3]
  const port = portText === undefined ? REAL_SSH_DEFAULTS.port : Number.parseInt(portText, 10)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return { host, port, username }
}

/** Resultado de una orden resuelta localmente. */
export interface FallbackAuditResult {
  /** Etiqueta del evento para el historial (p. ej. "CODE_AUDIT · jwt"). */
  label: string
  /** Endpoint real ejecutado (solo informativo). */
  endpoint: string
  /** Evaluación de Hermes (7 llaves, CONTRACTS.md). */
  evaluation: HermesEvaluation
}

/** ¿La orden pide disparar el honeytoken? */
export function mentionsHoneypot(message: string): boolean {
  return HONEYPOT_RE.test(message)
}

/**
 * Intenta resolver la orden con los endpoints reales de /api/iam.
 * Devuelve `null` si el texto no encaja con ningún patrón conocido.
 */
export async function runFallbackAudit(
  message: string,
  options: RequestOptions,
): Promise<FallbackAuditResult | null> {
  const text = message.trim()
  if (text.length === 0) return null

  // 1) JWT embebido o pegado al inicio de la orden.
  const jwtMatch = text.match(JWT_RE)
  if (jwtMatch !== null) {
    const evaluation = await hermesApi.auditCode({ jwt: jwtMatch[0] }, options)
    return {
      label: 'CODE_AUDIT · jwt',
      endpoint: 'POST /api/iam/audit-code',
      evaluation,
    }
  }

  // 2) URL suelta: sondeo CORS / alg:none.
  if (URL_EXACT_RE.test(text)) {
    const evaluation = await hermesApi.auditCode({ url: text }, options)
    return {
      label: 'CODE_AUDIT · url',
      endpoint: 'POST /api/iam/audit-code',
      evaluation,
    }
  }

  // 3) Código fuente o comando de shell: Semgrep offline. Va ANTES que
  //    la URL embebida para que el código pegado con URLs audite como código.
  if (text.includes('\n') || CODE_HINTS.some((hint) => text.includes(hint))) {
    const evaluation = await hermesApi.auditCode({ code: text }, options)
    return {
      label: 'CODE_AUDIT · semgrep',
      endpoint: 'POST /api/iam/audit-code',
      evaluation,
    }
  }

  // 4) Orden en prosa con URL embebida (p. ej. la plantilla del
  //    mini-selector "auditar api / endpoint").
  const embeddedUrl = text.match(URL_EMBEDDED_RE)
  if (embeddedUrl !== null) {
    const evaluation = await hermesApi.auditCode({ url: embeddedUrl[0] }, options)
    return {
      label: 'CODE_AUDIT · url',
      endpoint: 'POST /api/iam/audit-code',
      evaluation,
    }
  }

  // 5) Auditoría de postura multi-nube (siempre simulada desde el chat).
  const cloud = CLOUD_KEYWORDS.find((entry) => entry.re.test(text))
  if (cloud !== undefined || CLOUD_GENERIC_RE.test(text)) {
    const provider: CloudProvider = cloud?.provider ?? 'ALL'
    const evaluation = await hermesApi.auditCloud(
      { provider, profile: null, simulated: true },
      options,
    )
    return {
      label: `CLOUD_AUDIT · ${provider}`,
      endpoint: 'POST /api/iam/audit-cloud',
      evaluation,
    }
  }

  // 6) Auditoría de identidades Linux vía SSH (modo simulado). Las órdenes
  //    reales NUNCA se degradan a simuladas: ChatConsole las intercepta y
  //    llama directamente a audit-linux con la contraseña en memoria.
  if (SSH_RE.test(text)) {
    if (isRealSshOrder(text)) return null
    const host = text.match(HOST_RE)?.[1] ?? DEFAULT_SSH_HOST
    const portText = text.match(PORT_RE)?.[1]
    const port = portText !== undefined ? Number.parseInt(portText, 10) : DEFAULT_SSH_PORT
    const username = text.match(USER_RE)?.[1] ?? DEFAULT_SSH_USER
    const evaluation = await hermesApi.auditLinux(
      {
        host,
        port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : DEFAULT_SSH_PORT,
        username,
        password: SIMULATED_SSH_PASSWORD,
        simulated: true,
      },
      options,
    )
    return {
      label: 'LINUX_AUDIT · simulado',
      endpoint: 'POST /api/iam/audit-linux',
      evaluation,
    }
  }

  return null
}
