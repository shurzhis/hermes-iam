import { pushAttackAlert } from './AttackNotificationBar'
import { useEffect, useRef, useState } from 'react'
import type { FormEvent, KeyboardEvent } from 'react'
import {
  CHAT_UNAVAILABLE_STATUSES,
  HONEYTOKEN_CANARY,
  HermesApiError,
  hermesApi,
  toApiErrorMessage,
} from '../api/client'
import type { PhishingFileScanResponse } from '../api/client'
import {
  isRealSshOrder,
  mentionsHoneypot,
  parseRealSshTarget,
  REAL_SSH_DEFAULTS,
  runFallbackAudit,
} from '../chat/intent'
import type { RealSshTarget } from '../chat/intent'
import type { ChatEntry, ChatRole, SystemTone } from '../chat/types'
import { formatClock } from '../utils/severity'
import { buildSpokenText, useHermesVoice } from '../hooks/useHermesVoice'
import ApiSelect from './ApiSelect'
import ChatMessage from './ChatMessage'
import { EvaluationActionsContext, downloadReportPdf } from './EvaluationView'
import GmailPhishingPanel from './GmailPhishingPanel'
import LoginBar from './LoginBar'

/**
 * Panel izquierdo: consola de chat con Hermes.
 *
 *  - Historial de conversación estilo terminal donde escribes órdenes o
 *    pegas código / JWT / URLs / comandos en lenguaje natural.
 *  - Transporte: POST /chat {message, simulated} (backend/iam/routers/
 *    chat.py, alias /api/iam/chat) → {reply, intent, evaluation}. El
 *    backend clasifica la intención y ejecuta la auditoría que toque;
 *    `evaluation` (contrato de 7 llaves) se renderiza con su parche
 *    copiable. Bearer opcional: sin sesión el chat es anónimo.
 *  - Red de seguridad: si POST /chat responde 404/405/501 (backend aún
 *    sin el router desplegado), la orden se enruta LOCALMENTE de forma
 *    determinista a los endpoints reales (src/chat/intent.ts).
 *  - Botones rápidos de sugerencia: auditar jwt / auditar aws / auditar
 *    azure / auditar gcp / auditar active directory / auditar linux ssh
 *    (rellenan el compositor), auditar código backend (planta una orden
 *    lista para pegar código Python/Java/Go/JS), auditar api / endpoint
 *    (despliega el mini-selector ApiSelect: método HTTP + URL + bearer
 *    opcional → POST /audit-api o /chat) y disparar honeytoken
 *    (dispara el GET directo al señuelo con el canario).
 *  - Voz (useHermesVoice): TTS SIEMPRE activo que lee en voz alta el
 *    `spoken_reply` de cada respuesta o auditoría (speechSynthesis,
 *    español es-MX/es-ES, velocidad 1.05), con botón "silenciar voz" en
 *    la cabecera e indicador "hermes hablando…" mientras suena.
 *    Push-to-Talk junto al textarea (SpeechRecognition nativo es-MX o
 *    MediaRecorder → POST /voice/transcribe en Firefox Linux) y botón
 *    "modo llamada" que reactiva el micrófono automáticamente al
 *    terminar cada locución (bucle hands-free).
 *  - Login compacto arriba (LoginBar): el JWT vive SOLO en el useState
 *    de App — jamás en storage (skill react-purple-telemetry).
 */

interface ChatConsoleProps {
  /** JWT en memoria (vive en el useState de App; nunca en storage). */
  token: string | null
  onLoginSuccess: (token: string) => void
  onLogout: () => void
}

/**
 * JWT de demostración para el botón "auditar jwt": HS256 firmado con el
 * secreto débil "secret", sin `exp` y con un claim `role: admin` — el
 * motor debe flaggearlo (secreto débil + token sin expiración).
 */
const JWT_DEMO =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNTE2MjM5MDIyfQ.V13fn__88B2vy2dd40qCm2ZyQcaGh345k15hTjiBq_4'

/**
 * Plantilla del botón "auditar código backend": orden lista para pegar
 * código Python/Java/Go/JS justo debajo (el cursor queda al final). La
 * palabra «código» garantiza la intención audit_code del copiloto.
 */
const CODE_TEMPLATE =
  'audita este fragmento del backend — pega tu código python / java / go / js a continuación:\n\n'

/** Ventana de contexto conversacional que acompaña a POST /chat. */
const HISTORY_LIMIT = 6

/**
 * Frases (escritas o dictadas) que disparan la descarga del reporte PDF
 * sin pasar por POST /chat.
 */
const PDF_REPORT_PHRASES = ['reporte en pdf', 'exportar pdf', 'generar pdf'] as const

/** Detecta cualquiera de las órdenes de exportación del reporte PDF. */
function wantsPdfReport(text: string): boolean {
  const normalized = text.toLocaleLowerCase('es')
  return PDF_REPORT_PHRASES.some((phrase) => normalized.includes(phrase))
}

/** Severidad de un dictamen de phishing (fila roja / ámbar / limpia). */
type PhishingSeverity = 'danger' | 'warn' | 'ok' | 'neutral'

const PHISHING_SEVERITY_ORDER: Record<PhishingSeverity, number> = {
  neutral: 0,
  ok: 1,
  warn: 2,
  danger: 3,
}

/** Interpreta dictámenes en español/inglés o un score numérico 0-100. */
function severityFromVerdict(value: unknown): PhishingSeverity {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value >= 70) return 'danger'
    if (value >= 30) return 'warn'
    return 'ok'
  }
  if (typeof value !== 'string') return 'neutral'
  const normalized = value.toLocaleLowerCase('es')
  if (/(peligro|malicios|malware|infect|critical|cr[ií]tic|danger|malicious|high|alto)/.test(normalized)) {
    return 'danger'
  }
  if (/(posible|sospech|suspicious|medium|medio|warn|advert|phish)/.test(normalized)) {
    return 'warn'
  }
  if (/(limpio|clean|safe|seguro|benign|bajo|low|none|ok)/.test(normalized)) return 'ok'
  return 'neutral'
}

function maxSeverity(a: PhishingSeverity, b: PhishingSeverity): PhishingSeverity {
  return PHISHING_SEVERITY_ORDER[b] > PHISHING_SEVERITY_ORDER[a] ? b : a
}

/** Tono del transcript: rojo (err) para PELIGROSO, ámbar (warn) para posible. */
function toneForSeverity(severity: PhishingSeverity): SystemTone | undefined {
  if (severity === 'danger') return 'err'
  if (severity === 'warn') return 'warn'
  if (severity === 'ok') return 'ok'
  return undefined
}

function verdictLabel(severity: PhishingSeverity, raw: unknown): string {
  if (severity === 'danger') return 'PELIGROSO'
  if (severity === 'warn') return 'POSIBLE MALICIOSO'
  if (severity === 'ok') return 'limpio'
  return typeof raw === 'string' && raw.trim().length > 0 ? raw : 'sin dictamen'
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : null
}

function firstString(
  source: Record<string, unknown> | null,
  keys: readonly string[],
): string | undefined {
  if (source === null) return undefined
  for (const key of keys) {
    const value = source[key]
    if (typeof value === 'string' && value.trim().length > 0) return value
    if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  }
  return undefined
}

function firstNumber(...values: unknown[]): number | undefined {
  for (const value of values) {
    if (typeof value === 'number' && Number.isFinite(value)) return value
    if (typeof value === 'string' && value.trim().length > 0) {
      const parsed = Number(value)
      if (Number.isFinite(parsed)) return parsed
    }
  }
  return undefined
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB'] as const
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const value = bytes / 1024 ** exponent
  return `${value.toFixed(exponent === 0 ? 0 : 1)} ${units[exponent]}`
}


/** Últimos mensajes de la conversación normalizados para el backend. */
function buildHistory(
  entries: ChatEntry[],
): Array<{ role: 'user' | 'assistant'; content: string }> {
  return entries
    .filter((entry) => entry.role === 'operator' || entry.role === 'hermes')
    .slice(-HISTORY_LIMIT)
    .map((entry) => ({
      role: entry.role === 'operator' ? 'user' : 'assistant',
      content: entry.text,
    }))
}

/** Texto legible de la respuesta de POST /remediate para el transcript. */
function describeRemediateResult(result: unknown): string {
  if (typeof result === 'string') return result
  if (result !== null && typeof result === 'object') {
    const record = result as Record<string, unknown>
    if (typeof record.output === 'string') return record.output
    if (typeof record.reply === 'string') return record.reply
  }
  try {
    return JSON.stringify(result, null, 2)
  } catch {
    return String(result)
  }
}

interface Suggestion {
  id: string
  label: string
  /** Orden que se vuelca al compositor; vacío = acción directa. */
  order?: string
  /** Acción directa en lugar de llenar el compositor. */
  action?:
    | 'honeypot'
    | 'honeypot-info'
    | 'api-form'
    | 'scan-gmail'
    | 'scan-file'
    | 'ssh-real'
}

const SUGGESTIONS: readonly Suggestion[] = [
  { id: 'jwt', label: 'auditar jwt', order: `audita este jwt ${JWT_DEMO}` },
  {
    id: 'aws',
    label: 'auditar aws',
    order: 'audita la postura IAM de mi cuenta AWS (modo simulado)',
  },
  {
    id: 'azure',
    label: 'auditar azure',
    order: 'audita la postura IAM de mi tenant Azure / Entra ID (modo simulado)',
  },
  {
    id: 'gcp',
    label: 'auditar gcp',
    order: 'audita la postura IAM de mi proyecto Google Cloud (modo simulado)',
  },
  {
    id: 'ad',
    label: 'auditar active directory',
    order: 'Auditar Active Directory corp.local (modo simulado)',
  },
  {
    id: 'ssh',
    label: 'auditar linux ssh',
    order: 'audita por SSH el host 203.0.113.10 puerto 22 usuario deploy (modo simulado)',
  },
  { id: 'ssh-real', label: 'auditar ssh real :2223', action: 'ssh-real' },
  { id: 'code', label: 'auditar código backend', order: CODE_TEMPLATE },
  { id: 'api', label: 'auditar api / endpoint', action: 'api-form' },
  { id: 'gmail', label: '[📧 escanear gmail]', action: 'scan-gmail' },
  { id: 'file', label: '🧬 analizar archivo', action: 'scan-file' },
  { id: 'honeypot', label: '⚡ disparar honeytoken', action: 'honeypot' },
  { id: 'honeypot-info', label: 'ℹ️ qué es honeytoken', action: 'honeypot-info' },
]

function createWelcome(): ChatEntry[] {
  const now = formatClock(new Date().toISOString())
  return [
    {
      id: 0,
      role: 'system',
      text: 'hermes-iam v0.1 · consola purple team conectada',
      timestamp: now,
      tone: 'ok',
    },
    {
      id: 1,
      role: 'system',
      text: 'escribe una orden en lenguaje natural o pega código / JWT / URL · enter envía · shift+enter nueva línea',
      timestamp: now,
    },
    {
      id: 2,
      role: 'system',
      text: 'usa el login de arriba para emitir el JWT (solo en memoria) y activar el radar de telemetría',
      timestamp: now,
    },
  ]
}

const WELCOME_COUNT = 3

export default function ChatConsole({ token, onLoginSuccess, onLogout }: ChatConsoleProps) {
  const [entries, setEntries] = useState<ChatEntry[]>(createWelcome)
  const [composer, setComposer] = useState('')
  const [thinking, setThinking] = useState(false)
  /** Mini-selector "auditar api / endpoint" desplegado (ApiSelect). */
  const [apiFormOpen, setApiFormOpen] = useState(false)
  /** Objetivo SSH real y secreto efímero: SOLO estado en memoria, jamás storage. */
  const [sshPanelOpen, setSshPanelOpen] = useState(false)
  const [sshHost, setSshHost] = useState<string>(REAL_SSH_DEFAULTS.host)
  const [sshPort, setSshPort] = useState<string>(String(REAL_SSH_DEFAULTS.port))
  const [sshUsername, setSshUsername] = useState<string>(REAL_SSH_DEFAULTS.username)
  const [sshPassword, setSshPassword] = useState('')
  /** Modal de análisis de correos Gmail (POST /security/phishing/scan-gmail). */
  const [gmailPanelOpen, setGmailPanelOpen] = useState(false)
  const nextIdRef = useRef(WELCOME_COUNT)
  const transcriptRef = useRef<HTMLDivElement | null>(null)
  const composerRef = useRef<HTMLTextAreaElement | null>(null)
  const sshPasswordRef = useRef<HTMLInputElement | null>(null)
  /** Selector oculto de "🧬 analizar archivo" (POST /security/phishing/scan-file). */
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  /** Última orden auditada: contexto para re-auditar tras un parche. */
  const lastOrderRef = useRef<string | null>(null)

  /**
   * Voz de Hermes: TTS del spoken_reply, Push-to-Talk y modo llamada.
   * La transcripción del micrófono entra como una orden más del
   * copiloto; el JWT opcional viaja por callback (nunca por storage).
   */
  const voice = useHermesVoice({
    onTranscript: (text) => {
      void sendChatOrder(text)
    },
    onNote: handleNote,
    getToken: () => token,
  })

  /** Añade una línea al transcript con id e hora UTC de la consola. */
  function addEntry(role: ChatRole, text: string, extra?: Partial<ChatEntry>): void {
    const id = nextIdRef.current
    nextIdRef.current += 1
    setEntries((current) => [
      ...current,
      { id, role, text, timestamp: formatClock(new Date().toISOString()), ...extra },
    ])
  }

  function handleNote(text: string, tone: SystemTone): void {
    addEntry('system', text, { tone })
  }

  // Auto-scroll del transcript al llegar contenido nuevo.
  useEffect(() => {
    const el = transcriptRef.current
    if (el !== null) el.scrollTop = el.scrollHeight
  }, [entries, thinking])

  /**
   * Dispara el señuelo: GET /honeypot/admin-keys SIN Bearer, con el
   * canario en X-Api-Key (simula al atacante usando la llave señuelo
   * exfiltrada). Responde 403 SIEMPRE — antes de persistir el incidente.
   */
  async function triggerHoneypot(): Promise<void> {
    addEntry(
      'system',
      'disparando señuelo → GET /honeypot/admin-keys · sin Bearer · canario en X-Api-Key…',
      { tone: 'warn' },
    )
    try {
      // Nunca resuelve: el señuelo responde 403 SIEMPRE (por diseño).
      await hermesApi.getHoneypotKeys({ canaryToken: HONEYTOKEN_CANARY })
    } catch (cause) {
      if (cause instanceof HermesApiError && cause.status === 403) {
        pushAttackAlert({
          vector: "HONEYTOKEN_CANARY",
          source: "GET /honeypot/admin-keys",
          ip: "IP real cliente",
          status: 403,
          detail: "Acceso a credencial señuelo sin Bearer; alerta crítica despachada.",
        })
        const message =
          '403 · Authentication credentials were not provided. — señuelo activado: ' +
          'el acceso quedó registrado como incidente HONEYPOT; obsérvalo expandiéndolo en el radar.'
        addEntry('hermes', message)
        voice.speak(buildSpokenText(message))
        return
      }
      addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
      voice.speak('')
    }
  }

  /** Lee el spoken_reply del escáner por TTS (turno vacío = libera el mic). */
  function speakSpokenReply(value: unknown): void {
    const spoken = typeof value === 'string' ? value.trim() : ''
    voice.speak(spoken.length > 0 ? buildSpokenText(spoken) : '')
  }

  /** Pinta el resultado de POST /security/phishing/scan-file. */
  function renderFileScan(file: File, data: PhishingFileScanResponse): void {
    const root = asRecord(data) ?? {}
    addEntry('system', `🧬 archivo · ${file.name} · ${formatBytes(file.size)}`, { tone: 'ok' })

    const sha = firstString(root, ['sha256', 'sha_256', 'hash', 'file_hash', 'sha'])
    addEntry('system', `SHA-256: ${sha ?? '(no disponible)'}`, {
      tone: sha !== undefined ? 'ok' : 'warn',
    })

    const vtRecord =
      asRecord(root.virustotal) ?? asRecord(root.vt) ?? asRecord(root.report)
    const vtVerdict =
      firstString(vtRecord, ['verdict', 'status', 'classification', 'risk_level', 'risk', 'result']) ??
      firstString(root, ['verdict', 'status', 'detection', 'classification'])
    const malicious = firstNumber(
      vtRecord?.malicious,
      vtRecord?.detections,
      root.malicious,
      root.detections,
    )
    const total = firstNumber(vtRecord?.total, vtRecord?.engines, root.total, root.engines)
    let severity = severityFromVerdict(vtVerdict)
    if (malicious !== undefined && malicious > 0) severity = maxSeverity(severity, 'danger')
    else if (severity === 'neutral' && malicious === 0) severity = 'ok'

    const detectionText =
      malicious === undefined
        ? 'sin datos de motores'
        : total !== undefined
          ? `${malicious}/${total} detecciones`
          : `${malicious} detecciones`
    addEntry(
      'system',
      `VirusTotal: ${verdictLabel(severity, vtVerdict)} · ${detectionText}`,
      { tone: toneForSeverity(severity) },
    )
    speakSpokenReply(data.spoken_reply)
  }

  /**
   * POST /security/phishing/scan-file: sube el archivo como FormData,
   * muestra su SHA-256 y el dictamen de VirusTotal, y locuciona el
   * spoken_reply.
   */
  function isSourceCodeFile(file: File): boolean {
    const name = file.name.toLowerCase()
    if (name === "dockerfile" || name.startsWith(".env")) return true
    const ext = name.split(".").pop() ?? ""
    const codeExts = new Set([
      "py", "js", "jsx", "ts", "tsx", "go", "java", "kt", "rs",
      "php", "rb", "c", "cpp", "h", "cs", "sh", "bash", "sql",
      "tf", "hcl", "yaml", "yml", "json", "toml", "xml", "html",
    ])
    return codeExts.has(ext)
  }

  /**
   * Si el archivo es codigo fuente o configuracion, lo audita con SAST
   * (POST /api/iam/audit-code); en caso contrario, lo envia a VirusTotal
   * (POST /security/phishing/scan-file).
   */
  async function scanFile(file: File): Promise<void> {
    if (thinking) return
    addEntry("operator", `🧬 analizar archivo · ${file.name}`)

    if (isSourceCodeFile(file)) {
      if (file.size > 250 * 1024) {
        addEntry("system", "el archivo supera 250 KB para auditoria SAST", {
          tone: "err",
        })
        return
      }
      addEntry("system", "codigo fuente detectado → POST /api/iam/audit-code…", {
        tone: "warn",
      })
      setThinking(true)
      try {
        const codeText = await file.text()
        lastOrderRef.current = codeText
        const baseUrl =
          (import.meta as { env?: Record<string, string> }).env?.VITE_API_BASE_URL ?? ""
        const headers: Record<string, string> = {
          "Content-Type": "application/json",
        }
        if (token) headers.Authorization = `Bearer ${token}`

        const response = await fetch(`${baseUrl}/api/iam/audit-code`, {
          method: "POST",
          headers,
          body: JSON.stringify({ code: codeText }),
        })
        if (!response.ok) {
          throw new Error(`HTTP ${response.status} al auditar codigo`)
        }
        const data = (await response.json()) as Record<string, unknown>
        const decision = String(data.decision ?? "UNKNOWN")
        const risk = Number(data.risk_score ?? 0).toFixed(1)
        const attackType =
          typeof data.attack_type === "string" && data.attack_type.trim()
            ? ` · ${data.attack_type}`
            : ""
        const highRisk = Boolean(data.attack_detected) || decision !== "ALLOW"

        addEntry(
          "system",
          `SAST · ${file.name} · decision ${decision} (riesgo ${risk}/100)${attackType}`,
          { tone: highRisk ? "err" : "ok" },
        )
        if (typeof data.ai_diagnosis === "string" && data.ai_diagnosis.trim()) {
          addEntry("hermes", data.ai_diagnosis.trim())
        }
        if (typeof data.remediation === "string" && data.remediation.trim()) {
          addEntry("system", `Remediacion sugerida:
${data.remediation.trim()}`, {
            tone: "warn",
          })
        }
        speakSpokenReply(data.spoken_reply)
      } catch (cause) {
        addEntry("system", toApiErrorMessage(cause), { tone: "err" })
        voice.speak("")
      } finally {
        setThinking(false)
      }
      return
    }

    addEntry("system", "subiendo archivo → POST /security/phishing/scan-file…", {
      tone: "warn",
    })
    setThinking(true)
    try {
      const data = await hermesApi.scanPhishingFile(file, { token })
      renderFileScan(file, data)
    } catch (cause) {
      addEntry("system", toApiErrorMessage(cause), { tone: "err" })
      voice.speak("")
    } finally {
      setThinking(false)
    }
  }

  /**
   * Enrutamiento local determinista mientras POST /chat no existe:
   * menciona el señuelo → GET directo; si no, detecta jwt/url/código/
   * nube/linux y llama al endpoint real correspondiente.
   */
  async function runLocalFallback(text: string): Promise<void> {
    try {
      if (mentionsHoneypot(text)) {
        await triggerHoneypot()
        return
      }
      const result = await runFallbackAudit(text, { token })
      if (result === null) {
        addEntry(
          'system',
          'no pude resolver la orden con los endpoints locales: pega un JWT, una URL o código, ' +
            'o usa los botones rápidos mientras el backend implementa POST /chat',
          { tone: 'warn' },
        )
        // Sin texto que leer: el turno termina al instante para que el
        // micrófono del modo llamada se reactive sin quedar colgado.
        voice.speak('')
        return
      }
      addEntry('hermes', result.evaluation.ai_diagnosis, {
        evaluation: result.evaluation,
        eventLabel: result.label,
      })
      // spoken_reply del contrato cuando el motor lo aporta; si no,
      // locución saneada del diagnóstico.
      voice.speak(buildSpokenText(result.evaluation.ai_diagnosis, result.evaluation))
    } catch (cause) {
      addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
      voice.speak('')
    }
  }

  /**
   * Descarga el reporte PDF (POST /report/pdf, con fallback a
   * GET /report/pdf/latest) y confirma por consola y por TTS.
   */
  async function exportReportPdf(): Promise<void> {
    if (thinking) return
    setThinking(true)
    addEntry('system', 'generando reporte → POST /report/pdf…', { tone: 'warn' })
    try {
      await downloadReportPdf(token)
      const message = 'reporte PDF listo: hermes-iam-report.pdf descargado.'
      addEntry('hermes', message, { eventLabel: 'REPORT_PDF' })
      voice.speak(buildSpokenText(message))
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause)
      addEntry('system', message, { tone: 'err' })
      // Turno sin audio: reactiva el micrófono si la llamada sigue abierta.
      voice.speak('')
    } finally {
      setThinking(false)
    }
  }

  /** Enfoca el único campo donde se admite la contraseña SSH real. */
  function focusRealSshPassword(): void {
    requestAnimationFrame(() => sshPasswordRef.current?.focus())
  }

  function syncRealSshTarget(target: RealSshTarget): void {
    setSshHost(target.host)
    setSshPort(String(target.port))
    setSshUsername(target.username)
  }

  function openRealSshPanel(target?: RealSshTarget): void {
    if (target !== undefined) syncRealSshTarget(target)
    setSshPanelOpen(true)
    focusRealSshPassword()
  }

  /**
   * Auditoría SSH real: evita POST /chat deliberadamente para que ningún
   * clasificador pueda convertir la orden en una respuesta sin HITL. El
   * objeto de evaluación se conserva íntegro para EvaluationView.
   */
  async function runRealSshAudit(target: RealSshTarget): Promise<void> {
    if (sshPassword.length === 0) {
      openRealSshPanel(target)
      addEntry(
        'system',
        `SSH REAL ${target.username}@${target.host}:${target.port} preparado · ` +
          'introduce la contraseña en el panel SSH para ejecutar; no se envió ninguna auditoría.',
        { tone: 'warn' },
      )
      voice.speak('')
      return
    }

    // Una remediación HITL jamás debe reutilizar la última orden genérica.
    lastOrderRef.current = null
    setSshPanelOpen(false)
    setThinking(true)
    addEntry(
      'system',
      `conectando SSH REAL ${target.username}@${target.host}:${target.port} → ` +
        'POST /api/iam/audit-linux · simulated:false…',
      { tone: 'warn' },
    )
    try {
      const evaluation = await hermesApi.auditLinux(
        {
          host: target.host,
          port: target.port,
          username: target.username,
          password: sshPassword,
          simulated: false,
        },
        { token },
      )
      const diagnosis =
        typeof evaluation.ai_diagnosis === 'string' ? evaluation.ai_diagnosis.trim() : ''
      const reply =
        diagnosis.length > 0
          ? diagnosis
          : 'auditoría SSH real completada; revisa la evaluación y su confirmación HITL.'
      addEntry('hermes', reply, {
        evaluation,
        eventLabel: 'LINUX_AUDIT · SSH REAL',
      })
      voice.speak(buildSpokenText(reply, evaluation))
    } catch (cause) {
      addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
      voice.speak('')
    } finally {
      setThinking(false)
    }
  }

  /**
   * Un turno del copiloto: POST /chat + render de {reply, evaluation}.
   * Sin línea de operador (la añade quien llama: compositor, mini-selector
   * o reintento de /audit-api).
   */
  async function runChatTurn(text: string): Promise<void> {
    lastOrderRef.current = text
    setThinking(true)
    try {
      // simulated=true (defecto del backend): las auditorías lanzadas
      // desde el chat jamás tocan infraestructura real. `history` viaja
      // con los últimos 6 turnos para que el copiloto mantenga contexto.
      const data = await hermesApi.chat(
        { message: text, simulated: true, history: buildHistory(entries) },
        { token },
      )
      const baseEvaluation = data.evaluation ?? undefined
      // Tolerancia HITL: acepta los campos de confirmación dentro de
      // `evaluation` o en la raíz del turno, y los fusiona para pintar
      // la tarjeta bajo el parche.
      const topLevelHitl =
        data.hitl_required !== undefined ||
        data.approval_id !== undefined ||
        data.hitl_prompt !== undefined
      const evaluation = topLevelHitl
        ? {
            ...(baseEvaluation ?? {}),
            ...(data.hitl_required !== undefined
              ? { hitl_required: data.hitl_required }
              : {}),
            ...(data.approval_id !== undefined ? { approval_id: data.approval_id } : {}),
            ...(data.hitl_prompt !== undefined ? { hitl_prompt: data.hitl_prompt } : {}),
          }
        : baseEvaluation
      const intentLabel =
        typeof data.intent === 'string' && data.intent.length > 0 && data.intent !== 'chat'
          ? `CHAT · ${data.intent}`
          : undefined
      addEntry('hermes', data.reply, {
        evaluation,
        eventLabel: evaluation !== undefined ? (intentLabel ?? 'CHAT_COPILOT') : intentLabel,
      })
      // spoken_reply (extra hablado del motor) → locución; si no llega,
      // se lee el reply saneado por el TTS (siempre activo por defecto).
      voice.speak(buildSpokenText(data.reply, evaluation))
    } catch (cause) {
      if (cause instanceof HermesApiError && CHAT_UNAVAILABLE_STATUSES.has(cause.status)) {
        addEntry(
          'system',
          `POST /chat no disponible aún (HTTP ${cause.status}) · enrutando localmente a los endpoints reales…`,
          { tone: 'warn' },
        )
        // runLocalFallback locuciona por sí mismo (éxito o fallo).
        await runLocalFallback(text)
      } else {
        addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
        // Turno sin audio: reactiva el micrófono si la llamada sigue abierta.
        voice.speak('')
      }
    } finally {
      setThinking(false)
    }
  }

  /** Línea de operador + turno del copiloto (mini-selector → /chat). */
  async function sendChatOrder(text: string): Promise<void> {
    if (thinking) return
    addEntry('operator', text)
    // Atajo de exportación: tanto el compositor como el dictado pasan por
    // aquí, así que la orden hablada "generar pdf" también descarga.
    if (wantsPdfReport(text)) {
      await exportReportPdf()
      return
    }
    if (isRealSshOrder(text)) {
      const target = parseRealSshTarget(text)
      if (target === null) {
        addEntry(
          'system',
          'objetivo SSH real inválido · usa «auditar ssh real 127.0.0.1:2223» ' +
            'o «ssh real root@127.0.0.1:2223» (puerto 1-65535).',
          { tone: 'err' },
        )
        voice.speak('')
        return
      }
      syncRealSshTarget(target)
      await runRealSshAudit(target)
      return
    }
    await runChatTurn(text)
  }

  /**
   * Aplica el parche de remediación (POST /remediate · confirm: true),
   * muestra su salida en la consola y re-audita la última orden.
   */
  async function applyPatch(remediation: string): Promise<void> {
    if (thinking) return
    addEntry('system', 'aplicando parche → POST /remediate · confirm: true…', { tone: 'warn' })
    try {
      const result = await hermesApi.remediate({ remediation, confirm: true }, { token })
      console.log('[POST /remediate]', result)
      addEntry('system', `POST /remediate · ${describeRemediateResult(result)}`, { tone: 'ok' })
    } catch (cause) {
      addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
      return
    }
    const lastOrder = lastOrderRef.current
    if (lastOrder !== null) {
      addEntry('system', 'parche aplicado · re-auditando la última orden…', { tone: 'ok' })
      await sendChatOrder(lastOrder)
    }
  }

  /**
   * Resuelve la aprobación Human-in-the-Loop de una auditoría Linux:
   * POST /api/iam/audit-linux/apply-patch {approval_id, approved} con el
   * Bearer en memoria. Con `approved: true` y `status === "APPLIED"`
   * vuelca en el transcript la ruta y el contenido completo del recibo
   * (`receipt_path` / `receipt_content`) del host endurecido.
   */
  async function confirmHitl(approvalId: string, approved: boolean): Promise<void> {
    if (!token) {
      const message =
        'aprobación HITL no enviada: inicia sesión arriba en LoginBar para firmar la ' +
        'aprobación con tu JWT; después podrás reintentar desde la misma tarjeta.'
      addEntry('system', message, { tone: 'warn' })
      voice.speak(buildSpokenText(message))
      // EvaluationView mantiene los botones activos para reintentar tras login.
      throw new Error(message)
    }
    addEntry(
      'system',
      approved
        ? `confirmando parche SSH · HITL ${approvalId} → POST /api/iam/audit-linux/apply-patch…`
        : `cancelando parche SSH · HITL ${approvalId} → POST /api/iam/audit-linux/apply-patch…`,
      { tone: 'warn' },
    )
    try {
      const result = await hermesApi.applyLinuxPatch(
        { approval_id: approvalId, approved },
        { token },
      )
      const status = typeof result.status === 'string' ? result.status : ''

      if (approved && status === 'APPLIED') {
        const receiptPath =
          typeof result.receipt_path === 'string' && result.receipt_path.trim().length > 0
            ? result.receipt_path
            : '/tmp/hermes_hitl_proof.txt'
        const receiptContent =
          typeof result.receipt_content === 'string' ? result.receipt_content : ''
        const spokenReply = typeof result.spoken_reply === 'string' ? result.spoken_reply : ''
        // Un único bloque permanente: no se reaudita ni se sustituye el recibo.
        addEntry(
          'system',
          [
            '✓ REMEDIACIÓN HUMAN-IN-THE-LOOP APLICADA',
            'STATUS: APPLIED',
            `recibo: ${receiptPath}`,
            '',
            `----- ${receiptPath} -----`,
            receiptContent.length > 0
              ? receiptContent
              : '(el backend no devolvió receipt_content)',
            '----- fin del recibo -----',
            '',
            `spoken_reply: ${spokenReply.trim().length > 0 ? spokenReply : '(no disponible)'}`,
          ].join('\n'),
          { tone: 'ok', eventLabel: 'HITL · APPLIED' },
        )
        // Defensa adicional: ni una reauditoría posterior reutiliza el secreto.
        setSshPassword('')
        voice.speak(
          buildSpokenText(
            spokenReply.trim().length > 0
              ? spokenReply
              : `Parche SSH aplicado. Recibo HITL disponible en ${receiptPath}.`,
          ),
        )
        return
      }

      if (!approved) {
        addEntry(
          'system',
          `HITL cancelado · no se aplicó ningún parche${status.length > 0 ? ` (${status})` : ''}`,
          { tone: 'warn' },
        )
        return
      }

      addEntry(
        'system',
        `respuesta HITL sin APPLIED · status: ${status.length > 0 ? status : '(sin status)'}`,
        { tone: 'warn' },
      )
    } catch (cause) {
      addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
      voice.speak('')
      throw cause
    }
  }

  async function handleSend(): Promise<void> {
    const text = composer.trim()
    if (text.length === 0 || thinking) return
    setComposer('')
    await sendChatOrder(text)
  }

  /**
   * Sondeo directo de endpoint: POST /audit-api {method, url, token}.
   * Tolerante a las dos formas plausibles del backend (contrato plano de
   * 7 llaves o {reply, evaluation} anidado). Si el router aún no está
   * desplegado (404/405/501), reintenta la orden vía POST /chat — que
   * hoy resuelve la auditoría de URLs con audit-code.
   */
  async function handleAuditApi(
    method: string,
    url: string,
    bearer: string | null,
  ): Promise<void> {
    if (thinking) return
    const order = `audita el endpoint ${method} ${url}`
    addEntry('operator', order)
    setThinking(true)
    try {
      const data = await hermesApi.auditApi({ method, url, token: bearer }, { token })
      const nested = data.evaluation ?? undefined
      const flat =
        data.decision !== undefined ||
        data.risk_score !== undefined ||
        data.ai_diagnosis !== undefined ||
        data.remediation !== undefined
      const evaluation = nested ?? (flat ? data : undefined)
      const reply =
        typeof data.reply === 'string' && data.reply.length > 0
          ? data.reply
          : (evaluation?.ai_diagnosis ?? 'auditoría de endpoint completada')
      addEntry('hermes', reply, {
        evaluation,
        eventLabel: `AUDIT_API · ${method}`,
      })
      voice.speak(buildSpokenText(reply, evaluation))
    } catch (cause) {
      if (cause instanceof HermesApiError && CHAT_UNAVAILABLE_STATUSES.has(cause.status)) {
        addEntry(
          'system',
          `POST /audit-api no disponible aún (HTTP ${cause.status}) · reintentando como orden al copiloto…`,
          { tone: 'warn' },
        )
        // runChatTurn locuciona el turno reintentado por sí mismo.
        await runChatTurn(order)
      } else {
        addEntry('system', toApiErrorMessage(cause), { tone: 'err' })
        voice.speak('')
      }
    } finally {
      // Idempotente con el finally de runChatTurn (reintento vía /chat).
      setThinking(false)
    }
  }

  function handleComposerKeyDown(event: KeyboardEvent<HTMLTextAreaElement>): void {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault()
      void handleSend()
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    void handleSend()
  }

  function handleRealSshSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    const host = sshHost.trim()
    const username = sshUsername.trim()
    const port = Number(sshPort)
    const validTarget =
      /^[A-Za-z0-9.-]+$/.test(host) &&
      /^[A-Za-z_][A-Za-z0-9_-]*$/.test(username) &&
      Number.isInteger(port) &&
      port >= 1 &&
      port <= 65535
    if (!validTarget) {
      addEntry('system', 'objetivo SSH inválido: revisa host, usuario y puerto (1-65535).', {
        tone: 'err',
      })
      return
    }
    // El secreto nunca forma parte de la orden ni del transcript.
    void sendChatOrder(`auditar ssh real ${username}@${host}:${port}`)
  }

  function handleSuggestion(suggestion: Suggestion): void {
    if (suggestion.order !== undefined) {
      setComposer(suggestion.order)
      // Plantilla lista para pegar: foco + cursor al FINAL del texto
      // vuelcado (rAF espera al commit del nuevo valor en el DOM).
      requestAnimationFrame(() => {
        const el = composerRef.current
        if (el !== null) {
          el.focus()
          const end = el.value.length
          el.setSelectionRange(end, end)
        }
      })
      return
    }
    if (suggestion.action === 'api-form') {
      setApiFormOpen((open) => !open)
      return
    }
    if (suggestion.action === 'ssh-real') {
      const opening = !sshPanelOpen
      setSshPanelOpen(opening)
      if (opening) focusRealSshPassword()
      return
    }
    if (suggestion.action === 'scan-gmail') {
      setGmailPanelOpen(true)
      return
    }
    if (suggestion.action === 'scan-file') {
      fileInputRef.current?.click()
      return
    }
    void triggerHoneypot()
  }

  /** Ayuda contextual del Push-to-Talk según la estrategia STT disponible. */
  const micTitle =
    voice.sttMode === 'unsupported'
      ? 'este navegador no expone SpeechRecognition ni MediaRecorder: entrada de voz no disponible'
      : voice.callMode
        ? 'modo llamada activo: el micrófono se gestiona automáticamente (habla cuando Hermes termine)'
        : voice.sttMode === 'native'
          ? 'mantén pulsado y habla (es-MX) · suelta para enviar la orden'
          : 'mantén pulsado y habla · al soltar, el audio se transcribe vía POST /voice/transcribe'

  return (
    <section className="panel panel--chat" aria-label="Consola de chat con Hermes">
      <header className="panel__header">
        <div className="panel__titles">
          <h1>HERMES://CHAT</h1>
          <p className="panel__sub">POST /chat · consola purple team</p>
        </div>
        <div className="voice-controls">
          <button
            type="button"
            className={`btn btn--ghost voice-btn${voice.muted ? ' voice-btn--muted' : ''}`}
            aria-pressed={!voice.muted}
            onClick={voice.toggleMuted}
            title={
              voice.muted
                ? 'voz silenciada: clic para que Hermes lea de nuevo cada respuesta'
                : 'voz activa: Hermes lee cada respuesta en español (es-MX/es-ES, velocidad 1.05)'
            }
          >
            <span
              className={`voice-btn__dot${voice.muted ? '' : ' voice-btn__dot--on'}`}
              aria-hidden="true"
            />
            {voice.muted ? 'activar voz' : 'silenciar voz'}
          </button>
          {voice.speaking && (
            <p className="voice-live" aria-live="polite">
              <i aria-hidden="true" />
              <i aria-hidden="true" />
              <i aria-hidden="true" />
              <span>hermes hablando…</span>
            </p>
          )}
        </div>
        <LoginBar
          token={token}
          onLoginSuccess={onLoginSuccess}
          onLogout={() => {
            setSshPassword('')
            onLogout()
          }}
          onNote={handleNote}
        />
      </header>

      <EvaluationActionsContext.Provider value={{ applyPatch, confirmHitl, token }}>
        <div className="transcript" ref={transcriptRef} aria-live="polite">
          {entries.map((entry) => (
            <ChatMessage key={entry.id} entry={entry} />
          ))}
          {thinking && (
            <p className="thinking" aria-live="polite">
              <span className="msg__prompt">hermes&gt;</span> evaluando con el motor…
              <span className="cursor" aria-hidden="true" />
            </p>
          )}
        </div>
      </EvaluationActionsContext.Provider>

      <footer className="composer-zone">
        <div className="suggestions" role="group" aria-label="Órdenes rápidas de sugerencia">
          {SUGGESTIONS.map((suggestion) => (
            <button
              key={suggestion.id}
              type="button"
              className={`sugg${suggestion.action === 'honeypot' ? ' sugg--danger' : ''}`}
              onClick={() => handleSuggestion(suggestion)}
            >
              {suggestion.label}
            </button>
          ))}
        </div>
        {sshPanelOpen && (
          <form
            className="ssh-real-panel"
            aria-label="Objetivo de auditoría SSH real"
            autoComplete="off"
            onSubmit={handleRealSshSubmit}
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.5rem',
              alignItems: 'flex-end',
              marginBottom: '0.6rem',
            }}
          >
            <div style={{ flexBasis: '100%' }}>
              <strong>SSH REAL · simulated:false</strong>
              <p className="panel__sub">
                La contraseña vive solo en memoria; nunca se escribe en el chat ni se persiste en
                localStorage/sessionStorage.
              </p>
            </div>
            <label style={{ display: 'grid', gap: '0.2rem', flex: '1 1 10rem' }}>
              Host
              <input
                value={sshHost}
                onChange={(event) => setSshHost(event.target.value)}
                autoCapitalize="none"
                spellCheck={false}
                required
              />
            </label>
            <label style={{ display: 'grid', gap: '0.2rem', flex: '0 1 6rem' }}>
              Puerto
              <input
                type="number"
                min={1}
                max={65535}
                inputMode="numeric"
                value={sshPort}
                onChange={(event) => setSshPort(event.target.value)}
                required
              />
            </label>
            <label style={{ display: 'grid', gap: '0.2rem', flex: '0 1 8rem' }}>
              Usuario
              <input
                value={sshUsername}
                onChange={(event) => setSshUsername(event.target.value)}
                autoCapitalize="none"
                spellCheck={false}
                required
              />
            </label>
            <label style={{ display: 'grid', gap: '0.2rem', flex: '1 1 12rem' }}>
              Contraseña SSH
              <input
                ref={sshPasswordRef}
                type="password"
                value={sshPassword}
                onChange={(event) => setSshPassword(event.target.value)}
                autoComplete="off"
                data-1p-ignore
                data-lpignore="true"
                required
              />
            </label>
            <button type="submit" className="btn btn--primary" disabled={thinking}>
              {thinking ? 'auditando…' : 'auditar SSH real'}
            </button>
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                setSshPassword('')
                focusRealSshPassword()
              }}
            >
              limpiar secreto
            </button>
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => setSshPanelOpen(false)}
            >
              cerrar
            </button>
          </form>
        )}
        <input
          ref={fileInputRef}
          type="file"
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0]
            // Permite volver a elegir el mismo archivo en un segundo análisis.
            event.target.value = ''
            if (file !== undefined) void scanFile(file)
          }}
        />
        {apiFormOpen && (
          <ApiSelect
            thinking={thinking}
            onSendChat={(order) => {
              void sendChatOrder(order)
            }}
            onSendAuditApi={(method, url, bearer) => {
              void handleAuditApi(method, url, bearer)
            }}
            onClose={() => setApiFormOpen(false)}
          />
        )}
        <form className="composer" onSubmit={handleSubmit}>
          <span className="composer__prompt" aria-hidden="true">
            ❯
          </span>
          <textarea
            ref={composerRef}
            className="composer__input"
            rows={3}
            value={composer}
            onChange={(event) => setComposer(event.target.value)}
            onKeyDown={handleComposerKeyDown}
            placeholder="escribe una orden o pega código / JWT / URL…  (enter envía · shift+enter nueva línea)"
            spellCheck={false}
          />
          <div className="composer__voice">
            <button
              type="button"
              className={`btn btn--ghost mic-btn${voice.listening ? ' mic-btn--live' : ''}`}
              disabled={
                voice.sttMode === 'unsupported' || voice.callMode || thinking || voice.speaking
              }
              aria-pressed={voice.listening}
              title={micTitle}
              onPointerDown={(event) => {
                // Sin preventDefault el foco saltaría del compositor al botón.
                event.preventDefault()
                voice.startListening()
              }}
              onPointerUp={() => voice.stopListening()}
              onPointerCancel={() => voice.cancelListening()}
              onPointerLeave={() => voice.cancelListening()}
              onKeyDown={(event) => {
                if ((event.key === ' ' || event.key === 'Enter') && !event.repeat) {
                  event.preventDefault()
                  voice.startListening()
                }
              }}
              onKeyUp={(event) => {
                if (event.key === ' ' || event.key === 'Enter') {
                  event.preventDefault()
                  voice.stopListening()
                }
              }}
            >
              {voice.listening ? '● escuchando' : 'mic'}
            </button>
            <button
              type="button"
              className={`btn btn--ghost call-btn${voice.callMode ? ' call-btn--on' : ''}`}
              aria-pressed={voice.callMode}
              onClick={voice.toggleCallMode}
              title="modo llamada: Hermes escucha, responde en voz alta y vuelve a escuchar al terminar"
            >
              {voice.callMode ? '◉ modo llamada' : 'modo llamada'}
            </button>
            <button
              type="button"
              className="btn btn--ghost gmail-btn"
              disabled={!token}
              title="Analizar correos no leídos de Gmail por IMAP"
              onClick={() => setGmailPanelOpen(true)}
            >
              📬 escanear Gmail
            </button>
          </div>
          <button
            type="submit"
            className="btn btn--primary composer__send"
            disabled={thinking || composer.trim().length === 0}
          >
            {thinking ? '···' : 'enviar ⏎'}
          </button>
        </form>
      </footer>
      <GmailPhishingPanel
        open={gmailPanelOpen}
        token={token}
        onClose={() => setGmailPanelOpen(false)}
      />
    </section>
  )
}
