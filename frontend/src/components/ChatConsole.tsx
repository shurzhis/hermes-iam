import { useEffect, useRef, useState } from 'react'
import type { FormEvent, KeyboardEvent } from 'react'
import {
  CHAT_UNAVAILABLE_STATUSES,
  HONEYTOKEN_CANARY,
  HermesApiError,
  hermesApi,
  toApiErrorMessage,
} from '../api/client'
import { mentionsHoneypot, runFallbackAudit } from '../chat/intent'
import type { ChatEntry, ChatRole, SystemTone } from '../chat/types'
import { formatClock } from '../utils/severity'
import { buildSpokenText, useHermesVoice } from '../hooks/useHermesVoice'
import ApiSelect from './ApiSelect'
import ChatMessage from './ChatMessage'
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

interface Suggestion {
  id: string
  label: string
  /** Orden que se vuelca al compositor; vacío = acción directa. */
  order?: string
  /** Acción directa en lugar de llenar el compositor. */
  action?: 'honeypot' | 'api-form'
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
  { id: 'code', label: 'auditar código backend', order: CODE_TEMPLATE },
  { id: 'api', label: 'auditar api / endpoint', action: 'api-form' },
  { id: 'honeypot', label: '⚡ disparar honeytoken', action: 'honeypot' },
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
  const nextIdRef = useRef(WELCOME_COUNT)
  const transcriptRef = useRef<HTMLDivElement | null>(null)
  const composerRef = useRef<HTMLTextAreaElement | null>(null)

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
   * Un turno del copiloto: POST /chat + render de {reply, evaluation}.
   * Sin línea de operador (la añade quien llama: compositor, mini-selector
   * o reintento de /audit-api).
   */
  async function runChatTurn(text: string): Promise<void> {
    setThinking(true)
    try {
      // simulated=true (defecto del backend): las auditorías lanzadas
      // desde el chat jamás tocan infraestructura real.
      const data = await hermesApi.chat({ message: text, simulated: true }, { token })
      const evaluation = data.evaluation ?? undefined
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
    await runChatTurn(text)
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
          onLogout={onLogout}
          onNote={handleNote}
        />
      </header>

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
    </section>
  )
}
