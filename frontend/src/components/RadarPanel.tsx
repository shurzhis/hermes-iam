import { Fragment, useEffect, useState } from 'react'
import { HermesApiError, hermesApi, toApiErrorMessage } from '../api/client'
import type { TelemetryItem } from '../api/types'
import { decisionClass, formatStamp, riskClass, riskLabel } from '../utils/severity'
import HermesAvatar from './HermesAvatar'
import RemediationBlock from './RemediationBlock'

/**
 * Panel derecho: Hermes Radar — telemetría en vivo.
 *
 *  - Consulta GET /api/iam/telemetry cada 3 segundos (skill
 *    react-purple-telemetry) SOLO con sesión activa: el endpoint exige
 *    `Authorization: Bearer` (HermesAuth). Sin JWT se muestra el estado
 *    "sin sesión" sin bombardear el backend con 401.
 *  - Limpieza en el useEffect: al desmontar (o al cambiar el token) se
 *    aborta la petición en vuelo con AbortController y se cancela el
 *    intervalo. Un 401 (JWT expirado a los 15 min) revoca la sesión vía
 *    `onTokenExpired`.
 *  - Cada incidente expande una fila de detalles: usuario, user-agent,
 *    payload crudo (JSON) y — cuando el backend la aporta — el parche en
 *    un bloque monoespaciado con botón "Copiar parche".
 *  - Los ataques detectados aparecen como blips verdes/ámbar/rojos sobre
 *    la pantalla circular del radar, posicionados por el id del evento.
 */

interface RadarPanelProps {
  /** JWT en memoria; se envía como Bearer si la sesión está activa. */
  token: string | null
  /** El radar detecta 401 (JWT expirado/inválido) y revoca la sesión. */
  onTokenExpired: () => void
}

const POLL_INTERVAL_MS = 3000
const MAX_VISIBLE_INCIDENTS = 15
const MAX_BLIPS = 8

/** Estado del polling (solo con sesión activa). */
type PollStatus = 'connecting' | 'live' | 'error'

/** Estado mostrado: el polling + el derivado "sin sesión". */
type RadarStatus = PollStatus | 'no-session'

const STATUS_LABELS: Record<RadarStatus, string> = {
  'no-session': 'SIN SESIÓN · requiere JWT · login en la consola',
  connecting: 'CONECTANDO · GET /api/iam/telemetry',
  live: 'EN VIVO · GET /api/iam/telemetry · cada 3 s',
  error: 'SIN CONEXIÓN · GET /api/iam/telemetry',
}

/** Posición de un blip sobre la pantalla del radar (%, desde el centro). */
function blipPosition(id: number): { left: string; top: string } {
  const angle = (((id * 137.508) % 360) * Math.PI) / 180
  const distance = 16 + ((id * 41) % 30)
  const x = 50 + distance * Math.cos(angle)
  const y = 50 + distance * Math.sin(angle)
  return { left: `${x}%`, top: `${y}%` }
}

export default function RadarPanel({ token, onTokenExpired }: RadarPanelProps) {
  const [items, setItems] = useState<TelemetryItem[]>([])
  const [total, setTotal] = useState(0)
  const [pollStatus, setPollStatus] = useState<PollStatus>('connecting')
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  /** Incidente con la fila de detalles expandida (null = ninguno). */
  const [expandedId, setExpandedId] = useState<number | null>(null)
  /** Visualización activa: avatar ASCII o pantalla de radar clásica. */
  const [view, setView] = useState<'avatar' | 'radar'>('radar')

  // Derivados en render (sin setState síncrono en el efecto): sin JWT la
  // vista muestra "sin sesión" y descarta telemetría de sesiones previas.
  const status: RadarStatus = token === null ? 'no-session' : pollStatus
  const message: string | null = token === null ? null : errorMessage
  const visibleItems: TelemetryItem[] = token === null ? [] : items

  function toggleIncident(id: number): void {
    setExpandedId((current) => (current === id ? null : id))
  }

  useEffect(() => {
    if (token === null) return

    const controller = new AbortController()

    const poll = async (): Promise<void> => {
      try {
        const data = await hermesApi.getTelemetry(MAX_VISIBLE_INCIDENTS, {
          token,
          signal: controller.signal,
        })
        if (controller.signal.aborted) return
        setItems(data.items ?? [])
        setTotal(data.count ?? 0)
        setPollStatus('live')
        setErrorMessage(null)
      } catch (cause) {
        if (controller.signal.aborted) return
        if (cause instanceof HermesApiError && cause.status === 401) {
          // JWT expirado (15 min) o revocado: la sesión se da de baja.
          setErrorMessage('sesión expirada o token inválido · renueva con login')
          setPollStatus('error')
          onTokenExpired()
          return
        }
        setPollStatus('error')
        setErrorMessage(toApiErrorMessage(cause))
      }
    }

    void poll()
    const interval = setInterval(() => {
      void poll()
    }, POLL_INTERVAL_MS)

    return () => {
      controller.abort()
      clearInterval(interval)
    }
  }, [token, onTokenExpired])

  const attackItems = visibleItems.filter((item) => item.attack_detected).slice(0, MAX_BLIPS)
  // El avatar reacciona al riesgo agregado y "habla" mientras hay ataques.
  const riskScore = visibleItems.reduce((max, item) => Math.max(max, item.risk_score), 0)
  const isSpeaking = attackItems.length > 0

  return (
    <section className="panel panel--radar" aria-label="Radar de telemetría de Hermes">
      <header className="panel__header">
        <h1>HERMES RADAR</h1>
        <button
          type="button"
          className="view-toggle"
          aria-pressed={view === 'avatar'}
          aria-label={view === 'avatar' ? 'Mostrar radar clásico' : 'Mostrar avatar ASCII'}
          onClick={() => setView((current) => (current === 'avatar' ? 'radar' : 'avatar'))}
          style={{
            marginLeft: 'auto',
            alignSelf: 'center',
            fontFamily: 'inherit',
            fontSize: '0.7rem',
            letterSpacing: '0.06em',
            color: 'var(--hermes-green, #9dffb8)',
            background: 'rgba(0, 255, 65, 0.06)',
            border: '1px solid rgba(0, 255, 65, 0.35)',
            borderRadius: '4px',
            padding: '0.25rem 0.55rem',
            cursor: 'pointer',
            whiteSpace: 'nowrap',
          }}
        >
          [ vista:{' '}
          <span
            style={{
              color: view === 'avatar' ? '#00ff41' : 'inherit',
              fontWeight: view === 'avatar' ? 700 : 400,
            }}
          >
            avatar
          </span>
          {' | '}
          <span
            style={{
              color: view === 'radar' ? '#00ff41' : 'inherit',
              fontWeight: view === 'radar' ? 700 : 400,
            }}
          >
            radar
          </span>{' '}
          ]
        </button>
        <p className="panel__sub">
          <span className={`status-dot status-dot--${status}`} aria-hidden="true" />
          {STATUS_LABELS[status]}
          {status === 'live' ? ` · ${total} evento(s) · mostrando ${visibleItems.length}` : ''}
        </p>
      </header>

      <div className="panel__body">
        {view === 'avatar' ? (
          <HermesAvatar isSpeaking={isSpeaking} riskScore={riskScore} />
        ) : (
          <div className="radar-screen" aria-hidden="true">
            <span className="radar-screen__ring" />
            <span className="radar-screen__ring radar-screen__ring--inner" />
            <span className="radar-screen__cross" />
            <span className="radar-screen__sweep" />
            {attackItems.map((item) => (
              <span
                key={item.id}
                className={`radar-screen__blip radar-screen__blip--${riskLabel(item.risk_score)}`}
                style={blipPosition(item.id)}
              />
            ))}
          </div>
        )}

        {message !== null && (
          <p className="alert alert--error" role="alert">
            {message}
          </p>
        )}

        {status === 'no-session' ? (
          <p className="radar-status">
            sin sesión · inicia sesión en la consola (izquierda) para activar la telemetría Bearer
          </p>
        ) : visibleItems.length === 0 ? (
          <p className="radar-status">
            {status === 'live' ? 'sin eventos · esperando telemetría…' : 'sincronizando…'}
          </p>
        ) : (
          <table className="incidents">
            <thead>
              <tr>
                <th>ID</th>
                <th>Hora</th>
                <th>Evento</th>
                <th>Decisión</th>
                <th>Riesgo</th>
                <th>Ataque</th>
                <th>IP</th>
              </tr>
            </thead>
            <tbody>
              {visibleItems.map((item) => {
                const open = expandedId === item.id
                return (
                  <Fragment key={item.id}>
                    <tr className={open ? 'incident incident--open' : 'incident'}>
                      <td className="mono">
                        <button
                          type="button"
                          className="incident__toggle"
                          aria-expanded={open}
                          aria-controls={`incident-detail-${item.id}`}
                          aria-label={`Detalles del incidente ${item.id}`}
                          onClick={() => toggleIncident(item.id)}
                        >
                          {open ? '▾' : '▸'}
                        </button>
                        {item.id}
                      </td>
                      <td className="mono">{formatStamp(item.timestamp)}</td>
                      <td className="mono">{item.event_type}</td>
                      <td>
                        <span className={decisionClass(item.decision)}>{item.decision}</span>
                      </td>
                      <td>
                        <span className={riskClass(item.risk_score)}>
                          {item.risk_score.toFixed(2)}
                        </span>
                      </td>
                      <td>
                        {item.attack_detected ? (
                          <span className="attack-yes">⚠ sí</span>
                        ) : (
                          <span className="dim">—</span>
                        )}
                      </td>
                      <td className="mono">{item.source_ip ?? '—'}</td>
                    </tr>
                    {open && (
                      <tr className="incident-detail" id={`incident-detail-${item.id}`}>
                        <td colSpan={7}>
                          <div className="incident-detail__body">
                            <p className="incident-detail__label">contexto · incidente {item.id}</p>
                            <p className="incident-detail__meta mono">
                              usuario: {item.username ?? '—'} · ua: {item.user_agent}
                            </p>
                            <details className="raw-json">
                              <summary>payload (JSON crudo)</summary>
                              <pre>{JSON.stringify(item.payload, null, 2)}</pre>
                            </details>
                            {typeof item.remediation === 'string' &&
                              item.remediation.trim().length > 0 && (
                                <>
                                  <p className="incident-detail__label">remediación</p>
                                  <RemediationBlock remediation={item.remediation} />
                                </>
                              )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  )
}
