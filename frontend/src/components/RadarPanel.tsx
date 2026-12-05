import { useEffect, useState } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type { TelemetryIncident } from '../api/types'

/**
 * Panel derecho: radar de telemetría en vivo.
 *
 * Consulta GET /telemetry cada 3 segundos (skill react-purple-telemetry).
 * Limpieza en el useEffect: al desmontar (o al cambiar el token) se aborta
 * la petición en vuelo con AbortController y se cancela el intervalo.
 */

interface RadarPanelProps {
  /** JWT en memoria; se envía como Bearer si la sesión está activa. */
  token: string | null
}

const POLL_INTERVAL_MS = 3000
const MAX_VISIBLE_INCIDENTS = 15

type RadarStatus = 'connecting' | 'live' | 'error'

const STATUS_LABELS: Record<RadarStatus, string> = {
  connecting: 'CONECTANDO · GET /telemetry',
  live: 'EN VIVO · GET /telemetry · cada 3 s',
  error: 'SIN CONEXIÓN · GET /telemetry',
}

function severityClass(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
    case 'ERROR':
      return 'sev sev--critical'
    case 'HIGH':
      return 'sev sev--high'
    case 'MEDIUM':
    case 'WARN':
      return 'sev sev--medium'
    default:
      return 'sev sev--low'
  }
}

function formatTimestamp(timestamp: string): string {
  return timestamp.slice(0, 19).replace('T', ' ')
}

export default function RadarPanel({ token }: RadarPanelProps) {
  const [incidents, setIncidents] = useState<TelemetryIncident[]>([])
  const [status, setStatus] = useState<RadarStatus>('connecting')
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()

    const poll = async (): Promise<void> => {
      try {
        const data = await hermesApi.getTelemetry({
          token,
          signal: controller.signal,
        })
        if (controller.signal.aborted) return
        setIncidents(data.incidents ?? [])
        setStatus('live')
        setErrorMessage(null)
      } catch (error) {
        if (controller.signal.aborted) return
        setStatus('error')
        setErrorMessage(toApiErrorMessage(error))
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
  }, [token])

  const visibleIncidents = incidents.slice(0, MAX_VISIBLE_INCIDENTS)

  return (
    <section className="panel panel--radar" aria-label="Radar de telemetría">
      <header className="panel__header">
        <h1>HERMES RADAR</h1>
        <p className="panel__sub">
          <span className={`status-dot status-dot--${status}`} aria-hidden="true" />
          {STATUS_LABELS[status]}
          {incidents.length > 0 ? ` · ${incidents.length} incidente(s)` : ''}
        </p>
      </header>

      <div className="panel__body">
        <div className="radar-screen" aria-hidden="true">
          <span className="radar-screen__ring" />
          <span className="radar-screen__ring radar-screen__ring--inner" />
          <span className="radar-screen__sweep" />
        </div>

        {errorMessage !== null && (
          <p className="alert alert--error" role="alert">
            {errorMessage}
          </p>
        )}

        {visibleIncidents.length === 0 ? (
          <p className="radar-status">Sin incidentes · esperando telemetría…</p>
        ) : (
          <table className="incidents">
            <thead>
              <tr>
                <th>ID</th>
                <th>Hora</th>
                <th>Severidad</th>
                <th>Ataque</th>
                <th>IP</th>
                <th>Alerta</th>
                <th>Diagnóstico</th>
              </tr>
            </thead>
            <tbody>
              {visibleIncidents.map((incident) => (
                <tr key={incident.id}>
                  <td className="mono">{incident.id}</td>
                  <td className="mono">{formatTimestamp(incident.timestamp)}</td>
                  <td>
                    <span className={severityClass(incident.severity)}>
                      {incident.severity}
                    </span>
                  </td>
                  <td>{incident.attack_type ?? '—'}</td>
                  <td className="mono">{incident.source_ip}</td>
                  <td>
                    {incident.alert_dispatched ? <span className="alert-sent">✓</span> : '—'}
                  </td>
                  <td className="incidents__diag">{incident.ai_diagnosis}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  )
}
