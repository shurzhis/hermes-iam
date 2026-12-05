import { Fragment, useEffect, useState } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type { TelemetryIncident } from '../api/types'
import { severityClass } from '../utils/severity'
import RemediationBlock from './RemediationBlock'

/**
 * Panel derecho: radar de telemetría en vivo.
 *
 * Consulta GET /telemetry cada 3 segundos (skill react-purple-telemetry).
 * Limpieza en el useEffect: al desmontar (o al cambiar el token) se aborta
 * la petición en vuelo con AbortController y se cancela el intervalo.
 *
 * Cada incidente expande una fila de detalles con el diagnóstico IA
 * completo y — cuando el backend la aporta — la remediación en un bloque
 * monoespaciado con botón "Copiar parche" (navigator.clipboard.writeText).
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

function formatTimestamp(timestamp: string): string {
  return timestamp.slice(0, 19).replace('T', ' ')
}

export default function RadarPanel({ token }: RadarPanelProps) {
  const [incidents, setIncidents] = useState<TelemetryIncident[]>([])
  const [status, setStatus] = useState<RadarStatus>('connecting')
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  /** Incidente con la fila de detalles expandida (null = ninguno). */
  const [expandedId, setExpandedId] = useState<number | null>(null)

  function toggleIncident(id: number): void {
    setExpandedId((current) => (current === id ? null : id))
  }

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
              {visibleIncidents.map((incident) => {
                const open = expandedId === incident.id
                return (
                  <Fragment key={incident.id}>
                    <tr className={open ? 'incident incident--open' : 'incident'}>
                      <td className="mono">
                        <button
                          type="button"
                          className="incident__toggle"
                          aria-expanded={open}
                          aria-controls={`incident-detail-${incident.id}`}
                          aria-label={`Detalles del incidente ${incident.id}`}
                          onClick={() => toggleIncident(incident.id)}
                        >
                          {open ? '▾' : '▸'}
                        </button>
                        {incident.id}
                      </td>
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
                    {open && (
                      <tr className="incident-detail" id={`incident-detail-${incident.id}`}>
                        <td colSpan={7}>
                          <div className="incident-detail__body">
                            <p className="incident-detail__label">
                              Diagnóstico IA · incidente {incident.id}
                            </p>
                            <p className="incident-detail__diag">{incident.ai_diagnosis}</p>
                            {typeof incident.remediation === 'string' &&
                              incident.remediation.trim().length > 0 && (
                                <>
                                  <p className="incident-detail__label">Remediación</p>
                                  <RemediationBlock remediation={incident.remediation} />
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
