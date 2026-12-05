/**
 * Panel derecho: radar de telemetría en vivo.
 *
 * Esqueleto vacío — la fase siguiente conecta `hermesApi.getTelemetry`
 * cada 3 segundos (GET /telemetry) con limpieza en `useEffect`.
 */

export default function RadarPanel() {
  return (
    <section className="panel panel--radar" aria-label="Radar de telemetría">
      <header className="panel__header">
        <h1>HERMES RADAR</h1>
        <p className="panel__sub">GET /telemetry · refresco cada 3 s</p>
      </header>

      <div className="panel__body">
        <div className="radar-screen" aria-hidden="true">
          <span className="radar-screen__ring" />
          <span className="radar-screen__ring radar-screen__ring--inner" />
          <span className="radar-screen__sweep" />
        </div>
        <p className="radar-status">Sin incidentes · esperando telemetría…</p>
      </div>
    </section>
  )
}
