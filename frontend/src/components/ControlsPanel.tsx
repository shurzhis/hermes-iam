/**
 * Panel izquierdo: controles de simulación Purple Team.
 *
 * Esqueleto vacío — los formularios completos llegan en la siguiente fase.
 * Secciones previstas (skill react-purple-telemetry):
 *  - Login con simulated_ip / simulated_ua   → POST /login
 *  - Honeytoken (botón rojo)                  → GET  /honeypot/admin-keys
 *  - Auditor de código / JWT / URL            → POST /audit-code
 *  - Selector de nube ALL/AWS/AZURE/GCP       → POST /audit-cloud
 *  - Auditoría de host Linux                  → POST /audit-linux
 */

interface ControlSection {
  id: string
  title: string
  endpoint: string
}

const SECTIONS: readonly ControlSection[] = [
  { id: 'login', title: 'Login simulado', endpoint: 'POST /login' },
  { id: 'honeypot', title: 'Honeytoken', endpoint: 'GET /honeypot/admin-keys' },
  { id: 'audit-code', title: 'Auditor de código / JWT / URL', endpoint: 'POST /audit-code' },
  { id: 'audit-cloud', title: 'Auditoría Cloud (ALL/AWS/AZURE/GCP)', endpoint: 'POST /audit-cloud' },
  { id: 'audit-linux', title: 'Auditoría de host Linux', endpoint: 'POST /audit-linux' },
]

export default function ControlsPanel() {
  return (
    <aside className="panel panel--controls" aria-label="Controles de simulación">
      <header className="panel__header">
        <h1>HERMES · Controles</h1>
        <p className="panel__sub">Simulación Purple Team</p>
      </header>

      <div className="panel__body">
        {SECTIONS.map((section) => (
          <section key={section.id} className="control control--placeholder">
            <h2>{section.title}</h2>
            <code className="control__endpoint">{section.endpoint}</code>
            <div className="control__placeholder" />
          </section>
        ))}
      </div>
    </aside>
  )
}
