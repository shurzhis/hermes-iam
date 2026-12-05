import { useState } from 'react'
import ControlsPanel from './components/ControlsPanel'
import RadarPanel from './components/RadarPanel'
import './App.css'

/**
 * Hermes-IAM · Consola Purple Team.
 *
 * Split-screen: controles de simulación (izquierda) + radar de telemetría
 * (derecha). El JWT vive EXCLUSIVAMENTE en el `useState` de este componente —
 * jamás en localStorage/sessionStorage (skill react-purple-telemetry).
 */
function App() {
  const [token, setToken] = useState<string | null>(null)

  return (
    <div className="app">
      <ControlsPanel
        token={token}
        onLoginSuccess={(jwt) => setToken(jwt)}
        onLogout={() => setToken(null)}
      />
      <RadarPanel token={token} />
    </div>
  )
}

export default App
