import ControlsPanel from './components/ControlsPanel'
import RadarPanel from './components/RadarPanel'
import './App.css'

/**
 * Hermes-IAM · Consola Purple Team.
 *
 * Split-screen: controles de simulación (izquierda) + radar de telemetría
 * (derecha). El JWT vivirá únicamente en un `useState` de este árbol —
 * nunca en localStorage/sessionStorage (skill react-purple-telemetry).
 */
function App() {
  return (
    <div className="app">
      <ControlsPanel />
      <RadarPanel />
    </div>
  )
}

export default App
