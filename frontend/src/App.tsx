import { useCallback, useState } from 'react'
import ChatConsole from './components/ChatConsole'
import MatrixRain from './components/MatrixRain'
import RadarPanel from './components/RadarPanel'
import './App.css'

/**
 * Hermes-IAM · Consola Purple Team.
 *
 * Vista dividida limpia sobre estética de terminal negra pura:
 *
 *  - Fondo: <MatrixRain/> sutil en <canvas> (pointer-events: none,
 *    opacidad 0.15) detrás de todo el contenido.
 *  - Izquierda: consola de chat con Hermes (POST /chat) — historial de
 *    conversación, órdenes en lenguaje natural, sugerencias rápidas,
 *    login compacto y bloque de parche copiable.
 *  - Derecha: Hermes Radar — telemetría en vivo (GET /api/iam/telemetry
 *    cada 3 s) con incidentes expandibles y botón "Copiar parche".
 *
 * El JWT vive EXCLUSIVAMENTE en el `useState` de este componente — jamás
 * en localStorage/sessionStorage (skill react-purple-telemetry). El radar
 * lo comparte por props y revoca la sesión al recibir un 401.
 */
function App() {
  const [token, setToken] = useState<string | null>(null)

  const handleLoginSuccess = useCallback((jwt: string) => {
    setToken(jwt)
  }, [])

  const handleLogout = useCallback(() => {
    setToken(null)
  }, [])

  /** 401 del radar (JWT expirado/inválido): la sesión se da de baja. */
  const handleTokenExpired = useCallback(() => {
    setToken(null)
  }, [])

  return (
    <div className="app">
      <MatrixRain />
      <div className="app__split">
        <ChatConsole
          token={token}
          onLoginSuccess={handleLoginSuccess}
          onLogout={handleLogout}
        />
        <RadarPanel token={token} onTokenExpired={handleTokenExpired} />
      </div>
    </div>
  )
}

export default App
