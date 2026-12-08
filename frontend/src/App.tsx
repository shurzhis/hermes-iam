import { useCallback, useState } from 'react'
import AttackNotificationBar from './components/AttackNotificationBar'
import BannedIpsPanel from './components/BannedIpsPanel'
import ChatConsole from './components/ChatConsole'
import LoginPortal from './components/LoginPortal'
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
  /** Ruta activa; /login monta el portal SSO, el resto es la consola. */
  const [path, setPath] = useState<string>(() => window.location.pathname)

  const handleLoginSuccess = useCallback((jwt: string) => {
    setToken(jwt)
  }, [])

  /** Éxito del SSO: guarda el JWT en memoria y vuelve a la consola (/). */
  const handleSsoAuthenticated = useCallback((jwt: string) => {
    setToken(jwt)
    window.history.pushState({}, '', '/')
    setPath('/')
  }, [])

  const handleLogout = useCallback(() => {
    setToken(null)
  }, [])

  /** 401 del radar (JWT expirado/inválido): la sesión se da de baja. */
  const handleTokenExpired = useCallback(() => {
    setToken(null)
  }, [])

  /** /login → portal SSO; el resto de rutas mantiene la consola Hermes. */
  if (path === '/login') {
    return (
      <div className="app">
        <MatrixRain />
        <LoginPortal onAuthenticated={handleSsoAuthenticated} />
      </div>
    )
  }

  return (
    <div className="app">
      <MatrixRain />
      <AttackNotificationBar token={token} />
      <div className="app__split">
        <ChatConsole
          token={token}
          onLoginSuccess={handleLoginSuccess}
          onLogout={handleLogout}
        />
        <RadarPanel token={token} onTokenExpired={handleTokenExpired} />
      </div>
      <BannedIpsPanel />
    </div>
  )
}

export default App
