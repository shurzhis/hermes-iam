import { useState } from 'react'
import type { FormEvent } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type { SystemTone } from '../chat/types'

/**
 * Login COMPACTO en la cabecera de la consola de chat.
 *
 *  - POST /login {username, password}: la IP simulada viaja como
 *    `X-Forwarded-For` (cabecera que `iam/utils.client_ip` lee), así el
 *    motor Hermes puede evaluar el login "desde" la IP elegida.
 *  - El JWT resultante (`access_token`) sube al `useState` de App vía
 *    `onLoginSuccess` — JAMÁS a localStorage/sessionStorage
 *    (skill react-purple-telemetry).
 *  - 202 = REQUIRE_MFA (sin token), 401/403 = credenciales/bloqueo.
 *  - La contraseña es estado temporal: se limpia tras cada intento.
 */

interface LoginBarProps {
  token: string | null
  onLoginSuccess: (token: string) => void
  onLogout: () => void
  /** Nota de sistema para el transcript de la consola. */
  onNote: (text: string, tone: SystemTone) => void
}

export default function LoginBar({ token, onLoginSuccess, onLogout, onNote }: LoginBarProps) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [simulatedIp, setSimulatedIp] = useState('203.0.113.66')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    setError(null)
    setBusy(true)
    try {
      const data = await hermesApi.login(
        { username, password },
        { simulatedIp },
      )
      if (typeof data.access_token === 'string' && data.access_token.length > 0) {
        const minutes = Math.max(1, Math.round((data.expires_in ?? 900) / 60))
        onLoginSuccess(data.access_token)
        onNote(
          `sesión iniciada · ALLOW · riesgo ${(data.risk_score ?? 0).toFixed(1)}/100 · ` +
            `JWT retenido SOLO en memoria (expira en ~${minutes} min) · radar activado`,
          'ok',
        )
      } else if (data.mfa_required === true) {
        setError('202 · MFA requerido: completa el segundo factor para obtener el JWT.')
        onNote(
          'login evaluado: REQUIRE_MFA · el motor exige un segundo factor antes de emitir el JWT',
          'warn',
        )
      } else {
        setError(data.detail ?? 'login sin token: respuesta inesperada del backend.')
      }
    } catch (cause) {
      const message = toApiErrorMessage(cause)
      setError(message)
      onNote(`login rechazado · ${message}`, 'err')
    } finally {
      // Higiene: la contraseña deja de existir en memoria tras el intento.
      setPassword('')
      setBusy(false)
    }
  }

  return (
    <div className="loginbar">
      {token === null ? (
        <form className="loginbar__form" onSubmit={handleSubmit}>
          <input
            className="loginbar__input"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            placeholder="usuario"
            autoComplete="username"
            spellCheck={false}
            required
          />
          <input
            className="loginbar__input"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            placeholder="contraseña"
            autoComplete="current-password"
            required
          />
          <input
            className="loginbar__input loginbar__input--ip"
            value={simulatedIp}
            onChange={(event) => setSimulatedIp(event.target.value)}
            placeholder="ip simulada · X-Forwarded-For"
            autoComplete="off"
            spellCheck={false}
          />
          <button type="submit" className="btn btn--primary" disabled={busy}>
            {busy ? 'evaluando…' : 'login →'}
          </button>
        </form>
      ) : (
        <div className="loginbar__session">
          <span className="loginbar__dot" aria-hidden="true" />
          <span>jwt_en_memoria · sesión activa</span>
          <button type="button" className="btn btn--ghost" onClick={onLogout}>
            salir
          </button>
        </div>
      )}
      {error !== null && (
        <p className="loginbar__error" role="alert">
          ! {error}
        </p>
      )}
    </div>
  )
}
