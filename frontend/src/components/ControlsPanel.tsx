import { useState } from 'react'
import type { FormEvent } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type { AuditResponse, HoneypotKeysResponse, LoginResponse } from '../api/types'
import { severityClass } from '../utils/severity'
import EvaluationCard from './EvaluationCard'

/**
 * Panel izquierdo: controles de simulación Purple Team.
 *
 * Fase actual (skill react-purple-telemetry):
 *  - Login con simulated_ip / simulated_ua  → POST /login
 *    El JWT sube al useState de App vía onLoginSuccess (NUNCA storage).
 *  - Honeytoken (botón rojo)                → GET /honeypot/admin-keys
 *    Simula a un atacante exfiltrando llaves señuelo: se llama SIN token.
 *  - Auditor de código / JWT / URL          → POST /audit-code
 *    Envía el JWT del useState actual como Bearer. El modo (code/jwt/url)
 *    es solo UX: el backend discrimina por prefijo del code_snippet
 *    (eyJ… / http(s)… / resto) según la skill purple-team-semgrep-jwt.
 *
 * Fase siguiente (placeholders): audit-cloud / audit-linux.
 */

interface ControlsPanelProps {
  /** JWT en memoria (vive en el useState de App; nunca en storage). */
  token: string | null
  onLoginSuccess: (token: string) => void
  onLogout: () => void
}

interface AuditorPlaceholder {
  id: string
  title: string
  endpoint: string
}

const AUDITORS: readonly AuditorPlaceholder[] = [
  { id: 'audit-cloud', title: 'Auditoría Cloud (ALL/AWS/AZURE/GCP)', endpoint: 'POST /audit-cloud' },
  { id: 'audit-linux', title: 'Auditoría de host Linux', endpoint: 'POST /audit-linux' },
]

type AuditCodeMode = 'code' | 'jwt' | 'url'

interface AuditCodeModeOption {
  id: AuditCodeMode
  label: string
}

const AUDIT_CODE_MODES: readonly AuditCodeModeOption[] = [
  { id: 'code', label: 'Código' },
  { id: 'jwt', label: 'JWT' },
  { id: 'url', label: 'URL' },
]

/** Ayuda por modo: comportamiento real del backend (skill purple-team-semgrep-jwt). */
const AUDIT_CODE_HINTS: Record<AuditCodeMode, string> = {
  code: 'Semgrep offline con rules/iam_appsec_rules.yaml (guarda el snippet como .tsx o .py).',
  jwt: 'Audita cabecera y claims (alg: none, exp, jti) y prueba secretos débiles con PyJWT.',
  url: 'Sondea CORS y el rechazo de alg: none (httpx, timeout 5 s, sin redirects).',
}

export default function ControlsPanel({ token, onLoginSuccess, onLogout }: ControlsPanelProps) {
  // ---- Login (POST /login) ----
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [simulatedIp, setSimulatedIp] = useState('203.0.113.66')
  const [simulatedUa, setSimulatedUa] = useState('purple-team-console/1.0 (simulación)')
  const [submitting, setSubmitting] = useState(false)
  const [loginError, setLoginError] = useState<string | null>(null)
  const [loginResult, setLoginResult] = useState<LoginResponse | null>(null)

  // ---- Honeytoken (GET /honeypot/admin-keys) ----
  const [honeypotLoading, setHoneypotLoading] = useState(false)
  const [honeypotError, setHoneypotError] = useState<string | null>(null)
  const [honeypotResult, setHoneypotResult] = useState<HoneypotKeysResponse | null>(null)

  // ---- Auditor de código / JWT / URL (POST /audit-code) ----
  const [auditMode, setAuditMode] = useState<AuditCodeMode>('code')
  const [codeSnippet, setCodeSnippet] = useState('')
  const [auditLoading, setAuditLoading] = useState(false)
  const [auditError, setAuditError] = useState<string | null>(null)
  const [auditResult, setAuditResult] = useState<AuditResponse | null>(null)

  async function handleLogin(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    setLoginError(null)
    setSubmitting(true)
    try {
      const data = await hermesApi.login({
        username,
        password,
        simulated_ip: simulatedIp,
        simulated_ua: simulatedUa,
      })
      setLoginResult(data)
      if (data.token) onLoginSuccess(data.token)
    } catch (error) {
      setLoginResult(null)
      setLoginError(toApiErrorMessage(error))
    } finally {
      setSubmitting(false)
    }
  }

  async function handleHoneypot(): Promise<void> {
    setHoneypotError(null)
    setHoneypotLoading(true)
    try {
      setHoneypotResult(await hermesApi.getHoneypotKeys())
    } catch (error) {
      setHoneypotResult(null)
      setHoneypotError(toApiErrorMessage(error))
    } finally {
      setHoneypotLoading(false)
    }
  }

  async function handleAuditCode(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    const snippet = codeSnippet.trim()
    if (snippet.length === 0) return
    setAuditError(null)
    setAuditLoading(true)
    try {
      // JWT del useState actual: si existe, viaja como Authorization: Bearer.
      const data = await hermesApi.auditCode({ code_snippet: snippet }, { token })
      setAuditResult(data)
    } catch (error) {
      setAuditResult(null)
      setAuditError(toApiErrorMessage(error))
    } finally {
      setAuditLoading(false)
    }
  }

  return (
    <aside className="panel panel--controls" aria-label="Controles de simulación">
      <header className="panel__header">
        <h1>HERMES · Controles</h1>
        <p className="panel__sub">Simulación Purple Team</p>
        {token !== null ? (
          <p className="session">
            <span className="session__dot" aria-hidden="true" />
            JWT en memoria · sesión activa
            <button type="button" className="btn btn--ghost" onClick={onLogout}>
              Cerrar
            </button>
          </p>
        ) : (
          <p className="session session--anon">Sin sesión · JWT no emitido</p>
        )}
      </header>

      <div className="panel__body">
        {/* Login: el JWT resultante vive SOLO en el useState de App. */}
        <section className="control" aria-labelledby="control-login-title">
          <h2 id="control-login-title">Login simulado</h2>
          <code className="control__endpoint">POST /login</code>
          <form className="form" onSubmit={handleLogin}>
            <label className="field">
              <span>Usuario</span>
              <input
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                autoComplete="username"
                required
              />
            </label>
            <label className="field">
              <span>Contraseña</span>
              <input
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
            <label className="field">
              <span>IP simulada</span>
              <input
                value={simulatedIp}
                onChange={(event) => setSimulatedIp(event.target.value)}
                placeholder="203.0.113.66"
                autoComplete="off"
                spellCheck={false}
                required
              />
            </label>
            <label className="field">
              <span>User-Agent simulado</span>
              <input
                value={simulatedUa}
                onChange={(event) => setSimulatedUa(event.target.value)}
                placeholder="purple-team-console/1.0"
                autoComplete="off"
                spellCheck={false}
                required
              />
            </label>
            <button type="submit" className="btn btn--primary btn--full" disabled={submitting}>
              {submitting ? 'Evaluando con IA…' : 'Iniciar sesión'}
            </button>
          </form>
          {loginError !== null && (
            <p className="alert alert--error" role="alert">
              {loginError}
            </p>
          )}
          {loginResult !== null && (
            <EvaluationCard title="Evaluación · LOGIN" evaluation={loginResult} />
          )}
        </section>

        {/* Honeytoken: se dispara SIN JWT (simula al atacante). */}
        <section className="control" aria-labelledby="control-honeypot-title">
          <h2 id="control-honeypot-title">Honeytoken</h2>
          <code className="control__endpoint">GET /honeypot/admin-keys</code>
          <p className="control__hint">
            Simula a un atacante exfiltrando las llaves señuelo de administrador.
          </p>
          <button
            type="button"
            className="btn btn--danger btn--full"
            onClick={() => void handleHoneypot()}
            disabled={honeypotLoading}
          >
            {honeypotLoading ? 'Exfiltrando…' : 'Disparar honeytoken'}
          </button>
          {honeypotError !== null && (
            <p className="alert alert--error" role="alert">
              {honeypotError}
            </p>
          )}
          {honeypotResult !== null && (
            <>
              <EvaluationCard title="Evaluación · HONEYPOT" evaluation={honeypotResult} />
              <details className="raw-json">
                <summary>Llaves señuelo (JSON crudo)</summary>
                <pre>{JSON.stringify(honeypotResult, null, 2)}</pre>
              </details>
            </>
          )}
        </section>

        {/* Auditor de código / JWT / URL: siempre POST /audit-code con code_snippet. */}
        <section className="control" aria-labelledby="control-audit-code-title">
          <h2 id="control-audit-code-title">Auditor de código / JWT / URL</h2>
          <code className="control__endpoint">POST /audit-code</code>
          <form className="form" onSubmit={handleAuditCode}>
            <div className="mode-selector" role="group" aria-label="Modo de auditoría">
              {AUDIT_CODE_MODES.map((mode) => (
                <button
                  key={mode.id}
                  type="button"
                  className={`mode-btn${auditMode === mode.id ? ' mode-btn--active' : ''}`}
                  aria-pressed={auditMode === mode.id}
                  onClick={() => setAuditMode(mode.id)}
                >
                  {mode.label}
                </button>
              ))}
            </div>
            {auditMode === 'code' ? (
              <label className="field">
                <span>Fragmento de código</span>
                <textarea
                  className="code-input"
                  rows={6}
                  value={codeSnippet}
                  onChange={(event) => setCodeSnippet(event.target.value)}
                  placeholder={'// Pega el fragmento a auditar (JS/TS/React o Python)…'}
                  spellCheck={false}
                  required
                />
              </label>
            ) : (
              <label className="field">
                <span>{auditMode === 'jwt' ? 'Token JWT' : 'URL objetivo'}</span>
                <input
                  value={codeSnippet}
                  onChange={(event) => setCodeSnippet(event.target.value)}
                  placeholder={
                    auditMode === 'jwt'
                      ? 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9…'
                      : 'https://objetivo.example.com/api'
                  }
                  autoComplete="off"
                  spellCheck={false}
                  required
                />
              </label>
            )}
            <p className="control__hint">{AUDIT_CODE_HINTS[auditMode]}</p>
            <button
              type="submit"
              className="btn btn--primary btn--full"
              disabled={auditLoading || codeSnippet.trim().length === 0}
            >
              {auditLoading ? 'Auditando…' : 'Auditar'}
            </button>
          </form>
          {auditError !== null && (
            <p className="alert alert--error" role="alert">
              {auditError}
            </p>
          )}
          {auditResult !== null && (
            <>
              <EvaluationCard title="Evaluación · CODE_AUDIT" evaluation={auditResult} />
              {auditResult.findings !== undefined && auditResult.findings.length > 0 && (
                <div className="findings">
                  <h3 className="findings__title">
                    Hallazgos · {auditResult.total_issues ?? auditResult.findings.length}
                  </h3>
                  <ul className="findings__list">
                    {auditResult.findings.map((finding, index) => (
                      <li key={index} className="finding">
                        <span className={severityClass(finding.severity)}>
                          {finding.severity}
                        </span>
                        <div className="finding__body">
                          <p className="finding__rule">
                            {finding.issue ?? finding.rule ?? 'FINDING'}
                          </p>
                          {(finding.resource ?? finding.platform) !== undefined && (
                            <p className="finding__meta">
                              {finding.resource ?? finding.platform}
                            </p>
                          )}
                          {(finding.detail ?? finding.message) !== undefined && (
                            <p className="finding__detail">
                              {finding.detail ?? finding.message}
                            </p>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </section>

        {/* Auditores de nube / Linux — fase siguiente. */}
        {AUDITORS.map((auditor) => (
          <section key={auditor.id} className="control control--placeholder">
            <h2>{auditor.title}</h2>
            <code className="control__endpoint">{auditor.endpoint}</code>
            <div className="control__placeholder" />
          </section>
        ))}
      </div>
    </aside>
  )
}
