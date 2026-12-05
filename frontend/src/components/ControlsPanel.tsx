import { useState } from 'react'
import type { FormEvent } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type {
  AuditResponse,
  CloudProvider,
  HoneypotKeysResponse,
  LoginResponse,
} from '../api/types'
import EvaluationCard from './EvaluationCard'
import FindingsList from './FindingsList'

/** Puerto SSH por defecto (RFC 4251 / IANA sshd). */
const DEFAULT_SSH_PORT = 22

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
 *  - Auditoría de host Linux (SSH)          → POST /audit-linux
 *    Formulario host/port (22)/username/password + checkbox de modo
 *    simulado. La contraseña vive SOLO en useState durante el formulario
 *    y se limpia tras cada envío (nunca localStorage/sessionStorage).
 *    El JWT actual viaja como Authorization: Bearer.
 *  - Auditoría Cloud IAM                    → POST /audit-cloud
 *    Selector ALL/AWS/AZURE/GCP + perfil/cuenta opcional + checkbox de
 *    modo simulado (marcado por defecto). Al desmarcarlo: aviso ámbar de
 *    que se usará el aws-cli local configurado en el servidor (junto con
 *    el perfil/cuenta) y el botón cambia a "Auditar AWS Real". El JWT
 *    actual viaja como Authorization: Bearer.
 *
 * Todos los controles de la skill react-purple-telemetry están activos.
 */

interface ControlsPanelProps {
  /** JWT en memoria (vive en el useState de App; nunca en storage). */
  token: string | null
  onLoginSuccess: (token: string) => void
  onLogout: () => void
}

/** Proveedores del selector de nube (skill react-purple-telemetry). */
const CLOUD_PROVIDERS: readonly CloudProvider[] = ['ALL', 'AWS', 'AZURE', 'GCP']

/** Pista del campo perfil/cuenta según el proveedor seleccionado. */
const CLOUD_PROFILE_PLACEHOLDERS: Record<CloudProvider, string> = {
  ALL: 'p. ej. default · se aplica a cada proveedor',
  AWS: 'Perfil AWS · p. ej. default, production',
  AZURE: 'Cuenta/suscripción Azure · p. ej. 00000000-1111-…',
  GCP: 'Proyecto GCP · p. ej. hermes-prod',
}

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

  // ---- Auditoría de host Linux / SSH (POST /audit-linux) ----
  // La contraseña es estado TEMPORAL en memoria: existe solo mientras el
  // usuario la escribe y se limpia tras el envío. Nada llega a storage.
  const [linuxHost, setLinuxHost] = useState('')
  const [linuxPort, setLinuxPort] = useState(String(DEFAULT_SSH_PORT))
  const [linuxUsername, setLinuxUsername] = useState('')
  const [linuxPassword, setLinuxPassword] = useState('')
  const [linuxSimulated, setLinuxSimulated] = useState(true)
  const [linuxLoading, setLinuxLoading] = useState(false)
  const [linuxError, setLinuxError] = useState<string | null>(null)
  const [linuxResult, setLinuxResult] = useState<AuditResponse | null>(null)

  // ---- Auditoría Cloud IAM (POST /audit-cloud) ----
  const [cloudProvider, setCloudProvider] = useState<CloudProvider>('ALL')
  const [cloudProfile, setCloudProfile] = useState('')
  const [cloudSimulated, setCloudSimulated] = useState(true)
  const [cloudLoading, setCloudLoading] = useState(false)
  const [cloudError, setCloudError] = useState<string | null>(null)
  const [cloudResult, setCloudResult] = useState<AuditResponse | null>(null)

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

  async function handleAuditLinux(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    const host = linuxHost.trim()
    const username = linuxUsername.trim()
    if (host.length === 0 || username.length === 0) return

    const port = Number.parseInt(linuxPort, 10)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setLinuxError('Puerto SSH inválido (rango 1-65535).')
      return
    }

    setLinuxError(null)
    setLinuxLoading(true)
    try {
      // El JWT actual del useState viaja como Authorization: Bearer.
      const data = await hermesApi.auditLinux(
        { host, port, username, password: linuxPassword, simulated: linuxSimulated },
        { token },
      )
      setLinuxResult(data)
    } catch (error) {
      setLinuxResult(null)
      setLinuxError(toApiErrorMessage(error))
    } finally {
      // Higiene de credenciales: la contraseña deja de existir en memoria
      // en cuanto termina la petición (nunca se persistió en storage).
      setLinuxPassword('')
      setLinuxLoading(false)
    }
  }

  async function handleAuditCloud(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    setCloudError(null)
    setCloudLoading(true)
    try {
      // El JWT actual del useState viaja como Authorization: Bearer.
      const data = await hermesApi.auditCloud(
        {
          provider: cloudProvider,
          // AuditCloudIn espera null cuando no se indica perfil/cuenta.
          profile: cloudProfile.trim().length > 0 ? cloudProfile.trim() : null,
          simulated: cloudSimulated,
        },
        { token },
      )
      setCloudResult(data)
    } catch (error) {
      setCloudResult(null)
      setCloudError(toApiErrorMessage(error))
    } finally {
      setCloudLoading(false)
    }
  }

  // Aviso del modo real: el aws-cli local del servidor correrá con el
  // perfil/cuenta indicado (o con su configuración por defecto si está vacío).
  const cloudProfileTrimmed = cloudProfile.trim()
  const realProfileHint =
    cloudProfileTrimmed.length > 0
      ? `junto con el perfil/cuenta «${cloudProfileTrimmed}» indicado arriba.`
      : 'junto con el campo «Perfil / cuenta» opcional de arriba; si queda vacío, el aws-cli usará su configuración por defecto.'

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
              {auditResult.findings !== undefined && (
                <FindingsList
                  findings={auditResult.findings}
                  total={auditResult.total_issues}
                />
              )}
            </>
          )}
        </section>

        {/* Auditoría Cloud IAM: POST /audit-cloud con el JWT actual.
            Selector ALL/AWS/AZURE/GCP + perfil/cuenta opcional + modo
            simulado. Sin simulación: aws-cli local del servidor (con el
            perfil) y botón "Auditar AWS Real". */}
        <section className="control" aria-labelledby="control-audit-cloud-title">
          <h2 id="control-audit-cloud-title">Auditoría Cloud IAM</h2>
          <code className="control__endpoint">POST /audit-cloud</code>
          <p className="control__hint">
            Postura de identidades del proveedor: usuarios, roles y permisos
            excesivos. En modo simulado no se usan credenciales reales.
          </p>
          <form className="form" onSubmit={handleAuditCloud}>
            <div className="mode-selector" role="group" aria-label="Proveedor de nube">
              {CLOUD_PROVIDERS.map((provider) => (
                <button
                  key={provider}
                  type="button"
                  className={`mode-btn${cloudProvider === provider ? ' mode-btn--active' : ''}`}
                  aria-pressed={cloudProvider === provider}
                  onClick={() => setCloudProvider(provider)}
                >
                  {provider}
                </button>
              ))}
            </div>
            <label className="field">
              <span>Perfil / cuenta (opcional)</span>
              <input
                value={cloudProfile}
                onChange={(event) => setCloudProfile(event.target.value)}
                placeholder={CLOUD_PROFILE_PLACEHOLDERS[cloudProvider]}
                maxLength={128}
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={cloudSimulated}
                onChange={(event) => setCloudSimulated(event.target.checked)}
              />
              <span>Modo simulado · sin acceso real al proveedor</span>
            </label>
            {/* simulated=False: aws-cli local del servidor + perfil/cuenta. */}
            {!cloudSimulated && (
              <div className="real-mode" role="status">
                <p className="real-mode__title">
                  <span className="real-mode__icon" aria-hidden="true">⚠</span>
                  Modo real · aws-cli local del servidor
                </p>
                <p className="real-mode__text">
                  Se usará el <strong>aws-cli configurado en el servidor</strong> —
                  p. ej. <code>aws iam get-account-authorization-details</code> —{' '}
                  {realProfileHint}
                </p>
              </div>
            )}
            <button
              type="submit"
              className={`btn btn--full${cloudSimulated ? ' btn--primary' : ' btn--real'}`}
              disabled={cloudLoading || token === null}
            >
              {cloudLoading
                ? 'Auditando nube…'
                : cloudSimulated
                  ? `Auditar ${cloudProvider} (simulado)`
                  : 'Auditar AWS Real'}
            </button>
          </form>
          {token === null && (
            <p className="control__hint">
              Requiere sesión activa: el JWT actual viaja como Authorization:
              Bearer. Inicia sesión arriba para habilitar la auditoría.
            </p>
          )}
          {cloudError !== null && (
            <p className="alert alert--error" role="alert">
              {cloudError}
            </p>
          )}
          {cloudResult !== null && (
            <>
              <EvaluationCard title="Evaluación · CLOUD_AUDIT" evaluation={cloudResult} />
              {cloudResult.findings !== undefined && (
                <FindingsList
                  findings={cloudResult.findings}
                  total={cloudResult.total_issues}
                />
              )}
            </>
          )}
        </section>

        {/* Auditoría de host Linux (SSH): POST /audit-linux con JWT actual.
            La contraseña es estado temporal en memoria y se limpia tras el envío. */}
        <section className="control" aria-labelledby="control-audit-linux-title">
          <h2 id="control-audit-linux-title">Auditoría de host Linux (SSH)</h2>
          <code className="control__endpoint">POST /audit-linux</code>
          <p className="control__hint">
            Postura de identidades del host (usuarios, sudo, llaves SSH). La
            credencial vive solo en memoria durante el formulario y se limpia tras
            el envío: jamás se persiste en storage.
          </p>
          <form className="form" onSubmit={handleAuditLinux}>
            <div className="field-row">
              <label className="field">
                <span>Host</span>
                <input
                  value={linuxHost}
                  onChange={(event) => setLinuxHost(event.target.value)}
                  placeholder="203.0.113.10"
                  autoComplete="off"
                  spellCheck={false}
                  required
                />
              </label>
              <label className="field field--port">
                <span>Puerto</span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={linuxPort}
                  onChange={(event) => setLinuxPort(event.target.value)}
                  autoComplete="off"
                  required
                />
              </label>
            </div>
            <label className="field">
              <span>Usuario SSH</span>
              <input
                value={linuxUsername}
                onChange={(event) => setLinuxUsername(event.target.value)}
                placeholder="deploy"
                autoComplete="off"
                spellCheck={false}
                required
              />
            </label>
            <label className="field">
              <span>Contraseña</span>
              <input
                type="password"
                value={linuxPassword}
                onChange={(event) => setLinuxPassword(event.target.value)}
                autoComplete="off"
                required
              />
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={linuxSimulated}
                onChange={(event) => setLinuxSimulated(event.target.checked)}
              />
              <span>Modo simulado · sin conexión SSH real al host</span>
            </label>
            <button
              type="submit"
              className="btn btn--primary btn--full"
              disabled={linuxLoading || token === null}
            >
              {linuxLoading
                ? 'Auditando host…'
                : linuxSimulated
                  ? 'Auditar host (simulado)'
                  : 'Auditar host (SSH real)'}
            </button>
          </form>
          {token === null && (
            <p className="control__hint">
              Requiere sesión activa: el JWT actual viaja como Authorization:
              Bearer. Inicia sesión arriba para habilitar la auditoría.
            </p>
          )}
          {linuxError !== null && (
            <p className="alert alert--error" role="alert">
              {linuxError}
            </p>
          )}
          {linuxResult !== null && (
            <>
              <EvaluationCard title="Evaluación · LINUX_AUDIT" evaluation={linuxResult} />
              {linuxResult.findings !== undefined && (
                <FindingsList
                  findings={linuxResult.findings}
                  total={linuxResult.total_issues}
                />
              )}
            </>
          )}
        </section>
      </div>
    </aside>
  )
}
