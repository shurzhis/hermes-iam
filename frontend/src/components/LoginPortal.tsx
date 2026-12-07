import { useState } from 'react'
import type { CSSProperties, FormEvent } from 'react'

/** Ubicación geográfica asociada a una IP baneada. */
interface IpLocation {
  ip?: string
  city?: string
  country?: string
  isp?: string
}

interface LoginPortalProps {
  /** JWT emitido por el SSO simulado (App lo guarda solo en memoria). */
  onAuthenticated: (token: string) => void
}

type LoginError =
  | { kind: 'unauthorized'; message: string }
  | { kind: 'rate-limited'; message: string }
  | { kind: 'banned'; message: string; location: IpLocation | null }
  | { kind: 'generic'; message: string }

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function pickString(record: Record<string, unknown>, keys: readonly string[]): string | undefined {
  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'string' && value.trim().length > 0) return value.trim()
  }
  return undefined
}

async function readBody(response: Response): Promise<unknown> {
  const text = await response.text()
  if (text.length === 0) return null
  try {
    return JSON.parse(text) as unknown
  } catch {
    return text
  }
}

function extractMessage(data: unknown, fallback: string): string {
  if (typeof data === 'string' && data.trim().length > 0) return data.trim()
  const record = asRecord(data)
  if (record !== null) {
    const message = pickString(record, ['detail', 'message', 'error', 'reason'])
    if (message !== undefined) return message
  }
  return fallback
}

function extractToken(data: unknown): string | null {
  const record = asRecord(data)
  if (record === null) return null
  return pickString(record, ['token', 'access_token', 'accessToken', 'jwt']) ?? null
}

/**
 * Busca city / country / isp / ip en la respuesta 403, tolerando las
 * formas habituales del backend ({banned_ip:{...}}, {location:{...}},
 * {geo:{...}} o campos planos).
 */
function extractLocation(data: unknown): IpLocation | null {
  const root = asRecord(data)
  if (root === null) return null
  const candidates: Record<string, unknown>[] = [root]
  for (const key of ['banned_ip', 'location', 'geo', 'details', 'data', 'error', 'banned']) {
    const nested = asRecord(root[key])
    if (nested !== null) candidates.push(nested)
  }
  for (const candidate of candidates) {
    const ip = pickString(candidate, ['ip', 'ip_address', 'address', 'banned_ip'])
    const city = pickString(candidate, ['city', 'ciudad'])
    const country = pickString(candidate, ['country', 'country_name', 'pais', 'país'])
    const isp = pickString(candidate, ['isp', 'provider', 'org', 'organization'])
    if (ip !== undefined || city !== undefined || country !== undefined || isp !== undefined) {
      return { ip, city, country, isp }
    }
  }
  return null
}

const CARD_STYLE: CSSProperties = {
  width: '100%',
  maxWidth: '420px',
  border: '1px solid #2c4a33',
  borderRadius: '12px',
  background: 'rgba(4, 12, 7, 0.94)',
  boxShadow: '0 0 48px rgba(0, 255, 120, 0.08)',
  padding: '28px',
  boxSizing: 'border-box',
  fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
  color: '#c8facc',
}

const LABEL_STYLE: CSSProperties = {
  display: 'block',
  marginBottom: '6px',
  fontSize: '0.72rem',
  letterSpacing: '0.12em',
  textTransform: 'uppercase',
  color: '#6f9a78',
}

const INPUT_STYLE: CSSProperties = {
  width: '100%',
  boxSizing: 'border-box',
  padding: '10px 12px',
  marginBottom: '16px',
  border: '1px solid #2c4a33',
  borderRadius: '6px',
  background: '#04120a',
  color: '#d8ffdc',
  fontSize: '0.92rem',
  fontFamily: 'inherit',
  outline: 'none',
}

const DT_STYLE: CSSProperties = {
  color: '#c08a8a',
  textTransform: 'uppercase',
  letterSpacing: '0.06em',
}

const DD_STYLE: CSSProperties = { margin: 0 }

/** Pinta el error según su estado (401, 429, 403 con geolocalización). */
function renderError(error: LoginError) {
  if (error.kind === 'banned') {
    const { location } = error
    return (
      <div
        role="alert"
        style={{
          marginTop: '18px',
          border: '1px solid #ff3b3b',
          borderRadius: '8px',
          background: 'rgba(255, 45, 45, 0.12)',
          padding: '14px',
          color: '#ff9a9a',
          fontSize: '0.82rem',
          lineHeight: 1.5,
        }}
      >
        <strong style={{ display: 'block', marginBottom: '6px', color: '#ff5c5c' }}>
          403 · IP baneada
        </strong>
        <p style={{ margin: '0 0 8px' }}>{error.message}</p>
        {location === null ? (
          <p style={{ margin: 0 }}>ubicación de la IP no disponible</p>
        ) : (
          <dl
            style={{
              margin: 0,
              display: 'grid',
              gridTemplateColumns: 'auto 1fr',
              gap: '3px 10px',
            }}
          >
            {location.ip !== undefined && (
              <>
                <dt style={DT_STYLE}>ip</dt>
                <dd style={DD_STYLE}>{location.ip}</dd>
              </>
            )}
            {location.city !== undefined && (
              <>
                <dt style={DT_STYLE}>ciudad</dt>
                <dd style={DD_STYLE}>{location.city}</dd>
              </>
            )}
            {location.country !== undefined && (
              <>
                <dt style={DT_STYLE}>país</dt>
                <dd style={DD_STYLE}>{location.country}</dd>
              </>
            )}
            {location.isp !== undefined && (
              <>
                <dt style={DT_STYLE}>isp</dt>
                <dd style={DD_STYLE}>{location.isp}</dd>
              </>
            )}
          </dl>
        )}
      </div>
    )
  }

  const tone =
    error.kind === 'unauthorized' ? '#ffb86b' : error.kind === 'rate-limited' ? '#ffd166' : '#ff8a8a'
  return (
    <p
      role="alert"
      style={{ marginTop: '18px', color: tone, fontSize: '0.82rem', lineHeight: 1.5 }}
    >
      {error.message}
    </p>
  )
}

/**
 * Portal de acceso "Hermes SSO" montado en /login.
 *
 * Envía {username, password} como JSON a POST /auth/login-sim y traduce
 * la respuesta a estados visibles: 401 (credenciales), 429 (rate limit)
 * y 403 (IP baneada con su geolocalización: city / country / isp).
 */
export default function LoginPortal({ onAuthenticated }: LoginPortalProps) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<LoginError | null>(null)

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    if (submitting) return
    setSubmitting(true)
    setError(null)
    try {
      const response = await fetch('/auth/login-sim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ username: username.trim(), password }),
      })
      const body = await readBody(response)

      if (response.ok) {
        const token = extractToken(body)
        if (token === null) {
          setError({ kind: 'generic', message: 'respuesta de autenticación sin token' })
          return
        }
        onAuthenticated(token)
        return
      }

      if (response.status === 401) {
        setError({
          kind: 'unauthorized',
          message: extractMessage(body, 'credenciales inválidas (401)'),
        })
        return
      }

      if (response.status === 429) {
        setError({
          kind: 'rate-limited',
          message: extractMessage(body, 'demasiados intentos (429) · espera antes de reintentar'),
        })
        return
      }

      if (response.status === 403) {
        setError({
          kind: 'banned',
          message: extractMessage(body, 'acceso bloqueado: tu IP está baneada (403)'),
          location: extractLocation(body),
        })
        return
      }

      setError({
        kind: 'generic',
        message: extractMessage(body, `error de autenticación (${response.status})`),
      })
    } catch {
      setError({
        kind: 'generic',
        message: 'no se pudo contactar con el servidor de autenticación',
      })
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '24px',
        boxSizing: 'border-box',
      }}
    >
      <section style={CARD_STYLE} aria-labelledby="hermes-sso-title">
        <header style={{ marginBottom: '22px' }}>
          <h1
            id="hermes-sso-title"
            style={{ margin: 0, fontSize: '1.3rem', letterSpacing: '0.1em' }}
          >
            Hermes SSO
          </h1>
          <p style={{ margin: '8px 0 0', fontSize: '0.78rem', color: '#6f9a78' }}>
            POST /auth/login-sim · acceso unificado
          </p>
        </header>

        <form onSubmit={handleSubmit} noValidate>
          <label htmlFor="sso-username" style={LABEL_STYLE}>
            username
          </label>
          <input
            id="sso-username"
            name="username"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            style={INPUT_STYLE}
          />

          <label htmlFor="sso-password" style={LABEL_STYLE}>
            password
          </label>
          <input
            id="sso-password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            style={INPUT_STYLE}
          />

          <button
            type="submit"
            disabled={submitting || username.trim().length === 0 || password.length === 0}
            style={{
              width: '100%',
              padding: '11px 14px',
              border: '1px solid #39ff88',
              borderRadius: '6px',
              background: submitting ? 'rgba(57, 255, 136, 0.12)' : 'rgba(57, 255, 136, 0.18)',
              color: '#39ff88',
              fontSize: '0.9rem',
              letterSpacing: '0.08em',
              textTransform: 'uppercase',
              cursor: submitting ? 'wait' : 'pointer',
              fontFamily: 'inherit',
            }}
          >
            {submitting ? 'autenticando…' : 'entrar'}
          </button>
        </form>

        {error !== null && renderError(error)}
      </section>
    </main>
  )
}
