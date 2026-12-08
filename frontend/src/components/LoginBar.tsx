import { pushAttackAlert } from './AttackNotificationBar'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { HermesApiError, hermesApi, toApiErrorMessage } from '../api/client'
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

/* ---------- Proof-of-Work (reto de GET /auth/challenge) ---------- */

/** Iteraciones por lote antes de ceder el hilo al event loop. */
const POW_BATCH_SIZE = 2000

/** Constantes de ronda SHA-256 (FIPS 180-4). */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])

/** Rotación de bits a la derecha (32 bits). */
function rotr(value: number, amount: number): number {
  return ((value >>> amount) | (value << (32 - amount))) >>> 0
}

/**
 * SHA-256 en JS puro (hex, minúsculas).
 *
 * Fallback obligatorio cuando `window.crypto?.subtle` no existe: la Web
 * Crypto API solo se expone en contextos seguros, por lo que en HTTP
 * servido desde una IP no-localhost `subtle` es `undefined`.
 */
function sha256Fallback(message: string): string {
  const bytes = new TextEncoder().encode(message)
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ])

  const bitLength = bytes.length * 8
  const withOne = bytes.length + 1
  const paddedLength = withOne + ((56 - (withOne % 64) + 64) % 64) + 8
  const buffer = new Uint8Array(paddedLength)
  buffer.set(bytes)
  buffer[bytes.length] = 0x80
  const view = new DataView(buffer.buffer)
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000), false)
  view.setUint32(paddedLength - 4, bitLength >>> 0, false)

  const w = new Uint32Array(64)
  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false)
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
    }

    let a = h[0]
    let b = h[1]
    let c = h[2]
    let d = h[3]
    let e = h[4]
    let f = h[5]
    let g = h[6]
    let hh = h[7]
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
      const ch = (e & f) ^ (~e & g)
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const temp2 = (S0 + maj) >>> 0
      hh = g
      g = f
      f = e
      e = (d + temp1) >>> 0
      d = c
      c = b
      b = a
      a = (temp1 + temp2) >>> 0
    }
    h[0] = (h[0] + a) >>> 0
    h[1] = (h[1] + b) >>> 0
    h[2] = (h[2] + c) >>> 0
    h[3] = (h[3] + d) >>> 0
    h[4] = (h[4] + e) >>> 0
    h[5] = (h[5] + f) >>> 0
    h[6] = (h[6] + g) >>> 0
    h[7] = (h[7] + hh) >>> 0
  }

  let hex = ''
  for (let i = 0; i < 8; i++) hex += h[i].toString(16).padStart(8, '0')
  return hex
}

/** SHA-256 (hex) vía Web Crypto, con fallback JS puro si no hay `subtle`. */
async function sha256Hex(message: string): Promise<string> {
  const subtle = typeof window !== 'undefined' ? window.crypto?.subtle : undefined
  if (subtle !== undefined) {
    const digest = await subtle.digest('SHA-256', new TextEncoder().encode(message))
    const bytes = new Uint8Array(digest)
    let hex = ''
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0')
    return hex
  }
  return sha256Fallback(message)
}

/**
 * Busca un `nonce` tal que SHA-256(`${token}:${nonce}`) empiece por
 * `difficulty` ceros. Cede el hilo cada 2000 iteraciones para que el
 * botón y el estado "Verificando seguridad (PoW)..." sigan pintándose.
 */
async function solveChallenge(challengeToken: string, difficulty: number): Promise<number> {
  const prefix = '0'.repeat(Math.max(0, difficulty))
  const useSubtle = typeof window !== 'undefined' && Boolean(window.crypto?.subtle)
  let nonce = 0
  for (;;) {
    for (let i = 0; i < POW_BATCH_SIZE; i++, nonce++) {
      const hash = useSubtle
        ? await sha256Hex(`${challengeToken}:${nonce}`)
        : sha256Fallback(`${challengeToken}:${nonce}`)
      if (hash.startsWith(prefix)) return nonce
    }
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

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
  const [status, setStatus] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [mfaPending, setMfaPending] = useState(false)
  const [mfaCode, setMfaCode] = useState('')

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    setError(null)
    setBusy(true)
    try {
      // 1) Reto Proof-of-Work: GET /auth/challenge → {challenge_token, difficulty}.
      let challengeToken: string | null = null
      let difficulty = 0
      setStatus('Verificando seguridad (PoW)...')
      try {
        const challengeResponse = await fetch('/auth/challenge', {
          headers: { Accept: 'application/json' },
        })
        if (challengeResponse.ok) {
          const challenge = (await challengeResponse.json()) as {
            challenge_token?: unknown
            difficulty?: unknown
          }
          if (typeof challenge.challenge_token === 'string' && challenge.challenge_token.length > 0) {
            challengeToken = challenge.challenge_token
            difficulty =
              typeof challenge.difficulty === 'number' && Number.isFinite(challenge.difficulty)
                ? Math.max(0, Math.trunc(challenge.difficulty))
                : 0
          }
        }
      } catch {
        // Backend sin endpoint de reto: se continúa sin PoW (contrato opcional).
        challengeToken = null
      }

      // 2) Resolución asíncrona del reto en lotes, sin bloquear la UI.
      let challengeSolution: string | null = null
      if (challengeToken !== null && difficulty > 0) {
        setStatus(
          difficulty >= 6
            ? 'Protección reforzada activa (dificultad 6)...'
            : 'Verificando seguridad (PoW)...',
        )
        const nonce = await solveChallenge(challengeToken, difficulty)
        challengeSolution = String(nonce)
      }

      // 3) POST /login con la solución del reto adjunta.
      const data = await hermesApi.login(
        {
          username,
          password,
          challenge_token: challengeToken,
          challenge_solution: challengeSolution,
        },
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
        setError(null)
        setMfaPending(true)
        onNote(
          'login evaluado: REQUIRE_MFA · el motor exige un segundo factor antes de emitir el JWT',
          'warn',
        )
      } else {
        setError(data.detail ?? 'login sin token: respuesta inesperada del backend.')
      }
    } catch (cause) {
      if (cause instanceof HermesApiError && cause.status === 202) {
        setError(null)
        setMfaPending(true)
        onNote(
          'login evaluado: REQUIRE_MFA · el motor exige un segundo factor antes de emitir el JWT',
          'warn',
        )
      } else {
        const message = toApiErrorMessage(cause)
        const status = cause instanceof HermesApiError ? cause.status : 403
        const rawInput = (username + " " + password + " " + message).toLowerCase()
        const vector = rawInput.includes("select") || rawInput.includes(" or ") || rawInput.includes("--")
          ? "LOGIN · SQL_INJECTION"
          : rawInput.includes("<script") || rawInput.includes("onerror") || rawInput.includes("alert(")
            ? "LOGIN · XSS"
            : status === 429 || rawInput.includes("flood") || rawInput.includes("rate")
              ? "LOGIN · DoS_FLOOD"
              : "LOGIN · WAF_BLOCK"
        pushAttackAlert({
          vector,
          source: "POST /login (Barra Superior)",
          ip: simulatedIp.trim() || "IP real cliente",
          status,
          detail: message.slice(0, 140),
        })
        setError(message)
        onNote(`login rechazado · ${message}`, 'err')
      }
    } finally {
      // Higiene: la contraseña deja de existir en memoria tras el intento.
      setPassword('')
      setStatus(null)
      setBusy(false)
    }
  }

  /**
   * POST /mfa/verify {username, code} tras un login 202 (REQUIRE_MFA).
   * Si el TOTP de 6 dígitos es válido, devuelve el JWT en `access_token`:
   * sube a `useState` vía `onLoginSuccess` y jamás toca storage.
   */
  async function handleMfaSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    setError(null)
    setBusy(true)
    try {
      const data = await hermesApi.verifyMfa(
        { username, code: mfaCode.trim() },
        { simulatedIp },
      )
      if (typeof data.access_token === 'string' && data.access_token.length > 0) {
        setMfaPending(false)
        setMfaCode('')
        onLoginSuccess(data.access_token)
        onNote('MFA verificado · JWT emitido y retenido SOLO en memoria · radar activado', 'ok')
      } else {
        setError(data.detail ?? 'MFA sin token: respuesta inesperada del backend.')
      }
    } catch (cause) {
      const message = toApiErrorMessage(cause)
      setError(message)
      onNote(`MFA rechazado · ${message}`, 'err')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="loginbar">
      {token === null ? (
        mfaPending ? (
          <form className="loginbar__form" onSubmit={handleMfaSubmit}>
            <input
              className="loginbar__input"
              type="text"
              inputMode="numeric"
              maxLength={6}
              value={mfaCode}
              onChange={(event) => setMfaCode(event.target.value)}
              placeholder="código MFA (6 dígitos)"
              autoFocus
              required
            />
            <button type="submit" className="btn btn--primary" disabled={busy}>
              {busy ? 'verificando…' : 'verificar MFA →'}
            </button>
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                setMfaPending(false)
                setMfaCode('')
                setError(null)
              }}
            >
              cancelar
            </button>
          </form>
        ) : (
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
              {busy ? (status ?? 'evaluando…') : 'login →'}
            </button>
          </form>
        )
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
