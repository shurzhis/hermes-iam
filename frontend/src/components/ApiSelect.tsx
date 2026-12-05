import { useState } from 'react'
import type { FormEvent } from 'react'

/**
 * Mini-selector compacto desplegado por el botón "auditar api / endpoint"
 * de la barra de acciones rápidas.
 *
 *  - Método HTTP (GET/POST/PUT/DELETE/PATCH) + URL del endpoint objetivo
 *    (por defecto la raíz de la API de Hermes-IAM) + bearer OPCIONAL con
 *    el que Hermes debe sondear el endpoint.
 *  - «→ POST /audit-api»: sondeo directo con el bearer opcional en el
 *    cuerpo de la petición (solo en memoria; se limpia tras el envío).
 *    Si el router aún no está desplegado en el backend (404/405/501), la
 *    consola reintenta automáticamente la orden vía POST /chat.
 *  - «→ /chat»: envía la orden en lenguaje natural al copiloto SIN el
 *    bearer — el chat nunca transporta secretos (regla del backend:
 *    "Nunca envíes contraseñas ni tokens reales por este chat").
 */

const HTTP_METHODS: readonly string[] = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']

/** URL por defecto: raíz de la API de Hermes-IAM (ver vite.config.ts). */
const DEFAULT_URL = 'http://127.0.0.1:8000/api/'

/** Una URL absoluta http(s):// válida a efectos del sondeo. */
const URL_INPUT_RE = /^https?:\/\/\S+$/i

interface ApiSelectProps {
  /** Deshabilita los envíos mientras Hermes evalúa otro turno. */
  thinking: boolean
  /** Envía la orden compuesta al copiloto (POST /chat, sin bearer). */
  onSendChat: (order: string) => void
  /** Sondeo directo: POST /audit-api {method, url, token}. */
  onSendAuditApi: (method: string, url: string, bearer: string | null) => void
  onClose: () => void
}

export default function ApiSelect({ thinking, onSendChat, onSendAuditApi, onClose }: ApiSelectProps) {
  const [method, setMethod] = useState<string>('GET')
  const [url, setUrl] = useState<string>(DEFAULT_URL)
  /** Bearer opcional: estado temporal en memoria, jamás en storage. */
  const [bearer, setBearer] = useState<string>('')

  /** Orden en lenguaje natural para el copiloto; null si la URL no es válida. */
  function composeOrder(): string | null {
    const trimmed = url.trim()
    if (!URL_INPUT_RE.test(trimmed)) return null
    return `audita el endpoint ${method} ${trimmed}`
  }

  /** Sondeo directo a POST /audit-api con el bearer opcional. */
  function handleDirect(): void {
    const order = composeOrder()
    if (order === null || thinking) return
    const trimmedBearer = bearer.trim()
    // Higiene: el bearer deja de existir en el input en cuanto la
    // petición lo captura (nunca se persistió en storage).
    onSendAuditApi(method, url.trim(), trimmedBearer.length > 0 ? trimmedBearer : null)
    setBearer('')
  }

  /** Orden al copiloto: NUNCA incluye el bearer (canal no seguro). */
  function handleChat(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    const order = composeOrder()
    if (order === null || thinking) return
    onSendChat(order)
  }

  return (
    <form className="apiselect" aria-label="Auditar API o endpoint" onSubmit={handleChat}>
      <div className="apiselect__methods" role="group" aria-label="Método HTTP">
        {HTTP_METHODS.map((candidate) => (
          <button
            key={candidate}
            type="button"
            className={`apiselect__method${method === candidate ? ' apiselect__method--active' : ''}`}
            aria-pressed={method === candidate}
            onClick={() => setMethod(candidate)}
          >
            {candidate}
          </button>
        ))}
      </div>
      <div className="apiselect__row">
        <input
          className="apiselect__url"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          placeholder="http://127.0.0.1:8000/api/…"
          aria-label="URL del endpoint objetivo"
          autoComplete="off"
          spellCheck={false}
        />
        <input
          className="apiselect__token"
          type="password"
          value={bearer}
          onChange={(event) => setBearer(event.target.value)}
          placeholder="bearer opcional · vacío = anónimo"
          aria-label="Bearer opcional para el sondeo del endpoint"
          autoComplete="off"
          spellCheck={false}
        />
      </div>
      <div className="apiselect__actions">
        <button type="submit" className="btn" disabled={thinking}>
          → /chat · sin token
        </button>
        <button type="button" className="btn btn--primary" onClick={handleDirect} disabled={thinking}>
          → POST /audit-api
        </button>
        <button type="button" className="btn btn--ghost" onClick={onClose} disabled={thinking}>
          cerrar ✕
        </button>
      </div>
      <p className="apiselect__hint">
        POST /audit-api sondea el endpoint con tu bearer opcional · si el router aún no está
        desplegado, la orden reintenta automáticamente vía POST /chat (auditoría de URL)
      </p>
    </form>
  )
}
