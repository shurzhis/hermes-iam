import { useCallback, useEffect, useState } from 'react'
import type { CSSProperties } from 'react'

/** Entrada de la lista GET /security/banned-ips ya normalizada. */
interface BannedIp {
  ip: string
  city?: string
  country?: string
  isp?: string
  reason?: string
  lat?: number
  lon?: number
}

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

function pickNumber(record: Record<string, unknown>, keys: readonly string[]): number | undefined {
  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'number' && Number.isFinite(value)) return value
    if (typeof value === 'string' && value.trim().length > 0) {
      const parsed = Number(value)
      if (Number.isFinite(parsed)) return parsed
    }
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

function normalizeEntry(raw: unknown): BannedIp | null {
  if (typeof raw === 'string' && raw.trim().length > 0) return { ip: raw.trim() }
  const record = asRecord(raw)
  if (record === null) return null
  const ip = pickString(record, ['ip', 'ip_address', 'address', 'banned_ip', 'value'])
  if (ip === undefined) return null
  return {
    ip,
    city: pickString(record, ['city', 'ciudad']),
    country: pickString(record, ['country', 'country_name', 'pais', 'país']),
    isp: pickString(record, ['isp', 'provider', 'org', 'organization']),
    reason: pickString(record, ['reason', 'motivo', 'detail']),
    lat: pickNumber(record, ['lat', 'latitude', 'latitud']),
    lon: pickNumber(record, ['lon', 'lng', 'longitude', 'longitud']),
  }
}

/** Tolera respuesta como array plano o envuelta en {banned_ips|items|results|data}. */
function normalizeList(data: unknown): BannedIp[] {
  if (Array.isArray(data)) {
    return data
      .map(normalizeEntry)
      .filter((entry): entry is BannedIp => entry !== null)
  }
  const record = asRecord(data)
  if (record !== null) {
    for (const key of ['banned_ips', 'items', 'results', 'data', 'ips']) {
      const value = record[key]
      if (Array.isArray(value)) {
        return value
          .map(normalizeEntry)
          .filter((entry): entry is BannedIp => entry !== null)
      }
    }
  }
  return []
}

/** Continentes aproximados en coordenadas lon,lat para un mapamundi minimalista. */
const MAP_WIDTH = 360
const MAP_HEIGHT = 180

const WORLD_LANDMASSES: readonly string[] = [
  // Norteamérica
  '-168,65 -160,71 -130,70 -95,72 -80,74 -60,62 -55,50 -65,45 -70,40 -75,35 -81,25 -97,18 -105,20 -115,30 -125,42 -130,55 -145,60 -168,65',
  // Sudamérica
  '-81,10 -70,12 -60,8 -50,0 -35,-5 -38,-15 -48,-25 -58,-35 -65,-45 -72,-53 -75,-45 -72,-30 -78,-15 -81,-5 -81,10',
  // África
  '-17,15 -5,36 10,37 32,31 43,12 51,12 42,-2 40,-15 35,-25 25,-34 18,-34 12,-18 8,4 -8,5 -17,15',
  // Europa
  '-10,36 0,44 10,45 20,40 30,42 40,48 30,60 20,70 5,58 -5,48 -10,36',
  // Asia
  '40,48 60,55 80,75 100,78 140,72 160,68 170,60 140,45 135,35 120,30 110,20 100,5 95,0 80,10 70,22 60,25 45,30 40,48',
  // Australia
  '113,-22 130,-12 145,-15 153,-28 147,-38 130,-32 115,-35 113,-22',
]

function project(lat: number, lon: number): { x: number; y: number } {
  return {
    x: ((lon + 180) / 360) * MAP_WIDTH,
    y: ((90 - lat) / 180) * MAP_HEIGHT,
  }
}

const PULSE_KEYFRAMES = `
@keyframes banned-ip-pulse {
  0% { transform: scale(0.5); opacity: 0.7; }
  70% { transform: scale(2.6); opacity: 0; }
  100% { transform: scale(2.6); opacity: 0; }
}
.banned-ip-pulse {
  animation: banned-ip-pulse 2s ease-out infinite;
  transform-box: fill-box;
  transform-origin: center;
}
`

/** Mapamundi SVG minimalista en verde con un punto rojo pulsante por IP geolocalizada. */
function BannedIpsMap({ items }: { items: BannedIp[] }) {
  const [hovered, setHovered] = useState<{ item: BannedIp; x: number; y: number } | null>(null)

  const located = items
    .map((item) => {
      if (item.lat === undefined || item.lon === undefined) return null
      return { item, ...project(item.lat, item.lon) }
    })
    .filter((entry): entry is { item: BannedIp; x: number; y: number } => entry !== null)

  if (located.length === 0) return null

  return (
    <div
      style={{
        position: 'relative',
        marginBottom: '12px',
        border: '1px solid #1f3626',
        borderRadius: '8px',
        overflow: 'hidden',
        background: 'rgba(2, 8, 4, 0.9)',
      }}
    >
      <style>{PULSE_KEYFRAMES}</style>
      <svg
        viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
        role="img"
        aria-label="Mapa mundial de IPs baneadas"
        style={{ display: 'block', width: '100%', height: 'auto' }}
      >
        <g
          transform="translate(180 90) scale(1 -1)"
          fill="rgba(0, 255, 65, 0.07)"
          stroke="#00ff41"
          strokeWidth={0.8}
          strokeLinejoin="round"
          opacity={0.6}
        >
          {WORLD_LANDMASSES.map((points, index) => (
            <polygon key={index} points={points} />
          ))}
        </g>
        {located.map(({ item, x, y }, index) => (
          <g
            key={item.ip}
            onMouseEnter={() => setHovered({ item, x, y })}
            onMouseLeave={() => setHovered(null)}
            style={{ cursor: 'pointer' }}
          >
            <circle
              className="banned-ip-pulse"
              cx={x}
              cy={y}
              r={3}
              fill="#ff2b2b"
              style={{ animationDelay: `${(index % 8) * 0.25}s` }}
            />
            <circle cx={x} cy={y} r={2} fill="#ff2b2b" />
            <circle cx={x} cy={y} r={8} fill="transparent" />
          </g>
        ))}
      </svg>
      {hovered !== null && (
        <div
          style={{
            position: 'absolute',
            left: `${(hovered.x / MAP_WIDTH) * 100}%`,
            top: `${(hovered.y / MAP_HEIGHT) * 100}%`,
            transform: 'translate(-50%, calc(-100% - 10px))',
            pointerEvents: 'none',
            whiteSpace: 'nowrap',
            padding: '6px 8px',
            border: '1px solid #ff2b2b',
            borderRadius: '6px',
            background: 'rgba(20, 2, 2, 0.96)',
            color: '#ffd7d7',
            fontSize: '0.68rem',
            lineHeight: 1.45,
            boxShadow: '0 6px 18px rgba(0, 0, 0, 0.5)',
            zIndex: 2,
          }}
        >
          <strong style={{ color: '#ff6b6b' }}>{hovered.item.ip}</strong>
          <div>
            {[hovered.item.city, hovered.item.country]
              .filter((value): value is string => value !== undefined)
              .join(', ') || 'ubicación desconocida'}
          </div>
          {hovered.item.reason !== undefined && <div>motivo: {hovered.item.reason}</div>}
        </div>
      )}
    </div>
  )
}

const SMALL_BUTTON: CSSProperties = {
  padding: '4px 8px',
  border: '1px solid #2c4a33',
  borderRadius: '5px',
  background: 'transparent',
  color: '#8fe0a4',
  fontFamily: 'inherit',
  fontSize: '0.7rem',
  letterSpacing: '0.04em',
  cursor: 'pointer',
}

const NOTE_STYLE: CSSProperties = {
  margin: 0,
  fontSize: '0.74rem',
  color: '#6f9a78',
  lineHeight: 1.5,
}

const DETAIL_STYLE: CSSProperties = {
  margin: '4px 0 0',
  fontSize: '0.72rem',
  color: '#9fbfa5',
  lineHeight: 1.4,
}

/**
 * Widget flotante "[🛡️ ips baneadas]".
 *
 * Lista GET /security/banned-ips (city / country / isp) y permite
 * desbanear cada IP con DELETE /security/banned-ips/{ip}, refrescando
 * la lista local tras la operación.
 */
export default function BannedIpsPanel() {
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [items, setItems] = useState<BannedIp[]>([])
  const [pendingIp, setPendingIp] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const response = await fetch('/security/banned-ips', {
        headers: { Accept: 'application/json' },
      })
      const body = await readBody(response)
      if (!response.ok) {
        throw new Error(extractMessage(body, `GET /security/banned-ips → HTTP ${response.status}`))
      }
      setItems(normalizeList(body))
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (open) void load()
  }, [open, load])

  async function unban(ip: string): Promise<void> {
    if (pendingIp !== null) return
    setPendingIp(ip)
    setError(null)
    try {
      const response = await fetch(`/security/banned-ips/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      })
      if (!response.ok && response.status !== 404) {
        const body = await readBody(response)
        throw new Error(
          extractMessage(body, `DELETE /security/banned-ips/${ip} → HTTP ${response.status}`),
        )
      }
      setItems((current) => current.filter((item) => item.ip !== ip))
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setPendingIp(null)
    }
  }

  return (
    <div
      style={{
        position: 'fixed',
        right: '18px',
        bottom: '18px',
        zIndex: 60,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'flex-end',
        gap: '8px',
        fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      }}
    >
      {open && (
        <section
          aria-label="IPs baneadas"
          style={{
            width: '360px',
            maxWidth: 'calc(100vw - 36px)',
            maxHeight: '60vh',
            overflowY: 'auto',
            border: '1px solid #2c4a33',
            borderRadius: '10px',
            background: 'rgba(4, 12, 7, 0.97)',
            boxShadow: '0 12px 40px rgba(0, 0, 0, 0.55)',
            padding: '16px',
            color: '#c8facc',
          }}
        >
          <header
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '12px',
            }}
          >
            <h2 style={{ margin: 0, fontSize: '0.86rem', letterSpacing: '0.08em' }}>
              IPS BANEADAS
            </h2>
            <button
              type="button"
              onClick={() => void load()}
              disabled={loading}
              style={SMALL_BUTTON}
            >
              refrescar
            </button>
          </header>

          {loading && <p style={NOTE_STYLE}>cargando GET /security/banned-ips…</p>}

          {error !== null && (
            <p role="alert" style={{ ...NOTE_STYLE, color: '#ff8a8a' }}>
              {error}
            </p>
          )}

          {!loading && error === null && items.length === 0 && (
            <p style={NOTE_STYLE}>no hay IPs baneadas</p>
          )}

          {items.length > 0 && <BannedIpsMap items={items} />}

          {items.length > 0 && (
            <ul
              style={{
                listStyle: 'none',
                margin: 0,
                padding: 0,
                display: 'flex',
                flexDirection: 'column',
                gap: '10px',
              }}
            >
              {items.map((item) => (
                <li
                  key={item.ip}
                  style={{
                    border: '1px solid #1f3626',
                    borderRadius: '8px',
                    padding: '10px',
                    background: 'rgba(8, 22, 13, 0.85)',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'baseline',
                      justifyContent: 'space-between',
                      gap: '8px',
                    }}
                  >
                    <strong style={{ fontSize: '0.82rem', color: '#39ff88' }}>{item.ip}</strong>
                    <button
                      type="button"
                      onClick={() => void unban(item.ip)}
                      disabled={pendingIp !== null}
                      style={SMALL_BUTTON}
                    >
                      {pendingIp === item.ip ? '…' : 'desbanear'}
                    </button>
                  </div>
                  <p style={DETAIL_STYLE}>
                    {[item.city, item.country]
                      .filter((value): value is string => value !== undefined)
                      .join(', ') || 'ubicación desconocida'}
                  </p>
                  <p style={DETAIL_STYLE}>isp: {item.isp ?? 'desconocido'}</p>
                  {item.reason !== undefined && (
                    <p style={DETAIL_STYLE}>motivo: {item.reason}</p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      <button
        type="button"
        onClick={() => setOpen((current) => !current)}
        aria-expanded={open}
        style={{
          padding: '9px 14px',
          border: '1px solid #2c4a33',
          borderRadius: '999px',
          background: open ? 'rgba(57, 255, 136, 0.18)' : 'rgba(4, 12, 7, 0.95)',
          color: '#39ff88',
          fontFamily: 'inherit',
          fontSize: '0.78rem',
          letterSpacing: '0.05em',
          cursor: 'pointer',
          boxShadow: '0 6px 24px rgba(0, 0, 0, 0.45)',
        }}
      >
        [🛡️ ips baneadas]
      </button>
    </div>
  )
}
