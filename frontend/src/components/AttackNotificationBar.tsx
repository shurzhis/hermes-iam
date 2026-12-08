import { useEffect, useState } from "react"

export interface AttackAlertItem {
  id: string
  timestamp: string
  vector: string
  source: string
  ip: string
  geo: string
  status: number
  detail: string
}

const STORAGE_KEY = "hermes_attack_alerts_v1"
export const ATTACK_EVENT_NAME = "hermes:attack-alert"

function loadStoredAlerts(): AttackAlertItem[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? (parsed as AttackAlertItem[]) : []
  } catch {
    return []
  }
}

function saveStoredAlerts(items: AttackAlertItem[]): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, 50)))
  } catch {
    // ignorar cuota
  }
}

export function pushAttackAlert(
  alert: Omit<AttackAlertItem, "id" | "timestamp" | "geo"> & { geo?: string },
): void {
  const now = new Date()
  const timestamp = now.toTimeString().slice(0, 8)
  const item: AttackAlertItem = {
    ...alert,
    geo: alert.geo ?? "LAN · Intranet",
    id: `${now.getTime()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp,
  }
  const next = [item, ...loadStoredAlerts()].slice(0, 50)
  saveStoredAlerts(next)
  window.dispatchEvent(new CustomEvent<AttackAlertItem>(ATTACK_EVENT_NAME, { detail: item }))
}

export default function AttackNotificationBar({ token = null }: { token?: string | null }) {
  const [alerts, setAlerts] = useState<AttackAlertItem[]>(() => loadStoredAlerts())
  const [expanded, setExpanded] = useState<boolean>(true)

  useEffect(() => {
    function onAlert(event: Event): void {
      const custom = event as CustomEvent<AttackAlertItem>
      if (!custom.detail) return
      setAlerts((prev) => [custom.detail, ...prev].slice(0, 50))
      setExpanded(true)
    }
    window.addEventListener(ATTACK_EVENT_NAME, onAlert)
    return () => window.removeEventListener(ATTACK_EVENT_NAME, onAlert)
  }, [])

  useEffect(() => {
    let active = true
    async function syncBansAndTelemetry(): Promise<void> {
      try {
        const banRes = await fetch("/security/banned-ips", { headers: { Accept: "application/json" } })
        if (banRes.ok && active) {
          const bans = (await banRes.json()) as Array<Record<string, unknown>>
          if (Array.isArray(bans) && bans.length > 0) {
            setAlerts((prev) => {
              const seen = new Set(prev.map((a) => a.id))
              const incoming: AttackAlertItem[] = []
              for (const b of bans) {
                const ip = String(b.ip_address ?? "0.0.0.0")
                const reason = String(b.reason ?? "WAF_BLOCK")
                const bannedAt = String(b.banned_at ?? "")
                const id = `ban-${ip}-${reason}-${bannedAt}`
                if (seen.has(id)) continue
                const country = String(b.country ?? "Desconocido")
                const city = String(b.city ?? "N/A")
                const isp = String(b.isp ?? "N/A")
                const risk = Number(b.risk_score ?? 99)
                incoming.push({
                  id,
                  timestamp: bannedAt.slice(11, 19) || new Date().toTimeString().slice(0, 8),
                  vector: reason.toUpperCase(),
                  source: "WAF / BannedIP",
                  ip,
                  geo: `${country} · ${city} (${isp})`,
                  status: 403,
                  detail: `Riesgo ${risk}/100 · IP bloqueada`,
                })
              }
              if (incoming.length === 0) return prev
              const merged = [...incoming, ...prev].slice(0, 50)
              saveStoredAlerts(merged)
              return merged
            })
          }
        }

        if (!token) return
        const telRes = await fetch("/api/iam/telemetry", {
          headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
        })
        if (telRes.ok && active) {
          const items = (await telRes.json()) as Array<Record<string, unknown>>
          if (!Array.isArray(items)) return
          const blocked = items.filter((e) => e.decision === "BLOCK_AND_REVOKE" || e.attack_detected === true)
          if (blocked.length === 0) return
          setAlerts((prev) => {
            const seen = new Set(prev.map((a) => a.id))
            const incoming: AttackAlertItem[] = []
            for (const ev of blocked.slice(0, 15)) {
              const id = `tel-${String(ev.id ?? ev.timestamp ?? Math.random())}`
              if (seen.has(id)) continue
              incoming.push({
                id,
                timestamp: String(ev.timestamp ?? "").slice(11, 19) || new Date().toTimeString().slice(0, 8),
                vector: String(ev.event_type ?? "SECURITY_EVENT"),
                source: "Radar Telemetry",
                ip: String(ev.source_ip ?? "127.0.0.1"),
                geo: String(ev.country ?? "LAN · Intranet"),
                status: 403,
                detail: String(ev.decision ?? "BLOCK_AND_REVOKE"),
              })
            }
            if (incoming.length === 0) return prev
            const merged = [...incoming, ...prev].slice(0, 50)
            saveStoredAlerts(merged)
            return merged
          })
        }
      } catch {
        // ignorar errores transitorios
      }
    }
    void syncBansAndTelemetry()
    const timer = window.setInterval(() => void syncBansAndTelemetry(), 2500)
    return () => {
      active = false
      window.clearInterval(timer)
    }
  }, [token])

  function handleClear(): void {
    setAlerts([])
    saveStoredAlerts([])
  }

  const latest = alerts[0]

  return (
    <section
      aria-label="Barra de notificaciones de ataques"
      style={{
        margin: 0,
        flexShrink: 0,
        zIndex: 20,
        padding: "0.35rem 0.75rem",
        background: alerts.length > 0 ? "rgba(38, 6, 10, 0.94)" : "rgba(4, 22, 12, 0.88)",
        borderBottom: alerts.length > 0 ? "1px solid #ff4d5e" : "1px solid #1f6f43",
        color: alerts.length > 0 ? "#ffd6da" : "#9be7b8",
        fontFamily: "monospace",
        fontSize: "0.78rem",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexWrap: "wrap" }}>
          <strong style={{ color: alerts.length > 0 ? "#ff6b7a" : "#4ade80" }}>
            {alerts.length > 0 ? `🚨 ALERTAS DE ATAQUE (${alerts.length})` : "🛡️ RADAR DE ATAQUES ACTIVO (0 alertas)"}
          </strong>
          {latest && !expanded && (
            <span style={{ opacity: 0.9 }}>
              Último: [{latest.timestamp}] {latest.vector} · {latest.ip} ({latest.geo})
            </span>
          )}
        </div>
        <div style={{ display: "flex", gap: "0.4rem" }}>
          {alerts.length > 0 && (
            <>
              <button type="button" className="btn btn--ghost" onClick={() => setExpanded((v) => !v)}>
                {expanded ? "ocultar lista ▲" : "ver historial ▼"}
              </button>
              <button type="button" className="btn btn--ghost" onClick={handleClear}>
                limpiar ✕
              </button>
            </>
          )}
        </div>
      </div>

      {expanded && alerts.length > 0 && (
        <div
          style={{
            marginTop: "0.4rem",
            maxHeight: "110px",
            overflowY: "auto",
            display: "flex",
            flexDirection: "column",
            gap: "0.3rem",
            borderTop: "1px solid rgba(255, 77, 94, 0.35)",
            paddingTop: "0.35rem",
          }}
        >
          {alerts.map((item) => (
            <div
              key={item.id}
              style={{
                display: "flex",
                justifyContent: "space-between",
                gap: "0.6rem",
                padding: "0.25rem 0.45rem",
                background: "rgba(0, 0, 0, 0.5)",
                borderLeft: "3px solid #ff4d5e",
                flexWrap: "wrap",
              }}
            >
              <span>
                <strong style={{ color: "#ff8591" }}>[{item.timestamp}] {item.vector}</strong>{" "}
                · IP: <strong>{item.ip}</strong> · 🌍 <strong>{item.geo}</strong> · HTTP {item.status}
              </span>
              <span style={{ opacity: 0.85 }}>{item.detail}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
