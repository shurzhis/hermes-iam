import { useCallback, useEffect, useRef, useState } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type { PhishingGmailScanResponse } from '../api/client'

/**
 * Modal "[📧 escanear gmail]".
 *
 * Dispara POST /security/phishing/scan-gmail con el JWT en memoria
 * (nunca storage — skill react-purple-telemetry) al abrirse, y lista cada
 * correo analizado con una etiqueta binaria:
 *
 *   - verde  `BUENO · LIMPIO`
 *   - roja   `MALO · PHISHING / SOSPECHOSO`
 *
 * Cada tarjeta muestra remitente, asunto, puntaje de riesgo, los
 * indicadores detectados (URLs, hashes, adjuntos) y si el motor envió
 * alerta a Gmail. La forma de la respuesta se normaliza de forma
 * tolerante porque el motor puede anidar los correos en `emails`,
 * `results` o `messages`.
 */

type Severity = 'danger' | 'warn' | 'ok' | 'neutral'

const SEVERITY_ORDER: Record<Severity, number> = {
  neutral: 0,
  ok: 1,
  warn: 2,
  danger: 3,
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function pickString(
  source: Record<string, unknown> | null,
  keys: readonly string[],
): string | undefined {
  if (source === null) return undefined
  for (const key of keys) {
    const value = source[key]
    if (typeof value === 'string' && value.trim().length > 0) return value.trim()
    if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  }
  return undefined
}

function pickNumber(
  source: Record<string, unknown> | null,
  keys: readonly string[],
): number | undefined {
  if (source === null) return undefined
  for (const key of keys) {
    const value = source[key]
    if (typeof value === 'number' && Number.isFinite(value)) return value
    if (typeof value === 'string' && value.trim().length > 0) {
      const parsed = Number(value)
      if (Number.isFinite(parsed)) return parsed
    }
  }
  return undefined
}

function pickBoolean(
  source: Record<string, unknown> | null,
  keys: readonly string[],
): boolean | undefined {
  if (source === null) return undefined
  for (const key of keys) {
    const value = source[key]
    if (typeof value === 'boolean') return value
    if (typeof value === 'string' && value.trim().length > 0) {
      const parsed = parseSentString(value)
      if (parsed !== undefined) return parsed
    }
  }
  return undefined
}

/** Razones legibles del dictamen: `reasons` del correo y de cada `finding`. */
function normalizeReasons(record: Record<string, unknown>): string[] {
  const seen = new Set<string>()
  const reasons: string[] = []

  const push = (value: unknown): void => {
    if (typeof value !== 'string') return
    const reason = value.trim()
    if (reason.length === 0 || seen.has(reason)) return
    seen.add(reason)
    reasons.push(reason)
  }

  const collect = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(push)
    else push(value)
  }

  collect(record.reasons)
  collect(record.reason)

  const findings = record.findings
  if (Array.isArray(findings)) {
    for (const finding of findings) {
      const nested = asRecord(finding)
      if (nested === null) continue
      collect(nested.reasons)
      collect(nested.reason)
      // Un hallazgo sin lista de motivos sigue siendo un motivo detectable.
      if (nested.reasons === undefined && nested.reason === undefined) {
        push(pickString(nested, ['indicator', 'url', 'hash', 'filename', 'name', 'detail']))
      }
    }
  }

  return reasons
}

/** Interpreta dictámenes en español/inglés o un score numérico 0-100. */
function severityFromVerdict(value: unknown): Severity {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value >= 70) return 'danger'
    if (value >= 35) return 'warn'
    return 'ok'
  }
  if (typeof value !== 'string') return 'neutral'
  const normalized = value.toLocaleLowerCase('es')
  if (
    /(peligro|malicios|malware|phish|infect|critical|cr[ií]tic|danger|malicious|high|alto|bloque|block)/.test(
      normalized,
    )
  ) {
    return 'danger'
  }
  if (/(posible|sospech|suspicious|medium|medio|warn|advert|unknown|desconoc)/.test(normalized)) {
    return 'warn'
  }
  if (/(limpio|clean|safe|seguro|benign|bajo|low|none|ok|leg[ií]timo)/.test(normalized)) return 'ok'
  return 'neutral'
}

function severityFromRisk(score: number | undefined): Severity {
  if (score === undefined) return 'neutral'
  if (score >= 70) return 'danger'
  if (score >= 35) return 'warn'
  return 'ok'
}

function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_ORDER[b] > SEVERITY_ORDER[a] ? b : a
}

/** Valor legible de un indicador, venga como string o como objeto. */
function indicatorValue(item: unknown): string {
  if (typeof item === 'string') return item.trim()
  const record = asRecord(item)
  return (
    pickString(record, [
      'value',
      'url',
      'hash',
      'sha256',
      'name',
      'filename',
      'attachment',
      'indicator',
      'domain',
    ]) ?? ''
  )
}

function indicatorVerdict(item: unknown): unknown {
  const record = asRecord(item)
  if (record === null) return undefined
  return (
    record.verdict ??
    record.status ??
    record.classification ??
    record.risk_level ??
    record.risk ??
    record.severity ??
    record.result
  )
}

interface Indicator {
  label: string
  value: string
  verdict?: string
  severity: Severity
}

function normalizeIndicators(record: Record<string, unknown>): Indicator[] {
  const groups: ReadonlyArray<readonly [string, unknown]> = [
    ['URL', record.urls],
    ['hash', record.hashes],
    ['adjunto', record.attachments],
    ['hallazgo', record.findings],
    ['indicador', record.indicators],
    ['indicador', record.phishing_indicators],
  ]

  const seen = new Set<string>()
  const indicators: Indicator[] = []

  for (const [label, items] of groups) {
    if (!Array.isArray(items)) continue
    for (const item of items) {
      const value = indicatorValue(item)
      if (value.length === 0) continue
      const key = `${label}:${value}`
      if (seen.has(key)) continue
      seen.add(key)
      const rawVerdict = indicatorVerdict(item)
      const verdict =
        typeof rawVerdict === 'string' && rawVerdict.trim().length > 0
          ? rawVerdict.trim()
          : undefined
      indicators.push({
        label,
        value,
        verdict,
        severity: severityFromVerdict(rawVerdict),
      })
    }
  }

  return indicators
}

/** Normaliza el booleano/estado de "alerta enviada a Gmail". */
function parseSentString(value: string): boolean | undefined {
  const normalized = value.toLocaleLowerCase('es')
  if (/(false|not\s*sent|no\s*enviad|failed|error|fall[oó]|denied)/.test(normalized)) return false
  if (/(true|sent|dispatched|delivered|enviad|success|ok|s[ií]\b)/.test(normalized)) return true
  return undefined
}

function normalizeAlert(record: Record<string, unknown>): {
  sent?: boolean
  detail?: string
} {
  // Contrato real del backend: `notified` booleano + `notification.gmail`.
  const notified = pickBoolean(record, ['notified', 'alert_sent', 'alert_dispatched'])
  const notification = asRecord(record.notification)
  const gmail = pickBoolean(notification, ['gmail', 'sent', 'dispatched', 'delivered', 'ok', 'success'])
  if (gmail !== undefined) return { sent: gmail, detail: 'gmail' }
  if (notified !== undefined) return { sent: notified }

  const keys = [
    'gmail_alert_sent',
    'notification_sent',
    'alerted',
    'alert_triggered',
    'gmail_alert',
    'alert_status',
    'notification',
    'alert',
  ] as const

  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'boolean') return { sent: value }
    if (typeof value === 'string' && value.trim().length > 0) {
      return { sent: parseSentString(value), detail: value.trim() }
    }
    const nested = asRecord(value)
    if (nested === null) continue
    const sent = asRecord(nested)
    const explicit = [
      'sent',
      'dispatched',
      'delivered',
      'enabled',
      'ok',
      'success',
    ].find((flag) => typeof sent?.[flag] === 'boolean')
    const detail = pickString(nested, ['status', 'detail', 'message', 'reason', 'state'])
    if (explicit !== undefined && sent !== null) {
      return { sent: sent[explicit] as boolean, detail }
    }
    if (detail !== undefined) {
      return { sent: parseSentString(detail), detail }
    }
  }

  return {}
}

interface NormalizedEmail {
  index: number
  sender: string
  subject: string
  date?: string
  severity: Severity
  /** Dictamen binario: true = PHISHING / SOSPECHOSO. */
  hasRisk?: boolean
  riskScore?: number
  riskText: string
  reasons: string[]
  indicators: Indicator[]
  alertSent?: boolean
  alertDetail?: string
}

function normalizeEmail(raw: unknown, index: number): NormalizedEmail {
  const record = asRecord(raw) ?? {}

  const sender =
    pickString(record, [
      'from',
      'sender',
      'remitente',
      'from_address',
      'from_email',
      'sender_email',
    ]) ?? '(remitente desconocido)'
  const subject = pickString(record, ['subject', 'asunto', 'title']) ?? '(sin asunto)'
  const date = pickString(record, ['date', 'fecha', 'received_at', 'timestamp', 'sent_at'])

  const rawVerdict = pickString(record, [
    'verdict',
    'classification',
    'status',
    'risk_level',
    'risk',
    'severity',
    'threat_level',
    'label',
    'result',
  ])

  let severity = severityFromVerdict(rawVerdict)

  const rawRisk = pickNumber(record, [
    'risk_score',
    'riskScore',
    'score',
    'risk_percent',
    'threat_score',
    'probability',
  ])
  // Probabilidad 0-1 → porcentaje 0-100 (los scores del motor ya son 0-100).
  const riskScore = rawRisk !== undefined && rawRisk > 0 && rawRisk < 1 ? rawRisk * 100 : rawRisk
  severity = maxSeverity(severity, severityFromRisk(riskScore))

  const indicators = normalizeIndicators(record)
  for (const indicator of indicators) {
    severity = maxSeverity(severity, indicator.severity)
  }

  const classification = pickString(record, ['classification'])?.toLocaleUpperCase('es')
  const hasRisk =
    pickBoolean(record, ['has_risk']) ??
    (classification === 'MALO'
      ? true
      : classification === 'BUENO'
        ? false
        : severity === 'danger' || severity === 'warn'
          ? true
          : severity === 'ok'
            ? false
            : (riskScore ?? 0) >= 50)

  const riskText =
    riskScore !== undefined
      ? `${Math.round(riskScore)}/100`
      : (pickString(record, ['risk_level', 'risk', 'severity', 'threat_level']) ?? '—')

  const alert = normalizeAlert(record)

  return {
    index,
    sender,
    subject,
    date,
    severity,
    hasRisk,
    riskScore,
    riskText,
    reasons: normalizeReasons(record),
    indicators,
    alertSent: alert.sent,
    alertDetail: alert.detail,
  }
}

/** Un correo es "malo" según `has_risk`; si falta, dictamen rojo o riesgo ≥ 50. */
function isBadEmail(email: NormalizedEmail): boolean {
  if (email.hasRisk !== undefined) return email.hasRisk
  if (email.severity === 'danger' || email.severity === 'warn') return true
  if (email.severity === 'neutral') return (email.riskScore ?? 0) >= 50
  return false
}

function normalizeEmailList(data: PhishingGmailScanResponse): NormalizedEmail[] {
  const candidates =
    data.emails ??
    data.results ??
    data.messages ??
    data.items ??
    data.analyzed_emails ??
    data.scanned_emails ??
    data.scanned ??
    data.data ??
    []
  if (!Array.isArray(candidates)) return []
  return candidates.map((item, index) => normalizeEmail(item, index))
}

interface GmailPhishingPanelProps {
  /** Abre/cierra el modal; al abrirse dispara el escaneo. */
  open: boolean
  /** JWT en memoria (useState de App); viaja como Bearer. */
  token: string | null
  onClose: () => void
}

type ScanStatus = 'idle' | 'loading' | 'done' | 'error'

export default function GmailPhishingPanel({
  open,
  token,
  onClose,
}: GmailPhishingPanelProps) {
  const [status, setStatus] = useState<ScanStatus>('idle')
  const [emails, setEmails] = useState<NormalizedEmail[]>([])
  const [analyzed, setAnalyzed] = useState(0)
  const [spokenReply, setSpokenReply] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const abortRef = useRef<AbortController | null>(null)

  const scan = useCallback(async (): Promise<void> => {
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller

    setStatus('loading')
    setError(null)
    setSpokenReply(null)
    setEmails([])
    setAnalyzed(0)

    try {
      const data = await hermesApi.scanPhishingGmail({
        token,
        signal: controller.signal,
      })
      if (controller.signal.aborted) return
      const list = normalizeEmailList(data)
      const count =
        typeof data.analyzed === 'number'
          ? data.analyzed
          : typeof data.count === 'number'
            ? data.count
            : list.length
      setEmails(list)
      setAnalyzed(count)
      setSpokenReply(
        typeof data.spoken_reply === 'string' && data.spoken_reply.trim().length > 0
          ? data.spoken_reply.trim()
          : null,
      )
      setStatus('done')
    } catch (cause) {
      if (controller.signal.aborted) return
      setError(toApiErrorMessage(cause))
      setStatus('error')
    }
  }, [token])

  // Escaneo automático al abrir el modal + limpieza (abort) al cerrar.
  useEffect(() => {
    if (!open) {
      abortRef.current?.abort()
      return
    }
    void scan()
    return () => {
      abortRef.current?.abort()
    }
  }, [open, scan])

  // Escape cierra el modal.
  useEffect(() => {
    if (!open) return
    const handleKey = (event: globalThis.KeyboardEvent): void => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [open, onClose])

  if (!open) return null

  const badCount = emails.filter(isBadEmail).length
  const goodCount = emails.length - badCount
  const alertCount = emails.filter((email) => email.alertSent === true).length

  return (
    <div
      className="gmail-modal"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <section
        className="gmail-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="gmail-scan-title"
      >
        <header className="gmail-panel__header">
          <div>
            <h2 id="gmail-scan-title">📧 ANÁLISIS DE CORREOS GMAIL</h2>
            <p className="gmail-panel__sub">
              POST /security/phishing/scan-gmail ·{' '}
              {token === null ? 'sin JWT (puede rechazarse)' : 'JWT en memoria'}
            </p>
          </div>
          <div className="gmail-panel__actions">
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => void scan()}
              disabled={status === 'loading'}
            >
              {status === 'loading' ? '···' : 'reescanear'}
            </button>
            <button type="button" className="btn btn--ghost" onClick={onClose}>
              cerrar ✕
            </button>
          </div>
        </header>

        <div className="gmail-panel__body">
          {status === 'loading' && (
            <p className="gmail-note gmail-note--live" aria-live="polite">
              escaneando el buzón de Gmail… POST /security/phishing/scan-gmail
            </p>
          )}

          {status === 'error' && (
            <p className="gmail-note gmail-note--error" role="alert">
              {error ?? 'error al escanear Gmail'}
            </p>
          )}

          {status === 'done' && (
            <>
              <div className="gmail-summary">
                <span>{analyzed} correo(s) analizado(s)</span>
                <span className="gmail-summary__good">{goodCount} bueno(s)</span>
                <span className="gmail-summary__bad">{badCount} malo(s)</span>
                <span>{alertCount} alerta(s) enviada(s)</span>
              </div>

              {emails.length === 0 ? (
                <p className="gmail-note">
                  el escáner no devolvió correos con indicadores para analizar.
                </p>
              ) : (
                <ul className="gmail-list">
                  {emails.map((email) => {
                    const bad = isBadEmail(email)
                    return (
                      <li
                        key={`${email.index}-${email.subject}`}
                        className={`gmail-card gmail-card--${bad ? 'bad' : 'good'}`}
                      >
                        <div className="gmail-card__top">
                          <span
                            className={`gmail-badge gmail-badge--${bad ? 'bad' : 'good'}`}
                          >
                            {bad ? 'MALO · PHISHING / SOSPECHOSO' : 'BUENO · LIMPIO'}
                          </span>
                          <span className="gmail-card__risk">
                            riesgo <strong>{email.riskText}</strong>
                          </span>
                        </div>

                        <dl className="gmail-card__meta">
                          <div>
                            <dt>remitente</dt>
                            <dd>{email.sender}</dd>
                          </div>
                          <div>
                            <dt>asunto</dt>
                            <dd>{email.subject}</dd>
                          </div>
                          {email.date !== undefined && (
                            <div>
                              <dt>fecha</dt>
                              <dd>{email.date}</dd>
                            </div>
                          )}
                        </dl>

                        <div className="gmail-card__section">
                          <p className="gmail-card__label">
                            razones detectadas · {email.reasons.length}
                          </p>
                          {email.reasons.length === 0 ? (
                            <p className="gmail-card__empty">ninguna</p>
                          ) : (
                            <ul className="gmail-reasons">
                              {email.reasons.map((reason, index) => (
                                <li
                                  key={`${reason}-${index}`}
                                  className={`gmail-reason${
                                    bad ? ' gmail-reason--bad' : ''
                                  }`}
                                >
                                  {reason}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>

                        <div className="gmail-card__section">
                          <p className="gmail-card__label">
                            indicadores detectados · {email.indicators.length}
                          </p>
                          {email.indicators.length === 0 ? (
                            <p className="gmail-card__empty">ninguno</p>
                          ) : (
                            <ul className="gmail-indicators">
                              {email.indicators.map((indicator, index) => (
                                <li
                                  key={`${indicator.label}-${indicator.value}-${index}`}
                                  className={`gmail-indicator gmail-indicator--${indicator.severity}`}
                                >
                                  <span className="gmail-indicator__label">
                                    {indicator.label}
                                  </span>
                                  <code>{indicator.value}</code>
                                  {indicator.verdict !== undefined && (
                                    <span className="gmail-indicator__verdict">
                                      {indicator.verdict}
                                    </span>
                                  )}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>

                        <p
                          className={`gmail-card__alert${
                            email.alertSent === true
                              ? ' gmail-card__alert--sent'
                              : email.alertSent === false
                                ? ' gmail-card__alert--not-sent'
                                : ''
                          }`}
                        >
                          alerta gmail:{' '}
                          {email.alertSent === true
                            ? 'enviada'
                            : email.alertSent === false
                              ? 'no enviada'
                              : 'sin datos'}
                          {email.alertDetail !== undefined && (
                            <span className="gmail-card__alert-detail">
                              {' '}
                              · {email.alertDetail}
                            </span>
                          )}
                        </p>
                      </li>
                    )
                  })}
                </ul>
              )}

              {spokenReply !== null && (
                <p className="gmail-spoken">🔊 {spokenReply}</p>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  )
}
