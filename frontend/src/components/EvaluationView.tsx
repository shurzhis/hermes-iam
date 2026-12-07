import { createContext, useContext, useState } from 'react'
import type { HermesEvaluation } from '../api/types'
import { decisionClass, riskMeter } from '../utils/severity'
import RemediationBlock from './RemediationBlock'

/**
 * Evaluación de Hermes en estilo terminal: decisión, medidor de riesgo de
 * 10 celdas █/░, ataque detectado y diagnóstico IA (contrato de 7 llaves
 * de CONTRACTS.md, tolerante a subconjuntos).
 *
 * Cuando `remediation` trae el parche, se renderiza justo debajo el
 * bloque copiable (RemediationBlock).
 */

export interface EvaluationActions {
  /** Aplica el parche y re-audita; lo provee ChatConsole. */
  applyPatch: (remediation: string) => Promise<void>
  /** JWT en memoria, opcional, para autenticar la descarga del reporte. */
  token?: string | null
}

export const EvaluationActionsContext = createContext<EvaluationActions | null>(null)

/** Endpoint que genera el reporte PDF de la última auditoría. */
const REPORT_PDF_ENDPOINT = '/api/iam/report/pdf'
/** Alias de solo lectura si el backend aún no expone el POST. */
const REPORT_PDF_LATEST_ENDPOINT = '/api/iam/report/pdf/latest'
const REPORT_PDF_FILENAME = 'hermes-iam-report.pdf'

/**
 * Genera el reporte en el backend y lo descarga como Blob con el nombre
 * fijo `hermes-iam-report.pdf`. Intenta POST /report/pdf y, si el router
 * aún no está desplegado (404/405/501), cae a GET /report/pdf/latest.
 */
export async function downloadReportPdf(token?: string | null): Promise<void> {
  const headers: HeadersInit | undefined = token
    ? { Authorization: `Bearer ${token}` }
    : undefined
  let response = await fetch(REPORT_PDF_ENDPOINT, { method: 'POST', headers })
  if (response.status === 404 || response.status === 405 || response.status === 501) {
    response = await fetch(REPORT_PDF_LATEST_ENDPOINT, { method: 'GET', headers })
  }
  if (!response.ok) {
    let detail = `HTTP ${response.status}`
    try {
      const body = (await response.text()).trim()
      if (body.length > 0) detail = body.slice(0, 300)
    } catch {
      // Cuerpo no legible: conserva el código HTTP como detalle.
    }
    throw new Error(`no se pudo generar el PDF (${detail})`)
  }
  const blob = await response.blob()
  const objectUrl = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = objectUrl
    link.download = REPORT_PDF_FILENAME
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    // Revoca el Blob después de que el navegador inicie la descarga.
    setTimeout(() => URL.revokeObjectURL(objectUrl), 0)
  }
}

interface EvaluationViewProps {
  evaluation: Partial<HermesEvaluation>
  /** Etiqueta del evento (p. ej. "CODE_AUDIT · jwt"). */
  eventLabel?: string
}

export default function EvaluationView({ evaluation, eventLabel }: EvaluationViewProps) {
  const riskScore = typeof evaluation.risk_score === 'number' ? evaluation.risk_score : null
  const remediation =
    typeof evaluation.remediation === 'string' ? evaluation.remediation.trim() : ''
  const actions = useContext(EvaluationActionsContext)
  const [applyingPatch, setApplyingPatch] = useState(false)
  const [downloadingPdf, setDownloadingPdf] = useState(false)
  const [pdfError, setPdfError] = useState<string | null>(null)

  async function handleExportPdf(): Promise<void> {
    if (downloadingPdf) return
    setDownloadingPdf(true)
    setPdfError(null)
    try {
      await downloadReportPdf(actions?.token ?? null)
    } catch (cause) {
      setPdfError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setDownloadingPdf(false)
    }
  }

  async function handleApplyPatch(): Promise<void> {
    if (actions === null || applyingPatch) return
    if (
      !window.confirm(
        '¿Aplicar este parche de remediación? Se ejecutará POST /remediate con confirm: true.',
      )
    ) {
      return
    }
    setApplyingPatch(true)
    try {
      await actions.applyPatch(remediation)
    } finally {
      setApplyingPatch(false)
    }
  }

  return (
    <div className="eval">
      <div className="eval__head">
        <span className="eval__title">{eventLabel ?? 'evaluación'}</span>
        <span className={decisionClass(evaluation.decision)}>
          {evaluation.decision ?? 'SIN_EVALUAR'}
        </span>
      </div>
      <dl className="eval__grid">
        <div className="eval__row">
          <dt>riesgo</dt>
          <dd className="eval__risk">
            <span className="eval__meter" aria-hidden="true">
              {riskScore !== null ? riskMeter(riskScore) : '░'.repeat(10)}
            </span>
            <span>{riskScore !== null ? riskScore.toFixed(2) : '—'}</span>
          </dd>
        </div>
        <div className="eval__row">
          <dt>ataque</dt>
          <dd>
            {evaluation.attack_detected === true
              ? `detectado${evaluation.attack_type ? ` · ${evaluation.attack_type}` : ''}`
              : evaluation.attack_detected === false
                ? 'no detectado'
                : '—'}
          </dd>
        </div>
        <div className="eval__row">
          <dt>alerta</dt>
          <dd>
            {evaluation.alert_dispatched === true
              ? 'despachada'
              : evaluation.alert_dispatched === false
                ? 'no despachada'
                : '—'}
          </dd>
        </div>
        {typeof evaluation.ai_diagnosis === 'string' &&
          evaluation.ai_diagnosis.trim().length > 0 && (
            <div className="eval__row eval__row--full">
              <dt>diagnóstico</dt>
              <dd>{evaluation.ai_diagnosis}</dd>
            </div>
          )}
      </dl>
      <div className="eval__actions">
        <button
          type="button"
          className="btn btn--ghost eval__export"
          onClick={() => {
            void handleExportPdf()
          }}
          disabled={downloadingPdf}
          title="genera y descarga el reporte PDF de la última auditoría (hermes-iam-report.pdf)"
        >
          {downloadingPdf ? 'generando pdf…' : '[📄 exportar pdf]'}
        </button>
      </div>
      {pdfError !== null && (
        <p className="eval__error" role="alert">
          {pdfError}
        </p>
      )}
      {remediation.length > 0 && (
        <div className="eval__remediation">
          <RemediationBlock remediation={remediation} />
          {actions !== null && (
            <button
              type="button"
              className="btn btn--ghost eval__apply"
              onClick={() => {
                void handleApplyPatch()
              }}
              disabled={applyingPatch}
              title="aplica el parche de remediación y re-audita"
            >
              {applyingPatch ? 'aplicando…' : '[⚡ aplicar parche]'}
            </button>
          )}
        </div>
      )}
    </div>
  )
}
