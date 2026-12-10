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
  /**
   * Resuelve una aprobación Human-in-the-Loop de audit-linux
   * (POST /api/iam/audit-linux/apply-patch). Lo provee ChatConsole: ahí
   * se envía `{ approval_id, approved }` con el Bearer y, si la respuesta
   * es `APPLIED`, se vuelca el recibo completo en el transcript.
   */
  confirmHitl: (approvalId: string, approved: boolean) => Promise<void>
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
  const [hitlBusy, setHitlBusy] = useState(false)
  const [hitlChoice, setHitlChoice] = useState<boolean | null>(null)
  const [hitlDone, setHitlDone] = useState(false)

  const approvalId =
    typeof evaluation.approval_id === 'string' ? evaluation.approval_id.trim() : ''
  const hitlRequired = evaluation.hitl_required === true && approvalId.length > 0
  const hitlPrompt =
    typeof evaluation.hitl_prompt === 'string' ? evaluation.hitl_prompt.trim() : ''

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

  /**
   * Envía la decisión HITL. Si resuelve se deshabilitan ambos botones
   * (también al cancelar, según el flujo de aprobación); si falla, la
   * consola ya pintó el error y se permite reintentar.
   */
  async function handleHitl(approved: boolean): Promise<void> {
    if (actions === null || hitlBusy || hitlDone) return
    setHitlChoice(approved)
    setHitlBusy(true)
    try {
      await actions.confirmHitl(approvalId, approved)
      setHitlDone(true)
    } catch {
      // Error ya reportado en el transcript por ChatConsole.
    } finally {
      setHitlBusy(false)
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
          {/* Un parche SSH pendiente solo se ejecuta mediante su aprobación HITL. */}
          {actions !== null && !hitlRequired && (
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
      {hitlRequired && (
        <section className="hitl" aria-label="confirmación human-in-the-loop">
          <div className="hitl__head">
            <span className="hitl__tag">human-in-the-loop</span>
            <span className="hitl__id">approval · {approvalId}</span>
          </div>
          <p className="hitl__prompt">
            {hitlPrompt.length > 0
              ? hitlPrompt
              : 'La auditoría Linux requiere tu confirmación explícita para aplicar el parche por SSH.'}
          </p>
          {!actions?.token && (
            <p className="hitl__auth" role="status">
              Sesión requerida: inicia sesión arriba en LoginBar para firmar la aprobación HITL.
            </p>
          )}
          <div className="hitl__actions">
            <button
              type="button"
              className="btn btn--primary hitl__approve"
              onClick={() => {
                void handleHitl(true)
              }}
              disabled={hitlBusy || hitlDone || actions === null}
              title="aplica el parche por SSH y devuelve el recibo del host"
            >
              {hitlBusy && hitlChoice === true
                ? 'aplicando…'
                : '[✓ Aprobar y aplicar parche SSH]'}
            </button>
            <button
              type="button"
              className="btn btn--ghost hitl__cancel"
              onClick={() => {
                void handleHitl(false)
              }}
              disabled={hitlBusy || hitlDone || actions === null}
              title="cancela la aprobación y descarta el parche pendiente"
            >
              {hitlBusy && hitlChoice === false ? 'cancelando…' : '[✕ Cancelar]'}
            </button>
          </div>
          {hitlDone && (
            <p className="hitl__done" role="status">
              decisión registrada · botones deshabilitados
            </p>
          )}
        </section>
      )}
    </div>
  )
}
