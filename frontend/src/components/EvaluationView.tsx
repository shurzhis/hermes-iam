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

interface EvaluationViewProps {
  evaluation: Partial<HermesEvaluation>
  /** Etiqueta del evento (p. ej. "CODE_AUDIT · jwt"). */
  eventLabel?: string
}

export default function EvaluationView({ evaluation, eventLabel }: EvaluationViewProps) {
  const riskScore = typeof evaluation.risk_score === 'number' ? evaluation.risk_score : null
  const remediation =
    typeof evaluation.remediation === 'string' ? evaluation.remediation.trim() : ''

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
      {remediation.length > 0 && <RemediationBlock remediation={remediation} />}
    </div>
  )
}
