import type { HermesEvaluation, IamDecision } from '../api/types'

/**
 * Tarjeta reutilizable: resumen de la evaluación de Hermes para un evento
 * (contrato `evaluate_iam_event` de CONTRACTS.md).
 */

interface EvaluationCardProps {
  title: string
  evaluation: Partial<HermesEvaluation>
}

const DECISION_BADGES: Record<IamDecision, { label: string; className: string }> = {
  ALLOW: { label: 'ALLOW', className: 'badge badge--allow' },
  REQUIRE_MFA: { label: 'REQUIRE_MFA', className: 'badge badge--mfa' },
  BLOCK_AND_REVOKE: { label: 'BLOCK_AND_REVOKE', className: 'badge badge--block' },
}

export default function EvaluationCard({ title, evaluation }: EvaluationCardProps) {
  const decision =
    evaluation.decision !== undefined ? DECISION_BADGES[evaluation.decision] : undefined

  return (
    <article className="eval-card">
      <header className="eval-card__header">
        <h3>{title}</h3>
        {decision !== undefined ? (
          <span className={decision.className}>{decision.label}</span>
        ) : (
          <span className="badge badge--none">SIN EVALUAR</span>
        )}
      </header>
      <dl className="eval-card__grid">
        <div className="eval-card__row">
          <dt>Riesgo</dt>
          <dd>
            {typeof evaluation.risk_score === 'number' ? evaluation.risk_score.toFixed(2) : '—'}
          </dd>
        </div>
        <div className="eval-card__row">
          <dt>Ataque</dt>
          <dd>
            {evaluation.attack_detected === true
              ? `detectado${evaluation.attack_type ? ` · ${evaluation.attack_type}` : ''}`
              : 'no detectado'}
          </dd>
        </div>
        <div className="eval-card__row eval-card__row--full">
          <dt>Diagnóstico IA</dt>
          <dd>{evaluation.ai_diagnosis ?? '—'}</dd>
        </div>
        {evaluation.remediation !== null && evaluation.remediation !== undefined && (
          <div className="eval-card__row eval-card__row--full">
            <dt>Remediación</dt>
            <dd>{evaluation.remediation}</dd>
          </div>
        )}
        <div className="eval-card__row">
          <dt>Alerta</dt>
          <dd>{evaluation.alert_dispatched === true ? 'enviada' : 'no enviada'}</dd>
        </div>
      </dl>
    </article>
  )
}
