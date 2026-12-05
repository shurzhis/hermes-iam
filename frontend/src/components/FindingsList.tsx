import type { AuditFinding } from '../api/types'
import { severityClass } from '../utils/severity'

/**
 * Lista de hallazgos de una auditoría (audit-code, audit-linux…).
 *
 * El backend combina hallazgos propios con la evaluación de Hermes; esta
 * lista es el complemento visual de `EvaluationCard` (contrato de 7 claves
 * de CONTRACTS.md) para el detalle técnico de cada regla incumplida.
 */

interface FindingsListProps {
  findings: AuditFinding[]
  /** Total oficial del backend; si falta, se usa la longitud de la lista. */
  total?: number
}

export default function FindingsList({ findings, total }: FindingsListProps) {
  if (findings.length === 0) return null

  return (
    <div className="findings">
      <h3 className="findings__title">Hallazgos · {total ?? findings.length}</h3>
      <ul className="findings__list">
        {findings.map((finding, index) => (
          <li key={index} className="finding">
            <span className={severityClass(finding.severity)}>{finding.severity}</span>
            <div className="finding__body">
              <p className="finding__rule">{finding.issue ?? finding.rule ?? 'FINDING'}</p>
              {(finding.resource ?? finding.platform) !== undefined && (
                <p className="finding__meta">{finding.resource ?? finding.platform}</p>
              )}
              {(finding.detail ?? finding.message) !== undefined && (
                <p className="finding__detail">{finding.detail ?? finding.message}</p>
              )}
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}
