/**
 * Utilidades compartidas de presentación (paleta terminal verde fósforo).
 *
 * Rango oficial de `risk_score`: 0-100 (hermes_engine/nodes.py:
 * `Field(ge=0.0, le=100.0)`; los umbrales de abajo replican
 * `iam/engine_client.severity_from_risk` para que el radar y el chat
 * coloreen igual que el backend).
 */

/** Clase CSS del badge de decisión del motor (CONTRACTS.md). */
export function decisionClass(decision: string | undefined): string {
  switch (decision) {
    case 'ALLOW':
      return 'decision decision--allow'
    case 'REQUIRE_MFA':
      return 'decision decision--mfa'
    case 'BLOCK_AND_REVOKE':
      return 'decision decision--block'
    default:
      return 'decision decision--unknown'
  }
}

/** Nivel de riesgo derivado del risk_score (0-100) del contrato. */
export function riskLabel(score: number): string {
  if (score >= 90) return 'critical'
  if (score >= 70) return 'high'
  if (score >= 35) return 'medium'
  return 'low'
}

/** Clase CSS del badge de riesgo (low/medium/high/critical). */
export function riskClass(score: number): string {
  return `sev sev--${riskLabel(score)}`
}

/** Medidor de riesgo estilo terminal: 10 celdas █/░ sobre el rango 0-100. */
export function riskMeter(score: number): string {
  const cells = Math.max(0, Math.min(10, Math.round(score / 10)))
  return '█'.repeat(cells) + '░'.repeat(10 - cells)
}

/** hh:mm:ss (UTC) desde un timestamp ISO del backend o de `new Date()`. */
export function formatClock(timestamp: string): string {
  return timestamp.slice(11, 19)
}

/** mm-dd hh:mm:ss compacto para las filas del radar. */
export function formatStamp(timestamp: string): string {
  return timestamp.slice(5, 19).replace('T', ' ')
}
