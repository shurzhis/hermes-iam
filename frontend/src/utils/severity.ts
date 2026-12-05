/**
 * Utilidades compartidas de presentación.
 */

/** Clase CSS del badge de severidad para hallazgos e incidentes. */
export function severityClass(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
    case 'ERROR':
      return 'sev sev--critical'
    case 'HIGH':
      return 'sev sev--high'
    case 'MEDIUM':
    case 'WARN':
      return 'sev sev--medium'
    default:
      return 'sev sev--low'
  }
}
