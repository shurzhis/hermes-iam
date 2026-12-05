import { useEffect, useRef, useState } from 'react'

/**
 * Bloque monoespaciado con la remediación/parche devuelta por el motor
 * (código corregido, guía JWT o configuración cloud/Linux) y botón
 * "Copiar parche" basado en `navigator.clipboard.writeText`.
 *
 * Se usa en las respuestas de Hermes de la consola de chat (izquierda) y
 * en los incidentes expandidos del radar (derecha). El contenido viaja al
 * portapapeles — única exportación permitida: nada se persiste en storage
 * (skill react-purple-telemetry).
 *
 * La Clipboard API solo existe en contextos seguros (https o localhost);
 * si no está disponible o el permiso se deniega, el botón muestra un
 * feedback de error temporal en lugar de romper la interacción.
 */

const FEEDBACK_RESET_MS = 2000

type CopyState = 'idle' | 'copied' | 'error'

const COPY_LABELS: Record<CopyState, string> = {
  idle: 'Copiar parche',
  copied: 'Copiado ✓',
  error: 'Error al copiar',
}

interface RemediationBlockProps {
  /** Texto del parche/remediación (contrato `evaluate_iam_event`). */
  remediation: string
}

export default function RemediationBlock({ remediation }: RemediationBlockProps) {
  const [copyState, setCopyState] = useState<CopyState>('idle')
  const resetTimer = useRef<number | undefined>(undefined)

  // Cancela el reinicio programado del feedback si el bloque se desmonta.
  useEffect(() => {
    return () => {
      if (resetTimer.current !== undefined) window.clearTimeout(resetTimer.current)
    }
  }, [])

  function scheduleReset(): void {
    if (resetTimer.current !== undefined) window.clearTimeout(resetTimer.current)
    resetTimer.current = window.setTimeout(() => setCopyState('idle'), FEEDBACK_RESET_MS)
  }

  async function handleCopy(): Promise<void> {
    try {
      // Contexto no seguro o permiso denegado: la llamada falla y cae en
      // el catch, que muestra el feedback de error sin romper la UI.
      await navigator.clipboard.writeText(remediation)
      setCopyState('copied')
    } catch {
      setCopyState('error')
    }
    scheduleReset()
  }

  const copyClassName =
    copyState === 'copied'
      ? 'remediation__copy remediation__copy--ok'
      : copyState === 'error'
        ? 'remediation__copy remediation__copy--err'
        : 'remediation__copy'

  return (
    <div className="remediation">
      <div className="remediation__bar">
        <span className="remediation__tag">parche / config</span>
        <button
          type="button"
          className={copyClassName}
          onClick={() => void handleCopy()}
          aria-live="polite"
        >
          {COPY_LABELS[copyState]}
        </button>
      </div>
      <pre className="remediation__code">{remediation}</pre>
    </div>
  )
}
