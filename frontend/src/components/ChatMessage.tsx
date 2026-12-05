import type { ChatEntry, ChatRole } from '../chat/types'
import EvaluationView from './EvaluationView'

/**
 * Una línea del transcript de la consola: prompt de terminal + hora + texto
 * y, cuando la entrada trae evaluación, el bloque EvaluationView con su
 * parche copiable.
 *
 *  - operador  → `operador@iam:~$` (lo que escribes o pegas)
 *  - hermes    → `hermes>` (respuesta/evaluación del motor)
 *  - sistema   → `::` (notas de la consola: routing, sesión, errores)
 */

const ROLE_PROMPTS: Record<ChatRole, string> = {
  operator: 'operador@iam:~$',
  hermes: 'hermes>',
  system: '::',
}

interface ChatMessageProps {
  entry: ChatEntry
}

export default function ChatMessage({ entry }: ChatMessageProps) {
  const toneClass = entry.role === 'system' && entry.tone !== undefined ? ` msg--${entry.tone}` : ''

  return (
    <article className={`msg msg--${entry.role}${toneClass}`}>
      <div className="msg__meta">
        <span className="msg__prompt">{ROLE_PROMPTS[entry.role]}</span>
        <time className="msg__time">{entry.timestamp}</time>
      </div>
      {entry.text.trim().length > 0 && <p className="msg__text">{entry.text}</p>}
      {entry.evaluation !== undefined && (
        <EvaluationView evaluation={entry.evaluation} eventLabel={entry.eventLabel} />
      )}
    </article>
  )
}
