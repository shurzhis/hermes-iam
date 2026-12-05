/**
 * Modelo del historial de la consola de chat.
 */
import type { HermesEvaluation } from '../api/types'

/** Autor de cada línea del transcript. */
export type ChatRole = 'operator' | 'hermes' | 'system'

/** Tono de los mensajes del sistema. */
export type SystemTone = 'ok' | 'warn' | 'err'

/** Una entrada del historial conversacional. */
export interface ChatEntry {
  id: number
  role: ChatRole
  text: string
  /** hh:mm:ss en que se registró la línea. */
  timestamp: string
  /** Solo para role === 'system'. */
  tone?: SystemTone
  /** Etiqueta del evento evaluado (p. ej. "CODE_AUDIT · jwt"). */
  eventLabel?: string
  /** Evaluación de Hermes (7 llaves, CONTRACTS.md) cuando aplica. */
  evaluation?: Partial<HermesEvaluation>
}
