/**
 * Voz de Hermes: TTS + entrada de micrófono (STT) + modo llamada.
 *
 *  - TTS SIEMPRE ACTIVO por defecto: `window.speechSynthesis` lee en voz
 *    alta el `spoken_reply` de cada respuesta o auditoría (extra opcional
 *    del motor; si el backend aún no lo expone, la consola sintetiza la
 *    locución desde `reply`/`ai_diagnosis` con `buildSpokenText`). Voz
 *    española preferida es-MX → es-ES → cualquier `es`, velocidad 1.05.
 *    El botón "silenciar voz" de la cabecera corta la locución en curso
 *    y muta los turnos siguientes; el indicador visual "hermes
 *    hablando…" se enciende mientras suena.
 *
 *  - STT Push-to-Talk: si el navegador expone SpeechRecognition /
 *    webkitSpeechRecognition se usa el reconocimiento NATIVO en es-MX
 *    (Chrome/Edge); si no (p. ej. Firefox Linux), se graba con
 *    MediaRecorder y el audio viaja a POST /voice/transcribe (proxy
 *    /voice → 127.0.0.1:8000), cuyo texto reconocido vuelve como orden.
 *
 *  - MODO LLAMADA: al terminar cada locución (utterance.onend) el
 *    micrófono se reactiva automáticamente, cerrando el bucle
 *    escuchar → orden → respuesta → voz → escuchar… sin pulsar nada.
 *    Si el TTS está silenciado (o sin soporte) el turno "termina" al
 *    instante y la escucha se reactiva igual: la llamada nunca se
 *    queda colgada esperando audio que no sonará.
 *
 * Higiene (skill react-purple-telemetry): nada de esto toca storage; el
 * JWT opcional para /voice/transcribe llega por callback `getToken` y
 * vive solo en la petición en memoria.
 */
import { useEffect, useRef, useState } from 'react'
import { hermesApi, toApiErrorMessage } from '../api/client'
import type { HermesEvaluation } from '../api/types'
import type { SystemTone } from '../chat/types'

/* ============================================================
   Tipos ambientales de SpeechRecognition (no están en lib.dom).
   ============================================================ */

interface SpeechRecognitionResultLike {
  readonly isFinal: boolean
  readonly length: number
  readonly [index: number]: { readonly transcript: string }
}

interface SpeechRecognitionEventLike extends Event {
  readonly resultIndex: number
  readonly results: {
    readonly length: number
    readonly [index: number]: SpeechRecognitionResultLike
  }
}

interface SpeechRecognitionErrorEventLike extends Event {
  readonly error: string
  readonly message: string
}

interface SpeechRecognitionLike extends EventTarget {
  lang: string
  continuous: boolean
  interimResults: boolean
  maxAlternatives: number
  onstart: ((event: Event) => void) | null
  onend: ((event: Event) => void) | null
  onresult: ((event: SpeechRecognitionEventLike) => void) | null
  onerror: ((event: SpeechRecognitionErrorEventLike) => void) | null
  start(): void
  stop(): void
  abort(): void
}

type SpeechRecognitionCtor = new () => SpeechRecognitionLike

interface VoiceWindow extends Window {
  SpeechRecognition?: SpeechRecognitionCtor
  webkitSpeechRecognition?: SpeechRecognitionCtor
}

/* ============================================================
   Constantes y utilidades puras.
   ============================================================ */

/** Idioma del reconocimiento y de la locución (es-MX nativo). */
const STT_LANG = 'es-MX'
/** Velocidad de la locución (skill: rate fijo 1.05). */
const TTS_RATE = 1.05
/** Peso mínimo (bytes) para considerar válida una grabación MediaRecorder. */
const MIN_AUDIO_BYTES = 1200
/** Margen antes de reactivar el micrófono del modo llamada (ms). */
const CALL_RESUME_DELAY_MS = 350
/** Tope de red de seguridad: si a los 2.5 s el sintetizador sigue vacío, el turno termina. */
const SPEAK_SAFETY_MS = 2500
/** Máximo de caracteres leídos en voz alta por turno. */
const MAX_SPOKEN_CHARS = 700

/** Estrategia de reconocimiento disponible en este navegador. */
export type VoiceSttMode = 'native' | 'recorder' | 'unsupported'

function detectTtsSupport(): boolean {
  return typeof window !== 'undefined' && typeof window.speechSynthesis !== 'undefined'
}

function detectSttMode(): VoiceSttMode {
  if (typeof window === 'undefined') return 'unsupported'
  const voiceWindow = window as unknown as VoiceWindow
  if (
    voiceWindow.SpeechRecognition !== undefined ||
    voiceWindow.webkitSpeechRecognition !== undefined
  ) {
    return 'native'
  }
  if (
    typeof navigator !== 'undefined' &&
    navigator.mediaDevices !== undefined &&
    typeof navigator.mediaDevices.getUserMedia === 'function' &&
    typeof window.MediaRecorder !== 'undefined'
  ) {
    // p. ej. Firefox Linux: sin SpeechRecognition, pero MediaRecorder sí.
    return 'recorder'
  }
  return 'unsupported'
}

function getSpeechRecognitionCtor(): SpeechRecognitionCtor | null {
  const voiceWindow = window as unknown as VoiceWindow
  return voiceWindow.SpeechRecognition ?? voiceWindow.webkitSpeechRecognition ?? null
}

/** Voz española preferida: es-MX → es-ES → es-419 → cualquier `es`. */
function pickSpanishVoice(): SpeechSynthesisVoice | null {
  const voices = window.speechSynthesis.getVoices()
  if (voices.length === 0) return null
  const spanish = voices.filter((voice) => voice.lang.toLowerCase().startsWith('es'))
  if (spanish.length === 0) return null
  return (
    spanish.find((voice) => /^es[-_]mx/i.test(voice.lang)) ??
    spanish.find((voice) => /^es[-_]es/i.test(voice.lang)) ??
    spanish.find((voice) => /^es[-_]419/i.test(voice.lang)) ??
    spanish[0]
  )
}

/**
 * Texto que Hermes lee en voz alta para un turno:
 *  1) `evaluation.spoken_reply` — extra opcional del motor (tres frases
 *     habladas, sin Markdown ni código) cuando el backend lo expone;
 *  2) si no llega, el `reply` (o `ai_diagnosis`) saneado: sin bloques de
 *     código, enlaces ni adornos Markdown, y acotado para la lectura.
 */
export function buildSpokenText(
  reply?: string | null,
  evaluation?: Partial<HermesEvaluation> | null,
): string {
  const spoken = evaluation?.spoken_reply
  if (typeof spoken === 'string' && spoken.trim().length > 0) return spoken.trim()
  const fallback =
    typeof reply === 'string' && reply.trim().length > 0 ? reply : evaluation?.ai_diagnosis
  return sanitizeForSpeech(typeof fallback === 'string' ? fallback : '')
}

function sanitizeForSpeech(text: string): string {
  const clean = text
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`([^`]*)`/g, '$1')
    .replace(/!?\[[^\]]*\]\([^)]*\)/g, ' ')
    .replace(/https?:\/\/\S+/g, ' ')
    .replace(/[_*#>|]+/g, ' ')
    .replace(/[\u201c\u201d\u201e\u00ab\u00bb"]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (clean.length <= MAX_SPOKEN_CHARS) return clean
  const cut = clean.slice(0, MAX_SPOKEN_CHARS)
  const stop = Math.max(cut.lastIndexOf('.'), cut.lastIndexOf('!'), cut.lastIndexOf('?'))
  return stop > MAX_SPOKEN_CHARS / 2 ? cut.slice(0, stop + 1) : `${cut}…`
}

/* ============================================================
   Opciones y superficie pública del hook.
   ============================================================ */

export interface HermesVoiceOptions {
  /** Texto reconocido por el micrófono: la consola lo envía como orden. */
  onTranscript?: (text: string) => void
  /** Nota de sistema para el transcript (tonos ok/warn/err). */
  onNote?: (text: string, tone: SystemTone) => void
  /** JWT opcional en memoria para POST /voice/transcribe (nunca storage). */
  getToken?: () => string | null
}

export interface HermesVoice {
  /** true si el navegador expone speechSynthesis (TTS). */
  ttsSupported: boolean
  /** Indicador visual: Hermes está leyendo una respuesta en voz alta. */
  speaking: boolean
  /** TTS silenciado; false por defecto (la voz lee cada respuesta). */
  muted: boolean
  /** Silencia/reactiva la voz; al silenciar corta la locución en curso. */
  toggleMuted(): void
  /** Lee un turno (o lo da por terminado al instante si está silenciado). */
  speak(text: string): void
  /** Corta la locución en curso. */
  stopSpeaking(): void
  /** Estrategia STT: nativa (SpeechRecognition) o grabación remota. */
  sttMode: VoiceSttMode
  /** Micrófono capturando (Push-to-Talk mantenido o modo llamada). */
  listening: boolean
  /** Push-to-Talk: comienza la captura. */
  startListening(): void
  /** Suelta el Push-to-Talk: finaliza y entrega el texto reconocido. */
  stopListening(): void
  /** Aborta la captura en curso sin entregar transcripción. */
  cancelListening(): void
  /** Modo llamada activo (bucle automático escuchar → responder → hablar). */
  callMode: boolean
  /** Alterna la llamada: al abrir escucha; al cerrar aborta el micrófono. */
  toggleCallMode(): void
}

export function useHermesVoice(options: HermesVoiceOptions = {}): HermesVoice {
  const [ttsSupported] = useState<boolean>(detectTtsSupport)
  const [sttMode] = useState<VoiceSttMode>(detectSttMode)
  const [muted, setMuted] = useState(false)
  const [speaking, setSpeaking] = useState(false)
  const [listening, setListening] = useState(false)
  const [callMode, setCallMode] = useState(false)

  /** Callbacks vivos: siempre los de la última renderización. */
  const optionsRef = useRef<HermesVoiceOptions>(options)
  useEffect(() => {
    optionsRef.current = options
  }, [options])

  /** Espejos en refs del estado: los eventos async leen SIEMPRE el actual. */
  const mutedRef = useRef(false)
  const callModeRef = useRef(false)
  const listeningRef = useRef(false)
  /** true si la captura en curso se abortó (no se entrega transcripción). */
  const abortedRef = useRef(false)
  /** true si se soltó el PTT antes de terminar de abrir el micrófono. */
  const stopRequestedRef = useRef(false)
  /** Turno hablado vigente: evita que un onend tardío cierre un turno nuevo. */
  const utteranceRef = useRef<SpeechSynthesisUtterance | null>(null)
  const voiceRef = useRef<SpeechSynthesisVoice | null>(null)
  const safetyTimerRef = useRef<number | null>(null)
  const callResumeTimerRef = useRef<number | null>(null)
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null)
  const nativeBufferRef = useRef('')
  const recorderRef = useRef<MediaRecorder | null>(null)
  const recorderStreamRef = useRef<MediaStream | null>(null)
  const recorderChunksRef = useRef<BlobPart[]>([])

  function note(text: string, tone: SystemTone): void {
    optionsRef.current.onNote?.(text, tone)
  }

  /* ---------- TTS ---------- */

  /** Carga la voz española (getVoices puede llegar async en algunos navegadores). */
  useEffect(() => {
    if (!ttsSupported) return
    const synth = window.speechSynthesis
    const load = (): void => {
      voiceRef.current = pickSpanishVoice()
    }
    load()
    synth.addEventListener('voiceschanged', load)
    return () => synth.removeEventListener('voiceschanged', load)
  }, [ttsSupported])

  function clearSafetyTimer(): void {
    if (safetyTimerRef.current !== null) {
      window.clearTimeout(safetyTimerRef.current)
      safetyTimerRef.current = null
    }
  }

  function clearCallResumeTimer(): void {
    if (callResumeTimerRef.current !== null) {
      window.clearTimeout(callResumeTimerRef.current)
      callResumeTimerRef.current = null
    }
  }

  /** Reactiva el micrófono del modo llamada con margen anti-eco. */
  function scheduleCallResume(): void {
    clearCallResumeTimer()
    callResumeTimerRef.current = window.setTimeout(() => {
      callResumeTimerRef.current = null
      if (callModeRef.current && !listeningRef.current) startListening()
    }, CALL_RESUME_DELAY_MS)
  }

  /** Fin del turno hablado: apaga el indicador y, en llamada, reabre el micrófono. */
  function finishSpeak(): void {
    clearSafetyTimer()
    setSpeaking(false)
    if (callModeRef.current) scheduleCallResume()
  }

  function speak(text: string): void {
    clearSafetyTimer()
    const clean = text.trim()
    if (mutedRef.current || !ttsSupported || clean.length === 0) {
      // Sin audio que reproducir el turno termina al instante: así el
      // bucle del modo llamada nunca se queda esperando una voz apagada.
      finishSpeak()
      return
    }
    const synth = window.speechSynthesis
    // Un solo turno en cola: descarta restos de locuciones anteriores.
    synth.cancel()
    const utterance = new SpeechSynthesisUtterance(clean)
    const voice = voiceRef.current
    if (voice !== null) {
      utterance.voice = voice
      utterance.lang = voice.lang
    } else {
      utterance.lang = STT_LANG
    }
    utterance.rate = TTS_RATE
    utteranceRef.current = utterance
    let finished = false
    const finish = (): void => {
      if (finished) return
      finished = true
      // Un onend/onerror tardío de un turno ya sustituido no cierra el nuevo.
      if (utteranceRef.current === utterance) {
        utteranceRef.current = null
        finishSpeak()
      }
    }
    utterance.onstart = () => {
      setSpeaking(true)
    }
    utterance.onend = finish
    utterance.onerror = finish
    synth.speak(utterance)
    // Red de seguridad: navegadores sin voces locales (Linux sin
    // speech-dispatcher) pueden no disparar start/end; si el sintetizador
    // sigue vacío, damos el turno por terminado para no colgar la llamada.
    safetyTimerRef.current = window.setTimeout(() => {
      safetyTimerRef.current = null
      if (!synth.speaking && !synth.pending) finish()
    }, SPEAK_SAFETY_MS)
  }

  function stopSpeaking(): void {
    clearSafetyTimer()
    if (!ttsSupported) {
      finishSpeak()
      return
    }
    // cancel() dispara el onend del turno vigente → finishSpeak().
    window.speechSynthesis.cancel()
  }

  function toggleMuted(): void {
    const next = !mutedRef.current
    mutedRef.current = next
    setMuted(next)
    if (next) stopSpeaking()
  }

  /* ---------- STT: nativo (SpeechRecognition) ---------- */

  function startNative(): void {
    const Ctor = getSpeechRecognitionCtor()
    if (Ctor === null) {
      note('SpeechRecognition desapareció del navegador: usa la entrada de texto', 'warn')
      return
    }
    nativeBufferRef.current = ''
    const recognition = new Ctor()
    recognitionRef.current = recognition
    recognition.lang = STT_LANG
    recognition.continuous = false
    recognition.interimResults = false
    recognition.maxAlternatives = 1
    recognition.onstart = () => {
      listeningRef.current = true
      setListening(true)
    }
    recognition.onresult = (event) => {
      let text = ''
      for (let i = event.resultIndex; i < event.results.length; i += 1) {
        const result = event.results[i]
        if (result.isFinal) text += result[0].transcript
      }
      if (text.length > 0) nativeBufferRef.current = text
    }
    recognition.onerror = (event) => {
      const code = event.error
      // Silencio o abort deliberado: onend hace el resto sin ruido.
      if (code === 'no-speech' || code === 'aborted') return
      note(
        code === 'not-allowed' || code === 'service-not-allowed'
          ? 'micrófono denegado: habilita el permiso de audio en el navegador'
          : `reconocimiento de voz falló (${code})`,
        'err',
      )
    }
    recognition.onend = () => {
      listeningRef.current = false
      setListening(false)
      recognitionRef.current = null
      const text = nativeBufferRef.current.trim()
      nativeBufferRef.current = ''
      if (abortedRef.current) return
      if (text.length > 0) {
        optionsRef.current.onTranscript?.(text)
        return
      }
      // Silencio con la llamada abierta: seguimos escuchando sin notas.
      if (callModeRef.current) scheduleCallResume()
    }
    try {
      recognition.start()
    } catch {
      recognitionRef.current = null
      // Chrome lanza InvalidStateError si la instancia anterior no liberó:
      // en modo llamada el reintento programado basta; suelto manual, nota.
      if (callModeRef.current) {
        scheduleCallResume()
        return
      }
      note('no pude iniciar el micrófono nativo (intenta de nuevo)', 'err')
    }
  }

  /* ---------- STT: grabación (MediaRecorder → /voice/transcribe) ---------- */

  async function startRecorder(): Promise<void> {
    let stream: MediaStream
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true })
    } catch {
      note('micrófono denegado o no disponible: habilita el permiso de audio', 'err')
      return
    }
    if (abortedRef.current || stopRequestedRef.current) {
      // Cancelaron/soltaron mientras se abría el micrófono: liberar y salir.
      stream.getTracks().forEach((track) => track.stop())
      return
    }
    const chunks: BlobPart[] = []
    recorderChunksRef.current = chunks
    const recorder = new MediaRecorder(stream)
    recorderStreamRef.current = stream
    recorderRef.current = recorder
    recorder.ondataavailable = (event) => {
      if (event.data.size > 0) chunks.push(event.data)
    }
    recorder.onstop = () => {
      void deliverRecording(recorder)
    }
    recorder.start()
    listeningRef.current = true
    setListening(true)
    if (stopRequestedRef.current) {
      // Soltó el PTT antes de tener el micrófono: entrega (vacío) ya.
      recorder.stop()
    }
  }

  /** Libera el stream y sube la grabación a POST /voice/transcribe. */
  async function deliverRecording(recorder: MediaRecorder): Promise<void> {
    const stream = recorderStreamRef.current
    if (stream !== null) {
      stream.getTracks().forEach((track) => track.stop())
      recorderStreamRef.current = null
    }
    listeningRef.current = false
    setListening(false)
    recorderRef.current = null
    if (abortedRef.current) return
    const blob = new Blob(recorderChunksRef.current, {
      type: recorder.mimeType.length > 0 ? recorder.mimeType : 'audio/webm',
    })
    recorderChunksRef.current = []
    if (blob.size < MIN_AUDIO_BYTES) {
      // Pulsación sin voz: en llamada seguimos escuchando, suelto manual nota.
      if (callModeRef.current) scheduleCallResume()
      else note('no capté voz en la grabación (suelta cuando termines de hablar)', 'warn')
      return
    }
    try {
      const token = optionsRef.current.getToken?.() ?? null
      const data = await hermesApi.transcribeVoice(blob, STT_LANG, { token })
      const text = (data.text ?? data.transcript ?? '').trim()
      if (text.length > 0) {
        optionsRef.current.onTranscript?.(text)
        return
      }
      if (callModeRef.current) scheduleCallResume()
      else note('la transcripción llegó vacía (POST /voice/transcribe)', 'warn')
    } catch (cause) {
      note(toApiErrorMessage(cause), 'err')
      // Router /voice aún sin desplegar: la llamada continúa en texto.
      if (callModeRef.current) scheduleCallResume()
    }
  }

  /* ---------- Orquestación STT ---------- */

  function startListening(): void {
    if (listeningRef.current) return
    abortedRef.current = false
    stopRequestedRef.current = false
    clearCallResumeTimer()
    if (sttMode === 'native') {
      startNative()
      return
    }
    if (sttMode === 'recorder') {
      void startRecorder()
      return
    }
    note(
      'este navegador no expone SpeechRecognition ni MediaRecorder: voz de entrada no disponible',
      'warn',
    )
  }

  function stopListening(): void {
    // Cubre también la apertura en curso: si el micrófono llega tarde,
    // startRecorder verá la petición y entregará (vacío) al instante.
    stopRequestedRef.current = true
    const recognition = recognitionRef.current
    if (recognition !== null) {
      try {
        recognition.stop()
      } catch {
        // Ya había terminado: onend hizo el resto.
      }
      return
    }
    const recorder = recorderRef.current
    if (recorder !== null && recorder.state !== 'inactive') {
      recorder.stop()
    }
  }

  function cancelListening(): void {
    abortedRef.current = true
    clearCallResumeTimer()
    const recognition = recognitionRef.current
    if (recognition !== null) {
      try {
        recognition.abort()
      } catch {
        // Ya había terminado.
      }
      return
    }
    const recorder = recorderRef.current
    if (recorder !== null && recorder.state !== 'inactive') {
      recorder.stop()
      return
    }
    // getUserMedia pendiente: startRecorder verá abortedRef y liberará.
  }

  function toggleCallMode(): void {
    const next = !callModeRef.current
    if (next && sttMode === 'unsupported') {
      // Sin micrófono no hay llamada: el modo no se activa (solo aviso).
      note(
        'modo llamada no disponible: este navegador no expone SpeechRecognition '
          + 'ni MediaRecorder',
        'warn',
      )
      return
    }
    callModeRef.current = next
    setCallMode(next)
    if (next) {
      // La "llamada" abre con Hermes escuchando.
      if (!listeningRef.current) startListening()
      return
    }
    cancelListening()
  }

  /* ---------- Limpieza al desmontar ---------- */

  useEffect(() => {
    const synth = ttsSupported ? window.speechSynthesis : null
    return () => {
      abortedRef.current = true
      try {
        recognitionRef.current?.abort()
      } catch {
        // Desmontando: la instancia ya estaba muerta.
      }
      const stream = recorderStreamRef.current
      if (stream !== null) stream.getTracks().forEach((track) => track.stop())
      const recorder = recorderRef.current
      if (recorder !== null && recorder.state !== 'inactive') {
        try {
          recorder.stop()
        } catch {
          // Desmontando.
        }
      }
      clearSafetyTimer()
      clearCallResumeTimer()
      if (synth !== null) synth.cancel()
    }
  }, [ttsSupported])

  return {
    ttsSupported,
    speaking,
    muted,
    toggleMuted,
    speak,
    stopSpeaking,
    sttMode,
    listening,
    startListening,
    stopListening,
    cancelListening,
    callMode,
    toggleCallMode,
  }
}
