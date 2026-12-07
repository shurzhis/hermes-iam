import { useEffect, useRef } from 'react'

/**
 * HermesAvatar — retrato ASCII/Matrix de `/hermes-avatar.jpg`.
 *
 *  - La imagen se muestrea a una rejilla de baja resolución y cada celda se
 *    pinta como carácter (`01:.+*#%@`) según su brillo. El retrato es una
 *    plantilla B/N, así que la "tinta" (zonas oscuras) es el sujeto y el
 *    fondo claro se descarta con un umbral de contraste.
 *  - Una línea de escaneo vertical recorre el lienzo y realza los caracteres
 *    que atraviesa.
 *  - Con `isSpeaking` los caracteres vibran sutilmente (jitter determinista
 *    por celda).
 *  - El color base verde `#00ff41` vira a ámbar/rojo conforme sube
 *    `riskScore` (0..1).
 *  - Si la imagen no carga se dibuja un contorno vectorial de respaldo
 *    (casco alado de Hermes) con la misma paleta y animación.
 */

const IMAGE_SRC = '/hermes-avatar.jpg'
const ASCII_CHARS = '01:.+*#%@'
const TARGET_COLS = 100
const CHAR_ASPECT = 1.85
const FRAME_MS = 32

interface HermesAvatarProps {
  /** Vibración de los caracteres mientras Hermes "habla". */
  isSpeaking: boolean
  /** Riesgo agregado 0..1: verde → ámbar → rojo. */
  riskScore: number
  className?: string
}

type RGB = [number, number, number]

const GREEN: RGB = [0, 255, 65]
const AMBER: RGB = [255, 176, 0]
const RED: RGB = [255, 59, 48]

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value))
}

function mix(from: number, to: number, amount: number): number {
  return from + (to - from) * amount
}

/** Interpola verde → ámbar → rojo según el riesgo (acepta 0..1 o 0..100). */
function riskColor(riskScore: number): RGB {
  const t = clamp01(riskScore > 1 ? riskScore / 100 : riskScore)
  if (t <= 0.5) {
    const k = t / 0.5
    return [mix(GREEN[0], AMBER[0], k), mix(GREEN[1], AMBER[1], k), mix(GREEN[2], AMBER[2], k)]
  }
  const k = (t - 0.5) / 0.5
  return [mix(AMBER[0], RED[0], k), mix(AMBER[1], RED[1], k), mix(AMBER[2], RED[2], k)]
}

function rgba(color: RGB, alpha: number): string {
  return `rgba(${Math.round(color[0])}, ${Math.round(color[1])}, ${Math.round(color[2])}, ${alpha})`
}

/** Contorno vectorial de respaldo: casco alado de Hermes. */
function drawVectorFallback(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  time: number,
  color: RGB,
  speaking: boolean,
): void {
  const scale = Math.min(width, height) * 0.3
  const wobble = speaking ? Math.sin(time * 16) * scale * 0.012 : 0
  const stroke = rgba(color, 0.9)

  ctx.save()
  ctx.translate(width / 2 + wobble, height / 2 + scale * 0.1)
  ctx.strokeStyle = stroke
  ctx.lineWidth = Math.max(1.5, scale * 0.02)
  ctx.shadowColor = stroke
  ctx.shadowBlur = 14
  ctx.lineJoin = 'round'

  // Casco.
  ctx.beginPath()
  ctx.moveTo(-scale * 0.62, -scale * 0.15)
  ctx.quadraticCurveTo(-scale * 0.72, -scale * 1.05, 0, -scale * 1.18)
  ctx.quadraticCurveTo(scale * 0.72, -scale * 1.05, scale * 0.62, -scale * 0.15)
  ctx.lineTo(scale * 0.5, scale * 0.72)
  ctx.quadraticCurveTo(0, scale * 1.12, -scale * 0.5, scale * 0.72)
  ctx.closePath()
  ctx.stroke()

  // Visor.
  ctx.beginPath()
  ctx.moveTo(-scale * 0.46, -scale * 0.12)
  ctx.quadraticCurveTo(0, -scale * 0.5, scale * 0.46, -scale * 0.12)
  ctx.stroke()

  // Alas laterales.
  for (const dir of [-1, 1]) {
    ctx.beginPath()
    ctx.moveTo(scale * 0.58 * dir, -scale * 0.32)
    ctx.quadraticCurveTo(scale * 1.22 * dir, -scale * 0.92, scale * 1.38 * dir, -scale * 0.12)
    ctx.stroke()
  }

  // Base del rostro.
  ctx.beginPath()
  ctx.moveTo(-scale * 0.4, scale * 0.5)
  ctx.quadraticCurveTo(0, scale * 0.78, scale * 0.4, scale * 0.5)
  ctx.stroke()

  ctx.restore()
}

export default function HermesAvatar({ isSpeaking, riskScore, className }: HermesAvatarProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const stateRef = useRef({ isSpeaking, riskScore })

  useEffect(() => {
    stateRef.current = { isSpeaking, riskScore }
  }, [isSpeaking, riskScore])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    let disposed = false
    let frameId = 0
    let lastDraw = 0
    let dpr = 1
    let cols = 0
    let rows = 0
    let cellW = 0
    let cellH = 0
    let grid: Float32Array | null = null
    let imageReady = false
    let fallback = false

    const image = new Image()
    image.decoding = 'async'

    /** Recalcula la rejilla ASCII y vuelve a muestrear la imagen. */
    const rebuild = (): void => {
      const rect = canvas.getBoundingClientRect()
      const cssW = Math.round(rect.width)
      const cssH = Math.round(rect.height)
      if (cssW < 4 || cssH < 4) return

      dpr = Math.min(window.devicePixelRatio || 1, 2)
      canvas.width = Math.round(cssW * dpr)
      canvas.height = Math.round(cssH * dpr)

      cellW = Math.max(5, cssW / TARGET_COLS)
      cellH = cellW * CHAR_ASPECT
      cols = Math.max(1, Math.ceil(cssW / cellW))
      rows = Math.max(1, Math.ceil(cssH / cellH))
      cellW = cssW / cols
      cellH = cssH / rows

      if (!imageReady) {
        grid = null
        return
      }

      const sample = document.createElement('canvas')
      sample.width = cols
      sample.height = rows
      const sampleCtx = sample.getContext('2d', { willReadFrequently: true })
      if (!sampleCtx) {
        grid = null
        return
      }

      sampleCtx.fillStyle = '#000'
      sampleCtx.fillRect(0, 0, cols, rows)

      const iw = image.naturalWidth || 1
      const ih = image.naturalHeight || 1
      // Escalado tipo "cover": el retrato llena el lienzo y se recorta.
      const cover = Math.max(cols / iw, rows / ih)
      const drawW = iw * cover
      const drawH = ih * cover
      sampleCtx.drawImage(image, (cols - drawW) / 2, (rows - drawH) / 2, drawW, drawH)

      const data = sampleCtx.getImageData(0, 0, cols, rows).data
      const next = new Float32Array(cols * rows)
      for (let i = 0; i < next.length; i += 1) {
        const r = data[i * 4]
        const g = data[i * 4 + 1]
        const b = data[i * 4 + 2]
        const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255
        // Plantilla B/N: la tinta (oscuro) es el sujeto; el fondo claro se
        // elimina con un umbral de contraste.
        next[i] = clamp01((1 - lum - 0.3) / 0.7)
      }
      grid = next
    }

    image.onload = () => {
      if (disposed) return
      imageReady = true
      fallback = false
      rebuild()
    }
    image.onerror = () => {
      if (disposed) return
      imageReady = false
      fallback = true
      grid = null
      rebuild()
    }
    image.src = IMAGE_SRC

    const resizeObserver = new ResizeObserver(() => rebuild())
    resizeObserver.observe(canvas)
    rebuild()

    const render = (now: number): void => {
      if (disposed) return
      frameId = requestAnimationFrame(render)
      if (now - lastDraw < FRAME_MS) return
      lastDraw = now

      const width = canvas.width / dpr
      const height = canvas.height / dpr
      if (width < 4 || height < 4) return

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      ctx.clearRect(0, 0, width, height)
      ctx.fillStyle = '#010803'
      ctx.fillRect(0, 0, width, height)

      const state = stateRef.current
      const color = riskColor(state.riskScore)
      const time = now / 1000
      const scanProgress = (time * 0.22) % 1
      const scanX = scanProgress * width
      const scanCol = scanProgress * cols

      if (grid && cols > 0 && rows > 0) {
        ctx.font = `${Math.max(6, cellH * 0.85)}px "JetBrains Mono", "Fira Code", ui-monospace, monospace`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'

        for (let y = 0; y < rows; y += 1) {
          for (let x = 0; x < cols; x += 1) {
            const value = grid[y * cols + x]
            if (value < 0.05) continue

            const charIndex = Math.min(
              ASCII_CHARS.length - 1,
              Math.floor(value * ASCII_CHARS.length),
            )
            const char = ASCII_CHARS[charIndex]

            let jitterX = 0
            let jitterY = 0
            if (state.isSpeaking) {
              const seed = x * 12.9898 + y * 78.233
              jitterX = Math.sin(time * 21 + seed) * 0.9
              jitterY = Math.cos(time * 17 + seed * 1.7) * 1.1
            }

            const onScan = Math.abs(x - scanCol) < 1.1
            const alpha = Math.min(1, 0.28 + value * 0.72 + (onScan ? 0.35 : 0))

            let r = color[0]
            let g = color[1]
            let b = color[2]
            if (onScan) {
              r = Math.min(255, r + 150)
              g = Math.min(255, g + 150)
              b = Math.min(255, b + 150)
            }

            ctx.fillStyle = `rgba(${Math.round(r)}, ${Math.round(g)}, ${Math.round(b)}, ${alpha.toFixed(3)})`
            ctx.fillText(
              char,
              x * cellW + cellW / 2 + jitterX,
              y * cellH + cellH / 2 + jitterY,
            )
          }
        }
      } else if (fallback) {
        drawVectorFallback(ctx, width, height, time, color, state.isSpeaking)
      } else {
        ctx.fillStyle = rgba(color, 0.7)
        ctx.font = '12px "JetBrains Mono", ui-monospace, monospace'
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillText('cargando hermes-avatar.jpg …', width / 2, height / 2)
      }

      // Línea de escaneo vertical (recorre el lienzo de izquierda a derecha).
      const glow = ctx.createLinearGradient(scanX - 16, 0, scanX + 16, 0)
      glow.addColorStop(0, rgba(color, 0))
      glow.addColorStop(0.5, rgba(color, 0.32))
      glow.addColorStop(1, rgba(color, 0))
      ctx.fillStyle = glow
      ctx.fillRect(scanX - 16, 0, 32, height)
      ctx.fillStyle = rgba(color, 0.9)
      ctx.fillRect(scanX - 1, 0, 2, height)

      // Marco HUD.
      ctx.strokeStyle = rgba(color, 0.28)
      ctx.lineWidth = 1
      ctx.strokeRect(0.5, 0.5, width - 1, height - 1)
    }

    frameId = requestAnimationFrame(render)

    return () => {
      disposed = true
      cancelAnimationFrame(frameId)
      resizeObserver.disconnect()
      image.onload = null
      image.onerror = null
    }
  }, [])

  return (
    <div
      className={className ? `hermes-avatar ${className}` : 'hermes-avatar'}
      style={{
        position: 'relative',
        width: '100%',
        aspectRatio: '16 / 10',
        minHeight: '220px',
        background: '#010803',
        border: '1px solid rgba(0, 255, 65, 0.22)',
        borderRadius: '6px',
        overflow: 'hidden',
      }}
    >
      <canvas
        ref={canvasRef}
        role="img"
        aria-label="Retrato ASCII animado de Hermes"
        style={{ display: 'block', width: '100%', height: '100%' }}
      />
    </div>
  )
}
