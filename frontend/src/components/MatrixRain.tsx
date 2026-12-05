import { useEffect, useRef } from 'react'

/**
 * Lluvia Matrix sutil detrás de la consola.
 *
 *  - <canvas> fijo a pantalla completa, DETRÁS del contenido, con
 *    `pointer-events: none` y `opacity: 0.15` (ambiente, nunca compite
 *    con la legibilidad del texto).
 *  - Limpieza total en el useEffect: cancelAnimationFrame + listener de
 *    resize (compatible con el doble montaje de StrictMode).
 *  - Respeta `prefers-reduced-motion`: dibuja un único fotograma estático.
 *  - Sin estado ni props: es puramente decorativo (`aria-hidden`).
 */

/** Tamaño de celda/glifo en px CSS. */
const FONT_SIZE = 14
/** Salta fotogramas para animar a ~30 fps. */
const FRAME_SKIP = 2
/** Glifos con aire de consola: hex, símbolos y mayúsculas. */
const GLYPHS =
  '0123456789ABCDEF{}[]<>/$#@!?%&*+=-_~^|;:.ZPRXYKQEOJAVUWMBNLGHTSCDIF'

export default function MatrixRain() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (canvas === null) return
    const context = canvas.getContext('2d')
    if (context === null) return

    let drops: number[] = []
    let frame = 0
    let rafId = 0
    let disposed = false

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches

    /** (Re)dimensiona el canvas con DPR y reinicia las columnas de lluvia. */
    const resize = (): void => {
      const dpr = window.devicePixelRatio || 1
      const width = window.innerWidth
      const height = window.innerHeight
      canvas.width = Math.max(1, Math.floor(width * dpr))
      canvas.height = Math.max(1, Math.floor(height * dpr))
      canvas.style.width = `${width}px`
      canvas.style.height = `${height}px`
      context.setTransform(dpr, 0, 0, dpr, 0, 0)
      const columns = Math.max(1, Math.ceil(width / FONT_SIZE))
      drops = Array.from(
        { length: columns },
        () => Math.floor(Math.random() * (height / FONT_SIZE)),
      )
    }

    const paintBlack = (): void => {
      context.fillStyle = '#000000'
      context.fillRect(0, 0, window.innerWidth, window.innerHeight)
    }

    /** Un paso de la lluvia: estela negra + un glifo verde por columna. */
    const step = (): void => {
      // Estela: repinta con negro casi opaco (el fondo es #000 puro).
      context.fillStyle = 'rgba(0, 0, 0, 0.09)'
      context.fillRect(0, 0, window.innerWidth, window.innerHeight)
      context.font = `${FONT_SIZE}px ui-monospace, monospace`
      context.fillStyle = '#00ff41'
      for (let i = 0; i < drops.length; i += 1) {
        const glyph = GLYPHS[Math.floor(Math.random() * GLYPHS.length)]
        const y = drops[i] * FONT_SIZE
        context.fillText(glyph, i * FONT_SIZE, y)
        if (y > window.innerHeight && Math.random() > 0.975) {
          drops[i] = 0
        } else {
          drops[i] += 1
        }
      }
    }

    const loop = (): void => {
      if (disposed) return
      frame += 1
      if (frame % FRAME_SKIP === 0) step()
      rafId = window.requestAnimationFrame(loop)
    }

    const handleResize = (): void => {
      resize()
      paintBlack()
      if (reducedMotion) step()
    }

    resize()
    paintBlack()
    if (reducedMotion) {
      // Un solo fotograma estático para usuarios con movimiento reducido.
      step()
    } else {
      rafId = window.requestAnimationFrame(loop)
    }

    window.addEventListener('resize', handleResize)

    return () => {
      disposed = true
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('resize', handleResize)
    }
  }, [])

  return <canvas ref={canvasRef} className="matrix-rain" aria-hidden="true" />
}
