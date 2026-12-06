// Owner input in screenshot mode (no VNC): coordinates are fractions of what
// the page shows (the viewport, or a check's box), replayed with DevTools.
import { sleep } from './config.mjs'
import { cdp } from './cdp.mjs'

const KEYS = {
  Enter: { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' },
  Backspace: { key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 },
  Tab: { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 },
  Escape: { key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 },
  Delete: { key: 'Delete', code: 'Delete', windowsVirtualKeyCode: 46 },
  ArrowLeft: { key: 'ArrowLeft', code: 'ArrowLeft', windowsVirtualKeyCode: 37 },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', windowsVirtualKeyCode: 38 },
  ArrowRight: { key: 'ArrowRight', code: 'ArrowRight', windowsVirtualKeyCode: 39 },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 },
  Home: { key: 'Home', code: 'Home', windowsVirtualKeyCode: 36 },
  End: { key: 'End', code: 'End', windowsVirtualKeyCode: 35 },
  PageUp: { key: 'PageUp', code: 'PageUp', windowsVirtualKeyCode: 33 },
  PageDown: { key: 'PageDown', code: 'PageDown', windowsVirtualKeyCode: 34 },
}
const at = (a, nx, ny) => ({ x: a.x + Math.max(0, Math.min(1, Number(nx) || 0)) * a.w, y: a.y + Math.max(0, Math.min(1, Number(ny) || 0)) * a.h })

let chain = Promise.resolve()
// One at a time, in arrival order. area: the check's box in CSS px, or null for the viewport;
// tab: the hand-off's tab.
export function input(ev, area, tab) { const r = chain.then(() => one(ev, area, tab)); chain = r.catch(() => {}); return r }

async function one(ev, box, tab) {
  const c = await cdp(); const p = await c.page(tab); const s = p.sessionId
  let a = box
  if (!a) { const m = await c.call('Page.getLayoutMetrics', {}, s); const vp = m.cssVisualViewport || m.layoutViewport; a = { x: 0, y: 0, w: vp.clientWidth, h: vp.clientHeight } }
  const mouse = (type, x, y, extra = {}) => c.call('Input.dispatchMouseEvent', { type, x, y, ...extra }, s)
  if (ev.type === 'click') {
    const { x, y } = at(a, ev.x, ev.y)
    await mouse('mouseMoved', x, y); await mouse('mousePressed', x, y, { button: 'left', clickCount: 1 }); await sleep(60); await mouse('mouseReleased', x, y, { button: 'left', clickCount: 1 })
  } else if (ev.type === 'drag' && Array.isArray(ev.points) && ev.points.length >= 2) {
    // A drag recorded in the page, replayed with its own timing (capped at 8 s).
    const pts = ev.points.slice(0, 400).map(([x, y, t]) => ({ ...at(a, x, y), t: Math.min(8000, Math.max(0, Number(t) || 0)) }))
    await mouse('mouseMoved', pts[0].x, pts[0].y); await mouse('mousePressed', pts[0].x, pts[0].y, { button: 'left', buttons: 1, clickCount: 1 })
    for (let i = 1; i < pts.length; i++) { await sleep(Math.max(0, pts[i].t - pts[i - 1].t)); await mouse('mouseMoved', pts[i].x, pts[i].y, { button: 'left', buttons: 1 }) }
    const e = pts.at(-1); await mouse('mouseReleased', e.x, e.y, { button: 'left', buttons: 0, clickCount: 1 })
  } else if (ev.type === 'scroll' && !box) {
    await mouse('mouseWheel', a.w / 2, a.h / 2, { deltaX: 0, deltaY: Number(ev.dy) || 0 })
  } else if (ev.type === 'text' && !box) {
    await c.call('Input.insertText', { text: String(ev.text ?? '').slice(0, 2000) }, s)
  } else if (ev.type === 'key' && KEYS[ev.key] && !box) {
    await c.call('Input.dispatchKeyEvent', { type: 'keyDown', ...KEYS[ev.key] }, s)
    await c.call('Input.dispatchKeyEvent', { type: 'keyUp', ...KEYS[ev.key], text: undefined }, s)
  } else throw new Error(box ? 'a human check takes clicks and drags only' : `unknown input ${ev.type}`)
}
