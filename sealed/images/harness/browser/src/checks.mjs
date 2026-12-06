// Finding human checks on the agent's page.
//
// A known check is a cross-site iframe from one of a few providers, on the
// agent's tab (cdp.mjs). Its token is minted only in this browser, on the
// site's own page, so the answer cannot be moved elsewhere; the owner gets the
// box instead (owner.mjs). Finding it uses DevTools reads only (targets, the
// DOM tree with shadow roots, box model, hit test); the one value read with
// script, a textarea's token, is read in an isolated world the page cannot see.
// A box waits for a person while it shows something to answer: a Cloudflare
// widget only while it shows its checkbox (it mostly checks by itself, with a
// spinner, and passes or fails without one).
//
// A page that only looks like a check (a slider or text CAPTCHA drawn in the
// page itself, an unknown provider) is "unrecognized": the agent is told to
// hand over the whole browser. Everything met is logged to checks.jsonl.
import { appendFileSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { SCREEN, STATE_DIR, withTimeout } from './config.mjs'
import { cdp, inWorld } from './cdp.mjs'

export const PROVIDERS = [
  { provider: 'Cloudflare', re: /^https:\/\/challenges\.cloudflare\.com\//i },
  { provider: 'hCaptcha', re: /^https:\/\/(?:[a-z0-9-]+\.)*hcaptcha\.com\//i, skip: /frame=checkbox-invisible/ },
  { provider: 'reCAPTCHA', re: /^https:\/\/(?:www\.)?(?:google\.com|recaptcha\.net)\/recaptcha\/(?:api2|enterprise)\/(?:anchor|bframe)/i, skip: /[?&]size=invisible/ },
  { provider: 'Arkose', re: /^https:\/\/(?:[a-z0-9-]+\.)*arkoselabs\.com\//i },
]
const RESPONSE_FIELDS = new Set(['cf-turnstile-response', 'h-captcha-response', 'g-recaptcha-response'])
const PAD = 8 // px of page around the box, so the owner sees its edge

export const providerOf = (url) => { const k = PROVIDERS.find((k) => k.re.test(url || '')); return k && !(k.skip && k.skip.test(url)) ? k.provider : null }
const attrsOf = (n) => { const a = {}; const l = n.attributes || []; for (let i = 0; i + 1 < l.length; i += 2) a[l[i].toLowerCase()] = l[i + 1]; return a }

let chain = Promise.resolve()
// One scan at a time (they share the page's DOM agent). tab: a hand-off's tab (default the agent's).
export function scanChecks(tab) { const r = chain.then(() => scanOnce(tab)); chain = r.catch(() => {}); return r }

// -> { targetId (the tab), url, host, known (a provider frame is on the page), passed (a response token is there),
//      frames: [{ provider, css: {x,y,w,h}, node (its backendNodeId), waits }] (boxes on show, the ones waiting for a person first,
//      then the largest), origin }
async function scanOnce(tab) {
  const c = await cdp(); const p = await c.page(tab); const s = p.sessionId
  let host = p.url; try { host = new URL(p.url).host } catch {}
  const out = { targetId: p.targetId, url: p.url, host, known: false, passed: false, frames: [] }
  // Cheap first look: the providers' frames are cross-site, so each is its own target.
  const frameUrls = new Map(p.targetInfos.filter((t) => t.type === 'iframe').map((t) => [t.targetId, t.url]))
  if (![...frameUrls.values()].some((u) => PROVIDERS.some((k) => k.re.test(u)))) return out
  out.known = true
  const { frameTree } = await c.call('Page.getFrameTree', {}, s)
  try {
    const { root } = await c.call('DOM.getDocument', { depth: -1, pierce: true }, s)
    const found = []; const fields = []
    const walk = (n, frameId) => {
      if (n.nodeName === 'IFRAME' || n.nodeName === 'FRAME') {
        const a = attrsOf(n)
        const provider = providerOf(frameUrls.get(n.frameId) || a.src || '')
        if (provider) { found.push({ provider, backendNodeId: n.backendNodeId, childFrame: n.frameId, doc: n.contentDocument || null }); if (a['data-hcaptcha-response']) out.passed = true }
      } else if (n.nodeName === 'INPUT' || n.nodeName === 'TEXTAREA') {
        const a = attrsOf(n)
        if (RESPONSE_FIELDS.has(a.name)) fields.push({ tag: n.nodeName, value: a.value || '', backendNodeId: n.backendNodeId, frameId })
      }
      for (const ch of n.children || []) walk(ch, frameId)
      for (const sr of n.shadowRoots || []) walk(sr, frameId)
      if (n.contentDocument) walk(n.contentDocument, n.frameId || frameId)
    }
    walk(root, frameTree.frame.id)
    // Passed: a response field holds a token (a hidden input reflects it in its value
    // attribute; a textarea's value is read in our isolated world).
    for (const f of fields) {
      if (out.passed) break
      if (f.value) { out.passed = true; break }
      if (f.tag !== 'TEXTAREA') continue
      const n = await inWorld(c, s, f.frameId, async (ctx) => {
        const { object } = await c.call('DOM.resolveNode', { backendNodeId: f.backendNodeId, executionContextId: ctx, objectGroup: 'browser-live' }, s)
        return (await c.call('Runtime.callFunctionOn', { objectId: object.objectId, functionDeclaration: 'function(){return String(this.value||"").length}', returnByValue: true }, s)).result.value
      }).catch(() => 0)
      if (n > 0) out.passed = true
    }
    // On show: a box of real size, in the viewport, on top (a hit test at its centre lands on it).
    const m = await c.call('Page.getLayoutMetrics', {}, s); const vp = m.cssVisualViewport || m.layoutViewport
    const scrolled = m.cssLayoutViewport || m.layoutViewport || {}
    for (const f of found) {
      let q; try { q = (await c.call('DOM.getBoxModel', { backendNodeId: f.backendNodeId }, s)).model.border } catch { continue }
      const xs = [q[0], q[2], q[4], q[6]]; const ys = [q[1], q[3], q[5], q[7]]
      const r = { x: Math.min(...xs), y: Math.min(...ys) }; r.w = Math.max(...xs) - r.x; r.h = Math.max(...ys) - r.y
      if (r.w < 30 || r.h < 30) continue
      const cx = r.x + r.w / 2; const cy = r.y + r.h / 2
      if (cx < 0 || cy < 0 || cx > vp.clientWidth || cy > vp.clientHeight) continue
      let hit; try { hit = await c.call('DOM.getNodeForLocation', { ...hitPoint(cx, cy, scrolled), includeUserAgentShadowDOM: true, ignorePointerEventsNone: true }, s) } catch { continue }
      if (hit.backendNodeId !== f.backendNodeId && hit.frameId !== f.childFrame) continue
      out.frames.push({ provider: f.provider, css: r, node: f.backendNodeId, waits: f.provider === 'Cloudflare' ? await showsCheckbox(c, s, f) : true })
    }
    out.frames.sort((a, b) => b.waits - a.waits || b.css.w * b.css.h - a.css.w * a.css.h)
    if (out.frames.length) {
      out.origin = await inWorld(c, s, frameTree.frame.id, async (ctx) => (await c.call('Runtime.evaluate', {
        expression: '({x:screenX,y:screenY,top:outerHeight-innerHeight,side:outerWidth-innerWidth,dpr:devicePixelRatio})', contextId: ctx, returnByValue: true }, s)).result.value).catch(() => null)
    }
  } finally {
    c.call('Runtime.releaseObjectGroup', { objectGroup: 'browser-live' }, s).catch(() => {})
    c.call('DOM.disable', {}, s).catch(() => {})
  }
  return out
}
// The box model is in viewport coordinates; the hit test takes the document's, so the
// page's scroll offset is added (12-05: on a page scrolled by 417 px the test missed every
// box, and a check scrolled into view counted as hidden).
export const hitPoint = (x, y, viewport) => ({ x: Math.round(x + (viewport.pageX || 0)), y: Math.round(y + (viewport.pageY || 0)) })

// A Cloudflare widget's checkbox, on show: read in the widget's own frame
// (its target, or its document when it shares the page's process), closed
// shadow roots too. One that cannot be read counts as waiting, as any other box.
async function showsCheckbox(c, s, f) {
  let attached = null
  try {
    let session = s; let root = f.doc
    if (!root) {
      attached = (await c.call('Target.attachToTarget', { targetId: f.childFrame, flatten: true })).sessionId
      session = attached
      root = (await c.call('DOM.getDocument', { depth: -1, pierce: true }, session)).root
    }
    const boxes = []
    const walk = (n) => {
      if (n.nodeName === 'INPUT' && String(attrsOf(n).type).toLowerCase() === 'checkbox') boxes.push(n.backendNodeId)
      for (const ch of n.children || []) walk(ch)
      for (const sr of n.shadowRoots || []) walk(sr)
      if (n.contentDocument) walk(n.contentDocument)
    }
    walk(root)
    for (const id of boxes) {
      try { const m = (await c.call('DOM.getBoxModel', { backendNodeId: id }, session)).model; if (m.width >= 8 && m.height >= 8) return true } catch {} // hidden: no box
    }
    return false
  } catch { return true } finally {
    if (attached) c.call('Target.detachFromTarget', { sessionId: attached }).catch(() => {})
  }
}
// A check waiting for a person on the agent's tab, or null.
export const waits = (f) => !!f && !f.passed && f.frames.some((x) => x.waits)
// One page for the quiet time and the lookalike hint: its origin and path. A login page's
// query changes on every visit (12-01: Auth0's state=… on SambaNova), so the whole URL
// would make each visit a new page.
export const pageKey = (url) => { try { const u = new URL(url); return u.origin === 'null' ? String(url) : u.origin + u.pathname } catch { return String(url || '') } }
export const waitingCheck = async () => { const f = await withTimeout(scanChecks(), 8000).catch(() => null); return waits(f) ? f : null }

// The first box on the page (one waiting for a person, the largest) in CSS px, for screenshots, and on the screen (VNC px).
export function regionOf(f) {
  const b = f.frames[0].css
  const x = Math.max(0, b.x - PAD); const y = Math.max(0, b.y - PAD)
  const css = { x, y, w: b.x + b.w + PAD - x, h: b.y + b.h + PAD - y }
  const o = f.origin || { x: 0, y: 0, top: 0, side: 0, dpr: 1 }
  const d = o.dpr || 1; const edge = Math.round((o.side || 0) / 2)
  const sx = Math.min(SCREEN.w - 1, Math.max(0, Math.round(o.x + edge + css.x * d)))
  const sy = Math.min(SCREEN.h - 1, Math.max(0, Math.round(o.y + (o.top || 0) - edge + css.y * d)))
  const screen = { x: sx, y: sy, w: Math.max(1, Math.min(SCREEN.w - sx, Math.round(css.w * d))), h: Math.max(1, Math.min(SCREEN.h - sy, Math.round(css.h * d))) }
  return { provider: f.frames[0].provider, css, screen }
}

// ---- pages that look like a check this server cannot hand over box-only ----
const SUSPECT_SEL = '[class*="geetest" i],[id*="geetest" i],[class*="captcha" i],[id*="captcha" i],[class*="nc_wrapper"],[id^="nc_"],[class*="slider-verify" i],[class*="verify-slider" i]'
// What the agent is told the element is: the class that looks like a check, else its first
// class (from the attribute: an SVG element's className is not a string), its id or its tag.
export const labelOf = (e) => { const c = String(e.getAttribute('class') || '').trim().split(/\s+/).filter(Boolean); return c.find((x) => /captcha|geetest|nc_|verify/i.test(x)) || c[0] || e.id || e.tagName.toLowerCase() }
export const SUSPECT_TEXT = /verify (that )?you are (a )?human|are you a robot|confirm you('| a)re not a robot|press (and|&) hold|人机验证|安全验证|拖动滑块|向右滑动|请完成验证|点击按钮进行验证/i
// A suspect element is one that shows. reCAPTCHA's corner badge (v3, and v2
// invisible) is not one: it never asks a person anything; when v2 does, its
// challenge frame is a check handed over box-only (11-30: Cohere's badge was
// reported as a possible check).
export const suspectShows = (e) => { if (e.closest('.grecaptcha-badge')) return false; const r = e.getBoundingClientRect(); return r.width > 20 && r.height > 10 }
// -> { el, text } when a visible element or a phrase looks like a human check, else null.
export async function suspectCheck() {
  const c = await cdp(); const p = await c.page(); const s = p.sessionId
  const { frameTree } = await c.call('Page.getFrameTree', {}, s)
  const expr = `(() => { const el = [...document.querySelectorAll(${JSON.stringify(SUSPECT_SEL)})].find(${suspectShows})
    const m = ((document.body && document.body.innerText) || '').slice(0, 20000).match(${SUSPECT_TEXT})
    return el || m ? { el: el ? (${labelOf})(el) : null, text: m ? m[0] : null } : null })()`
  return inWorld(c, s, frameTree.frame.id, async (ctx) => (await c.call('Runtime.evaluate', { expression: expr, contextId: ctx, returnByValue: true }, s)).result.value)
}

// ---- the log of checks met, to decide what to support next ----------------
const LOG = join(STATE_DIR, 'checks.jsonl')
export function record(e) { try { appendFileSync(LOG, JSON.stringify({ at: new Date().toISOString(), ...e }) + '\n', { mode: 0o600 }) } catch {} }
export function readRecords(n = 30) {
  try { return readFileSync(LOG, 'utf8').trim().split('\n').filter(Boolean).slice(-n).map((l) => JSON.parse(l)) } catch { return [] }
}
