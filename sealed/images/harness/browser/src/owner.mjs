// The owner's side. One standing link to the owner's page (the standby page:
// keep it open and every hand-off shows up on it at once), whether the owner is
// on it right now, and each hand-off from start to end: a human check handed
// over box-only, or the whole browser. Also the page's HTTP and VNC server.
//
// PROTOTYPE: the link is a bearer token; the product checks the owner's signature.
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { dirname, join } from 'node:path'
import { AGENT_PUBLIC_URL, AWAY_MS, HANDOFF_MS, OWNER_LINK_MS, ROUTE, STATE_DIR, VNC_PORT, WATCHING_MS, log, sleep, withTimeout } from './config.mjs'
import { ASSETS } from './assets.mjs'
import { cdp, inWorld } from './cdp.mjs'
import { pageKey, record, regionOf, scanChecks } from './checks.mjs'
import { agentInfo } from './identity.mjs'
import { input } from './input.mjs'
import { rfbFilter, wsAccept, wsFrame, wsReader } from './rfb.mjs'
import { registerServices } from './services.mjs'

let VNC = false
export const setVnc = (v) => { VNC = v }
const secsTo = (t) => Math.max(0, Math.round((t - Date.now()) / 1000))
// This server's start: the page reloads when it changes, to pick up a new page script.
const BOOT = randomBytes(6).toString('base64url')

// ---- the standing link and the owner's presence ------------------------------
const link = { token: '', expires: 0, lastSeen: 0, registered: false }
const linkLive = () => !!link.token && Date.now() < link.expires
export const watching = () => linkLive() && (listeners.size > 0 || Date.now() - link.lastSeen < WATCHING_MS)
export const ownerUrl = () => `${AGENT_PUBLIC_URL || `http://127.0.0.1:${port}`}${ROUTE}?t=${link.token}`
// The link lasts OWNER_LINK_MS from its last use: the page open, or a hand-off
// on it (12-01: one made 12 hours earlier ran out in the middle of a hand-off).
function useLink() {
  if (!linkLive()) return
  const until = Date.now() + OWNER_LINK_MS
  if (until - link.expires < 60000) return
  link.expires = until; writeLink(link)
}
// The link is kept in STATE_DIR (0600) while it lasts, so a restart of this
// server (a settings change restarts it) keeps it: the owner's open page carries on.
export const LINK_FILE = join(STATE_DIR, 'owner-link.json')
export function readLink(file = LINK_FILE, now = Date.now()) {
  let l; try { l = JSON.parse(readFileSync(file, 'utf8')) } catch { return null }
  return l && typeof l.token === 'string' && /^[A-Za-z0-9_-]{24}$/.test(l.token) && Number.isFinite(l.expires) && now < l.expires ? { token: l.token, expires: l.expires } : null
}
export function writeLink(l, file = LINK_FILE) {
  try { mkdirSync(dirname(file), { recursive: true, mode: 0o700 }); writeFileSync(file, JSON.stringify({ token: l.token, expires: l.expires }), { mode: 0o600 }) } catch (err) { log(`standby link not kept across restarts: ${err.message}`) }
}
export async function ensureOwnerLink() {
  if (linkLive()) useLink()
  else {
    const kept = readLink()
    Object.assign(link, kept || { token: randomBytes(18).toString('base64url'), expires: Date.now() + OWNER_LINK_MS }, { lastSeen: 0 })
    if (!kept) writeLink(link)
  }
  await ensureServer()
  link.registered = await registerServices(port, VNC).catch((err) => { log(`services: ${err.message}`); return false })
  keepRegistered()
  return { url: ownerUrl(), registered: link.registered, watching: watching() }
}
// While the link lasts, the page's routes are checked every REREGISTER_MS and
// put back when the agent's own registration left them out (services.mjs).
const REREGISTER_MS = 15000
let reregister = null
function keepRegistered() {
  if (reregister) return
  reregister = setInterval(() => {
    if (!linkLive()) { clearInterval(reregister); reregister = null; return }
    registerServices(port, VNC).then((ok) => { link.registered = ok }, (err) => log(`services: ${err.message}`))
  }, REREGISTER_MS)
  reregister.unref?.()
}
// A kept link that cannot be shown to be this owner's is not served again (it is dropped).
export function dropKeptLink() { try { unlinkSync(LINK_FILE) } catch {} }
// At start: a link kept from before a restart is served again at once, so an open page reconnects.
export async function resumeOwnerLink() { if (readLink()) await ensureOwnerLink() }
// The owner changed: their standby link goes (the next hand-off makes a new
// one), the hand-off on it ends, and every page and viewer is closed.
export function ownerChanged() {
  if (current && !current.done) finish(current, 'declined', 'the owner changed')
  closeViewers()
  for (const l of [...listeners]) { try { l.destroy() } catch {} }
  listeners.clear()
  Object.assign(link, { token: '', expires: 0, lastSeen: 0 })
  try { unlinkSync(LINK_FILE) } catch {}
}
export async function waitForOwner(ms) { const end = Date.now() + ms; while (!watching() && Date.now() < end) await sleep(400); return watching() }

// ---- hand-offs -----------------------------------------------------------------
let current = null // { id, mode: 'check'|'full', tab (its target), host, startedAt, expires, touched, done, doneAt, outcome, notified, check?: {provider, startUrl, version, css, screen}, reason? }
let last = null    // the last one that ended, for the page and the agent
let seq = randomBytes(3).readUIntBE(0, 3) // ids do not start over when this server restarts (the standby link does not)
const waiters = []
// A hand-off ends AWAY_MS after the owner's last pointer or key on its page (or
// after its start, untouched): they are not there. At the latest it ends after HANDOFF_MS.
// (12-01: a pointer passing over the page once held a check for the whole 20 minutes.)
export const deadline = (h, away = AWAY_MS) => Math.min(h.expires, (h.lastInput || h.startedAt) + away)
export const live = () => !!current && !current.done && Date.now() < deadline(current)
// How a hand-off that is no longer live ended by itself: its whole time, or nobody there.
const timedOut = (h) => (Date.now() >= h.expires ? 'expired' : 'away')
export const goneOutcome = (h) => (h.touched ? 'answered' : 'cleared')
// The owner did something on hand-off `id`'s page (the live view's pointer or
// keys, the page's own input, or its report of pointer and key events).
export function touched(id) {
  const h = current
  if (!h || h.done || h.id !== id || !live()) return
  h.lastInput = Date.now()
  if (h.touched) { if (h.lastInput - h.pushedAt > 30000) { h.pushedAt = h.lastInput; pushState() } return } // the page's time left
  h.touched = true; h.pushedAt = h.lastInput
  log(`${h.mode === 'check' ? `${h.check.provider} check` : 'whole browser'} on ${h.host}: the owner is on it`)
  pushState()
}
export const handoff = () => current
export const lastHandoff = () => last
export function waitForEnd(ms) { if (!live()) return Promise.resolve(); return new Promise((r) => { waiters.push(r); setTimeout(r, ms) }) }

// After a check ends, the watcher leaves that page alone for a while (a widget
// whose token expired re-arms by itself on a page that never submits it); after
// the owner declines, browser actions on that page do not hand it over again either.
// A page is its origin and path (pageKey): a login page's query changes on every visit.
const QUIET_MS = 10 * 60 * 1000
let quiet = null // { page, until, declined }
export const isQuiet = (f, forAction) => !!quiet && pageKey(f.url) === quiet.page && Date.now() < quiet.until && (!forAction || quiet.declined)

// A hand-off shows its tab: in front, where the owner's live view sees the
// browser (a page opened beside it may be in front). -> its target id.
async function showTab(targetId) {
  try {
    const c = await cdp(); const p = await c.page(targetId)
    await c.call('Target.activateTarget', { targetId: p.targetId })
    return p.targetId
  } catch (err) { log(`cannot bring the tab to the front: ${err.message}`); return targetId || '' }
}

// While the owner has the browser on the live view, the page is laid out at the
// window's own size. The agent may have set another (browser_resize: a device-metrics
// override), and the live view shows the window: at another size the page is cut off
// or leaves part of the window empty, and a box's place on the screen no longer
// follows from its place on the page (12-05: on a page set to 1440×900 in the
// 1280×800 window, the box shown was the field above the check). A session that set
// an override and clears it ends every session's override (Chromium), so this sets
// one at the page's present size first. h.viewport keeps the agent's size for the end.
const viewSize = async (c, s) => {
  const { frameTree } = await c.call('Page.getFrameTree', {}, s)
  return inWorld(c, s, frameTree.frame.id, async (ctx) => (await c.call('Runtime.evaluate', { expression: '({w:innerWidth,h:innerHeight})', contextId: ctx, returnByValue: true }, s)).result.value)
}
async function atWindowSize(h) {
  if (!VNC) return false
  try {
    const c = await cdp(); const p = await c.page(h.tab)
    const before = await viewSize(c, p.sessionId)
    await c.call('Emulation.setDeviceMetricsOverride', { width: before.w, height: before.h, deviceScaleFactor: 0, mobile: false }, p.sessionId)
    await c.call('Emulation.clearDeviceMetricsOverride', {}, p.sessionId)
    const after = await viewSize(c, p.sessionId)
    if (before.w === after.w && before.h === after.h) return false
    h.viewport = before
    log(`the page at the window's size (${after.w}×${after.h}, the agent's ${before.w}×${before.h}) while the owner has it`)
    return true
  } catch (err) { log(`cannot lay the page out at the window's size: ${err.message}`); return false }
}
// The agent's size back, set by this server's session: Playwright skips a size it
// believes the page already has, and a later browser_resize of the agent's wins. It
// lasts while this server's DevTools connection does (Chromium drops a session's
// override when the session goes).
async function agentSizeBack(h) {
  if (!h.viewport) return
  try {
    const c = await cdp(); const p = await c.page(h.tab)
    await c.call('Emulation.setDeviceMetricsOverride', { width: h.viewport.w, height: h.viewport.h, deviceScaleFactor: 0, mobile: false }, p.sessionId)
  } catch (err) { log(`cannot give the page the agent's size ${h.viewport.w}×${h.viewport.h} back: ${err.message}`) }
}
// After the page was laid out again, its box: scrolled into view when it left it, and found again.
async function reframe(h, node) {
  try {
    const c = await cdp(); const p = await c.page(h.tab)
    if (node) await c.call('DOM.scrollIntoViewIfNeeded', { backendNodeId: node }, p.sessionId).catch(() => {})
    const f = await withTimeout(scanChecks(h.tab), 8000)
    if (f.frames.length) Object.assign(h.check, regionOf(f))
  } catch {}
}

export async function startCheck(f) {
  if (live()) return current
  await ensureOwnerLink()
  const tab = await showTab(f.targetId)
  if (live()) return current
  const h = { id: ++seq, mode: 'check', tab, host: f.host, startedAt: Date.now(), expires: Date.now() + HANDOFF_MS, done: false, check: { startUrl: f.url, version: 1, ...regionOf(f) } }
  current = h
  if (await atWindowSize(h)) await reframe(h, f.frames[0]?.node)
  pushState()
  log(`${h.check.provider} check on ${h.host}: handed to the owner box-only${watching() ? ' (owner watching)' : ''}`)
  record({ kind: 'box', event: 'start', host: h.host, provider: h.check.provider, url: f.url, watching: watching() })
  watchCheck(h)
  return h
}
async function watchCheck(h) {
  let goneSince = 0
  while (current === h && live()) {
    await sleep(700)
    let f; try { f = await withTimeout(scanChecks(h.tab), 8000) } catch { continue }
    if (current !== h || !live()) break
    if (f.passed) return finish(h, 'passed')
    if (!f.frames.length) {
      // Gone at once when the provider's frame left the page or the page moved on; a box
      // only hidden (a puzzle loading its next round) gets 10 s to come back.
      const soft = f.known && f.url === h.check.startUrl
      goneSince ||= Date.now()
      if (Date.now() - goneSince > (soft ? 10000 : 1500)) return finish(h, goneOutcome(h), soft ? 'box hidden for 10 s' : f.url !== h.check.startUrl ? 'page moved on' : 'box removed')
      continue
    }
    goneSince = 0
    const r = regionOf(f)
    if (JSON.stringify(r.screen) !== JSON.stringify(h.check.screen) || JSON.stringify(r.css) !== JSON.stringify(h.check.css)) { Object.assign(h.check, r, { version: h.check.version + 1 }); pushState() }
  }
  if (current === h && !h.done) finish(h, timedOut(h))
}
// extra: { login } for an owner login to a web login (weblogin.mjs), whose
// onEnd(outcome) saves it. tab: the tab to show (default the agent's).
export async function startFull(reason, host, extra = {}, tab = '') {
  const busy = () => new Error(current.mode === 'check' ? 'your owner is answering a human check; wait until it is done' : 'the whole browser is already with your owner')
  if (live()) throw busy()
  await ensureOwnerLink()
  const shown = await showTab(tab)
  if (live()) throw busy()
  const h = { id: ++seq, mode: 'full', tab: shown, host, reason: String(reason || '').slice(0, 300), startedAt: Date.now(), expires: Date.now() + HANDOFF_MS, done: false, ...extra }
  current = h
  await atWindowSize(h)
  pushState()
  const tick = () => { if (current !== h || h.done) return; if (live()) setTimeout(tick, deadline(h) - Date.now() + 500); else finish(h, timedOut(h)) }
  setTimeout(tick, Math.min(AWAY_MS, HANDOFF_MS) + 500)
  log(`whole browser on ${host}: handed to the owner${watching() ? ' (owner watching)' : ''}`)
  record({ kind: 'full', event: 'start', host, reason: h.reason, watching: watching() })
  return h
}
export function finish(h, outcome, why) {
  if (!h || h.done) return
  h.done = true; h.doneAt = Date.now(); h.outcome = outcome
  last = { id: h.id, mode: h.mode, host: h.host, provider: h.check?.provider || null, outcome, at: h.doneAt }
  // An owner who is away is like one who declined: the agent may act on that page
  // again without the check coming straight back (11-30: it did, and the agent waited again).
  if (h.mode === 'check') quiet = { page: pageKey(h.check.startUrl), until: Date.now() + QUIET_MS, declined: outcome === 'declined' || outcome === 'away' }
  log(`${h.mode === 'check' ? `${h.check.provider} check` : 'whole browser'} on ${h.host}: ${outcome}${why ? ` (${why})` : ''}`)
  record({ kind: h.mode === 'check' ? 'box' : 'full', event: 'end', host: h.host, provider: h.check?.provider, outcome, why, secs: Math.round((h.doneAt - h.startedAt) / 1000) })
  pushState()
  setTimeout(() => { if (current === h) closeViewers() }, 2500) // the page shows the outcome first
  // The agent's page size is back before a wait of the agent's returns.
  agentSizeBack(h).finally(() => { for (const w of waiters.splice(0)) w() })
  if (h.onEnd) Promise.resolve().then(() => h.onEnd(outcome)).catch((err) => log(`after the hand-off: ${err.message}`))
}

// ---- what the agent is told -----------------------------------------------------
const OUTCOME = {
  passed: 'passed',
  answered: 'was answered by your owner and then left the page before a pass token showed (the page moved on at once): it most likely passed. Carry on; if the check is still there, it is handed over again',
  cleared: 'is gone from the page, but no pass token was seen: it may have passed as the page moved on, or closed unanswered (expired or failed). Look at the page; if you are still before the step that raised it, do that step again',
  declined: 'was handed back unanswered by your owner',
  done: 'was handed back by your owner (Done)',
  expired: 'was not answered within 20 minutes',
  away: `got no answer: your owner left it untouched for ${Math.round(AWAY_MS / 60000)} minutes and seems to be away. Do not wait for them: leave this step, carry on with work that needs no human check, and come back to it later (from ${QUIET_MS / 60000} minutes on, the check on that page is handed over again)`,
}
const what = (h) => h.mode === 'check' ? `The ${h.check.provider} check on ${h.host}` : `The whole-browser hand-off on ${h.host}`
export function noticeFor(h) {
  const head = h.mode === 'check'
    ? `HUMAN CHECK: ${h.host} is showing a ${h.check.provider} "are you human" check, which only a person may answer. It is on your owner's standby page box-only: they see and can click just that box, nothing else of this browser.`
    : `The whole browser is on your owner's standby page (${h.reason}).`
  const how = watching()
    ? 'Your owner has the standby page open, and it rang there: do not ask them; call browser_wait (again while it says it is still with them).'
    : `Your owner is not on the standby page right now: ask them in a needs-input question to open this link (it stays the same for every hand-off, so they can keep it open): ${ownerUrl()}`
  return [head, how, `Your browser tools are paused meanwhile; when it is done, take a fresh browser_snapshot. If your owner leaves it untouched for ${Math.round(AWAY_MS / 60000)} minutes, it comes back to you. Never try a human check yourself.`].join('\n')
}
export function lockText() {
  const h = current
  const how = watching() ? 'Your owner has the standby page open, and it rang there: call browser_wait.' : `Ask your owner to open ${ownerUrl()} (needs-input) if you have not.`
  // A check the watcher handed over between actions is first heard of here, so this says what the notice says.
  const away = `If your owner leaves it untouched for ${Math.round(AWAY_MS / 60000)} minutes, it comes back to you.`
  return h.mode === 'check'
    ? `Paused: ${h.host} is showing a ${h.check.provider} human check that only your owner may answer. ${how} The browser comes back to you by itself the moment the check is done. ${away}`
    : `Paused: your owner has the whole browser (${h.reason}). ${how} It comes back when they press Done. ${away}`
}
export function statusText() {
  // Open is all that is known: the owner may have left it open and gone away (12-01: "on it now" while nobody was there).
  const lines = [linkLive() ? `Standby link: ${ownerUrl()} (${watching() ? 'open on your owner\'s side now' : 'not open on your owner\'s side now'}).` : 'No standby link yet: browser_owner_link makes one.']
  if (live()) {
    const left = secsTo(deadline(current))
    lines.push(`${what(current)} is with your owner now${current.touched ? ' (they are on it)' : ' (they have not touched it yet)'}; ${left > 60 ? `${Math.round(left / 60)} min` : `${left} s`} left. Call browser_wait to wait for it.`)
  }
  else if (last) lines.push(`${what({ ...last, check: { provider: last.provider } })} ${OUTCOME[last.outcome] || last.outcome} ${Math.round((Date.now() - last.at) / 1000)} s ago; the browser is yours. Take a snapshot to see where the page is.`)
  else lines.push('No hand-off so far; the browser is yours.')
  return lines.join('\n')
}

// ---- the page's server -------------------------------------------------------------
let server = null; let port = 0
// The check's box is in viewport coordinates (DOM.getBoxModel), which the
// clicks use too; a screenshot clip is in the document's, so the page's scroll
// offset is added (as Puppeteer does for an element screenshot).
export async function documentClip(c, sessionId, r) {
  const m = await c.call('Page.getLayoutMetrics', {}, sessionId)
  return clipAt(r, m.cssLayoutViewport || m.layoutViewport || {})
}
export const clipAt = (r, viewport) => ({ x: r.x + (viewport.pageX || 0), y: r.y + (viewport.pageY || 0), width: r.w, height: r.h, scale: 1 })

async function ensureServer() {
  if (server) return
  server = http.createServer((req, res) => { onRequest(req, res).catch((err) => { try { res.writeHead(502, { 'content-type': 'text/plain' }); res.end(err.message) } catch {} }) })
  server.on('upgrade', onUpgrade)
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  port = server.address().port
}
const sameToken = (a, b) => { const x = Buffer.from(String(a ?? '')); const y = Buffer.from(String(b ?? '')); return x.length === y.length && timingSafeEqual(x, y) }
const tokenOk = (url) => linkLive() && !!link.token && sameToken(url.searchParams.get('t'), link.token)

function pageHtml() {
  const cfg = JSON.stringify({ agent: agentInfo(), vnc: VNC }).replace(/</g, '\\u003c')
  // Function replacements: the inlined code may contain "$&"-style sequences; RFB (largest) last.
  return ASSETS.html.replace('{{CSS}}', () => ASSETS.css).replace('{{CONFIG}}', () => cfg).replace('{{JS}}', () => ASSETS.js).replace('{{RFB}}', () => (VNC ? ASSETS.rfb : ''))
}
export function stateJson() {
  const h = live() ? current : null
  return {
    phase: h ? h.mode : 'idle', id: h?.id || null, host: h?.host || null, provider: h?.check?.provider || null, reason: h?.reason || null, login: h?.login?.name || null,
    region: h?.mode === 'check' ? (VNC ? h.check.screen : h.check.css) : null, expiresIn: h ? secsTo(deadline(h)) : null, touched: !!h?.touched,
    last, linkExpiresIn: secsTo(link.expires), vnc: VNC, boot: BOOT, agentRev: agentInfo().rev,
  }
}

async function onRequest(req, res) {
  const url = new URL(req.url, 'http://x')
  const deny = (code = 403, text = 'This link has expired or is not valid.') => { res.writeHead(code, { 'content-type': 'text/plain; charset=utf-8' }); res.end(text) }
  if (!url.pathname.startsWith(ROUTE)) return deny(404, 'not found')
  if (!tokenOk(url)) return deny()
  useLink() // the page is open
  const path = url.pathname.slice(ROUTE.length)
  if (path === '' && req.method === 'GET') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }); res.end(pageHtml()); return
  }
  if (path === '/state' && req.method === 'GET') {
    link.lastSeen = Date.now() // the page polls this: the owner is on it
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(stateJson())); return
  }
  if (path === '/frame' && req.method === 'GET') { // screenshot mode
    if (!live()) return deny(409, 'nothing to show')
    // With the live view a check is shown through the filtered VNC stream
    // alone: a screenshot here would be a second way to see the page.
    if (VNC && current.mode === 'check') return deny(403, 'a human check is shown through the live view')
    const c = await cdp(); const p = await c.page(current.tab)
    const r = current.mode === 'check' ? current.check.css : null
    const { data } = await c.call('Page.captureScreenshot', { format: 'jpeg', quality: r ? 70 : 40, optimizeForSpeed: true, ...(r ? { clip: await documentClip(c, p.sessionId, r) } : {}) }, p.sessionId)
    res.writeHead(200, { 'content-type': 'image/jpeg', 'cache-control': 'no-store' }); res.end(Buffer.from(data, 'base64')); return
  }
  if (path === '/input' && req.method === 'POST') {
    let body = ''
    for await (const chunk of req) { body += chunk; if (body.length > 16384) break }
    let ev; try { ev = JSON.parse(body || '{}') } catch { return deny(400, 'bad input') }
    if (!live()) return deny(409, 'nothing to do now')
    const h = current
    // Done and give-up name the hand-off they are for: a late click (or the
    // CLI giving up its login) never ends the one that came after.
    if ((ev.type === 'giveup' || ev.type === 'done' || ev.type === 'here') && ev.id !== h.id) return deny(409, 'that hand-off is over')
    if (ev.type === 'giveup') finish(h, 'declined')
    else if (ev.type === 'done' && h.mode === 'full') finish(h, 'done')
    else if (ev.type === 'here') touched(h.id) // the page saw the owner's pointer or keys
    else if (VNC && h.mode === 'check') return deny(403, 'a human check takes input through the live view')
    else { touched(h.id); try { await input(ev, h.mode === 'check' ? h.check.css : null, h.tab) } catch (err) { return deny(403, err.message) } }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); return
  }
  deny(404, 'not found')
}

// The page's events: a WebSocket the page keeps open while it is open, so a
// hand-off reaches it at once even in a background tab (timers there are
// throttled; sealed's proxy relays WebSocket upgrades but buffers an agent
// service's event stream). An open one means the owner is on the page.
const listeners = new Set()
function pushState() {
  if (!listeners.size) return
  const f = wsFrame(Buffer.from(JSON.stringify(stateJson())), 0x1)
  for (const l of listeners) { try { l.write(f) } catch {} }
}
function onEvents(req, sock, head) {
  sock.write(['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${wsAccept(req.headers['sec-websocket-key'])}`, '', ''].join('\r\n'))
  listeners.add(sock); link.lastSeen = Date.now()
  // A page that answers no ping for a minute (a laptop asleep, a dropped
  // network) is no longer the owner watching: its socket goes.
  let heard = Date.now()
  const ping = setInterval(() => { if (Date.now() - heard > 60000) return close(); useLink(); try { sock.write(wsFrame(Buffer.alloc(0), 0x9)) } catch {} }, 20000)
  const close = () => { clearInterval(ping); if (listeners.delete(sock)) link.lastSeen = Date.now(); sock.destroy() }
  const feed = wsReader((op, payload) => {
    heard = Date.now()
    if (op === 0x8) { close(); return false }
    if (op === 0x9) sock.write(wsFrame(payload, 0xA))
  })
  if (head && head.length) feed(Buffer.from(head))
  sock.on('data', feed); sock.on('close', close); sock.on('error', close)
  sock.write(wsFrame(Buffer.from(JSON.stringify(stateJson())), 0x1))
}

// The live view: the page's noVNC client over a WebSocket, relayed to Xvnc on
// loopback; while a check is on, held to its box (rfbFilter).
const viewers = new Set()
export function closeViewers() { for (const v of [...viewers]) v.close() }
function onUpgrade(req, sock, head) {
  // Node drops its own listener on an upgrade: a reset before this socket
  // is handled (or after it is refused) must not end the server.
  sock.on('error', () => {})
  const url = new URL(req.url, 'http://x')
  if (url.pathname === ROUTE + '/events' && tokenOk(url) && /websocket/i.test(req.headers.upgrade || '') && req.headers['sec-websocket-key']) return onEvents(req, sock, head)
  if (url.pathname !== ROUTE + '/ws' || !VNC || !tokenOk(url) || !live() || !/websocket/i.test(req.headers.upgrade || '') || !req.headers['sec-websocket-key']) {
    sock.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n'); return
  }
  const h = current
  sock.write(['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${wsAccept(req.headers['sec-websocket-key'])}`,
    ...(String(req.headers['sec-websocket-protocol'] || '').split(',').map((s) => s.trim()).includes('binary') ? ['Sec-WebSocket-Protocol: binary'] : []), '', ''].join('\r\n'))
  const vnc = net.connect(VNC_PORT, '127.0.0.1')
  const filter = h.mode === 'check' ? rfbFilter(() => ({ rect: h.check.screen, version: h.check.version }), (b) => vnc.write(b), () => touched(h.id)) : null
  const timer = filter ? setInterval(filter.sync, 300) : null
  let closed = false
  const v = { close() { if (closed) return; closed = true; clearInterval(timer); viewers.delete(v); try { sock.end(wsFrame(Buffer.alloc(0), 0x8)) } catch {} ; sock.destroy(); vnc.destroy() } }
  viewers.add(v)
  const feed = wsReader((op, payload) => {
    if (op === 0x8 || current !== h || !live()) { v.close(); return false } // input only while its hand-off is on
    if (op === 0x9) { sock.write(wsFrame(payload, 0xA)); return }
    if (op === 0x0 || op === 0x1 || op === 0x2) { if (!filter) vnc.write(payload); else if (!filter.push(payload)) { v.close(); return false } }
  })
  if (head && head.length) feed(Buffer.from(head))
  sock.on('data', feed)
  vnc.on('data', (d) => { if (current !== h || !live()) return v.close(); sock.write(wsFrame(d)) })
  for (const s of [sock, vnc]) { s.on('close', () => v.close()); s.on('error', () => v.close()) }
}
