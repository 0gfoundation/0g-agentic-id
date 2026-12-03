// Saved logins. Every new browser context starts with all of them (one
// Playwright storage-state file): the web logins sealed keeps for this agent
// (cred.mjs), installed at start and kept across restarts, and logins saved
// for this sandbox only, under STATE_DIR, for sites the owner has given no
// web login.
//
// A login is a site's cookies and its pages' localStorage. What sealed keeps
// is at most 16 KiB, so a saved login keeps what a login needs: the cookies of
// its sites, and the localStorage items that look like a login (tokens,
// sessions, the user), dropping analytics, consent and caches. Over the cap,
// cookies that are no login go too (analytics and ads first).
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { STATE_DIR } from './config.mjs'
import { cdp } from './cdp.mjs'

const DIR = join(STATE_DIR, 'sessions')
export const STATE_FILE = join(STATE_DIR, 'storage-state.json')
mkdirSync(DIR, { recursive: true, mode: 0o700 })

// ---- which items a login keeps ----------------------------------------------------
export const SAVED_MAX = 16 * 1024 - 160 // sealed's value cap, less its wrapper
const AUTH = /auth|token|session|sess_|user|account|login|jwt|^sb-|credential|identity|access|refresh|id_token|csrf|xsrf|profile|^me$/i
const NOISE = /^(_ga|_gid|_gcl|_fbp|_fbc|rl_|rs_ga|_rdt_|_hp2_|_vis_opt_|_cs_|_mkto_|_gd_|__q_state_|amplitude|mixpanel|mp_|ajs_|_hj|hotjar|intercom|optimizely|segment|datadog|_dd|sentry|ph_|posthog|statsig|launchdarkly|ld:|growthbook|heap|fs_|_uet|__hs|hubspot|cookieconsent|consent|optanon|osano|uc_|_clck|_clsk|clarity|rudder|braze|pendo|loglevel|debug|i18n|theme|ally-|wistia|vwo|_vwo|__stripe_mid|__stripe_sid)/i
const AUTH_ITEM_MAX = 8 * 1024
const OTHER_ITEM_MAX = 1024

export const covers = (sites, host) => { const h = String(host || '').toLowerCase().replace(/^\./, '').replace(/\.$/, ''); return sites.some((s) => h === s || h.endsWith('.' + s)) }
// A cookie the browser sends to one of sites: one of a site or a host under
// it, or a domain cookie of a parent of a site (a login kept on .slack.com for
// app.slack.com), never of a bare top-level name. sealed checks the same
// (credentials/browser.go cookieCovers).
export const coversCookie = (sites, domain) => {
  const d = String(domain || '').toLowerCase().replace(/\.$/, '')
  if (covers(sites, d)) return true
  return d.startsWith('.') && d.slice(1).includes('.') && sites.some((s) => s.endsWith(d))
}
const size = (o) => Buffer.byteLength(JSON.stringify(o))

// A saved login as the live browser has it now (both filtered), or null
// when it is not to be renewed. Cookies are the live ones; each origin's
// storage is the live one where a page of it is open, the saved one
// otherwise (an origin with no page open is not read). Renewed: a cookie or
// storage item with another value or added (cookies that change by
// themselves do not count: analytics, a CDN's or load balancer's), or
// cookies living longer by a day or more once the save is six hours old.
// Never when the live login lacks a cookie or a login item the saved one has
// (the site logged out, or the live browser lost it): the saved login stays.
const cookieKey = (c) => `${c.name}\u0000${c.domain}\u0000${c.path}`
const BY_ITSELF = /^(__cf_bm|_cfuvid|cf_clearance|__cflb|AWSALB|AWSALBCORS|AWSALBTG|AWSALBTGCORS|AWSELB|ak_bmsc|bm_sv|bm_mi|bm_sz|incap_ses_|visid_incap_|nlbi_|ARRAffinity|ARRAffinitySameSite|SERVERID|JSESSIONID_LB)/i
// An HttpOnly cookie is the server's, whatever its name (sentrysid is Sentry's own login).
const matters = (c) => !BY_ITSELF.test(c.name) && (c.httpOnly || !NOISE.test(c.name))
export function renewedState(saved, live, now = Date.now(), savedAtMs = 0) {
  const live_ = new Map(live.origins.map((o) => [o.origin, o]))
  const liveCookies = new Set(live.cookies.map(cookieKey))
  if (saved.cookies.some((c) => matters(c) && !liveCookies.has(cookieKey(c)))) return null
  for (const o of saved.origins) {
    const l = live_.get(o.origin)
    if (l && o.localStorage.some((i) => AUTH.test(i.name) && !l.localStorage.some((x) => x.name === i.name))) return null
  }
  const origins = [...saved.origins.map((o) => live_.get(o.origin) || o), ...live.origins.filter((o) => !saved.origins.some((s) => s.origin === o.origin))]
  const next = { cookies: live.cookies, origins }
  const sig = (st) => JSON.stringify([
    st.cookies.filter(matters).map((c) => [cookieKey(c), c.value]).sort(),
    st.origins.map((o) => [o.origin, o.localStorage.map((i) => [i.name, i.value]).sort()]).sort(),
  ])
  if (sig(next) !== sig(saved)) return next
  const was = new Map(saved.cookies.map((c) => [cookieKey(c), c.expires]))
  const longer = next.cookies.some((c) => c.expires > 0 && was.get(cookieKey(c)) > 0 && c.expires - was.get(cookieKey(c)) >= 86400)
  return longer && now - savedAtMs >= 6 * 3600 * 1000 ? next : null
}

// The part of state a login of sites keeps, within max bytes: { state, dropped, bytes }.
// Over the cap, in this order until it fits: analytics, ads and consent cookies and
// a CDN's or load balancer's (the site sets them again); localStorage items that do
// not look like a login, the largest first; cookies a page's script set (not
// HttpOnly) whose name does not look like a login, the longest-lived first
// (tracking IDs live for a year, a login's own for the session or days); then the
// login's own localStorage items, the largest first. HttpOnly cookies and cookies
// named like a login always stay.
const lifeOf = (c) => (c.expires > 0 ? c.expires : 0)
export function filterState(state, sites, max = SAVED_MAX) {
  let cookies = (state.cookies || []).filter((c) => c.name && coversCookie(sites, c.domain)) // a nameless cookie is no login (sealed takes none)
  const items = [] // { origin, name, value, auth }
  for (const o of state.origins || []) {
    let host; try { const u = new URL(o.origin); if (u.protocol !== 'https:') continue; host = u.hostname } catch { continue }
    if (!covers(sites, host)) continue
    for (const it of o.localStorage || []) items.push({ origin: o.origin, name: it.name, value: it.value, auth: AUTH.test(it.name) && !NOISE.test(it.name) })
  }
  const dropped = []
  let keep = items.filter((it) => {
    const ok = !NOISE.test(it.name) && it.value.length <= (it.auth ? AUTH_ITEM_MAX : OTHER_ITEM_MAX)
    if (!ok) dropped.push(it.name)
    return ok
  })
  const build = () => {
    const origins = new Map()
    for (const it of keep) { if (!origins.has(it.origin)) origins.set(it.origin, []); origins.get(it.origin).push({ name: it.name, value: it.value }) }
    return { cookies, origins: [...origins].map(([origin, localStorage]) => ({ origin, localStorage })) }
  }
  let out = build()
  if (size(out) > max) {
    const bigFirst = (a, b) => b.value.length - a.value.length
    const noise = (c) => BY_ITSELF.test(c.name) || (!c.httpOnly && NOISE.test(c.name))
    const queue = [
      ...cookies.filter(noise).sort(bigFirst).map((cookie) => ({ cookie })),
      ...keep.filter((it) => !it.auth).sort(bigFirst).map((item) => ({ item })),
      ...cookies.filter((c) => !noise(c) && !c.httpOnly && !AUTH.test(c.name)).sort((a, b) => lifeOf(b) - lifeOf(a) || bigFirst(a, b)).map((cookie) => ({ cookie })),
      ...keep.filter((it) => it.auth).sort(bigFirst).map((item) => ({ item })),
    ]
    while (size(out) > max && queue.length) {
      const { cookie, item } = queue.shift()
      if (cookie) cookies = cookies.filter((c) => c !== cookie)
      else keep = keep.filter((it) => it !== item)
      dropped.push(cookie ? cookie.name : item.name)
      out = build()
    }
  }
  if (size(out) > max) throw new Error(`the login's own cookies (HttpOnly, or named like a login) are ${size(out)} bytes, over the ${max} sealed keeps`)
  if (!cookies.length && !keep.length) throw new Error(`no cookies or storage of ${sites.join(', ')} in this browser: log in first`)
  return { state: out, dropped, bytes: size(out) }
}

// ---- the storage-state file every new context starts with ------------------------
const webLogins = new Map() // web login name -> { sites, state, savedAt, by }
// Each web login's generation, bumped when it is dropped: a save of it that
// was under way when it went (its answer awaited) must not put it back.
const generations = new Map()
export const webLoginGeneration = (name) => generations.get(name) || 0
export const webLoginState = (name) => webLogins.get(name)
export const webLoginNames = () => [...webLogins.keys()]
// gen: the generation the caller started at; a newer one means the login was dropped meanwhile.
export function setWebLogin(name, v, gen = webLoginGeneration(name)) { if (gen !== webLoginGeneration(name)) return false; webLogins.set(name, v); writeStateFile(); return true }
export function dropWebLogin(name) { generations.set(name, webLoginGeneration(name) + 1); const v = webLogins.get(name); webLogins.delete(name); writeStateFile(); return v }

export function listSessions() {
  const out = []
  for (const f of readdirSync(DIR).filter((f) => f.endsWith('.json'))) {
    try { out.push({ name: f.slice(0, -5), ...JSON.parse(readFileSync(join(DIR, f), 'utf8')) }) } catch {}
  }
  return out
}
// The cookies a new browser context starts with (the storage-state file), as DevTools would list them.
export function stateFileCookies() {
  try { return JSON.parse(readFileSync(STATE_FILE, 'utf8')).cookies || [] } catch { return [] }
}
export function writeStateFile() {
  const cookies = new Map(); const origins = new Map()
  // A web login sealed keeps wins over a sandbox-only save of the same cookie or item.
  for (const s of [...listSessions(), ...[...webLogins.values()].map((w) => w.state)]) {
    for (const c of s.cookies || []) cookies.set(`${c.name}\u0000${c.domain}\u0000${c.path}`, c)
    for (const o of s.origins || []) {
      const had = (origins.get(o.origin)?.localStorage || []).filter((x) => !o.localStorage.some((y) => y.name === x.name))
      origins.set(o.origin, { origin: o.origin, localStorage: [...had, ...o.localStorage] })
    }
  }
  writeFileSync(STATE_FILE, JSON.stringify({ cookies: [...cookies.values()], origins: [...origins.values()] }), { mode: 0o600 })
}
writeStateFile()

// ---- reading and clearing the live browser's login -------------------------------
const siteOf = (host) => { const parts = host.split('.'); return parts.length <= 2 ? host : parts.slice(-2).join('.') }
const asStateCookie = (ck) => ({ name: ck.name, value: ck.value, domain: ck.domain, path: ck.path, expires: ck.session ? -1 : ck.expires, httpOnly: ck.httpOnly, secure: ck.secure, sameSite: ck.sameSite || 'Lax' })

// The agent's browser context's cookies (every site).
export async function allCookies() {
  const c = await cdp(); const p = await c.page()
  const { cookies } = await c.call('Storage.getCookies', p.browserContextId ? { browserContextId: p.browserContextId } : {})
  return cookies
}

// What the live browser holds for sites: their cookies, and the
// localStorage of every open page on them.
export async function captureState(sites) {
  const c = await cdp(); const p = await c.page()
  const cookies = (await allCookies()).filter((ck) => coversCookie(sites, ck.domain)).map(asStateCookie)
  const origins = new Map()
  for (const t of p.targetInfos.filter((t) => t.type === 'page')) {
    let u; try { u = new URL(t.url) } catch { continue }
    if (u.protocol !== 'https:' || !covers(sites, u.hostname) || origins.has(u.origin)) continue
    try {
      const { sessionId } = await c.call('Target.attachToTarget', { targetId: t.targetId, flatten: true })
      const { result } = await c.call('Runtime.evaluate', { expression: 'JSON.stringify(Object.entries(localStorage))', returnByValue: true }, sessionId)
      await c.call('Target.detachFromTarget', { sessionId }).catch(() => {})
      origins.set(u.origin, JSON.parse(result.value || '[]').map(([name, value]) => ({ name, value })))
    } catch {}
  }
  return { cookies, origins: [...origins].map(([origin, localStorage]) => ({ origin, localStorage })) }
}

// Put a login state into the live browser: its cookies (a cookie for a host,
// with no leading dot, stays that host's), and its localStorage on the open
// pages of those origins; new contexts take all of it from the storage-state
// file. -> false when no browser is open (nothing to put it in).
// A storage-state cookie as DevTools sets it: a cookie for a host (no leading dot) stays that host's.
const cookieParam = (ck) => ({
  name: ck.name, value: ck.value, path: ck.path, secure: ck.secure, httpOnly: ck.httpOnly, sameSite: ck.sameSite,
  ...(ck.domain.startsWith('.') ? { domain: ck.domain } : { url: `https://${ck.domain}${ck.path}` }), ...(ck.expires > 0 ? { expires: ck.expires } : {}),
})
// Put cookies (DevTools' own, as read before) back into the live browser.
export async function restoreCookies(list) {
  if (!list.length) return
  const c = await cdp(); const p = await c.page()
  await c.call('Storage.setCookies', { cookies: list.map((ck) => cookieParam(asStateCookie(ck))), ...(p.browserContextId ? { browserContextId: p.browserContextId } : {}) })
}
export async function installState(st) {
  let c, p; try { c = await cdp(); p = await c.page() } catch { return false }
  const cookies = st.cookies.map(cookieParam)
  if (cookies.length) await c.call('Storage.setCookies', { cookies, ...(p.browserContextId ? { browserContextId: p.browserContextId } : {}) })
  for (const t of p.targetInfos.filter((t) => t.type === 'page')) {
    let origin; try { origin = new URL(t.url).origin } catch { continue }
    const o = st.origins.find((x) => x.origin === origin)
    if (!o || !o.localStorage.length) continue
    try {
      const { sessionId } = await c.call('Target.attachToTarget', { targetId: t.targetId, flatten: true })
      await c.call('Runtime.evaluate', { expression: `for (const [k, v] of ${JSON.stringify(o.localStorage.map((x) => [x.name, x.value]))}) localStorage.setItem(k, v)` }, sessionId)
      await c.call('Target.detachFromTarget', { sessionId }).catch(() => {})
    } catch {}
  }
  return true
}

// Delete cookies from the live browser; -> the hosts they were for.
export async function deleteCookies(list) {
  if (!list.length) return []
  const c = await cdp(); const p = await c.page()
  for (const ck of list) await c.call('Network.deleteCookies', { name: ck.name, domain: ck.domain, path: ck.path }, p.sessionId).catch(() => {})
  return [...new Set(list.map((ck) => ck.domain.replace(/^\./, '')))]
}

// The live browser forgets its login to sites (a web login disconnected):
// their cookies, and the localStorage of `origins` (the login's) and of every
// page of the sites open now. A parent's domain cookie that `keep` (the
// sites of the other saved logins) also takes stays, and so does storage of
// their origins: their logins go on.
export async function forgetSites(sites, origins = [], keep = []) {
  const gone = (d) => covers(sites, d) || (coversCookie(sites, d) && !coversCookie(keep, d))
  let hosts
  try { hosts = await deleteCookies((await allCookies()).filter((ck) => gone(ck.domain))) } catch { return [] } // no browser open: nothing to forget
  try {
    const c = await cdp(); const p = await c.page()
    const ours = (host) => covers(sites, host) && !covers(keep, host)
    const all = new Set(origins.filter((o) => { try { const u = new URL(o); return u.protocol === 'https:' && ours(u.hostname) } catch { return false } }))
    for (const t of p.targetInfos.filter((t) => t.type === 'page')) { try { const u = new URL(t.url); if (u.protocol === 'https:' && ours(u.hostname)) all.add(u.origin) } catch {} }
    // On the page's session: the browser's own connection cannot reach the
    // storage of Playwright's context (an internal error).
    for (const origin of all) await c.call('Storage.clearDataForOrigin', { origin, storageTypes: 'local_storage' }, p.sessionId).catch(() => {})
  } catch {}
  return hosts
}

// ---- sandbox-only saves ------------------------------------------------------------
export async function saveSession(name, domains) {
  if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(String(name))) throw new Error('name must be lowercase letters, digits, . _ -')
  const c = await cdp(); const p = await c.page()
  const pageUrl = new URL(p.url)
  if (!/^https?:$/.test(pageUrl.protocol)) throw new Error(`the open page (${p.url}) is not a website`)
  const keep = (domains && domains.length ? domains : [siteOf(pageUrl.hostname)]).map((d) => d.replace(/^\./, '').toLowerCase())
  const st = await captureState(keep)
  const file = join(DIR, `${name}.json`)
  writeFileSync(file, JSON.stringify({ savedAt: new Date().toISOString(), site: keep, ...st }), { mode: 0o600 })
  writeStateFile()
  return { cookies: st.cookies.length, keys: st.origins.reduce((n, o) => n + o.localStorage.length, 0), site: keep, origin: st.origins.map((o) => o.origin).join(', ') || pageUrl.origin, bytes: statSync(file).size }
}
// Every sandbox-only save goes (the owner changed).
export function forgetSessions() {
  for (const f of readdirSync(DIR).filter((f) => f.endsWith('.json'))) { try { unlinkSync(join(DIR, f)) } catch {} }
  writeStateFile()
}
export function deleteSession(name) {
  const f = join(DIR, `${String(name).replace(/[^a-z0-9._-]/g, '')}.json`)
  if (!existsSync(f)) return false
  unlinkSync(f); writeStateFile(); return true
}
