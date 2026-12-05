// Web logins (cred.mjs): installing them at start, saving the agent's login
// into one, and the owner's own login on the standby page.
//
// The owner's login: `cred <agent> connect <name>` makes sealed send a
// browser_login event; this browser answers with its standby link (sealed
// takes only a link on the agent's public address) and hands itself over
// whole, on a new tab at the site. When the owner presses Done, it clears the
// cookies other sites set meanwhile (an identity provider's: logging in with
// Google must not leave the agent logged in to Google), saves the login of
// the entry's sites, and closes the tab. Only the login is kept, never what
// the owner typed.
//
// Or the owner logs in on their own computer: the CLI opens a browser there,
// and sends that browser's login of the sites to sealed, sealed to this agent
// and signed by the owner; sealed checks and saves it as the owner's and says
// so ("browser_saved"): this browser installs it and the hand-off ends as with
// Done. The password never reaches this browser.
//
// However an owner login ends, what it did to other sites' cookies is undone
// (an identity provider's go); when it ends without a login kept (given up,
// expired), every cookie is put back as it was before it, the site's too.
import { RENEW_MS, STATE_DIR, log, sleep, withTimeout } from './config.mjs'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { cdp } from './cdp.mjs'
import { answerLogin, credAvailable, events, ownerOf, revealLogin, saveLogin, webLogins } from './cred.mjs'
import { ensureOwnerLink, finish, handoff, live, ownerChanged, startFull } from './owner.mjs'
import { allCookies, captureState, coversCookie, deleteCookies, dropWebLogin, filterState, forgetSessions, forgetSites, installState, renewedState, restoreCookies, setWebLogin, stateFileCookies, webLoginGeneration, webLoginNames, webLoginState } from './sessions.mjs'

let callTool = null
export const setToolCaller = (f) => { callTool = f }

// Install every web login sealed holds into the storage-state file, before
// the first browser context is made.
export async function loadWebLogins() {
  if (!credAvailable()) return []
  const out = []
  for (const e of await webLogins()) {
    if (!e.logged_in_at) continue
    try {
      const v = await revealLogin(e.name)
      if (!v) continue
      setWebLogin(e.name, { sites: e.sites, ...v })
      out.push(e.name)
    } catch (err) { log(`web login ${e.name}: ${err.message}`) }
  }
  if (out.length) log(`web logins installed: ${out.join(', ')}`)
  return out
}

// Whose agent this is, kept in STATE_DIR: what this server keeps across its
// own restarts (the standby link, sandbox-only logins) is a previous owner's
// when the owner changed while it was not running. -> 'same' | 'changed' |
// 'unknown' (none was kept) | 'unreadable' (sealed did not say; ask again).
const OWNER_FILE = join(STATE_DIR, 'owner')
export async function checkOwner() {
  const now = await ownerOf().catch(() => null)
  if (!now) return 'unreadable'
  let was = ''; try { was = readFileSync(OWNER_FILE, 'utf8').trim() } catch {}
  try { writeFileSync(OWNER_FILE, now, { mode: 0o600 }) } catch {}
  if (was === now) return 'same'
  if (was) { ownerChanged(); forgetSessions(); log('the owner changed while this server was not running: the standby link and sandbox-only logins are gone') }
  return was ? 'changed' : 'unknown'
}

// Save the live browser's login to the web login name: { entry, kept, dropped, cookies, keys }.
export async function saveToWebLogin(entry, { login, cleared } = {}) {
  const gen = webLoginGeneration(entry.name)
  const f = filterState(await captureState(entry.sites), entry.sites)
  const info = await saveLogin(entry.name, f.state, { login, cleared })
  setWebLogin(entry.name, { sites: entry.sites, state: f.state, savedAt: info.logged_in_at, by: info.saved_by }, gen)
  return { info, bytes: f.bytes, dropped: f.dropped, cookies: f.state.cookies.length, keys: f.state.origins.reduce((n, o) => n + o.localStorage.length, 0) }
}

const cookieKey = (ck) => `${ck.name}\u0000${ck.domain}\u0000${ck.path}`

// Saved logins kept up to date: a site rotates a token or renews its session
// as the agent uses it, and a restart must not bring back what it replaced
// (a refresh token used twice can end the whole session). Not while a
// hand-off is on (a login half done), nor when the browser has nothing of
// the sites (no browser open, or logged out there: the saved login stays).
export async function renewWebLogins() {
  if (live()) return
  for (const name of webLoginNames()) {
    const w = webLoginState(name)
    if (!w?.state) continue
    const gen = webLoginGeneration(name)
    const savedAt = w.savedAt ?? w.saved_at ?? 0
    let next
    try {
      const f = filterState(await captureState(w.sites), w.sites)
      const merged = renewedState(w.state, f.state, Date.now(), 1000 * savedAt)
      if (!merged) continue
      next = filterState(merged, w.sites).state // within what sealed keeps
    } catch { continue }
    try {
      const info = await saveLogin(name, next, { renew: true, base: savedAt })
      setWebLogin(name, { sites: w.sites, state: next, savedAt: info.logged_in_at, by: info.saved_by }, gen)
      log(`web login ${name}: renewed (the site changed its login)`)
    } catch (err) {
      log(`web login ${name}: not renewed: ${err.message}`)
      // A newer login took its place: take that one, to renew from.
      if (/changed|newer login/.test(err.message)) {
        try { const v = await revealLogin(name); if (v) setWebLogin(name, { sites: w.sites, savedAt: v.saved_at, ...v }, gen) } catch {}
      }
    }
  }
}
export function startRenewing() { if (credAvailable()) setInterval(() => { renewWebLogins().catch(() => {}) }, RENEW_MS).unref() }

async function ownerLogin(ev) {
  const { login, name, sites } = ev
  const end = (ended) => answerLogin(login, { ended }).catch(() => {})
  if (live()) return end('busy')
  // sealed takes the link only on the agent's public address (AGENT_PUBLIC_URL).
  const { url } = await ensureOwnerLink()
  try { await answerLogin(login, { url }) } catch (err) { log(`owner login ${name}: ${err.message}`); return }
  // The cookies before, so that what the login did can be undone after; with
  // no browser open yet, the ones the browser will open with (the saved logins).
  let before
  try { before = new Map((await allCookies()).map((ck) => [cookieKey(ck), ck])) } catch { before = new Map(stateFileCookies().map((ck) => [cookieKey(ck), ck])) }
  // A tab at the site in the agent's own context; with no browser open yet,
  // Playwright opens it (with the saved logins).
  let tab = null
  const site = `https://${sites[0]}/`
  try {
    const c = await cdp(); const p = await c.page()
    tab = (await c.call('Target.createTarget', { url: site, ...(p.browserContextId ? { browserContextId: p.browserContextId } : {}) })).targetId
  } catch {
    try { await callTool?.('browser_navigate', { url: site }) } catch (err) { log(`owner login ${name}: cannot open ${site}: ${err.message}`) }
  }
  let h
  try {
    h = await startFull(`Log in to ${sites.join(', ')} for your agent, then press Done. Only the login is kept, never your password.`, sites[0], { login: { id: login, name, sites } }, tab || '')
  } catch (err) {
    log(`owner login ${name}: ${err.message}`)
    if (tab) { try { await (await cdp()).call('Target.closeTarget', { targetId: tab }) } catch {} }
    return end('busy')
  }
  h.onEnd = async (outcome) => {
    try {
      // What the login did is undone (cookies it set go, ones it changed or
      // removed come back as they were): to other sites' cookies always (an
      // identity provider's), to the site's when the login is not kept.
      // A login disconnected meanwhile: its sites' cookies are being forgotten, not put back.
      const kept = outcome === 'done'
      const siteToo = !kept && !h.forgotten
      let cleared = []
      try {
        const now = await allCookies()
        const scope = (ck) => siteToo || !coversCookie(sites, ck.domain)
        const nowKeys = new Set(now.map(cookieKey))
        const changed = now.filter((ck) => before.get(cookieKey(ck))?.value !== ck.value && scope(ck))
        cleared = await deleteCookies(changed.filter((ck) => !before.has(cookieKey(ck))))
        await restoreCookies([...changed.filter((ck) => before.has(cookieKey(ck))).map((ck) => before.get(cookieKey(ck))),
          ...[...before.values()].filter((ck) => !nowKeys.has(cookieKey(ck)) && scope(ck))])
      } catch (err) { log(`owner login ${name}: not all undone: ${err.message}`) }
      if (!kept) {
        if (cleared.length) log(`owner login ${name}: ${outcome}; undone (cleared ${cleared.join(', ')})`)
        return void (await end(outcome))
      }
      if (h.uploaded) return // saved already, from the owner's own browser
      const r = await saveToWebLogin({ name, sites }, { login, cleared })
      log(`owner login ${name}: saved ${r.cookies} cookies, ${r.keys} storage items (${r.bytes} bytes)${cleared.length ? `; cleared ${cleared.join(', ')}` : ''}`)
    } catch (err) {
      log(`owner login ${name}: not saved: ${err.message}`)
      await end(/log in first/.test(err.message) ? 'no_login' : 'save_failed')
    } finally {
      if (tab) { try { await (await cdp()).call('Target.closeTarget', { targetId: tab }) } catch {} }
    }
  }
}

// The owner's login from their own browser, which sealed saved: installed in
// the live browser, and the hand-off of that owner login ends as with Done.
async function installPushed({ name, login, sites }) {
  const gen = webLoginGeneration(name)
  const v = await revealLogin(name)
  if (!v || !setWebLogin(name, { sites, savedAt: v.saved_at, ...v }, gen)) return
  const open = await installState(v.state).catch((err) => { log(`web login ${name}: not put into the open browser: ${err.message}`); return false })
  const h = handoff()
  if (live() && h.mode === 'full' && h.login && (login ? h.login.id === login : h.login.name === name)) { h.uploaded = true; finish(h, 'done') }
  log(`web login ${name}: the owner's login from their own browser is installed${open ? '' : ' (no browser open: the next one starts with it)'}`)
}

// sealed's events: owner logins, and web logins removed (the browser forgets them).
export async function startWebLogins() {
  if (!credAvailable()) return
  let after = 0
  try { after = (await events(0, 0)).reduce((m, e) => Math.max(m, e.seq), 0) } catch (err) { log(`credential events: ${err.message}`) }
  for (;;) {
    let list
    try { list = await events(after, 30) } catch { await sleep(5000); continue }
    for (const e of list) {
      after = Math.max(after, e.seq)
      try {
        if (e.type === 'browser_login' && e.login && Array.isArray(e.sites)) await withTimeout(ownerLogin(e), 30000)
        else if (e.type === 'browser_saved' && Array.isArray(e.sites)) await withTimeout(installPushed(e), 30000)
        else if (e.type === 'entry_removed') {
          // An owner login to it on the standby page ends: a Done must not bring it back.
          const h = handoff()
          if (live() && h.login?.name === e.name) { h.forgotten = true; finish(h, 'declined', 'the web login was disconnected') }
          if (webLoginState(e.name)) {
            const w = dropWebLogin(e.name)
            // The owner's other web logins (sites they defined; a sandbox-only save's are the agent's pick).
            const keep = webLoginNames().flatMap((n) => webLoginState(n)?.sites || [])
            const hosts = await forgetSites(w.sites, (w.state?.origins || []).map((o) => o.origin), keep)
            log(`web login ${e.name} disconnected: the browser forgot it${hosts.length ? ` (${hosts.join(', ')})` : ''}`)
          }
        } else if (e.type === 'cleared') {
          // The owner changed: nothing of the previous owner's stays. Their
          // standby link and hand-off end, their web logins go, and so does
          // the browser as it was (logins made in it, sandbox-only saves):
          // the next page opens in a new context from the state file.
          ownerChanged()
          for (const name of webLoginNames()) dropWebLogin(name)
          forgetSessions()
          await checkOwner() // the new owner, for this server's next start
          try { await callTool?.('browser_close', {}) } catch {}
        }
      } catch (err) { log(`credential event ${e.type}: ${err.message}`) }
    }
  }
}
