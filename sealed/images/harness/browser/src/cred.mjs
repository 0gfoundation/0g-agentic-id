// sealed's credential sockets, for web logins: an entry of the owner's
// credential set (`browser: {sites}`) that keeps this browser's login to
// those sites. sealed seals it to the agent and writes it back, so a restart
// or a new sandbox starts logged in; it is revealed to this browser without
// asking (the browser holds the cookies anyway). The owner starts a login of
// their own with `cred <agent> connect`: sealed sends a browser_login event,
// this browser answers with its standby link and hands itself over.
import http from 'node:http'
import { CRED_REVEAL_SOCK, CRED_SOCK } from './config.mjs'

export const credAvailable = () => !!CRED_SOCK

function call(sock, method, path, body, timeoutMs = 15000) {
  return new Promise((res, rej) => {
    const data = body === undefined ? undefined : JSON.stringify(body)
    const r = http.request({ socketPath: sock, method, path, timeout: timeoutMs, headers: data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {} }, (resp) => {
      let s = ''; resp.setEncoding('utf8'); resp.on('data', (d) => { s += d }); resp.on('end', () => {
        let json = null; try { json = JSON.parse(s) } catch {}
        res({ status: resp.statusCode, json })
      })
    })
    r.on('timeout', () => r.destroy(new Error(`${method} ${path} timed out`)))
    r.on('error', rej); if (data) r.write(data); r.end()
  })
}
const failed = (r, what) => {
  const e = new Error(`${what}: ${r.json?.message || `HTTP ${r.status}`}`)
  e.code = r.json?.code; e.status = r.status
  return e
}

// Whose agent this is (an address), or null when sealed does not know yet.
export async function ownerOf() {
  if (!CRED_SOCK) return null
  const r = await call(CRED_SOCK, 'GET', '/credentials/owner')
  return r.status === 200 && typeof r.json?.owner === 'string' ? r.json.owner.toLowerCase() : null
}

// The web logins: [{ name, sites, logged_in_at?, saved_by?, status? }]
export async function webLogins() {
  if (!CRED_SOCK) return []
  const r = await call(CRED_SOCK, 'GET', '/credentials')
  if (r.status !== 200 || !Array.isArray(r.json)) throw failed(r, 'list credentials')
  return r.json.filter((e) => e.use === 'browser' && Array.isArray(e.sites))
}

// A web login's saved state ({cookies, origins}), with when and by whom; null when none.
export async function revealLogin(name) {
  const r = await call(CRED_REVEAL_SOCK, 'POST', '/credentials/reveal', { name, reason: 'the browser installs its saved login' })
  if (r.status === 404 && r.json?.code === 'awaiting_login') return null
  if (r.status !== 200) throw failed(r, `read web login ${name}`)
  const v = JSON.parse(r.json.value)
  return { state: v.state, savedAt: v.saved_at, by: v.by }
}

// Keep state as the web login name's; login names the owner login it ends.
// renew: the site changed the login saved at base (its saved_at); no new login: who logged in, and when, stay.
export async function saveLogin(name, state, { login, cleared, renew, base } = {}) {
  const r = await call(CRED_SOCK, 'POST', '/credentials/browser', { name, state, ...(login ? { login } : {}), ...(cleared?.length ? { cleared } : {}), ...(renew ? { renew: true, base } : {}) })
  if (r.status !== 200) throw failed(r, `save web login ${name}`)
  return r.json
}

// Answer an owner login: the standby link, or how it ended without a save.
export async function answerLogin(login, { url, ended }) {
  const r = await call(CRED_SOCK, 'POST', '/credentials/browser/handoff', { login, ...(url ? { url } : { ended }) })
  if (r.status !== 200) throw failed(r, 'answer the owner login')
}

// sealed's events after seq, waiting up to wait seconds for one.
export async function events(after, wait) {
  const r = await call(CRED_SOCK, 'GET', `/events?after=${after}&wait=${wait}`, undefined, (wait + 15) * 1000)
  if (r.status !== 200 || !Array.isArray(r.json)) throw failed(r, 'credential events')
  return r.json
}
