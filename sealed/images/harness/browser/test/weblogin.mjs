// Web logins end to end, against sealed's own credential code: sealed's test
// TestServeSocketsForBrowserE2E serves the credential sockets with a web
// login "web" for example.com (and ctl.sock for what the owner does), this
// script runs the server as an MCP server and plays the agent and the owner.
// The site is the real https://example.com; a "login" is cookies and
// localStorage set on it with DevTools, as a site would set them.
//
//   sealed: CGO_ENABLED=0 GOARCH=amd64 go test -c -o credsock.test ./internal/credentials/
//   then, in the sandbox-like container (test/README.md):
//   CREDSOCK=/path/credsock.test node test/weblogin.mjs [vnc]
import { spawn } from 'node:child_process'
import http from 'node:http'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const here = new URL('.', import.meta.url).pathname
const VNC = process.argv[2] === 'vnc'
const ENTRY = process.env.BL_ENTRY || here + '../src/main.mjs'
const SOCKS = mkdtempSync(join(tmpdir(), 'credsock-'))
const ok = (c, m) => { console.log((c ? 'PASS ' : 'FAIL ') + m); if (!c) process.exitCode = 1 }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(f, ms, step = 300) { const end = Date.now() + ms; for (;;) { const v = await f().catch(() => null); if (v || Date.now() > end) return v; await sleep(step) } }

// ---- sealed's side ----
const sealed = spawn(process.env.CREDSOCK, ['-test.run', '^TestServeSocketsForBrowserE2E$', '-test.v'], { env: { ...process.env, SEALED_CRED_E2E_DIR: SOCKS }, stdio: ['ignore', 'inherit', 'inherit'] })
await until(async () => existsSync(join(SOCKS, 'ctl.sock')), 10000)
function sock(name, method, path, body) {
  return new Promise((res, rej) => {
    const data = body === undefined ? undefined : JSON.stringify(body)
    const r = http.request({ socketPath: join(SOCKS, name), method, path, headers: data ? { 'content-type': 'application/json' } : {} }, (resp) => {
      let s = ''; resp.on('data', (d) => { s += d }); resp.on('end', () => { try { res({ status: resp.statusCode, json: JSON.parse(s) }) } catch { res({ status: resp.statusCode, json: null }) } })
    })
    r.on('error', rej); if (data) r.write(data); r.end()
  })
}
const ctl = (method, path, body) => sock('ctl.sock', method, path, body)
const entry = async () => (await ctl('GET', '/list')).json.find((e) => e.name === 'web')
const reveal = async () => { const r = await sock('reveal.sock', 'POST', '/credentials/reveal', { name: 'web' }); return r.status === 200 ? JSON.parse(r.json.value) : null }

// ---- the server under test ----
let p = null; let buf = ''; const w = new Map(); let id = 0
function start(state) {
  const env = { ...process.env, BROWSER_LIVE_STATE_DIR: state, SEAL_CRED_SOCKET: join(SOCKS, 'cred.sock'), SEAL_CRED_REVEAL_SOCKET: join(SOCKS, 'reveal.sock') }
  env.BROWSER_LIVE_RENEW_MS = '1500' // saved logins checked against the live browser every 1.5 s here
  if (VNC) env.BROWSER_LIVE_CHROMIUM = process.env.CHROMIUM || '/usr/lib/chromium/chromium'
  else { env.BROWSER_LIVE_CHROMIUM = process.env.CHROMIUM || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'; env.BROWSER_LIVE_NO_VNC = '1' }
  delete env.SEAL_SIGN_SOCK; delete env.AGENT_PUBLIC_URL
  p = spawn(process.execPath, [ENTRY], { env, stdio: ['pipe', 'pipe', 'pipe'] })
  p.stderr.on('data', (d) => { for (const l of String(d).split('\n')) if (/browser-live /.test(l) && !/credential CA/.test(l)) console.log('   [server]', l.trim()) })
  buf = ''
  p.stdout.setEncoding('utf8')
  p.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); try { const m = JSON.parse(l); w.get(m.id)?.(m); w.delete(m.id) } catch {} } })
}
const stop = async () => { const q = p; if (!q || q.exitCode !== null || q.signalCode !== null) return; await new Promise((r) => { q.on('exit', r); q.kill('SIGTERM') }) }
const rpc = (method, params) => new Promise((res) => { const n = ++id; w.set(n, res); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n') })
const tool = async (name, args = {}) => { const r = await rpc('tools/call', { name, arguments: args }); return { err: !!r.result?.isError, t: (r.result?.content || []).map((c) => c.text || '').join('\n') } }
const init = () => rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } })

// ---- DevTools, for what a site (and the owner on it) would do ----
const CDP_PORT = 9339
async function devtools() {
  const v = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).json()
  const ws = new WebSocket(v.webSocketDebuggerUrl); const pend = new Map(); let n = 0
  await new Promise((r) => { ws.onopen = r })
  ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id) } }
  const call = (method, params = {}, sessionId) => new Promise((res, rej) => { const k = ++n; pend.set(k, (m) => (m.error ? rej(new Error(m.error.message)) : res(m.result))); ws.send(JSON.stringify({ id: k, method, params, ...(sessionId ? { sessionId } : {}) })) })
  const pageOn = async (host) => {
    const { targetInfos } = await call('Target.getTargets')
    const t = targetInfos.filter((x) => x.type === 'page' && x.url.includes(host)).at(-1)
    if (!t) return null
    const { sessionId } = await call('Target.attachToTarget', { targetId: t.targetId, flatten: true })
    return { ...t, sessionId, eval: async (expression) => (await call('Runtime.evaluate', { expression, returnByValue: true }, sessionId)).result.value }
  }
  return { ws, call, pageOn, close: () => ws.close() }
}
async function cookieNames(d) {
  const { targetInfos } = await d.call('Target.getTargets')
  const t = targetInfos.find((x) => x.type === 'page')
  const { cookies } = await d.call('Storage.getCookies', t?.browserContextId ? { browserContextId: t.browserContextId } : {})
  return cookies.map((c) => `${c.name}@${c.domain.replace(/^\./, '')}`)
}
const big = 'x'.repeat(30000)
// The owner's page: Done / give-up name the hand-off on it.
async function pageInput(L, type) {
  const st = await (await fetch(`${L.origin}${L.pathname}/state${L.search}`)).json()
  return fetch(`${L.origin}${L.pathname}/input${L.search}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ type, id: st.id }) })
}

try {
  // 1. the agent logs in itself and saves into its owner's web login
  start(mkdtempSync(join(tmpdir(), 'bl-state-')))
  await init()
  let r = await tool('browser_sessions')
  ok(/web \(web login, kept by sealed\): example\.com, no login saved yet/.test(r.t), 'browser_sessions lists the owner\'s web login, not saved yet')
  r = await tool('browser_navigate', { url: 'https://example.com/' })
  ok(!r.err, 'opened https://example.com')
  let d = await devtools()
  let pg = await pageOn(d, 'example.com')
  await pg.eval(`document.cookie='agent_session=a1; path=/; max-age=86400; secure'; localStorage.setItem('auth.token','agent-token'); localStorage.setItem('ph_phc_k_posthog', '${big}'); 1`)
  r = await tool('browser_session_save', { name: 'web' })
  ok(/^Saved login "web" in sealed \(your owner's web login for example\.com\): 1 cookies and 1 localStorage items/.test(r.t) && /left out 1 items/.test(r.t), 'browser_session_save keeps it in sealed, analytics left out: ' + r.t.split('\n')[0])
  let e = await entry()
  ok(e?.saved_by === 'agent' && e.logged_in_at > 0 && !e.status, 'sealed lists it saved by the agent')
  let v = await reveal()
  ok(v?.state.cookies.some((c) => c.name === 'agent_session') && v.state.origins[0].localStorage.some((i) => i.name === 'auth.token' && i.value === 'agent-token') && !JSON.stringify(v.state).includes('posthog'), 'the saved state holds the cookie and the token, not the analytics item')
  ok((await ctl('GET', '/writeback?name=web')).json.binding?.startsWith('browser:0x'), 'written back, bound to its sites')
  r = await tool('browser_session_save', { name: 'other' })
  ok(/Kept in this sandbox only/.test(r.t) && /seal_credential_request with op "add", name "other", site "example\.com"/.test(r.t), 'a save with no web login of that name is this sandbox\'s, and says how to keep it')

  // 2. the owner logs in on the standby page (cred connect)
  const link = (await tool('browser_owner_link')).t.match(/https?:\/\/\S+\/api\/browser-live\?t=[A-Za-z0-9_-]+/)[0]
  const L = new URL(link)
  const pagesBefore = new Set((await d.call('Target.getTargets')).targetInfos.map((t) => t.targetId))
  const loginP = ctl('POST', '/login', { name: 'web', origin: L.origin })
  const opened = await until(async () => (await d.call('Target.getTargets')).targetInfos.find((t) => t.type === 'page' && !pagesBefore.has(t.targetId) && t.url.includes('example.com')), 15000)
  ok(!!opened, 'a new tab at the site opened for the owner')
  const login = await loginP
  ok(login.status === 200 && login.json.url === link, 'sealed got the standby link (on the agent\'s own address): ' + (login.json.url || login.json.error))
  const st = await (await fetch(`${L.origin}${L.pathname}/state${L.search}`)).json()
  ok(st.phase === 'full' && /Log in to example\.com for your agent/.test(st.reason), 'the whole browser is on the standby page: ' + st.reason)
  r = await tool('browser_snapshot')
  ok(r.err && /^Paused: your owner has the whole browser/.test(r.t), 'the agent\'s browser tools are paused meanwhile')
  // The owner logs in: the site sets its cookies and storage; an identity provider sets its own.
  const { sessionId: tabSession } = await d.call('Target.attachToTarget', { targetId: opened.targetId, flatten: true })
  const tab = { targetId: opened.targetId, sessionId: tabSession, eval: async (expression) => (await d.call('Runtime.evaluate', { expression, returnByValue: true }, tabSession)).result.value }
  await tab.eval(`document.cookie='owner_session=o1; path=/; max-age=86400; secure'; localStorage.setItem('auth.token','owner-token'); 1`)
  await d.call('Network.setCookie', { name: 'idp_sid', value: 'google-ish', domain: 'accounts.idp-example.org', path: '/', secure: true }, tab.sessionId)
  ok((await cookieNames(d)).includes('idp_sid@accounts.idp-example.org'), 'the identity provider\'s cookie is in the browser before Done') // privacy-check: allow (cookie@domain, not an address)
  const stale = await fetch(`${L.origin}${L.pathname}/input${L.search}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ type: 'done', id: 999 }) })
  ok(stale.status === 409, 'a Done for another hand-off is refused')
  await pageInput(L, 'done')
  e = await until(async () => { const x = await entry(); return x?.saved_by === 'owner' && x }, 15000)
  ok(!!e, 'sealed lists it saved after the owner\'s login')
  v = await reveal()
  ok(v?.by === 'owner' && v.state.cookies.some((c) => c.name === 'owner_session') && v.state.origins[0].localStorage.some((i) => i.value === 'owner-token'), 'the saved state is the owner\'s login')
  ok(!JSON.stringify(v.state).includes('idp_sid'), 'the identity provider\'s cookie is not in it')
  ok(!(await cookieNames(d)).includes('idp_sid@accounts.idp-example.org'), 'and it is cleared from the browser') // privacy-check: allow (cookie@domain, not an address)
  const audit = (await ctl('GET', '/audit')).json.map((a) => a.result).join('\n')
  ok(/cleared other sites' cookies set during the login: accounts\.idp-example\.org/.test(audit), 'the owner\'s log names what was cleared')
  ok(!!(await until(async () => !(await d.call('Target.getTargets')).targetInfos.some((t) => t.targetId === tab.targetId), 5000)), 'the login tab is closed again')

  // 3. busy: a hand-off already on the page
  r = await tool('browser_handoff', { reason: 'Confirm the payment, then press Done.' })
  const busy = await ctl('POST', '/login', { name: 'web', origin: L.origin })
  ok(busy.status === 503 && /cannot hand itself over now \(busy\)/.test(busy.json.error), 'a login while the browser is handed over is refused at once: ' + busy.json.error)
  await pageInput(L, 'done')

  // 3b. an owner login given up: what it set goes, the site's cookies too
  const pagesB = new Set((await d.call('Target.getTargets')).targetInfos.map((t) => t.targetId))
  let lg = await ctl('POST', '/login', { name: 'web', origin: L.origin })
  ok(lg.status === 200, 'an owner login started')
  const tabB = await until(async () => (await d.call('Target.getTargets')).targetInfos.find((t) => t.type === 'page' && !pagesB.has(t.targetId) && t.url.includes('example.com')), 15000)
  const { sessionId: sB } = await d.call('Target.attachToTarget', { targetId: tabB.targetId, flatten: true })
  await d.call('Runtime.evaluate', { expression: `document.cookie='half_session=h1; path=/; max-age=86400; secure'; document.cookie='owner_session=changed-meanwhile; path=/; max-age=86400; secure'; 1` }, sB)
  await d.call('Network.setCookie', { name: 'idp_half', value: 'g', domain: 'accounts.idp-example.org', path: '/', secure: true }, sB)
  await pageInput(L, 'giveup')
  const goneB = await until(async () => { const n = await cookieNames(d); return !n.includes('half_session@example.com') && !n.includes('idp_half@accounts.idp-example.org') }, 10000) // privacy-check: allow (cookie@domain, not an address)
  ok(!!goneB, 'given up: the cookies the login set are cleared, the site\'s and the identity provider\'s')
  const back = await d.call('Storage.getCookies', { browserContextId: tabB.browserContextId })
  ok(back.cookies.some((c) => c.name === 'owner_session' && c.value === 'o1'), 'the login kept before stays, as it was (a value changed meanwhile comes back)')

  // 3c. the owner logs in on their own computer: cred connect starts the login as
  // above, and sends that browser's login to sealed, sealed to the agent and signed
  const pagesC = new Set((await d.call('Target.getTargets')).targetInfos.map((t) => t.targetId))
  lg = await ctl('POST', '/login', { name: 'web', origin: L.origin })
  ok(lg.status === 200 && lg.json.url === link, 'a new owner login started')
  await until(async () => (await d.call('Target.getTargets')).targetInfos.find((t) => t.type === 'page' && !pagesC.has(t.targetId) && t.url.includes('example.com')), 15000)
  const exp = Math.floor(Date.now() / 1000) + 86400
  const bad = await ctl('POST', '/push', { name: 'web', state: { cookies: [{ name: 'x', value: 'v', domain: 'evil.com/.example.com', path: '/' }] } })
  ok(bad.status === 400 && /not one of this login's sites/.test(bad.json.error), 'sealed refuses a cookie for a domain that only ends like the site: ' + bad.json.error)
  const pushed = await ctl('POST', '/push', { name: 'web', state: {
    cookies: [{ name: 'local_session', value: 'l1', domain: 'example.com', path: '/', expires: exp, httpOnly: true, secure: true, sameSite: 'Lax' }],
    origins: [{ origin: 'https://example.com', localStorage: [{ name: 'auth.token', value: 'local-token' }] }] } })
  ok(pushed.status === 200 && pushed.json.saved_by === 'owner', 'sealed saves the owner\'s own browser\'s login as the owner\'s')
  const st2 = await until(async () => { const x = await (await fetch(`${L.origin}${L.pathname}/state${L.search}`)).json(); return x.phase === 'idle' && x.last?.outcome === 'done' && x }, 10000)
  ok(!!st2, 'the browser installs it and the hand-off ends as with Done')
  ok((await cookieNames(d)).includes('local_session@example.com'), 'the live browser has it at once')
  v = await reveal()
  ok(v?.by === 'owner' && v.state.cookies.some((c) => c.name === 'local_session'), 'sealed holds it, the owner\'s')
  // The site rotates the login as the agent uses it: the browser renews the saved one, still the owner's.
  pg = await pageOn(d, 'example.com')
  await d.call('Network.setCookie', { name: 'local_session', value: 'l2-rotated', domain: 'example.com', path: '/', secure: true, httpOnly: true, expires: exp }, pg.sessionId)
  const renewed = await until(async () => { const x = await reveal(); return x?.state.cookies.some((c) => c.name === 'local_session' && c.value === 'l2-rotated') && x }, 10000)
  ok(!!renewed && renewed.by === 'owner', 'a login the site changed is renewed in sealed, still the owner\'s')
  // The login tab closes as the hand-off ends; then the agent's tools are back.
  r = await until(async () => { const x = await tool('browser_snapshot'); return !x.err && x }, 8000)
  ok(!!r, 'the browser is the agent\'s again')
  d.close()

  // 4. a new sandbox: the login is installed before the first page
  await stop()
  start(mkdtempSync(join(tmpdir(), 'bl-state-')))
  await init()
  r = await tool('browser_navigate', { url: 'https://example.com/' })
  d = await devtools()
  pg = await pageOn(d, 'example.com')
  const after = await pg.eval(`JSON.stringify({ c: document.cookie, t: localStorage.getItem('auth.token') })`)
  ok(/local-token/.test(after), 'a new sandbox starts logged in: ' + after)
  ok((await cookieNames(d)).includes('local_session@example.com'), 'with the login\'s cookie (HttpOnly, so not in document.cookie)')

  // 5. the owner disconnects, while an owner login to it is on the standby page: the browser forgets the login
  const Ls = new URL((await tool('browser_owner_link')).t.match(/https?:\/\/\S+\/api\/browser-live\?t=[A-Za-z0-9_-]+/)[0])
  const lg5 = await ctl('POST', '/login', { name: 'web', origin: Ls.origin })
  ok(lg5.status === 200, 'an owner login is on before the disconnect')
  const dis = await ctl('POST', '/disconnect', { name: 'web' })
  ok(dis.status === 200 && /forgets the login/.test(dis.json.note), 'disconnected: ' + dis.json.note)
  const gone = await until(async () => !(await cookieNames(d)).some((c) => c.endsWith('@example.com')), 10000)
  ok(!!gone, 'the browser dropped the site\'s cookies')
  const ended5 = await until(async () => (await (await fetch(`${Ls.origin}${Ls.pathname}/state${Ls.search}`)).json()).phase === 'idle', 5000)
  ok(!!ended5, 'the owner login on the standby page ended with it')
  await sleep(3000)
  ok(!(await cookieNames(d)).some((c) => c.endsWith('@example.com')), 'and its cookies are not put back afterwards')
  e = await entry()
  ok(e.status === 'awaiting_login', 'sealed lists it awaiting a login again')
  d.close()
  await stop()

  // 6. no browser running: the owner is told
  const t0 = Date.now()
  const none = await ctl('POST', '/login', { name: 'web', origin: L.origin })
  ok(none.status === 503 && /did not answer/.test(none.json.error) && Date.now() - t0 < 25000, `no browser: told after ${Math.round((Date.now() - t0) / 1000)} s`)

  // 7. (a browser again) the owner changes: the standby link and the browser as it was go
  start(mkdtempSync(join(tmpdir(), 'bl-state-')))
  await init()
  r = await tool('browser_navigate', { url: 'https://example.com/' })
  const L2 = new URL((await tool('browser_owner_link')).t.match(/https?:\/\/\S+\/api\/browser-live\?t=[A-Za-z0-9_-]+/)[0])
  ok((await fetch(`${L2.origin}${L2.pathname}/state${L2.search}`)).status === 200, 'a standby link before the owner changes')
  r = await tool('browser_session_save', { name: 'mine' })
  ok(/Kept in this sandbox only/.test(r.t), 'a sandbox-only save before the owner changes')
  await ctl('POST', '/clear')
  const dead = await until(async () => (await fetch(`${L2.origin}${L2.pathname}/state${L2.search}`)).status === 403, 10000)
  ok(!!dead, 'after the owner changes, the old standby link is refused')
  const fresh = (await tool('browser_owner_link')).t.match(/t=([A-Za-z0-9_-]+)/)?.[1]
  ok(!!fresh && fresh !== L2.searchParams.get('t'), 'the next standby link is a new one')
  r = await tool('browser_sessions')
  ok(!/this sandbox only/.test(r.t), 'the sandbox-only saves are gone: ' + r.t.split('\n')[0])
  await stop()

  await stop()

  // 8. the owner changed while this server was not running: at start, nothing of the previous owner's stays
  const st8 = mkdtempSync(join(tmpdir(), 'bl-state-'))
  const { mkdirSync, writeFileSync } = await import('node:fs')
  mkdirSync(join(st8, 'sessions'), { recursive: true })
  writeFileSync(join(st8, 'owner'), '0x000000000000000000000000000000000000dead')
  writeFileSync(join(st8, 'owner-link.json'), JSON.stringify({ token: 'P'.repeat(24), expires: Date.now() + 3600000 }))
  writeFileSync(join(st8, 'sessions', 'old.json'), JSON.stringify({ savedAt: new Date().toISOString(), site: ['example.com'], cookies: [{ name: 'prev_owner', value: 'x', domain: 'example.com', path: '/', expires: -1, httpOnly: false, secure: true, sameSite: 'Lax' }], origins: [] }))
  start(st8)
  await init()
  r = await tool('browser_sessions')
  ok(!/old \(this sandbox only\)/.test(r.t), 'the previous owner\'s sandbox-only login is gone')
  const l8 = (await tool('browser_owner_link')).t.match(/t=([A-Za-z0-9_-]+)/)?.[1]
  ok(!!l8 && l8 !== 'P'.repeat(24), 'the previous owner\'s standby link is not served again')
} catch (err) {
  ok(false, `threw: ${err.stack}`)
} finally {
  try { p?.kill('SIGTERM') } catch {}
  await ctl('POST', '/quit').catch(() => {})
  rmSync(SOCKS, { recursive: true, force: true })
}

async function pageOn(d, host) { return d.pageOn(host) }
