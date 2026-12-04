// End to end, against the check providers' published TEST sitekeys (they always
// pass after one click; no real bot check is involved). Runs the server as an
// MCP server, serves local test pages, and plays the owner on the standby page.
//   Mac, screenshot mode:  node test/live.mjs
//   sandbox-like container (VNC): node test/live.mjs vnc   (see test/README.md)
import { spawn } from 'node:child_process'
import http from 'node:http'
import { readFileSync, rmSync } from 'node:fs'
import { rfbOpen } from './rfb-client.mjs'

const here = new URL('.', import.meta.url).pathname
const VNC = process.argv[2] === 'vnc'
const ENTRY = process.env.BL_ENTRY || here + '../src/main.mjs'
const STATE = process.env.BROWSER_LIVE_STATE_DIR || (VNC ? '/tmp/browser-live' : here + '../.test-state')
rmSync(STATE, { recursive: true, force: true })

// ---- test pages ----
const page = (body) => `<!doctype html><html><head><meta charset="utf-8"><title>check test</title></head><body style="font:16px sans-serif;margin:40px">
<input id="name" autofocus placeholder="name"><br><br>${body}<br><br>
<button id="outside" onclick="window.clicked=(window.clicked||0)+1" style="position:fixed;right:40px;bottom:40px;width:200px;height:80px">outside</button></body></html>`
const PAGES = {
  '/ts-pass': page('<div class="cf-turnstile" data-sitekey="1x00000000000000000000AA"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'),
  '/ts-click': page('<div class="cf-turnstile" data-sitekey="3x00000000000000000000FF"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'),
  '/ts-block': page('<div class="cf-turnstile" data-sitekey="2x00000000000000000000AB"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'),
  '/hc': page('<div class="h-captcha" data-sitekey="10000000-ffff-ffff-ffff-000000000001"></div><script src="https://js.hcaptcha.com/1/api.js" async defer></script>'),
  '/slider': page('<div class="geetest_holder geetest_embed" style="width:300px;height:44px;background:#eef;border:1px solid #99c">拖动滑块完成验证</div>'),
  '/plain': page('<p>Pricing: our plans start at $10 a month. Read the docs to get started.</p>'),
  // reCAPTCHA's corner badge as sites carry it (v3): it never asks a person anything
  // a known check that loads a moment after a captcha-looking wrapper (12-01: Auth0's login page and its reCAPTCHA)
  '/late': page('<div class="ulp-captcha-container"><div class="ulp-captcha-client-error" style="width:300px;height:20px">&nbsp;</div><div id="slot"></div></div><script>setTimeout(() => { const d = document.createElement("div"); d.className = "cf-turnstile"; d.dataset.sitekey = "3x00000000000000000000FF"; document.getElementById("slot").appendChild(d); const s = document.createElement("script"); s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js"; document.body.appendChild(s) }, 1500)</script>'),
  '/badge': page('<p>Sign in</p><div class="grecaptcha-badge" style="width:256px;height:60px;position:fixed;left:0;bottom:14px;box-shadow:gray 0 0 5px"><div class="grecaptcha-logo" style="width:256px;height:60px;background:#f9f9f9"></div></div>'),
}
// Pages are served by their first path segment, so /ts-click/away is /ts-click on a path of its own (the quiet time goes by path, not query).
const srv = http.createServer((q, r) => { const b = PAGES['/' + (new URL(q.url, 'http://x').pathname.split('/')[1] || '')]; r.writeHead(b ? 200 : 404, { 'content-type': 'text/html' }); r.end(b || '') })
await new Promise((r) => srv.listen(0, '127.0.0.1', r))
const SITE = `http://localhost:${srv.address().port}`
// Centre of the fixed "outside" button on the VNC screen (window at 0,0, ~87 px of browser bar).
const OUTSIDE = { x: 1140, y: 720 }

// ---- the server under test ----
// An untouched hand-off comes back after AWAY_MS: short here, so the test can wait it out.
const AWAY_MS = Number(process.env.BROWSER_LIVE_AWAY_MS || 15000)
const env = { ...process.env, BROWSER_LIVE_STATE_DIR: STATE, BROWSER_LIVE_AWAY_MS: String(AWAY_MS) }
if (VNC) env.BROWSER_LIVE_CHROMIUM = process.env.CHROMIUM || '/usr/lib/chromium/chromium'
else {
  env.BROWSER_LIVE_CHROMIUM = process.env.CHROMIUM || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
  env.BROWSER_LIVE_CDP_PORT = '9349'
  delete env.HTTPS_PROXY; delete env.https_proxy
}
delete env.SEAL_SIGN_SOCK; delete env.AGENT_PUBLIC_URL
const p = spawn(process.execPath, [ENTRY], { env, stdio: ['pipe', 'pipe', 'pipe'] })
p.stderr.on('data', (d) => { for (const l of String(d).split('\n')) if (/browser-live /.test(l) && !/credential CA/.test(l)) console.log('   [server]', l.trim()) })
let buf = ''; const w = new Map(); let id = 0
p.stdout.setEncoding('utf8')
p.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); try { const m = JSON.parse(l); w.get(m.id)?.(m); w.delete(m.id) } catch {} } })
const rpc = (method, params) => new Promise((res) => { const n = ++id; w.set(n, res); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n') })
const tool = async (name, args = {}) => { const r = await rpc('tools/call', { name, arguments: args }); return { err: !!r.result?.isError, t: (r.result?.content || []).map((c) => c.text || '').join('\n') } }
const ok = (c, m) => { console.log((c ? 'PASS ' : 'FAIL ') + m); if (!c) process.exitCode = 1 }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const jpegSize = (b) => { for (let i = 2; i < b.length - 9;) { if (b[i] !== 0xff) return null; const mk = b[i + 1]; const len = b.readUInt16BE(i + 2); if (mk >= 0xc0 && mk <= 0xc3) return { h: b.readUInt16BE(i + 5), w: b.readUInt16BE(i + 7) }; i += 2 + len } return null }

await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } })
const tools = (await rpc('tools/list', {})).result.tools.map((t) => t.name)
ok(['browser_navigate', 'browser_owner_link', 'browser_wait', 'browser_handoff', 'browser_checks', 'browser_session_save'].every((n) => tools.includes(n)), `tools/list merged (${tools.length} tools)`)

// 1. a check that passes by itself: nothing handed over
let r = await tool('browser_navigate', { url: SITE + '/ts-pass' })
ok(!r.err && !/HUMAN CHECK/.test(r.t), 'Turnstile that passes by itself: no hand-off')
await sleep(4000)
r = await tool('browser_handoff_status'); ok(/No hand-off so far/.test(r.t), 'and the watcher did not start one')
// 1b. a Cloudflare widget that fails by itself shows no checkbox: nothing for a person to do
r = await tool('browser_navigate', { url: SITE + '/ts-block' })
ok(!r.err && !/HUMAN CHECK/.test(r.t), 'Turnstile that fails by itself (no checkbox): no hand-off')
await sleep(12000)
r = await tool('browser_handoff_status'); ok(/No hand-off so far/.test(r.t), 'and the watcher did not start one either')

// 2. the standby link; the owner opens it (the page polls /state)
r = await tool('browser_owner_link')
const LINK = (r.t.match(/https?:\/\/\S+\/api\/browser-live\?t=[A-Za-z0-9_-]+/) || [])[0]
const linkMade = Date.now()
ok(!!LINK && /does not have it open now/.test(r.t), 'standby link issued, owner has not opened it yet')
const u = new URL(LINK); const q = `?t=${u.searchParams.get('t')}`; const base = `${u.origin}${u.pathname}`
const pg = await (await fetch(LINK)).text()
ok(/id="cfg"/.test(pg) && /Agent standby/.test(pg) && (VNC ? /window\.RFB=/.test(pg) || /window\.RFB = /.test(pg) : true), 'the link opens the owner page')
// The page keeps its events socket open; every pushed state is kept here.
const pushed = []; let events = null
const ownerOn = () => new Promise((res) => { events = new WebSocket(`ws://${u.host}${u.pathname}/events${q}`); events.onmessage = (e) => { pushed.push({ at: Date.now(), s: JSON.parse(e.data) }); res() } })
const ownerOff = () => { events?.close(); events = null }
await ownerOn()
ok(pushed[0]?.s.phase === 'idle' && pushed[0].s.last === null, 'events socket: the current state on connect (idle)')
await sleep(7000) // no polling at all: the open socket alone says the owner is here
r = await tool('browser_handoff_status'); ok(/\(open on your owner's side now\)/.test(r.t), 'the agent sees the standby page open (open events socket, no polling)')
let st
// A check's hand-off: in the navigate's result, or (Cloudflare's test widget shows its checkbox
// some seconds after the page loads, ~10 s since 12-01) in the result of a later browser call,
// as the agent meets it. (Not by polling /state: that counts as the owner being on the page.)
async function navCheck(url) {
  let r = await tool('browser_navigate', { url })
  for (let i = 0; i < 12 && !/HUMAN CHECK|Paused:/.test(r.t); i++) r = await tool('browser_wait_for', { time: 2 })
  return r
}

// 3. a check while the owner watches: no question needed, browser_wait
r = await navCheck(SITE + '/ts-click')
ok(/(HUMAN CHECK|Paused): localhost:\d+ is showing a Cloudflare/.test(r.t) && /it rang there/.test(r.t) && /browser_wait/.test(r.t) && /untouched for \d+ minutes, it comes back to you/.test(r.t) && !r.t.includes(LINK), 'check handed over; owner watching: told to wait, not to ask, and that it comes back if untouched')
ok(pushed.some((m) => m.s.phase === 'check' && m.s.provider === 'Cloudflare' && m.s.region), 'the check was pushed to the page on its events socket')
r = await tool('browser_snapshot'); ok(r.err && /^Paused: localhost:\d+ is showing a Cloudflare human check/.test(r.t), 'agent browser tools paused')
st = await (await fetch(base + '/state' + q)).json()
ok(st.phase === 'check' && st.provider === 'Cloudflare' && st.region && st.region.w > 280 && st.region.w < 360, 'state: the check and its box ' + JSON.stringify(st.region))
const box = st.region
if (!VNC) {
  const img = Buffer.from(await (await fetch(base + '/frame' + q)).arrayBuffer()); const sz = jpegSize(img)
  if (process.env.BL_SAVE_FRAME) (await import('node:fs')).writeFileSync(process.env.BL_SAVE_FRAME, img)
  ok(sz && Math.abs(sz.w - box.w) <= 2 && Math.abs(sz.h - box.h) <= 2, `screenshots are cut to the box (${sz?.w}x${sz?.h})`)
  let h = await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'text', text: 'typed-by-owner' }) }); ok(h.status === 403, 'typing refused during a check')
  h = await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'click', x: (8 + 21) / box.w, y: 0.5 }) }); ok(h.status === 200, 'owner click on the box')
  // A click that lands before the widget is ready is lost; a person clicks again.
  if (/still with your owner/i.test((await tool('browser_wait', { seconds: 8 })).t)) await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'click', x: (8 + 21) / box.w, y: 0.5 }) })
} else {
  const ws = await rfbOpen(`ws://${u.host}${u.pathname}/ws${q}`)
  const fb = await ws.fullUpdate()
  ok(fb.rects > 0 && fb.outside === 0, `only the box's pixels are sent (${fb.rects} rects, ${fb.outside} outside)`)
  ws.key(0x61); ws.key(0x62); ws.click(OUTSIDE.x, OUTSIDE.y); await sleep(500)
  ws.click(box.x + 8 + 21, box.y + Math.round(box.h / 2))
  // A click that lands before the widget is ready is lost; a person clicks again.
  if (/still with your owner/i.test((await tool('browser_wait', { seconds: 8 })).t)) ws.click(box.x + 8 + 21, box.y + Math.round(box.h / 2))
}
r = await tool('browser_wait', { seconds: 30 })
ok(/Cloudflare check on localhost:\d+ passed/.test(r.t), 'browser_wait returns when it passed: ' + r.t.split('\n').pop().slice(0, 80))
r = await tool('browser_evaluate', { function: '() => JSON.stringify({ token: (document.querySelector("[name=cf-turnstile-response]")||{}).value?.length || 0, clicked: window.clicked || 0, name: document.getElementById("name").value })' })
ok(!r.err && /\\"token\\":[1-9]/.test(r.t) && /\\"clicked\\":0/.test(r.t) && /\\"name\\":\\"\\"/.test(r.t), 'browser back; token on the page; nothing outside clicked or typed')
st = await (await fetch(base + '/state' + q)).json()
ok(st.phase === 'idle' && st.last?.outcome === 'passed' && st.last.provider === 'Cloudflare', 'state: idle again, last = passed; the same link still works')

// 3b. the owner has the page open but never touches the check: it comes back after AWAY_MS
r = await navCheck(SITE + '/ts-click/away')
ok(/HUMAN CHECK|Paused:/.test(r.t), 'a check nobody will touch handed over')
st = await (await fetch(base + '/state' + q)).json()
ok(st.touched === false && st.expiresIn <= AWAY_MS / 1000, `state: untouched, ends within the away time (${st.expiresIn} s)`)
r = await tool('browser_handoff_status'); ok(/have not touched it yet/.test(r.t), 'the agent is told the owner has not touched it')
let t0 = Date.now()
do r = await tool('browser_wait', { seconds: 30 }); while (/Still with your owner/.test(r.t) && Date.now() - t0 < AWAY_MS + 40000)
ok(/got no answer: your owner left it untouched/.test(r.t) && /seems to be away/.test(r.t), `untouched: back to the agent after ${Math.round((Date.now() - t0) / 1000)} s, told the owner seems away`)
st = await (await fetch(base + '/state' + q)).json(); ok(st.phase === 'idle' && st.last?.outcome === 'away', 'state: last = away')
r = await tool('browser_snapshot'); ok(!r.err && !/HUMAN CHECK/.test(r.t), 'the agent may act on that page again without it coming straight back')
// the same page with another query (a login page's state=… changes on every visit) is still that page
r = await tool('browser_navigate', { url: SITE + '/ts-click/away?state=2' }); ok(!r.err && !/HUMAN CHECK/.test(r.t), 'the same page with another query: not handed over again')
await sleep(15000)
st = await (await fetch(base + '/state' + q)).json(); ok(st.phase === 'idle' && st.last?.outcome === 'away', 'and the watcher leaves it alone too')

// 3c. the owner's page reports them there (pointer, keys): the hand-off lasts until
// AWAY_MS after the last report, not its whole time (12-01: one pointer move held it 20 min)
r = await navCheck(SITE + '/ts-click/here')
ok(/HUMAN CHECK|Paused:/.test(r.t), 'another check handed over')
st = await (await fetch(base + '/state' + q)).json()
let h1 = await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'here', id: st.id + 1 }) }); ok(h1.status === 409, 'a "here" for another hand-off is refused')
const hereNow = () => fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'here', id: st.id }) })
await sleep(AWAY_MS * 0.6); await hereNow()
st = await (await fetch(base + '/state' + q)).json(); ok(st.touched === true && st.expiresIn >= AWAY_MS / 1000 - 2, `state: touched, the away time counts from now (${st.expiresIn} s left)`)
await sleep(AWAY_MS * 0.6)
r = await tool('browser_handoff_status'); ok(/is with your owner now \(they are on it\)/.test(r.t), 'still with the owner past the away time from its start')
await hereNow(); const tLast = Date.now()
do r = await tool('browser_wait', { seconds: 30 }); while (/Still with your owner/.test(r.t) && Date.now() - tLast < AWAY_MS + 40000)
const idle = Math.round((Date.now() - tLast) / 1000)
ok(/got no answer: your owner left it untouched/.test(r.t) && idle >= AWAY_MS / 1000 - 1 && idle <= AWAY_MS / 1000 + 10, `touched, then nothing: back to the agent ${idle} s after the last touch`)

// 4. a check while the owner is away: the agent is told to ask, with the same link
ownerOff(); await sleep(7000)
r = await navCheck(SITE + '/hc')
ok(/is showing a hCaptcha/.test(r.t) && /not on the standby page|Ask your owner to open/.test(r.t) && r.t.includes(LINK), 'owner away: told to ask, with the same standby link')
await ownerOn(); await sleep(2000) // the widget's checkbox may still be loading
st = await (await fetch(base + '/state' + q)).json()
const hcClick = async () => {
  if (!VNC) await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'click', x: (8 + 30) / st.region.w, y: 0.5 }) })
  else { const ws = await rfbOpen(`ws://${u.host}${u.pathname}/ws${q}`); await ws.fullUpdate(); ws.click(st.region.x + 8 + 30, st.region.y + Math.round(st.region.h / 2)) }
}
await hcClick(); r = await tool('browser_wait', { seconds: 10 }) // a click resets the away time: again before it runs out
if (/Still with your owner/.test(r.t)) { await hcClick(); r = await tool('browser_wait', { seconds: 30 }) } // a click before the checkbox was ready: the owner clicks again
ok(/hCaptcha check on localhost:\d+ passed/.test(r.t), 'hCaptcha passed after the owner came back')

// 5. declining: that page is not handed over again by itself
r = await navCheck(SITE + '/ts-click/decline')
ok(/HUMAN CHECK|Paused:/.test(r.t), 'another check handed over')
st = await (await fetch(base + '/state' + q)).json()
let h0 = await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'giveup', id: st.id + 1 }) })
ok(h0.status === 409, 'a give-up for another hand-off is refused')
await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'giveup', id: st.id }) })
await sleep(15000)
r = await tool('browser_handoff_status'); ok(/handed back unanswered/.test(r.t), 'declined, and not handed over again')
r = await tool('browser_snapshot'); ok(!r.err && !/HUMAN CHECK/.test(r.t), 'the next action on that page is not paused')

// 5b. a page opened beside the agent's tab (a sign-up's popup) does not hide a check on the agent's own tab
r = await tool('browser_evaluate', { function: `() => { window.open('${SITE.replace('localhost', '127.0.0.1')}/plain', '_blank'); return 'opened' }` })
await sleep(1500)
r = await navCheck(SITE + '/ts-click/beside')
ok(/(HUMAN CHECK|Paused): localhost:\d+ is showing a Cloudflare/.test(r.t), 'a check on the agent\'s tab is handed over with a newer page beside it, named by the agent\'s tab')
st = await (await fetch(base + '/state' + q)).json()
ok(st.phase === 'check' && /^localhost:/.test(st.host), 'state: the agent\'s tab (' + st.host + ')')
if (!VNC) {
  const img = Buffer.from(await (await fetch(base + '/frame' + q)).arrayBuffer()); const sz = jpegSize(img)
  ok(sz && Math.abs(sz.w - st.region.w) <= 2, 'the owner sees that tab\'s box')
  await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'click', x: (8 + 21) / st.region.w, y: 0.5 }) })
  if (/still with your owner/i.test((await tool('browser_wait', { seconds: 8 })).t)) await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'click', x: (8 + 21) / st.region.w, y: 0.5 }) })
} else {
  const ws = await rfbOpen(`ws://${u.host}${u.pathname}/ws${q}`); await ws.fullUpdate()
  ws.click(st.region.x + 8 + 21, st.region.y + Math.round(st.region.h / 2))
  if (/still with your owner/i.test((await tool('browser_wait', { seconds: 8 })).t)) ws.click(st.region.x + 8 + 21, st.region.y + Math.round(st.region.h / 2))
}
r = await tool('browser_wait', { seconds: 30 })
ok(/Cloudflare check on localhost:\d+ passed/.test(r.t), 'it passed on the agent\'s tab: ' + r.t.split('\n').pop().slice(0, 80))

// 6. pages that only look like a check
r = await tool('browser_navigate', { url: SITE + '/plain' }); ok(!r.err && !/HUMAN CHECK/.test(r.t), 'a plain page: no hint')
r = await tool('browser_navigate', { url: SITE + '/badge' }); ok(!r.err && !/HUMAN CHECK/.test(r.t), 'reCAPTCHA\'s corner badge: no hint')
r = await tool('browser_navigate', { url: SITE + '/late' }); ok(!r.err && !/POSSIBLE HUMAN CHECK/.test(r.t), 'a captcha-looking wrapper whose known check loads a moment later: no lookalike hint')
st = { phase: '' }; for (let i = 0; i < 20 && st.phase !== 'check'; i++) { await sleep(1000); st = await (await fetch(base + '/state' + q)).json() }
ok(st.phase === 'check' && st.provider === 'Cloudflare', 'and its check is handed over box-only')
await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'giveup', id: st.id }) })
await tool('browser_wait', { seconds: 5 })
r = await tool('browser_navigate', { url: SITE + '/slider' })
ok(/POSSIBLE HUMAN CHECK: localhost:\d+ shows an element "geetest_holder" and the words "拖动滑块"/.test(r.t) && /browser_handoff/.test(r.t), 'a slider-looking page: hint to hand over the whole browser')

// 7. the whole browser, on the same page
r = await tool('browser_handoff', { reason: 'Solve the slider, then press Done.' })
ok(/whole browser is on your owner's standby page/.test(r.t) && /browser_wait/.test(r.t), 'whole browser handed over; owner watching: told to wait')
st = await (await fetch(base + '/state' + q)).json(); ok(st.phase === 'full' && st.reason === 'Solve the slider, then press Done.', 'state: full')
r = await tool('browser_snapshot'); ok(r.err && /^Paused: your owner has the whole browser/.test(r.t), 'agent browser tools paused')
if (VNC) { // control: unfiltered, the same click and key do land
  const ws = await rfbOpen(`ws://${u.host}${u.pathname}/ws${q}`)
  ws.click(200, 87 + 50); await sleep(300); ws.key(0x61); ws.click(OUTSIDE.x, OUTSIDE.y); await sleep(800)
}
await fetch(base + '/input' + q, { method: 'POST', body: JSON.stringify({ type: 'done', id: st.id }) })
r = await tool('browser_wait', { seconds: 10 }); ok(/handed back by your owner/.test(r.t), 'Done: the browser is back')
if (VNC) {
  r = await tool('browser_evaluate', { function: '() => JSON.stringify({ clicked: window.clicked || 0, name: document.getElementById("name").value })' })
  ok(/\\"clicked\\":1/.test(r.t) && /\\"name\\":\\"a\\"/.test(r.t), 'control: in a whole-browser hand-off the same click and key land')
}

// 7b. a whole-browser hand-off nobody touches comes back after AWAY_MS too
r = await tool('browser_handoff', { reason: 'Nobody will touch this one.' })
t0 = Date.now()
do r = await tool('browser_wait', { seconds: 30 }); while (/Still with your owner/.test(r.t) && Date.now() - t0 < AWAY_MS + 40000)
ok(/whole-browser hand-off on localhost:\d+ got no answer/.test(r.t), `untouched whole browser: back after ${Math.round((Date.now() - t0) / 1000)} s`)

// polling alone (the page's fallback) also counts as the owner being on the page
ownerOff(); await sleep(7000)
for (let i = 0; i < 3; i++) { await fetch(base + '/state' + q); await sleep(700) }
r = await tool('browser_handoff_status'); ok(/\(open on your owner's side now\)/.test(r.t), 'polling alone also counts as the page being open')

// the standby link lasts 12 hours from its last use (the page open, a hand-off), not from when it was made
// (a fast run gets here sooner: wait until the link is over 3 minutes old)
while (Date.now() - linkMade <= 185000) await sleep(5000)
st = await (await fetch(base + '/state' + q)).json()
const keptLink = JSON.parse(readFileSync(STATE + '/owner-link.json', 'utf8'))
ok(Date.now() - linkMade > 180000 && st.linkExpiresIn > 12 * 3600 - 120 && keptLink.expires - Date.now() > (12 * 3600 - 120) * 1000,
  `made ${Math.round((Date.now() - linkMade) / 60000)} min ago, the link still has 12 hours from its last use (${st.linkExpiresIn} s), kept across restarts too`)

// 8. the log
r = await tool('browser_checks')
ok(/box end localhost:\d+ \(Cloudflare\): passed/.test(r.t) && /box end localhost:\d+ \(hCaptcha\): passed/.test(r.t) && /declined/.test(r.t) && /unrecognized localhost:\d+: an element "geetest_holder"/.test(r.t) && /full end localhost:\d+: done/.test(r.t), 'browser_checks lists them all')
console.log(r.t.split('\n').map((l) => '    ' + l).join('\n'))
p.stdin.end(); srv.close(); setTimeout(() => process.exit(), 1500)
