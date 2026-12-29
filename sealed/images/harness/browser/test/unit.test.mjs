// Pure parts, no browser: node --test test/unit.test.mjs
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { rfbFilter, wsAccept, wsFrame, wsReader } from '../src/rfb.mjs'
import { SUSPECT_TEXT, hitPoint, labelOf, pageKey, providerOf, regionOf, suspectShows } from '../src/checks.mjs'
import { abiString, agentIdFromProofHeader, identityRetryDelay, keepLoadingIdentity, snapshotRow } from '../src/identity.mjs'
import { SAVED_MAX, covers, coversCookie, filterState, renewedState } from '../src/sessions.mjs'
import { clipAt, deadline, goneOutcome, readLink, writeLink } from '../src/owner.mjs'
import { currentTabUrl, pickAgentPage } from '../src/cdp.mjs'
import { clearDisplay } from '../src/display.mjs'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// A client stream after the handshake: version (12), security type (1), ClientInit (1).
const hello = Buffer.concat([Buffer.from('RFB 003.008\n'), Buffer.from([1]), Buffer.from([1])])
const pointer = (mask, x, y) => { const b = Buffer.alloc(6); b[0] = 5; b[1] = mask; b.writeUInt16BE(x, 2); b.writeUInt16BE(y, 4); return b }
const key = (sym) => { const b = Buffer.alloc(8); b[0] = 4; b[1] = 1; b.writeUInt32BE(sym, 4); return b }
const request = (inc, x, y, w, h) => { const b = Buffer.alloc(10); b[0] = 3; b[1] = inc; b.writeUInt16BE(x, 2); b.writeUInt16BE(y, 4); b.writeUInt16BE(w, 6); b.writeUInt16BE(h, 8); return b }
function filterWith(rect) {
  const out = []; let version = 1
  const f = rfbFilter(() => ({ rect, version }), (b) => out.push(Buffer.from(b)))
  return { f, out, move: (r) => { Object.assign(rect, r); version++ } }
}

test('rfb filter: handshake passes, pointer is clamped into the box and loses its wheel', () => {
  const { f, out } = filterWith({ x: 100, y: 200, w: 300, h: 80 })
  assert.equal(f.push(hello), true)
  assert.deepEqual(Buffer.concat(out), hello)
  out.length = 0
  f.push(Buffer.concat([pointer(1, 150, 220), pointer(0x09, 1000, 10)]))
  assert.equal(out.length, 2)
  assert.deepEqual([out[0][1], out[0].readUInt16BE(2), out[0].readUInt16BE(4)], [1, 150, 220])
  assert.deepEqual([out[1][1], out[1].readUInt16BE(2), out[1].readUInt16BE(4)], [1, 399, 200]) // wheel bit gone, clamped to the box edge
})
test('rfb filter: the right and middle buttons never reach the browser', () => {
  const { f, out } = filterWith({ x: 100, y: 200, w: 300, h: 80 })
  f.push(hello); out.length = 0
  f.push(Buffer.concat([pointer(0x04, 150, 220), pointer(0x02, 150, 220), pointer(0x07, 150, 220)]))
  assert.deepEqual(out.map((m) => m[1]), [0, 0, 1])
})
test('a screenshot of a check on a scrolled page clips the box where the document has it', () => {
  assert.deepEqual(clipAt({ x: 10, y: 20, w: 300, h: 80 }, { pageX: 0, pageY: 1200 }), { x: 10, y: 1220, width: 300, height: 80, scale: 1 })
  assert.deepEqual(clipAt({ x: 10, y: 20, w: 300, h: 80 }, {}), { x: 10, y: 20, width: 300, height: 80, scale: 1 })
})
test('rfb filter: keys are dropped, update requests are cut to the box', () => {
  const { f, out } = filterWith({ x: 100, y: 200, w: 300, h: 80 })
  f.push(hello); out.length = 0
  f.push(Buffer.concat([key(0x61), request(0, 0, 0, 1280, 800)]))
  assert.equal(out.length, 1)
  assert.deepEqual([out[0][0], out[0][1], out[0].readUInt16BE(2), out[0].readUInt16BE(4), out[0].readUInt16BE(6), out[0].readUInt16BE(8)], [3, 0, 100, 200, 300, 80])
})
test('rfb filter: when the box moves, the new area is asked for in full', () => {
  const t = filterWith({ x: 0, y: 0, w: 10, h: 10 })
  t.f.push(hello); t.out.length = 0
  t.move({ x: 50, y: 60, w: 400, h: 500 })
  t.f.sync()
  assert.deepEqual([t.out[0][0], t.out[0][1], t.out[0].readUInt16BE(2), t.out[0].readUInt16BE(6)], [3, 0, 50, 400])
})
// noVNC offers the extended clipboard; TigerVNC then sends its capabilities and
// noVNC answers at once with a ClientCutText, which ended the stream: the
// owner's box stayed dark (agent 636, novita.ai, 2026-11-30).
test('rfb filter: the extended clipboard is not offered, and a ClientCutText is dropped, the stream going on', () => {
  const { f, out } = filterWith({ x: 0, y: 0, w: 500, h: 500 })
  f.push(hello); out.length = 0
  const enc = Buffer.alloc(4 + 12); enc[0] = 2; enc.writeUInt16BE(3, 2); enc.writeInt32BE(7, 4); enc.writeInt32BE(-1063131698, 8); enc.writeInt32BE(-224, 12)
  f.push(enc)
  assert.deepEqual([out[0].readUInt16BE(2), out[0].readInt32BE(4), out[0].readInt32BE(8), out[0].length], [2, 7, -224, 12])
  out.length = 0
  const caps = Buffer.alloc(8 + 8); caps[0] = 6; caps.writeInt32BE(-8, 4); caps.writeUInt32BE(0x1f000001, 8); caps.writeUInt32BE(0, 12) // noVNC's capabilities answer
  const plain = Buffer.concat([Buffer.from([6, 0, 0, 0, 0, 0, 0, 3]), Buffer.from('abc')])
  assert.equal(f.push(Buffer.concat([caps, plain.subarray(0, 5)])), true)
  assert.equal(f.push(Buffer.concat([plain.subarray(5), pointer(1, 20, 30)])), true)
  assert.equal(out.length, 1, 'no clipboard goes through')
  assert.deepEqual([out[0][0], out[0].readUInt16BE(2)], [5, 20], 'and the pointer after it does')
  const big = Buffer.alloc(8); big[0] = 6; big.writeInt32BE(-(2 << 20), 4)
  assert.equal(f.push(big), false, 'one too long to buffer ends the stream')
})
test('rfb filter: a message type it does not know ends the stream', () => {
  const { f } = filterWith({ x: 0, y: 0, w: 10, h: 10 })
  f.push(hello)
  assert.equal(f.push(Buffer.from([99, 0, 0])), false)
})
test('rfb filter: messages split across WebSocket frames are put together', () => {
  const { f, out } = filterWith({ x: 0, y: 0, w: 500, h: 500 })
  f.push(hello); out.length = 0
  const p = pointer(1, 20, 30)
  f.push(p.subarray(0, 3)); assert.equal(out.length, 0)
  f.push(p.subarray(3)); assert.equal(out.length, 1)
})
test('websocket: masked client frames are read back; accept key per RFC 6455', () => {
  const payload = Buffer.from('hello'); const mask = Buffer.from([1, 2, 3, 4])
  const masked = Buffer.from(payload.map((b, i) => b ^ mask[i & 3]))
  const got = []
  wsReader((op, p) => { got.push([op, p.toString()]) })(Buffer.concat([Buffer.from([0x82, 0x80 | 5]), mask, masked]))
  assert.deepEqual(got, [[2, 'hello']])
  assert.equal(wsFrame(Buffer.alloc(200))[1], 126)
  assert.equal(wsAccept('dGhlIHNhbXBsZSBub25jZQ=='), 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=')
})
test('providers: frames are told apart, invisible widgets are skipped', () => {
  assert.equal(providerOf('https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/'), 'Cloudflare')
  assert.equal(providerOf('https://newassets.hcaptcha.com/captcha/v1/x/static/hcaptcha.html#frame=challenge&id=1'), 'hCaptcha')
  assert.equal(providerOf('https://newassets.hcaptcha.com/captcha/v1/x/static/hcaptcha.html#frame=checkbox-invisible'), null)
  assert.equal(providerOf('https://www.google.com/recaptcha/api2/anchor?k=x&size=normal'), 'reCAPTCHA')
  assert.equal(providerOf('https://www.google.com/recaptcha/api2/anchor?k=x&size=invisible'), null)
  assert.equal(providerOf('https://example.com/'), null)
})
test('region: the box in page px becomes screen px below the browser bar, padded and kept on screen', () => {
  const r = regionOf({ frames: [{ provider: 'Cloudflare', css: { x: 24, y: 71, w: 300, h: 65 } }], origin: { x: 0, y: 0, top: 87, side: 0, dpr: 1 } })
  assert.deepEqual(r.css, { x: 16, y: 63, w: 316, h: 81 })
  assert.deepEqual(r.screen, { x: 16, y: 150, w: 316, h: 81 })
  const edge = regionOf({ frames: [{ provider: 'hCaptcha', css: { x: 1200, y: 700, w: 400, h: 400 } }], origin: { x: 0, y: 0, top: 87, side: 0, dpr: 1 } })
  assert.ok(edge.screen.x + edge.screen.w <= 1280 && edge.screen.y + edge.screen.h <= 800)
})
test('hit test: a box\'s centre in the viewport is tested where the document has it', () => {
  assert.deepEqual(hitPoint(1050, 355.5, { pageX: 0, pageY: 417 }), { x: 1050, y: 773 })
  assert.deepEqual(hitPoint(250, 232, { pageX: 0, pageY: 600 }), { x: 250, y: 832 })
  assert.deepEqual(hitPoint(40, 50, {}), { x: 40, y: 50 })
})
test('identity: a failed read is tried again, sooner first, until the card is read', async () => {
  assert.deepEqual([0, 1, 2, 3, 4, 9].map(identityRetryDelay), [15000, 30000, 60000, 120000, 300000, 300000])
  let calls = 0; const waits = []
  const ok = await keepLoadingIdentity(async () => { calls++; if (calls === 2) throw new Error('curl timed out'); return calls >= 3 }, async (ms) => { waits.push(ms) })
  assert.equal(ok, true); assert.equal(calls, 3); assert.deepEqual(waits, [15000, 30000])
})
test('lookalikes: phrases of human checks, not ordinary text', () => {
  for (const t of ['Verify you are human', 'Are you a robot?', '请拖动滑块完成验证', '人机验证', 'Press & Hold']) assert.match(t, SUSPECT_TEXT)
  for (const t of ['Pricing starts at $10', 'Read the docs', 'Human resources']) assert.doesNotMatch(t, SUSPECT_TEXT)
})
test('identity: agent ID from a serve proof, runtime snapshot rows, an ABI string', () => {
  const payload = Buffer.from(JSON.stringify({ agent_id: '636', submitter: '0x0' })).toString('base64url')
  assert.equal(agentIdFromProofHeader(`HTTP/1.1 200 OK\r\nX-Agent-Proof: 0xabcdef.${payload}\r\n`), '636')
  assert.equal(agentIdFromProofHeader('HTTP/1.1 200 OK\r\n'), '')
  const doc = '| agent seal | `0x19d1f3a69862A844D289e810065222cCf43D3CFA` |\n| agent ID (on-chain) | `636` |\n'
  assert.equal(snapshotRow(doc, 'agent ID (on-chain)'), '636')
  assert.equal(snapshotRow(doc, 'agent seal'), '0x19d1f3a69862A844D289e810065222cCf43D3CFA')
  const s = 'https://x/card.json'; const hex = '0x' + (32).toString(16).padStart(64, '0') + s.length.toString(16).padStart(64, '0') + Buffer.from(s).toString('hex').padEnd(64, '0')
  assert.equal(abiString(hex), s)
})

// A login as Supabase's dashboard left it (sizes measured on dev #636,
// 2026-11-27): 13 cookies of 1.2 KB, and 124 KB of localStorage of which
// two items (the auth token and the user) are the login.
const fill = (n) => 'x'.repeat(n)
const supabase = {
  cookies: [...Array(13)].map((_, i) => ({ name: `c${i}`, value: fill(60), domain: i % 2 ? '.supabase.com' : 'supabase.com', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' })),
  origins: [{ origin: 'https://supabase.com', localStorage: [
    { name: '02d290b1a0f3c8e94b7d6ae5', value: fill(64788) },
    { name: 'ph_phc_YmN0Zc_posthog', value: fill(41357) },
    { name: 'uc_settings', value: fill(6939) },
    { name: 'supabase.dashboard.auth.token', value: fill(1252) },
    { name: 'token-user', value: fill(1134) },
    { name: 'last-selected-org', value: 'abc' },
    { name: 'ally-supabase-theme', value: 'dark' },
  ] }, { origin: 'https://other.example', localStorage: [{ name: 'token', value: 'not this site' }] }],
}

test('saved logins: what a Supabase login keeps fits sealed and keeps the login', () => {
  const { state, dropped, bytes } = filterState(supabase, ['supabase.com'])
  assert.ok(bytes <= SAVED_MAX && bytes < 6000, `${bytes} bytes`)
  assert.equal(state.cookies.length, 13)
  const kept = state.origins.flatMap((o) => o.localStorage.map((i) => i.name))
  assert.deepEqual(kept.sort(), ['last-selected-org', 'supabase.dashboard.auth.token', 'token-user'])
  for (const name of ['02d290b1a0f3c8e94b7d6ae5', 'ph_phc_YmN0Zc_posthog', 'uc_settings', 'ally-supabase-theme']) assert.ok(dropped.includes(name), name)
  assert.ok(!state.origins.some((o) => o.origin === 'https://other.example'))
})

test('saved logins: over the cap, the largest items go, a login\'s last', () => {
  const st = { cookies: [{ name: 's', value: 'v', domain: 'a.com', path: '/', httpOnly: true }], origins: [{ origin: 'https://a.com', localStorage: [
    { name: 'auth.token', value: fill(7000) }, { name: 'session', value: fill(7000) }, { name: 'auth.refresh', value: fill(7000) }, { name: 'prefs', value: fill(900) },
  ] }] }
  const { state, dropped } = filterState(st, ['a.com'])
  assert.deepEqual(dropped, ['prefs', 'auth.token'])
  assert.equal(state.origins[0].localStorage.length, 2)
  assert.equal(state.cookies.length, 1, 'an HttpOnly cookie stays')
  assert.throws(() => filterState({ cookies: [{ name: 'big', value: fill(SAVED_MAX), domain: 'a.com', path: '/', httpOnly: true }] }, ['a.com']), /login's own cookies \(HttpOnly, or named like a login\) are \d+ bytes/)
  assert.throws(() => filterState({ cookies: [{ name: 'x', value: 'y', domain: 'b.com', path: '/' }] }, ['a.com']), /log in first/)
})

// Databricks' cookies after sign-up (agent 636, 2026-11-30): 60, over the cap;
// with 37 analytics ones gone the agent stayed logged in. Names and sizes below
// are from its browser (54 cookies, 5 HttpOnly).
test('saved logins: over the cap, cookies that are no login go, analytics and ads first, then script cookies living longest', () => {
  const now = 1_800_000_000; const day = 86400
  const ck = (name, len, { http = false, days = 0, domain = '.databricks.com' } = {}) => ({ name, value: fill(len), domain, path: '/', expires: days ? now + days * day : -1, httpOnly: http, secure: true, sameSite: 'Lax' })
  const login = [ck('DBAUTH', 900, { http: true, days: 5, domain: '.dbc-1.cloud.databricks.com' }), ck('DATAPLANE_DOMAIN_DBAUTH', 1370, { http: true, domain: 'dbc-dp-1.cloud.databricks.com' }), ck('NA_SAC', 1228, { domain: 'login.databricks.com' }), ck('workspace-url', 38, { days: 30 }), ck('locale', 5)]
  const analytics = ['rl_trait', 'rl_session', 'rl_anonymous_id', '_rdt_pn', '_hp2_id.3428506230', '_vis_opt_s', '_cs_id', '_mkto_trk', '_gd_visitor', '__q_state_Kb', '_gcl_au', '_fbp', 'OptanonConsent', '__cf_bm'].map((n) => ck(n, 900, { days: 365 }))
  const unknown = [ck('tuuid', 300, { days: 365 }), ck('wcs_bt', 300, { days: 400 }), ck('db_country', 300, { days: 30 })]
  // A cap with room for the login and one more of these cookies.
  const max = Buffer.byteLength(JSON.stringify({ cookies: [...login, unknown[2]], origins: [] })) + 10
  const { state, dropped } = filterState({ cookies: [...login, ...unknown, ...analytics], origins: [] }, ['databricks.com'], max)
  assert.deepEqual(state.cookies.map((c) => c.name), [...login.map((c) => c.name), 'db_country'], 'the login stays')
  assert.deepEqual(dropped.slice(0, analytics.length).sort(), analytics.map((c) => c.name).sort(), 'analytics, ads, consent and CDN cookies go first')
  assert.deepEqual(dropped.slice(analytics.length), ['wcs_bt', 'tuuid'], 'then script cookies, the longest-lived first')
  const all = filterState({ cookies: [...login, ...unknown, ...analytics], origins: [] }, ['databricks.com'])
  assert.equal(all.state.cookies.length, login.length + unknown.length + analytics.length - all.dropped.length)
  assert.ok(all.dropped.length && all.dropped.every((n) => analytics.some((c) => c.name === n)) && all.bytes <= SAVED_MAX, 'at the real cap only analytics go: ' + all.dropped.join(' '))
  const under = filterState({ cookies: [...login, analytics[0]], origins: [] }, ['databricks.com'])
  assert.equal(under.state.cookies.length, 6, 'under the cap every cookie stays')
})

test('saved logins: a site covers its subdomains, nothing else', () => {
  assert.ok(covers(['supabase.com'], '.app.supabase.com'))
  assert.ok(covers(['supabase.com'], 'supabase.com.'))
  assert.ok(!covers(['supabase.com'], 'evil-supabase.com'))
  assert.ok(!covers(['supabase.com'], 'supabase.co'))
})

test('saved logins: a cookie the browser sends to a site, a parent\'s domain cookie too, never a bare top-level one', () => {
  assert.ok(coversCookie(['app.slack.com'], '.slack.com'), 'Slack keeps its login on .slack.com')
  assert.ok(coversCookie(['app.slack.com'], 'app.slack.com'))
  assert.ok(coversCookie(['app.slack.com'], '.api.app.slack.com'))
  assert.ok(!coversCookie(['app.slack.com'], 'slack.com'), 'a parent\'s host-only cookie never reaches app.slack.com')
  assert.ok(!coversCookie(['app.slack.com'], '.com'))
  assert.ok(!coversCookie(['app.slack.com'], '.evilslack.com'))
  assert.ok(!coversCookie(['supabase.com'], '.google.com'))
  // Over the cap, an HttpOnly cookie named like an analytics one is no analytics cookie: it stays.
  const big = 'x'.repeat(3000)
  const cookies = [
    { name: 'sentrysid', value: 's'.repeat(40), domain: 'sentry.io', path: '/', httpOnly: true, expires: -1 },
    ...[1, 2, 3, 4, 5, 6].map((i) => ({ name: `_ga_${i}`, value: big, domain: '.sentry.io', path: '/', httpOnly: false, expires: 2e9 })),
  ]
  const f = filterState({ cookies, origins: [] }, ['sentry.io'])
  assert.ok(f.state.cookies.some((c) => c.name === 'sentrysid'), 'kept: ' + f.dropped.join(' '))
})

test('lookalikes: an element is named by its first class, an SVG one too, else its id or tag', () => {
  const el = (cls, id = '', tag = 'DIV') => ({ getAttribute: (n) => (n === 'class' ? cls : null), className: { baseVal: cls }, id, tagName: tag })
  assert.equal(labelOf(el('captcha-icon big')), 'captcha-icon') // an SVG element: className is an object
  assert.equal(labelOf(el('icon icon--hcaptcha')), 'icon--hcaptcha')
  assert.equal(labelOf(el('  geetest_box ')), 'geetest_box')
  assert.equal(labelOf(el(null, 'nc_1')), 'nc_1')
  assert.equal(labelOf(el(null, '', 'SVG')), 'svg')
})
test('standby link: kept 0600 while it lasts, then a new one', () => {
  const dir = mkdtempSync(join(tmpdir(), 'owner-link-')); const file = join(dir, 'sub', 'owner-link.json')
  try {
    assert.equal(readLink(file), null)
    const l = { token: 'a'.repeat(22) + '-_', expires: Date.now() + 60000 }
    writeLink(l, file)
    assert.deepEqual(readLink(file), l)
    assert.equal(statSync(file).mode & 0o777, 0o600)
    assert.equal(readLink(file, l.expires), null) // expired
    writeFileSync(file, JSON.stringify({ token: 'short', expires: l.expires }))
    assert.equal(readLink(file), null)
    writeFileSync(file, 'not json')
    assert.equal(readLink(file), null)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})


test('rfb filter: only RFB 3.8 with no security, so its message boundaries are the server\'s', () => {
  const { f } = filterWith({ x: 0, y: 0, w: 10, h: 10 })
  assert.equal(f.push(Buffer.from('RFB 003.003\n')), false, 'RFB 3.3 (no security-type byte) ends the stream')
  const g = filterWith({ x: 0, y: 0, w: 10, h: 10 })
  assert.equal(g.f.push(Buffer.concat([Buffer.from('RFB 003.008\n'), Buffer.from([2])])), false, 'a security type other than None ends it')
})
test('rfb filter: extended mouse buttons are taken out of the encodings, and a pointer event is always 6 bytes', () => {
  const { f, out } = filterWith({ x: 0, y: 0, w: 500, h: 500 })
  f.push(hello); out.length = 0
  const enc = Buffer.alloc(4 + 12); enc[0] = 2; enc.writeUInt16BE(3, 2); enc.writeInt32BE(16, 4); enc.writeInt32BE(-316, 8); enc.writeInt32BE(-223, 12)
  f.push(enc)
  assert.deepEqual([out[0].readUInt16BE(2), out[0].readInt32BE(4), out[0].readInt32BE(8), out[0].length], [2, 16, -223, 12])
  out.length = 0
  // A pointer event with the extended-buttons bit, then a key: the filter stays in step (6 bytes) and drops the key.
  f.push(Buffer.concat([pointer(0x81, 20, 30), key(0x61), request(0, 0, 0, 1280, 800)]))
  assert.equal(out.length, 2)
  assert.deepEqual([out[0].length, out[0][1]], [6, 1])
  assert.equal(out[1][0], 3)
})
test('websocket: a frame over the cap is not buffered: it closes the stream', () => {
  const got = []
  const feed = wsReader((op) => { got.push(op) }, 1024)
  const h = Buffer.alloc(10); h[0] = 0x82; h[1] = 127; h.writeBigUInt64BE(1n << 40n, 2)
  feed(h)
  assert.deepEqual(got, [0x8])
})

test('renewing a saved login: only when what is a login changed', () => {
  const ck = (name, value, expires = 1900000000) => ({ name, value, domain: '.supabase.com', path: '/', expires, httpOnly: !name.startsWith('_dd'), secure: true, sameSite: 'Lax' }) // Datadog's _dd_s is set by the page's script
  const saved = { cookies: [ck('sb-refresh', 'r1'), ck('_dd_s', 'x1')], origins: [{ origin: 'https://supabase.com', localStorage: [{ name: 'sb-auth', value: 't1' }] }, { origin: 'https://app.supabase.com', localStorage: [{ name: 'token', value: 'a1' }] }] }
  const now = Date.now()
  assert.equal(renewedState(saved, saved, now, now), null, 'nothing changed')
  assert.equal(renewedState(saved, { ...saved, cookies: [ck('sb-refresh', 'r1'), ck('_dd_s', 'x2')] }, now, now), null, 'an analytics cookie changing does not count')
  // A rotated token; no page of app.supabase.com open: its storage stays as saved.
  const live = { cookies: [ck('sb-refresh', 'r2'), ck('_dd_s', 'x1')], origins: [{ origin: 'https://supabase.com', localStorage: [{ name: 'sb-auth', value: 't2' }] }] }
  const next = renewedState(saved, live, now, now)
  assert.deepEqual(next.cookies.map((c) => c.value), ['r2', 'x1'])
  assert.deepEqual(next.origins, [{ origin: 'https://supabase.com', localStorage: [{ name: 'sb-auth', value: 't2' }] }, saved.origins[1]])
  // Never when the live login lacks something the saved one has (logged out, or lost): the saved login stays.
  assert.equal(renewedState(saved, { ...live, cookies: [ck('_dd_s', 'x1')] }, now, now), null, 'the login cookie is gone')
  assert.equal(renewedState(saved, { ...live, origins: [{ origin: 'https://supabase.com', localStorage: [] }] }, now, now), null, 'a login item is gone')
  assert.equal(renewedState(saved, { ...saved, cookies: [...saved.cookies, ck('sb-new', 'n1')] }, now, now) !== null, true, 'a new cookie is a change')
  const withCdn = { ...saved, cookies: [...saved.cookies, ck('__cf_bm', 'cdn-1')] }
  assert.equal(renewedState(withCdn, { ...withCdn, cookies: [ck('sb-refresh', 'r1'), ck('_dd_s', 'x1'), ck('__cf_bm', 'cdn-2')] }, now, now), null, 'a CDN cookie changing by itself does not count')
  // Living longer: only once the save is six hours old.
  const longer = { ...saved, cookies: [ck('sb-refresh', 'r1', 1900000000 + 2 * 86400), ck('_dd_s', 'x1')] }
  assert.equal(renewedState(saved, longer, now, now - 3600 * 1000), null)
  assert.ok(renewedState(saved, longer, now, now - 7 * 3600 * 1000))
  // An HttpOnly cookie named like an analytics one is the server's: its change counts.
  const sentry = { cookies: [{ ...ck('sentrysid', 's1'), domain: 'sentry.io' }], origins: [] }
  assert.ok(renewedState(sentry, { ...sentry, cookies: [{ ...ck('sentrysid', 's2'), domain: 'sentry.io' }] }, now, now))
})

// Agent 636, 2026-11-30: a CodeSandbox sign-up opened a page beside the agent's
// tab; the agent went on in its own tab (Deepnote, Databricks) while the checks
// were looked for, and the hand-offs labelled, on that newer page.
test('the agent\'s tab: the one Playwright\'s results name, not the newest', () => {
  const result = '### Ran Playwright code\n```js\nawait page.goto(\'https://www.deepnote.com/sign-up\');\n```\n### Open tabs\n- 0: (current) [Deepnote](https://www.deepnote.com/sign-up)\n- 1: [CodeSandbox](https://codesandbox.io/signin)\n### Page\n- Page URL: https://www.deepnote.com/sign-up\n- Page Title: Deepnote\n### Snapshot\n- Page URL: https://not.this/'
  assert.equal(currentTabUrl(result), 'https://www.deepnote.com/sign-up')
  assert.equal(currentTabUrl('### Result\n- 0: [A](https://a.example/)\n- 1: (current) [B [beta]](https://b.example/x?y=1)'), 'https://b.example/x?y=1', 'a tab list alone')
  assert.equal(currentTabUrl('### Result\nclicked'), '', 'a result that names no tab')
  const tab = { targetId: '', url: '' }
  const pages = [{ targetId: 'A', url: 'https://www.deepnote.com/sign-up' }, { targetId: 'B', url: 'https://codesandbox.io/signin' }]
  assert.equal(pickAgentPage(pages, tab).targetId, 'B', 'before any result: the newest')
  tab.url = currentTabUrl(result)
  assert.equal(pickAgentPage(pages, tab).targetId, 'A', 'named by a result')
  pages[0].url = 'https://login.databricks.com/signup'
  assert.equal(pickAgentPage(pages, tab).targetId, 'A', 'it stays the agent\'s tab as its URL moves on')
  tab.url = 'https://codesandbox.io/signin'
  assert.equal(pickAgentPage(pages, tab).targetId, 'B', 'the agent selected the other tab')
  tab.url = 'https://nowhere.example/'
  assert.equal(pickAgentPage(pages, tab).targetId, 'B', 'a URL no page has (moved on already): the tab stays')
  assert.equal(pickAgentPage([pages[0], { targetId: 'C', url: 'about:blank' }], tab).targetId, 'A', 'closed: the newest page that is not blank')
  const twin = { targetId: '', url: '' }; const same = [{ targetId: 'X', url: 'https://s.example/' }, { targetId: 'Y', url: 'https://s.example/' }]
  twin.targetId = 'X'; twin.url = 'https://s.example/'
  assert.equal(pickAgentPage(same, twin).targetId, 'X', 'two tabs on one URL: the one it was on')
})

test('rfb filter: the owner\'s pointer and keys tell that they are there; the stream\'s own messages do not', () => {
  const rect = { x: 100, y: 200, w: 300, h: 80 }; let n = 0
  const f = rfbFilter(() => ({ rect, version: 1 }), () => {}, () => n++)
  f.push(hello)
  f.push(request(1, 0, 0, 1280, 800))
  assert.equal(n, 0, 'update requests are sent with nobody there')
  f.push(pointer(0, 150, 220)); f.push(key(0x61))
  assert.equal(n, 2)
})
test('hand-off deadline: a few minutes after the owner\'s last input (untouched: after its start), never past its own end', () => {
  const h = { startedAt: 1000, expires: 1000 + 20 * 60000, touched: false }
  assert.equal(deadline(h, 5 * 60000), 1000 + 5 * 60000)
  assert.equal(deadline({ ...h, touched: true, lastInput: 1000 + 60000 }, 5 * 60000), 1000 + 6 * 60000, 'one touch a minute in: five minutes after it, not the whole time')
  assert.equal(deadline({ ...h, touched: true, lastInput: 1000 + 18 * 60000 }, 5 * 60000), h.expires, 'never past the hand-off\'s own end')
  assert.equal(deadline(h, 30 * 60000), h.expires)
})
test('lookalikes: reCAPTCHA\'s corner badge is no check; other elements count when they show', () => {
  const el = (badge, w, hgt) => ({ closest: (sel) => (badge && sel === '.grecaptcha-badge' ? {} : null), getBoundingClientRect: () => ({ width: w, height: hgt }) })
  assert.equal(suspectShows(el(true, 256, 60)), false, 'the badge (and the logo inside it)')
  assert.equal(suspectShows(el(false, 300, 150)), true)
  assert.equal(suspectShows(el(false, 0, 0)), false, 'hidden')
})

test('one page for the quiet time and hints: origin and path, whatever the query', () => {
  const a = 'https://auth0.sambanova.ai/u/login/identifier?state=hKFo2SBC'
  assert.equal(pageKey(a), 'https://auth0.sambanova.ai/u/login/identifier')
  assert.equal(pageKey(a), pageKey('https://auth0.sambanova.ai/u/login/identifier?state=other#x'))
  assert.notEqual(pageKey(a), pageKey('https://auth0.sambanova.ai/u/signup/identifier?state=hKFo2SBC'))
  assert.notEqual(pageKey('https://a.example/x'), pageKey('http://a.example/x'))
  assert.equal(pageKey('about:blank'), 'about:blank')
  assert.equal(pageKey(''), '')
})

test('a box the owner answered and that then left the page counts as answered, an untouched one as cleared', () => {
  assert.equal(goneOutcome({ touched: true }), 'answered')
  assert.equal(goneOutcome({ touched: false }), 'cleared')
  assert.equal(goneOutcome({}), 'cleared')
})

test('the lock of a former screen: only a screen that still runs is stopped, whoever has its number now', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'display-'))
  const other = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' })
  const ended = new Promise((r) => other.once('exit', (_, signal) => r(signal)))
  try {
    const lock = join(tmp, '.X99-lock')
    writeFileSync(lock, `${String(other.pid).padStart(10)}\n`)
    const from = Date.now()
    await clearDisplay(99, { tmp })
    assert.ok(Date.now() - from < 200, 'nothing to wait for')
    assert.equal(other.exitCode ?? other.signalCode, null, 'a process that is no screen was stopped')
    assert.equal(existsSync(lock), false)
    writeFileSync(lock, `${other.pid}\n`)
    let gone = false
    ended.then(() => { gone = true })
    await clearDisplay(99, { tmp, isServer: (pid) => pid === other.pid && !gone })
    assert.equal(await ended, 'SIGTERM')
    assert.equal(existsSync(lock), false)
    await clearDisplay(98, { tmp })
  } finally { other.kill('SIGKILL'); rmSync(tmp, { recursive: true, force: true }) }
})
