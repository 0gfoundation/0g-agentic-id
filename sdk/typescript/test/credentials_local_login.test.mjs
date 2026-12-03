// A web login's connect in the owner's own browser: the browser found on this
// computer, the login read from it (the entry's sites only), and the CLI flow
// that sends it to the agent's browser on its standby link.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { captureLogin, coversCookie, coversSite, filterLoginState, findBrowser } from '../dist/cli/localBrowser.js';
import { credOp } from '../dist/cli/credentials.js';

const SEAL_ID = '0x0fb3604de692a0a2ceae1d9e655d0dc28a8a81340534df4ba5c9a66a375f7c8f';
const STANDBY = 'https://agent.example/api/browser-live?t=abc';

test('findBrowser: AGENTIC_BROWSER, else Chrome, Chromium, Edge or Brave where each platform installs them', () => {
  const has = (...paths) => (p) => paths.includes(p);
  assert.deepEqual(findBrowser({ HOME: '/Users/o' }, 'darwin', has('/Applications/Microsoft Edge.app', '/Users/o/Applications/Chromium.app')), // privacy-check: allow (a made-up home)
    { name: 'Chromium', path: '/Users/o/Applications/Chromium.app', app: true }); // privacy-check: allow (a made-up home)
  assert.deepEqual(findBrowser({ PATH: '/usr/local/bin:/usr/bin' }, 'linux', has('/usr/bin/chromium')), { name: 'chromium', path: '/usr/bin/chromium' });
  assert.deepEqual(findBrowser({ ProgramFiles: 'C:\\Program Files' }, 'win32', has('C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe')),
    { name: 'Microsoft Edge', path: 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe' });
  assert.deepEqual(findBrowser({ AGENTIC_BROWSER: '/opt/Thorium.app', HOME: '/h' }, 'darwin', has('/opt/Thorium.app')), { name: 'Thorium', path: '/opt/Thorium.app', app: true });
  assert.equal(findBrowser({ AGENTIC_BROWSER: '/missing' }, 'linux', has('/usr/bin/chromium')), undefined, 'a browser named but missing is not swapped for another');
  assert.equal(findBrowser({ PATH: '/usr/bin' }, 'linux', has()), undefined);
});

test('captureLogin: the sites\' cookies, and localStorage of their origins read on blank pages DevTools serves', async () => {
  const calls = []; const handlers = new Map(); let nav = '';
  const d = { on: (sid, m, fn) => handlers.set(`${sid} ${m}`, fn), call: async (method, params = {}, sessionId) => {
    calls.push([method, params, sessionId]);
    if (method === 'Storage.getCookies') return { cookies: [
      { name: 'sb', value: 'v', domain: '.supabase.com', path: '/', expires: 1900000000, httpOnly: true, secure: true, sameSite: 'Lax' },
      { name: 'host', value: 'v', domain: 'app.supabase.com', path: '/', expires: -1, session: true, httpOnly: false, secure: true },
      { name: 'SID', value: 'google', domain: '.google.com', path: '/', expires: 1900000000, httpOnly: true, secure: true, sameSite: 'None' },
      { name: 'evil', value: 'v', domain: 'notsupabase.com', path: '/', expires: -1, httpOnly: false, secure: false },
    ] };
    if (method === 'Target.getTargets') return { targetInfos: [
      { targetId: 'a', type: 'page', url: 'https://supabase.com/dashboard' },
      { targetId: 'b', type: 'page', url: 'https://accounts.google.com/signin' },
      { targetId: 'c', type: 'page', url: 'http://supabase.com/' },
      { targetId: 'd', type: 'service_worker', url: 'https://supabase.com/sw.js' },
      { targetId: 'e', type: 'page', url: 'https://supabase.com/other' },
    ] };
    if (method === 'Target.createTarget') return { targetId: 'blank' + calls.filter(([m]) => m === 'Target.createTarget').length };
    if (method === 'Target.attachToTarget') return { sessionId: 's-' + params.targetId };
    if (method === 'Page.navigate') {
      nav = new URL(params.url).origin;
      handlers.get(`${sessionId} Fetch.requestPaused`)({ requestId: 'r1' }); // the blank page, served here
      return {};
    }
    if (method === 'Runtime.evaluate') {
      if (params.expression === 'location.origin') return { result: { value: nav } };
      return { result: { value: nav === 'https://supabase.com' ? JSON.stringify([['sb-auth', 'tok']]) : '[]' } };
    }
    return {};
  } };
  const st = await captureLogin(d, ['supabase.com']);
  assert.deepEqual(st.cookies.map((c) => c.name), ['sb', 'host']);
  assert.equal(st.cookies[1].expires, -1);
  assert.equal(st.cookies[1].sameSite, 'Lax');
  assert.deepEqual(st.origins, [{ origin: 'https://supabase.com', localStorage: [{ name: 'sb-auth', value: 'tok' }] }]);
  assert.deepEqual(calls.filter(([m]) => m === 'Page.navigate').map(([, p]) => p.url), ['https://supabase.com/'], 'one read per origin: the site and the https tabs on it');
  const fulfilled = calls.filter(([m]) => m === 'Fetch.fulfillRequest');
  assert.ok(fulfilled.length === 1 && !fulfilled[0][1].responseHeaders.some((h) => /cookie/i.test(h.name)), 'the blank page is served by DevTools and sets nothing');
  assert.ok(calls.some(([m]) => m === 'Target.closeTarget'), 'and closed');
  assert.ok(coversSite(['supabase.com'], 'Api.Supabase.com.') && !coversSite(['supabase.com'], 'notsupabase.com'));
});

// What credOp calls, and a browser on this computer that the test plays. saves:
// what saveBrowserLogin answers in turn (an object: saved; {status, code?, message}: refused).
// standby: what the agent's standby page says of its hand-off (/state).
function setup({ answers, captures, saves = [], standby = { phase: 'full', id: 3, login: 'supabase' }, loaded = () => ({ version: 8, entries: [{ name: 'supabase', status: 'awaiting_login' }] }), standbyUrl = STANDBY, openFails } = {}) {
  const lines = []; const posts = []; const saved = []; const w = { opened: [], closed: 0, reopened: 0 };
  const ag = { credentials: {
    get: async () => ({ version: 7, ownerEpoch: 0, document: null, definitions: [] }),
    put: async () => ({ version: 8, applied: true }),
    agentUrl: async () => 'https://agent.example',
    loaded: async () => loaded(),
    loginInBrowser: async () => ({ standbyUrl }),
    saveBrowserLogin: async (_seal, name, state, opts) => {
      saved.push({ name, state, opts });
      const r = saves.shift() ?? { name, saved_by: 'owner' };
      if (r.status) throw Object.assign(new Error(r.message ?? `HTTP ${r.status}`), r);
      return r;
    },
  } };
  const local = { open: async (url) => {
    if (openFails) throw new Error(openFails);
    w.opened.push(url);
    return { label: 'Google Chrome', capture: async (sites) => { assert.deepEqual(sites, ['supabase.com']); return { state: captures.shift() }; }, reopen: async () => { w.reopened++; }, close: async () => { w.closed++; } };
  } };
  const queue = [...(answers ?? [])];
  const io = { json: false, wait: true, signal: new AbortController().signal, out: (l) => lines.push(l), secret: async () => queue.shift() ?? 'q', local };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes('/state')) return new Response(JSON.stringify(standby), { status: 200 });
    posts.push({ url: u, body: JSON.parse(init.body) });
    return new Response('{"ok":true}', { status: 200 });
  };
  const run = (args = ['connect', 'supabase', 'site=supabase.com']) => credOp(ag, SEAL_ID, args, io, 'https://agent.example').finally(() => { globalThis.fetch = realFetch; });
  return { lines, posts, saved, w, run, io };
}
const LOGIN = { cookies: [{ name: 'sb', value: 'v', domain: '.supabase.com', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' }], origins: [{ origin: 'https://supabase.com', localStorage: [{ name: 'sb-auth', value: 'tok' }, { name: 'ph_phc_x_posthog', value: 'analytics' }] }] };
const GIVEUP = ['https://agent.example/api/browser-live/input?t=abc', { type: 'giveup', id: 3 }];

test('filterLoginState: the sites\' cookies and the storage that looks like a login, within the cap', () => {
  const f = filterLoginState(LOGIN, ['supabase.com']);
  assert.deepEqual(f.state.origins, [{ origin: 'https://supabase.com', localStorage: [{ name: 'sb-auth', value: 'tok' }] }]);
  assert.deepEqual(f.dropped, ['ph_phc_x_posthog']);
  const big = { cookies: LOGIN.cookies, origins: [{ origin: 'https://supabase.com', localStorage: [{ name: 'auth.token', value: 'a'.repeat(6000) }, { name: 'notes', value: 'b'.repeat(900) }, { name: 'session', value: 'c'.repeat(7000) }] }] };
  const g = filterLoginState(big, ['supabase.com'], 8000);
  assert.deepEqual(g.dropped, ['notes', 'session'], 'over the cap: what is not a login goes first, then the largest');
  assert.ok(g.bytes <= 8000);
  assert.throws(() => filterLoginState({ cookies: [{ ...LOGIN.cookies[0], value: 'x'.repeat(9000) }], origins: [] }, ['supabase.com'], 8000), /login's own cookies/);
  // Over the cap, cookies that are no login go too: analytics first, then script cookies living longest; HttpOnly ones stay.
  const ck = (name, len, httpOnly = false, expires = -1) => ({ name, value: 'v'.repeat(len), domain: '.supabase.com', path: '/', expires, httpOnly, secure: true, sameSite: 'Lax' });
  const jar = { cookies: [ck('sb', 3000, true), ck('_ga', 2000, false, 1900000000), ck('rl_session', 2000, false, 1900000000), ck('pref', 1500, false, 1800000000), ck('track', 1500, false, 1900000000)], origins: [] };
  const h = filterLoginState(jar, ['supabase.com'], 5000);
  assert.deepEqual(h.dropped, ['_ga', 'rl_session', 'track']);
  assert.deepEqual(h.state.cookies.map((c) => c.name), ['sb', 'pref']);
});

test('cli: connect opens a browser here, seals the login to the agent and sends it to sealed, and closes the window', async () => {
  const t = setup({ answers: ['', ''], captures: [{ cookies: [], origins: [] }, LOGIN] });
  await t.run();
  assert.deepEqual(t.w.opened, ['https://supabase.com/']);
  assert.ok(t.lines.some((l) => /^A Google Chrome window opened on this computer with a new empty profile/.test(l)), t.lines.join('\n'));
  assert.ok(t.lines.some((l) => /never your password/.test(l)) && t.lines.some((l) => l.includes(STANDBY)), 'it says what goes, and offers the agent\'s own browser');
  assert.ok(t.lines.includes('nothing of supabase.com in that window yet: it opens again, log in there first'), 'an Enter before logging in sends nothing');
  assert.equal(t.w.reopened, 1, 'and the window opens again for the owner');
  assert.equal(t.saved.length, 1);
  assert.equal(t.saved[0].name, 'supabase');
  assert.deepEqual(t.saved[0].state.origins[0].localStorage, [{ name: 'sb-auth', value: 'tok' }], 'what a login is, as the agent\'s browser keeps it');
  assert.equal(t.saved[0].opts.agentUrl, 'https://agent.example');
  assert.equal(t.posts.length, 0, 'nothing goes to the agent\'s standby page');
  assert.match(t.lines.at(-1), /^logged in: the agent's browser keeps its login to supabase\.com \(1 cookies, 1 storage items; left out 1 storage items .*sent sealed to the agent\)$/);
  assert.equal(t.w.closed, 1);
});

test('cli: connect cancelled here gives up its own login on the agent\'s browser, and no other hand-off', async () => {
  let t = setup({ answers: ['q'], captures: [] });
  await t.run();
  assert.deepEqual(t.posts.map((p) => [p.url, p.body]), [GIVEUP]);
  assert.match(t.lines.at(-1), /^cancelled: nothing was sent/);
  assert.equal(t.w.closed, 1);
  // The agent's browser has moved on to another hand-off (a human check): left alone.
  t = setup({ answers: ['q'], captures: [], standby: { phase: 'check', id: 4, login: null } });
  await t.run();
  assert.equal(t.posts.length, 0);
});

test('cli: connect stopped here (Ctrl-C) closes the window and gives up its login', async () => {
  const t = setup({ captures: [] });
  t.io.secret = async () => { throw Object.assign(new Error('cancelled'), { code: 'CANCELLED' }); };
  await assert.rejects(t.run(), /cancelled/);
  assert.equal(t.w.closed, 1);
  assert.deepEqual(t.posts.map((p) => [p.url, p.body]), [GIVEUP]);
});

test('cli: connect: a login sealed refuses is said, a login done on the agent\'s page meanwhile is taken, other refusals stop', async () => {
  let t = setup({ answers: ['', ''], captures: [LOGIN, LOGIN], saves: [{ status: 400, code: 'bad_request', message: 'a cookie for "x" is not one of this login\'s sites' }] });
  await t.run();
  assert.ok(t.lines.some((l) => /^not taken: a cookie for "x" is not one of this login's sites; the window opens again$/.test(l)), t.lines.join('\n'));
  assert.match(t.lines.at(-1), /^logged in/);

  let calls = 0;
  t = setup({ answers: [''], captures: [], loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 1 ? { logged_in_at: 1794220000, saved_by: 'owner' } : { status: 'awaiting_login' }) }] }) });
  await t.run();
  assert.equal(t.saved.length, 0, 'done on the agent\'s page: nothing sent');
  assert.equal(t.lines.at(-1), 'logged in: the agent\'s browser keeps its login to supabase.com');

  // A renewal or the agent's own save meanwhile is not the owner's login: the Enter goes on to send.
  calls = 0;
  t = setup({ answers: [''], captures: [LOGIN], loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 1 ? { logged_in_at: 1794220000, saved_by: 'agent' } : { status: 'awaiting_login' }) }] }) });
  await t.run();
  assert.equal(t.saved.length, 1, 'the agent\'s save is not taken for the owner\'s login');

  // The window cannot be read: the agent's own browser, still handed over (not given up).
  calls = 0;
  t = setup({ answers: [''], captures: [], loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 2 ? { logged_in_at: 1794220000, saved_by: 'owner' } : { status: 'awaiting_login' }) }] }) });
  t.io.local = { open: async () => ({ label: 'Google Chrome', capture: async () => { throw new Error('no DevTools port within 20 s'); }, reopen: async () => {}, close: async () => {} }) };
  await t.run();
  assert.ok(t.lines.some((l) => /could not read the login from that window \(no DevTools port within 20 s\)/.test(l)) && t.lines.some((l) => /^Open this link/.test(l)), t.lines.join('\n'));
  assert.equal(t.posts.length, 0, 'the login on the agent\'s browser is not given up');

  t = setup({ answers: [''], captures: [LOGIN], saves: [{ status: 401, message: 'HTTP 401 owner signature' }] });
  await assert.rejects(t.run(), (err) => /the agent did not take the login/.test(err.message));
  assert.equal(t.w.closed, 1);
  assert.deepEqual(t.posts.map((p) => [p.url, p.body]), [GIVEUP], 'and its login on the agent\'s browser is given up');
});

test('cli: connect remote=yes, a browser that cannot open, a link off the agent\'s address, or an agent from before: the standby page', async () => {
  for (const [opts, args, why] of [
    [{}, ['connect', 'supabase', 'site=supabase.com', 'remote=yes'], 'remote=yes'],
    [{ openFails: 'no DevTools port' }, undefined, 'the browser did not start'],
    [{ standbyUrl: 'https://elsewhere.example/api/browser-live?t=abc' }, undefined, 'a link on another address'],
  ]) {
    let calls = 0;
    const t = setup({ ...opts, captures: [], loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 1 ? { logged_in_at: 1794220000, saved_by: 'owner' } : { status: 'awaiting_login' }) }] }) });
    await t.run(args);
    assert.ok(t.lines.some((l) => /^Open this link: the agent's browser is handed to you/.test(l)), `${why}: ${t.lines.join('\n')}`);
    assert.equal(t.saved.length, 0, why);
    if (opts.openFails) assert.ok(t.lines.some((l) => /could not open a browser on this computer \(no DevTools port\)/.test(l)), why);
    else assert.deepEqual(t.w.opened, [], why);
  }
  // An agent from before logins sent this way (no such route): its own page, the window closed.
  let calls = 0;
  let t = setup({ answers: [''], captures: [LOGIN], saves: [{ status: 404, message: 'not found' }], loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 2 ? { logged_in_at: 1794220000, saved_by: 'owner' } : { status: 'awaiting_login' }) }] }) });
  await t.run();
  assert.ok(t.lines.some((l) => /takes no login from your computer yet/.test(l)) && t.lines.some((l) => /^Open this link/.test(l)), t.lines.join('\n'));
  assert.equal(t.w.closed, 1);
  // No browser here: said, then the agent's own browser.
  calls = 0;
  t = setup({ captures: [], loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 1 ? { logged_in_at: 1794220000, saved_by: 'owner' } : { status: 'awaiting_login' }) }] }) });
  t.io.local = null;
  await t.run();
  assert.ok(t.lines[0].startsWith('Not logging in in a browser on this computer (no browser on this computer)') && /^Open this link/.test(t.lines[1]), t.lines.join('\n'));
  t = setup({ captures: [] });
  await assert.rejects(t.run(['connect', 'supabase', 'site=supabase.com', 'remote=maybe']), (err) => err.code === 'BAD_FLAG' && /remote= takes yes or no/.test(err.message));
});

test('coversCookie: a cookie the browser sends to a site, a parent\'s domain cookie too, never a bare top-level one (as sealed and the agent\'s browser)', () => {
  assert.ok(coversCookie(['app.slack.com'], '.slack.com'));
  assert.ok(coversCookie(['app.slack.com'], 'app.slack.com'));
  assert.ok(!coversCookie(['app.slack.com'], 'slack.com'), 'a parent\'s host-only cookie');
  assert.ok(!coversCookie(['app.slack.com'], '.com'));
  assert.ok(!coversCookie(['app.slack.com'], '.evilslack.com'));
  assert.ok(!coversCookie(['supabase.com'], '.google.com'));
});
