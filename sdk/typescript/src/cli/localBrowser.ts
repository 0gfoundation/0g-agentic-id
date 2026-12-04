/**
 * The owner's own browser, for a web login (`cred <agent> connect`): a
 * Chromium-family browser on this computer, started with a new empty profile
 * (never the owner's usual one), where the owner logs in to the entry's
 * sites. Their login (the sites' cookies, and the localStorage of their open
 * pages) is then read over DevTools and sent to the agent's browser on its
 * standby link, which saves it as the owner's login. The password stays on
 * this computer; nothing of other sites leaves it (an identity provider's
 * login, say, used to log in, stays in the profile, which is deleted).
 *
 * The owner logs in on a browser with no DevTools port: one with a port tells
 * every page it is under automation (navigator.webdriver), and sign-in pages
 * (Google's) refuse it. To read the login, the browser is closed (it writes
 * its cookies out) and the profile opened again with a port, briefly, with no
 * network: no site sees that browser or answers it (a page reloading there
 * could change the login), the cookies are read as they were saved, and each
 * origin's localStorage on a blank page served in that origin by DevTools.
 * "Continue where you left off" keeps the session cookies.
 */
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

/** A browser this computer has: an executable, or (macOS) an application bundle. */
export interface LocalBrowser { name: string; path: string; app?: boolean }

export interface LoginCookie {
  name: string; value: string; domain: string; path: string; expires: number;
  httpOnly: boolean; secure: boolean; sameSite: 'Strict' | 'Lax' | 'None';
}
/** A browser storage state (Playwright's shape), of the entry's sites only. */
export interface LoginState {
  cookies: LoginCookie[];
  origins: { origin: string; localStorage: { name: string; value: string }[] }[];
}

/** What was read of the owner's browser: the login, and whether it had to be closed by force. */
export interface CapturedLogin { state: LoginState; forced?: boolean }

/** A browser window opened for the owner's login. */
export interface LocalLoginSession {
  /** The browser's name, for the owner ("Google Chrome"). */
  label: string;
  /** What the browser holds now of these sites; it is closed after. */
  capture(sites: string[]): Promise<CapturedLogin>;
  /** Open the window again, on the tabs it had, for the owner to go on. */
  reopen(): Promise<void>;
  /** Close the window and delete its profile; -> the profile's path when it could not be deleted. */
  close(): Promise<string | void>;
}
/** Opens the owner's own browser at a URL (tests pass their own). */
export interface LocalLogin { open(url: string): Promise<LocalLoginSession> }

const MAC_APPS = ['Google Chrome', 'Chromium', 'Microsoft Edge', 'Brave Browser'];
const UNIX_NAMES = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'brave-browser'];
const WIN_PATHS = [
  ['Google Chrome', 'Google\\Chrome\\Application\\chrome.exe'],
  ['Microsoft Edge', 'Microsoft\\Edge\\Application\\msedge.exe'],
  ['Brave Browser', 'BraveSoftware\\Brave-Browser\\Application\\brave.exe'],
];

/**
 * The browser to open: `AGENTIC_BROWSER` (an executable, or a macOS `.app`),
 * else the first of Chrome, Chromium, Edge and Brave found where they install.
 */
export function findBrowser(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, exists: (p: string) => boolean = existsSync): LocalBrowser | undefined {
  const own = env.AGENTIC_BROWSER?.trim();
  if (own) return exists(own) ? { name: own.split(/[\\/]/).pop()!.replace(/\.app$/, ''), path: own, ...(own.endsWith('.app') ? { app: true } : {}) } : undefined;
  if (platform === 'darwin') {
    for (const name of MAC_APPS) {
      for (const dir of ['/Applications', join(env.HOME || homedir(), 'Applications')]) {
        const path = join(dir, `${name}.app`);
        if (exists(path)) return { name, path, app: true };
      }
    }
    return undefined;
  }
  if (platform === 'win32') {
    for (const [name, rel] of WIN_PATHS) {
      for (const base of [env.ProgramFiles, env['ProgramFiles(x86)'], env.LOCALAPPDATA]) {
        if (!base) continue;
        const path = `${base}\\${rel}`;
        if (exists(path)) return { name, path };
      }
    }
    return undefined;
  }
  for (const name of UNIX_NAMES) {
    for (const dir of (env.PATH || '').split(delimiter)) {
      if (!dir) continue;
      const path = join(dir, name);
      if (exists(path)) return { name, path };
    }
  }
  return undefined;
}

/** Whether a host is one of sites or under one (as the agent's browser and sealed decide). */
export const coversSite = (sites: string[], host: string): boolean => {
  const h = String(host || '').toLowerCase().replace(/^\./, '').replace(/\.$/, '');
  return sites.some((s) => h === s || h.endsWith('.' + s));
};

/**
 * Whether the browser sends a cookie of domain to one of sites: one of a site
 * or a host under it, or a domain cookie of a parent of a site (a login kept
 * on .slack.com for app.slack.com), never of a bare top-level name (as the
 * agent's browser and sealed decide; a browser keeps no cookie on a public
 * suffix, so what it hands over has none).
 */
export const coversCookie = (sites: string[], domain: string): boolean => {
  const d = String(domain || '').toLowerCase().replace(/\.$/, '');
  if (coversSite(sites, d)) return true;
  return d.startsWith('.') && d.slice(1).includes('.') && sites.some((s) => s.endsWith(d));
};

/** The local login this computer can do: a browser, and a Node with WebSocket (22 or newer). */
export function defaultLocalLogin(): LocalLogin | undefined {
  const b = findBrowser();
  if (!b || typeof (globalThis as { WebSocket?: unknown }).WebSocket !== 'function') return undefined;
  return { open: (url) => openBrowser(b, url) };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The executable inside a macOS application bundle. */
function bundleExecutable(app: string): string {
  try {
    const m = /<key>CFBundleExecutable<\/key>\s*<string>([^<]+)<\/string>/.exec(readFileSync(join(app, 'Contents', 'Info.plist'), 'utf8'));
    if (m) return join(app, 'Contents', 'MacOS', m[1]);
  } catch { /* fall back to the name */ }
  return join(app, 'Contents', 'MacOS', app.split('/').pop()!.replace(/\.app$/, ''));
}

/** The browser's main processes on this profile (not its helpers). */
function mainPids(profile: string, child?: number): number[] {
  if (process.platform === 'win32') return child ? [child] : [];
  try {
    return execFileSync('ps', ['-axo', 'pid=,args='], { encoding: 'utf8', maxBuffer: 16 << 20 }).split('\n')
      .filter((l) => l.includes(`--user-data-dir=${profile}`) && !l.includes('--type='))
      .map((l) => Number(l.trim().split(/\s+/)[0])).filter((n) => n > 0);
  } catch { return []; }
}
const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };

/**
 * Start the browser at url with a new profile and no DevTools port; it is
 * read by opening the profile again with one (capture).
 */
export async function openBrowser(b: LocalBrowser, url: string): Promise<LocalLoginSession> {
  const profile = mkdtempSync(join(tmpdir(), 'agentdna-login-'));
  // "Continue where you left off": session cookies and tabs outlive a restart.
  mkdirSync(join(profile, 'Default'));
  writeFileSync(join(profile, 'Default', 'Preferences'), JSON.stringify({ session: { restore_on_startup: 1 } }));
  const base = [`--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check'];
  const exe = b.app ? bundleExecutable(b.path) : b.path;
  let child: number | undefined;
  const start = async (extra: string[], viaOpen: boolean): Promise<void> => {
    // macOS: the owner's window is opened as the application itself, so what it
    // asks the system for (passkeys, say) is asked as the browser, not this terminal.
    const p = viaOpen && b.app
      ? spawn('open', ['-n', '-a', b.path, '--args', ...base, ...extra], { stdio: 'ignore' })
      : spawn(exe, [...base, ...extra], { stdio: 'ignore', detached: true });
    p.on('error', () => {});
    p.unref();
    child = viaOpen && b.app ? undefined : p.pid;
    for (const end = Date.now() + 20_000; Date.now() < end; await sleep(200)) if (mainPids(profile, child).length) return;
    throw new Error(`${b.name} did not start`);
  };
  // Closed as the owner would close it, so it writes its cookies out first:
  // SIGINT (on macOS a SIGTERM ends Chrome without writing the cookies of the
  // last seconds, such as the one a login just set); taskkill without /F on
  // Windows (it asks the windows to close).
  // -> true when it had to be killed (what it had not written yet is lost).
  const quit = async (): Promise<boolean> => {
    const pids = mainPids(profile, child);
    for (const pid of pids) {
      try {
        if (process.platform === 'win32') execFileSync('taskkill', ['/PID', String(pid)], { stdio: 'ignore' });
        else process.kill(pid, 'SIGINT');
      } catch { /* gone */ }
    }
    for (const end = Date.now() + 30_000; Date.now() < end && pids.some(alive); await sleep(200)) { /* closing */ }
    // Ended by force only while still this profile's browser (a pid can be reused).
    let forced = false;
    const still = new Set(mainPids(profile, child));
    for (const pid of pids) if (alive(pid) && still.has(pid)) { forced = true; try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
    child = undefined;
    return forced;
  };
  // -> false when it could not be deleted.
  const removeProfile = async (): Promise<boolean> => {
    for (let i = 0; i < 10; i++) {
      try { rmSync(profile, { recursive: true, force: true }); return true; } catch { await sleep(300); }
    }
    return !existsSync(profile);
  };
  // The CLI ended mid-login (Ctrl-C, a kill): no browser of this profile, with
  // its DevTools port, outlives it, and the profile (it holds the logins) goes.
  const abandon = (): void => {
    for (const pid of mainPids(profile, child)) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
    if (process.env.AGENTIC_BROWSER_KEEP_PROFILE !== '1') { try { rmSync(profile, { recursive: true, force: true }); } catch { /* left */ } }
  };
  // Then the signal goes on as if this were not listening: to the CLI's own
  // handlers (Ink's signal-exit) or, with none, its default (the CLI ends).
  const onSignal = (sig: NodeJS.Signals): void => {
    abandon();
    release();
    process.kill(process.pid, sig);
  };
  const SIGNALS: NodeJS.Signals[] = ['SIGINT', 'SIGTERM', 'SIGHUP'];
  const release = (): void => { process.removeListener('exit', abandon); for (const s of SIGNALS) process.removeListener(s, onSignal); };
  process.on('exit', abandon);
  for (const s of SIGNALS) process.on(s, onSignal);
  try { await start([url], true); } catch (e) { release(); await quit(); await removeProfile(); throw e; }
  return {
    label: b.name,
    capture: async (sites) => {
      const forced = await quit();
      // Opened again with a port on the tabs it had and no network (every
      // request goes to a proxy that is not there), read, closed.
      const portFile = join(profile, 'DevToolsActivePort');
      try { unlinkSync(portFile); } catch { /* none */ }
      await start(['--remote-debugging-port=0', '--restore-last-session', '--proxy-server=http://127.0.0.1:9', '--proxy-bypass-list=<-loopback>'], false);
      let endpoint = '';
      for (const end = Date.now() + 20_000; Date.now() < end && !endpoint; await sleep(200)) {
        try {
          const [port, path] = readFileSync(portFile, 'utf8').split('\n');
          if (/^\d+$/.test(port) && path?.startsWith('/devtools/browser/')) endpoint = `ws://127.0.0.1:${port}${path.trim()}`;
        } catch { /* not yet */ }
      }
      try {
        if (!endpoint) throw new Error(`${b.name} opened no DevTools port within 20 s`);
        await sleep(1000); // the tabs come back (their loads fail)
        const d = await devtools(endpoint);
        try { return { state: await captureLogin(d, sites), ...(forced ? { forced } : {}) }; } finally { d.close(); }
      } finally {
        await quit();
      }
    },
    reopen: async () => { await start(['--restore-last-session'], true); },
    close: async () => {
      release();
      await quit();
      // AGENTIC_BROWSER_KEEP_PROFILE=1: left in place to look into (it holds the logins: delete it after).
      if (process.env.AGENTIC_BROWSER_KEEP_PROFILE === '1') { process.stderr.write(`kept the browser profile: ${profile}\n`); return; }
      if (!(await removeProfile())) return profile;
    },
  };
}

interface DevTools {
  call(method: string, params?: Record<string, unknown>, sessionId?: string): Promise<any>;
  /** Events of one session. */
  on(sessionId: string, method: string, fn: (params: any) => void): void;
  close(): void;
}

async function devtools(endpoint: string): Promise<DevTools> {
  const WS = (globalThis as unknown as { WebSocket: new (url: string) => any }).WebSocket;
  const ws = new WS(endpoint);
  await new Promise<void>((res, rej) => { ws.onopen = () => res(); ws.onerror = () => rej(new Error('cannot reach the browser\'s DevTools')); });
  const pending = new Map<number, { res: (v: unknown) => void; rej: (e: Error) => void }>();
  const handlers = new Map<string, (params: any) => void>();
  let id = 0;
  ws.onmessage = (ev: { data: unknown }) => {
    const m = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data as ArrayBuffer).toString());
    if (m.method) { handlers.get(`${m.sessionId ?? ''} ${m.method}`)?.(m.params); return; }
    const p = m.id ? pending.get(m.id) : undefined;
    if (!p) return;
    pending.delete(m.id);
    if (m.error) p.rej(new Error(m.error.message)); else p.res(m.result);
  };
  ws.onclose = () => { for (const p of pending.values()) p.rej(new Error('the browser closed')); pending.clear(); };
  return {
    call: (method, params = {}, sessionId) => new Promise((res, rej) => {
      const n = ++id;
      pending.set(n, { res, rej });
      ws.send(JSON.stringify({ id: n, method, params, ...(sessionId ? { sessionId } : {}) }));
      setTimeout(() => { if (pending.delete(n)) rej(new Error(`${method} timed out`)); }, 15_000);
    }),
    on: (sessionId, method, fn) => { handlers.set(`${sessionId} ${method}`, fn); },
    close: () => { try { ws.close(); } catch { /* closed */ } },
  };
}

/**
 * One origin's localStorage, read on a blank page DevTools serves in that
 * origin: nothing reaches the site, nothing it would set changes.
 */
async function readStorage(d: Pick<DevTools, 'call' | 'on'>, origin: string): Promise<{ name: string; value: string }[]> {
  const { targetId } = await d.call('Target.createTarget', { url: 'about:blank' });
  try {
    const { sessionId } = await d.call('Target.attachToTarget', { targetId, flatten: true });
    d.on(sessionId, 'Fetch.requestPaused', (e: { requestId: string }) => {
      d.call('Fetch.fulfillRequest', { requestId: e.requestId, responseCode: 200, responseHeaders: [{ name: 'Content-Type', value: 'text/html' }], body: Buffer.from('<!doctype html>').toString('base64') }, sessionId).catch(() => {});
    });
    await d.call('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sessionId);
    await d.call('Page.navigate', { url: origin + '/' }, sessionId);
    for (const end = Date.now() + 5000; Date.now() < end; await sleep(100)) {
      const { result } = await d.call('Runtime.evaluate', { expression: 'location.origin', returnByValue: true }, sessionId);
      if (result?.value === origin) break;
    }
    const { result } = await d.call('Runtime.evaluate', { expression: `location.origin === ${JSON.stringify(origin)} ? JSON.stringify(Object.entries(localStorage)) : '[]'`, returnByValue: true }, sessionId);
    return (JSON.parse(result?.value || '[]') as [string, string][]).map(([name, value]) => ({ name, value }));
  } finally {
    await d.call('Target.closeTarget', { targetId }).catch(() => {});
  }
}

/**
 * The sites' cookies in the browser, and the localStorage of each https
 * origin of theirs it had a tab on, and of each site itself.
 */
export async function captureLogin(d: Pick<DevTools, 'call' | 'on'>, sites: string[]): Promise<LoginState> {
  const { cookies } = await d.call('Storage.getCookies') as { cookies: { name: string; value: string; domain: string; path: string; expires: number; session?: boolean; httpOnly: boolean; secure: boolean; sameSite?: string }[] };
  const out: LoginState = {
    cookies: cookies.filter((c) => coversCookie(sites, c.domain)).map((c) => ({
      name: c.name, value: c.value, domain: c.domain, path: c.path, expires: c.session ? -1 : c.expires,
      httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite === 'Strict' || c.sameSite === 'None' ? c.sameSite : 'Lax',
    })),
    origins: [],
  };
  const { targetInfos } = await d.call('Target.getTargets') as { targetInfos: { targetId: string; type: string; url: string }[] };
  const origins = new Set(sites.map((x) => `https://${x}`));
  for (const t of targetInfos) {
    let u: URL;
    try { u = new URL(t.url); } catch { continue; }
    if (t.type === 'page' && u.protocol === 'https:' && coversSite(sites, u.hostname)) origins.add(u.origin);
  }
  for (const origin of origins) {
    try {
      const items = await readStorage(d, origin);
      if (items.length) out.origins.push({ origin, localStorage: items });
    } catch { /* an origin that could not be opened */ }
  }
  return out;
}

/** sealed's cap on a value, less the web login's wrapper (sealed/CREDENTIALS.md, "Web logins"). */
export const LOGIN_MAX = 16 * 1024 - 160;
const AUTH = /auth|token|session|sess_|user|account|login|jwt|^sb-|credential|identity|access|refresh|id_token|csrf|xsrf|profile|^me$/i;
const NOISE = /^(_ga|_gid|_gcl|_fbp|_fbc|rl_|rs_ga|_rdt_|_hp2_|_vis_opt_|_cs_|_mkto_|_gd_|__q_state_|amplitude|mixpanel|mp_|ajs_|_hj|hotjar|intercom|optimizely|segment|datadog|_dd|sentry|ph_|posthog|statsig|launchdarkly|ld:|growthbook|heap|fs_|_uet|__hs|hubspot|cookieconsent|consent|optanon|osano|uc_|_clck|_clsk|clarity|rudder|braze|pendo|loglevel|debug|i18n|theme|ally-|wistia|vwo|_vwo|__stripe_mid|__stripe_sid)/i;
/** Cookies a CDN or load balancer sets by itself (the site sets them again). */
const BY_ITSELF = /^(__cf_bm|_cfuvid|cf_clearance|__cflb|AWSALB|AWSALBCORS|AWSALBTG|AWSALBTGCORS|AWSELB|ak_bmsc|bm_sv|bm_mi|bm_sz|incap_ses_|visid_incap_|nlbi_|ARRAffinity|ARRAffinitySameSite|SERVERID|JSESSIONID_LB)/i;
const AUTH_ITEM_MAX = 8 * 1024;
const OTHER_ITEM_MAX = 1024;
const size = (o: unknown) => Buffer.byteLength(JSON.stringify(o));

/**
 * What of a login the agent keeps, as its browser keeps its own saves
 * (sealed/images/harness/browser/src/sessions.mjs filterState): the cookies
 * of the sites, and the localStorage items that look like a login, within
 * sealed's cap. Over it, in this order until it fits: analytics, ads and
 * consent cookies and a CDN's or load balancer's; localStorage items that do
 * not look like a login, the largest first; cookies a page's script set (not
 * HttpOnly) not named like a login, the longest-lived first; the login's own
 * localStorage items, the largest first. Throws when the login's own cookies
 * (HttpOnly, or named like a login) are over the cap.
 */
export function filterLoginState(state: LoginState, sites: string[], max = LOGIN_MAX): { state: LoginState; dropped: string[]; bytes: number } {
  let cookies = state.cookies.filter((c) => c.name && coversCookie(sites, c.domain)); // a nameless cookie is no login (sealed takes none)
  type Item = { origin: string; name: string; value: string; auth: boolean };
  const items: Item[] = [];
  for (const o of state.origins) {
    let u: URL;
    try { u = new URL(o.origin); } catch { continue; }
    if (u.protocol !== 'https:' || !coversSite(sites, u.hostname)) continue;
    for (const it of o.localStorage) items.push({ origin: u.origin, name: it.name, value: it.value, auth: AUTH.test(it.name) && !NOISE.test(it.name) });
  }
  const dropped: string[] = [];
  let keep = items.filter((it) => {
    const ok = !NOISE.test(it.name) && it.value.length <= (it.auth ? AUTH_ITEM_MAX : OTHER_ITEM_MAX);
    if (!ok) dropped.push(it.name);
    return ok;
  });
  const build = (): LoginState => {
    const origins = new Map<string, { name: string; value: string }[]>();
    for (const it of keep) { if (!origins.has(it.origin)) origins.set(it.origin, []); origins.get(it.origin)!.push({ name: it.name, value: it.value }); }
    return { cookies, origins: [...origins].map(([origin, localStorage]) => ({ origin, localStorage })) };
  };
  let out = build();
  let bytes = size(out);
  if (bytes > max) {
    const bigFirst = (a: { value: string }, b: { value: string }) => b.value.length - a.value.length;
    const life = (c: LoginCookie) => (c.expires > 0 ? c.expires : 0);
    const noise = (c: LoginCookie) => NOISE.test(c.name) || BY_ITSELF.test(c.name);
    const queue: ({ cookie: LoginCookie } | { item: Item })[] = [
      ...cookies.filter(noise).sort(bigFirst).map((cookie) => ({ cookie })),
      ...keep.filter((it) => !it.auth).sort(bigFirst).map((item) => ({ item })),
      ...cookies.filter((c) => !noise(c) && !c.httpOnly && !AUTH.test(c.name)).sort((a, b) => life(b) - life(a) || bigFirst(a, b)).map((cookie) => ({ cookie })),
      ...keep.filter((it) => it.auth).sort(bigFirst).map((item) => ({ item })),
    ];
    while (bytes > max && queue.length) {
      const x = queue.shift()!;
      if ('cookie' in x) { cookies = cookies.filter((c) => c !== x.cookie); dropped.push(x.cookie.name); }
      else { keep = keep.filter((it) => it !== x.item); dropped.push(x.item.name); }
      out = build();
      bytes = size(out);
    }
  }
  if (bytes > max) throw new Error(`the login's own cookies (HttpOnly, or named like a login) are ${bytes} bytes, over the ${max} the agent keeps`);
  return { state: out, dropped, bytes };
}

/** The standby link's path for `p` (`/state`, `/input`), keeping its token. */
const standbyPath = (standbyUrl: string, p: string): string => {
  const u = new URL(standbyUrl);
  u.pathname = u.pathname.replace(/\/$/, '') + p;
  return u.toString();
};

/**
 * Give up the owner login to the web login name on the agent's browser (the
 * owner cancelled here): only that hand-off, by its id, never one that came
 * after it (a human check, say).
 */
export async function endLogin(standbyUrl: string, name: string): Promise<void> {
  try {
    const st = await (await fetch(standbyPath(standbyUrl, '/state'), { signal: AbortSignal.timeout(15_000) })).json() as { phase?: string; id?: number; login?: string };
    if (st.phase !== 'full' || st.login !== name || !st.id) return;
    await fetch(standbyPath(standbyUrl, '/input'), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ type: 'giveup', id: st.id }), signal: AbortSignal.timeout(15_000),
    });
  } catch { /* the agent's browser is gone, or the hand-off with it */ }
}
