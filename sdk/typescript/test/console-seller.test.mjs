/**
 * The attestor's built-in page (attestor/crates/api/web/index.html) signs a
 * start or a stop for whoever sells the sandbox: the deposit provider, or the
 * sandbox broker when a 0G account pays. Its own functions run here, taken
 * from the page's source, with a wallet and an attestor made of stubs.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const html = readFileSync(fileURLToPath(new URL('../../../attestor/crates/api/web/index.html', import.meta.url)), 'utf8');

const OWNER = '0x1111111111111111111111111111111111111111';
const PROVIDER = '0x2222222222222222222222222222222222222222';
const BROKER = '0x3333333333333333333333333333333333333333';
const SEAL = `0x${'ab'.repeat(32)}`;
const SANDBOX = '5b1c0a52-77a1-4a0b-9a4e-6f3d2c1b0a99';

function cut(from) {
  const start = html.indexOf(from);
  assert.ok(start >= 0, `index.html no longer has "${from}"`);
  assert.equal(html.indexOf(from, start + 1), -1, `"${from}" is there twice`);
  let depth = 0;
  for (let i = html.indexOf('{', html.indexOf(')', start)); i < html.length; i++) {
    if (html[i] === '{') depth++;
    else if (html[i] === '}' && --depth === 0) return html.slice(start, i + 1);
  }
  throw new Error(`unbalanced braces after "${from}"`);
}

const SOURCE = [
  'async function signSandboxEnvelope(', 'async function sandboxBroker(', 'function sandboxOrigin(', 'function webUrl(',
  'function paidFromDeposit(', 'async function lifecycleAction(', 'window.bringOnline = async function (',
  'window.resetAgent = async function (',
].map(cut).join('\n;\n');

const CONFIG = {
  sandbox_provider_addr: PROVIDER,
  sandbox_proxy_addr: 'sandbox.example',
  agent_serve_port: 8080,
  agent_dashboard_port: 9090,
  sandbox_broker: { app_id: 'broker', url: 'https://broker.example', signer: BROKER },
};

// `way` is what GET /deployment says, `config` what GET /config says now; the
// page itself has loaded `loaded`.
function page({ way, config = CONFIG, loaded = CONFIG, deploymentStatus = 200, acked = true, funded = true } = {}) {
  const seen = { requests: [], signed: [], toasts: [], checks: [] };
  const answer = (status, body) => ({ ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body) });
  const context = vm.createContext({
    URL,
    console: { debug() {} },
    State: {
      config: loaded,
      ownerAddr: OWNER,
      signer: { signMessage: async (message) => { seen.signed.push(JSON.parse(message)); return '0xsigned'; } },
    },
    _lifecycleInflight: new Set(),
    tracing() {},
    toast: (text, kind) => seen.toasts.push({ text, kind }),
    b64: (text) => Buffer.from(text, 'utf8').toString('base64'),
    randomNonce: () => 'nonce-1',
    ensureTrustRootsAcked: async () => { seen.checks.push('trust roots'); return acked; },
    ensureSandboxBalance: async () => { seen.checks.push('deposit'); return funded; },
    openRestorePrompt: async ({ body }) => { seen.prompt = body; return { apiKey: 'k' }; },
    keyEnvFor: async () => ({ SEAL_SECRET_ENV: 'c2VhbGVk' }),
    sealedSnapshot: () => 'harness',
    AGENT_FRAMEWORK: '0g-harness',
    fetch: async (path, init) => {
      seen.requests.push(init ? `${init.method} ${path}` : `GET ${path}`);
      if (init) { seen.body = JSON.parse(init.body); return answer(202, {}); }
      if (path === '/config') return answer(200, config);
      return answer(deploymentStatus, way === undefined ? { sandbox_id: SANDBOX } : { sandbox_id: SANDBOX, sandbox_way: way });
    },
  });
  context.window = context;
  vm.runInContext(SOURCE, context);
  return { seen, run: (code) => vm.runInContext(code, context), context };
}

const stop = (p) => p.run(`lifecycleAction('stop', '${SEAL}', '${SANDBOX}')`);
const resume = (p) => p.run(`bringOnline('${SEAL}', '${SANDBOX}', true)`);
const restore = (p) => p.run(`bringOnline('${SEAL}', '${SANDBOX}', false)`);

const reset = (p) => p.run(`resetAgent('${SEAL}', '${SANDBOX}')`);

const posted = (p) => p.seen.requests.filter((r) => r.startsWith('POST'));

for (const [name, act, action] of [['stop', stop, 'stop'], ['resume', resume, 'start']]) {
  test(`a ${name} names the seller of the sandbox`, async () => {
    for (const [way, seller] of [['account', BROKER], ['deposit', PROVIDER], [undefined, PROVIDER]]) {
      const p = page({ way });
      await act(p);
      assert.equal(p.seen.signed.length, 1, `${way}: one signature`);
      const { provider, action: signed, resource_id: resource, payload } = p.seen.signed[0];
      assert.deepEqual({ provider, signed, resource, payload: { ...payload } }, { provider: seller, signed: action, resource: SANDBOX, payload: {} }, String(way));
      assert.deepEqual(posted(p), [`POST /${action}`]);
      assert.deepEqual(JSON.parse(Buffer.from(p.seen.body.sandbox_envelope.signed_message_b64, 'base64').toString()), p.seen.signed[0]);
      assert.equal(p.seen.toasts.at(-1).kind, 'success');
    }
  });

  test(`a ${name} of the broker's sandbox signs nothing while the broker cannot be named`, async () => {
    const without = { ...CONFIG };
    delete without.sandbox_broker;
    const signed = (signer) => ({ ...CONFIG, sandbox_broker: { ...CONFIG.sandbox_broker, signer } });
    for (const config of [signed(null), signed(`0x${'0'.repeat(40)}`), without]) {
      const p = page({ way: 'account', config });
      await act(p);
      assert.deepEqual([p.seen.signed, posted(p)], [[], []]);
      assert.equal(p.seen.toasts.length, 1);
      assert.match(p.seen.toasts[0].text, /the sandbox broker is not available right now; try again/);
      assert.equal(p.seen.toasts[0].kind, 'error');
    }
  });

  test(`a ${name} signs nothing when the agent cannot be read`, async () => {
    const p = page({ way: 'account', deploymentStatus: 503 });
    await act(p);
    assert.deepEqual([p.seen.signed, posted(p)], [[], []]);
    assert.match(p.seen.toasts[0].text, /503/);
    await act(p);
    assert.equal(p.seen.toasts.length, 2, 'the next click is not swallowed');
  });
}

test('a broker that the attestor reached only after the page had loaded is taken from the present config', async () => {
  const p = page({ way: 'account', loaded: { ...CONFIG, sandbox_broker: { ...CONFIG.sandbox_broker, signer: null } } });
  await stop(p);
  assert.equal(p.seen.signed[0].provider, BROKER);
});

test('a resume that a 0G account pays for asks for no deposit and no trust in the deposit provider', async () => {
  const p = page({ way: 'account', acked: false, funded: false });
  await resume(p);
  assert.deepEqual([p.seen.checks, posted(p)], [[], ['POST /start']]);
});

test('a resume paid from a deposit asks for both before it signs', async () => {
  const p = page({ way: 'deposit' });
  await resume(p);
  assert.deepEqual([p.seen.checks, posted(p)], [['trust roots', 'deposit'], ['POST /start']]);
  for (const missing of [{ acked: false }, { funded: false }]) {
    const refused = page({ way: 'deposit', ...missing });
    await resume(refused);
    assert.deepEqual([refused.seen.signed, posted(refused)], [[], []]);
  }
});

for (const [name, act, route, checks] of [['restore', restore, '/retry', ['trust roots', 'deposit']], ['reset', reset, '/reset', []]]) {
  test(`a ${name} on this page always buys from the deposit provider, and says so`, async () => {
    for (const way of ['account', 'deposit', undefined]) {
      const p = page({ way });
      await act(p);
      assert.deepEqual([p.seen.checks, posted(p)], [checks, [`POST ${route}`]]);
      const { provider, action, resource_id: resource } = p.seen.signed[0];
      assert.deepEqual({ provider, action, resource }, { provider: PROVIDER, action: 'create', resource: '' }, String(way));
      assert.match(p.seen.prompt, / Your sandbox deposit pays for the new one\.$/);
    }
    const plain = { ...CONFIG };
    delete plain.sandbox_broker;
    const p = page({ loaded: plain });
    await act(p);
    assert.doesNotMatch(p.seen.prompt, /deposit/);
  });
}

test('the address of a sandbox', () => {
  const account = { sandbox_id: SANDBOX, sandbox_way: 'account' };
  const at = (address) => ({ ...account, preview_urls: { 8080: 'https://8080.elsewhere.example', 9090: address } });
  const of = (dep, config = CONFIG) => {
    const p = page({ loaded: config });
    return p.run(`sandboxOrigin(${JSON.stringify(dep)}, 9090)`);
  };
  for (const [dep, want, config] of [
    [{ sandbox_id: SANDBOX, sandbox_way: 'deposit' }, `https://9090-${SANDBOX}.sandbox.example`],
    [{ sandbox_id: SANDBOX }, `https://9090-${SANDBOX}.sandbox.example`],
    [{ sandbox_id: SANDBOX }, `http://9090-${SANDBOX}.10.0.0.1.nip.io:4000`, { ...CONFIG, sandbox_proxy_addr: '10.0.0.1.nip.io:4000' }],
    [{ sandbox_id: SANDBOX }, '', { ...CONFIG, sandbox_proxy_addr: '' }],
    [{ sandbox_way: 'deposit' }, ''],
    [at(`https://9090-${SANDBOX}.elsewhere.example`), `https://9090-${SANDBOX}.elsewhere.example`],
    [at(`http://9090-${SANDBOX}.elsewhere.example:4000/`), `http://9090-${SANDBOX}.elsewhere.example:4000`],
    [at('javascript:alert(1)'), ''],
    [at('elsewhere.example'), ''],
    [{ ...account, preview_urls: { 8080: 'https://8080.elsewhere.example' } }, '', CONFIG],
    [{ ...account, preview_urls: {}, agent_card: { url: `https://8080-${SANDBOX}.elsewhere.example/hello` } }, ''],
    [{ ...at('https://9090.elsewhere.example'), sandbox_id: null }, ''],
    [account, ''],
  ]) assert.equal(of(dep, config), want, JSON.stringify(dep));
});

// ── What others name ──────────────────────────────────────────────────

const VIEW = [
  'function escapeHtml(', 'function arg(', 'function webUrl(', 'function sandboxOrigin(', 'function shortAddr(',
  'function ageString(', 'function paintDetail(',
].map(cut).join('\n;\n');

// The agent's page as its owner sees it, and what a click on everything there
// calls.
function view(dep) {
  const root = {};
  const called = [];
  const call = (name) => (...args) => { called.push([name, ...args]); return Promise.resolve(); };
  const context = vm.createContext({
    URL,
    $: () => root,
    document: { getElementById: () => ({ title: OWNER }) },
    ICO: new Proxy({}, { get: () => '' }),
    State: { ownerAddr: OWNER, config: CONFIG },
    toast() {}, failureReason: () => '', permanentFailureHint: () => '', renderTaskProgress: () => '',
    applyContainerWarning() {}, fetchAndRenderAgentCard() {}, renderAgentCardBody() {},
    pwned: call('pwned'),
    ...Object.fromEntries(['copyText', 'openDashboard', 'actionStop', 'bringOnline', 'resetAgent', 'sayHiToAgent'].map((n) => [n, call(n)])),
  });
  vm.runInContext(VIEW, context);
  context.dep = { seal_id: SEAL, owner: OWNER, created_at: '2026-12-24T00:00:00Z', ...dep };
  vm.runInContext('paintDetail(dep)', context);
  const text = (attribute) => attribute.replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" }[e]));
  const attributes = (name) => [...root.innerHTML.matchAll(new RegExp(` ${name}="([^"]*)"`, 'g'))].map((m) => text(m[1]));
  for (const handler of attributes('onclick')) {
    const element = { closest: () => ({}) };
    vm.runInContext(`(function (event) { ${handler} })`, context).call(element, { preventDefault() {} });
  }
  return { called, links: attributes('href').filter((href) => href !== '#'), html: root.innerHTML };
}

test("an agent's page takes what others name for text, never for a script", () => {
  const nasty = `'");pwned();//\\\u2028\n<img src=x onerror=pwned()>`;
  for (const phase of ['running', 'stopped', 'offline', 'failed']) {
    for (const way of ['account', 'deposit']) {
      for (const address of [`javascript:pwned()//${nasty}`, `https://elsewhere.example/${nasty}`]) {
        const { called, links, html: painted } = view({
          phase, sandbox_way: way, agent_id: nasty, agent_uri: address, sandbox_id: nasty,
          preview_urls: { 8080: address, 9090: address },
          agent_card: { name: nasty, description: nasty, image: nasty, url: address, registrations: [{ agentAddress: nasty }] },
        });
        const where = `${phase}, ${way}, ${address.slice(0, 12)}`;
        assert.ok(called.length >= 4, `${where}: everything was clicked`);
        assert.deepEqual(called.filter(([name]) => name === 'pwned'), [], where);
        assert.ok(called.some(([name, value]) => name === 'copyText' && value === nasty), `${where}: a copy is what was named`);
        assert.doesNotMatch(painted, /<img src=x/, where);
        for (const link of links) assert.match(link, /^https:\/\//, where);
      }
    }
  }
});

test("a click on an agent's page calls what it says with what it is about", () => {
  const address = `https://9090-${SANDBOX}.elsewhere.example`;
  const { called, links } = view({
    phase: 'running', sandbox_way: 'account', agent_id: '7', agent_uri: 'https://cards.example/7.json', sandbox_id: SANDBOX,
    preview_urls: { 9090: address },
    agent_card: { name: 'Ann', url: `https://8080-${SANDBOX}.elsewhere.example/hello`, registrations: [{ agentAddress: BROKER }] },
  });
  for (const expected of [
    ['openDashboard', SEAL, address],
    ['actionStop', SEAL, SANDBOX],
    ['resetAgent', SEAL, SANDBOX],
    ['sayHiToAgent', `https://8080-${SANDBOX}.elsewhere.example/hello`, BROKER, '7'],
    ['copyText', `curl -i -H 'Accept: application/json' 'https://8080-${SANDBOX}.elsewhere.example/hello'`],
    ['copyText', 'https://cards.example/7.json'],
  ]) assert.ok(called.some((c) => JSON.stringify(c) === JSON.stringify(expected)), `${expected[0]}: ${JSON.stringify(called)}`);
  assert.deepEqual(links, [`${address}/log.html`, `${address}/log/agent.html`, `https://8080-${SANDBOX}.elsewhere.example/hello`, 'https://cards.example/7.json']);
});

test('a port the provider named no address for has no link', () => {
  const { called, links } = view({
    phase: 'running', sandbox_way: 'account', agent_uri: '', sandbox_id: SANDBOX, preview_urls: {},
    agent_card: { name: 'Ann' },
  });
  assert.deepEqual(links, []);
  assert.ok(!called.some(([name]) => name === 'openDashboard' || name === 'sayHiToAgent'));
});
