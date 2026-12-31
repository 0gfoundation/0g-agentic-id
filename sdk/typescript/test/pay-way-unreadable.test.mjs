import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const MODEL_LIST = new URL('./model-list.mjs', import.meta.url).href;
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const PROVIDER = `0x${'77'.repeat(20)}`;
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: `0x${'3c'.repeat(20)}` };

const UNREADABLE = /could not be read[^\n]*try again/;

function run(att, input, env = {}) {
  return new Promise((resolve, reject) => {
    const home = mkdtempSync(join(tmpdir(), 'pay-way-unreadable-'));
    const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
      env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY, ...env },
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('error', reject);
    const t = setTimeout(() => { child.kill('SIGKILL'); }, 60000);
    child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout, stderr }); });
  });
}

function attestor({ configOk = () => true, configDelayMs = 0, rowOk = () => true, ownerOk = () => true, grantFails = false, publicRows = [], ownerRows = [], detail = {}, phase = 'stopped' } = {}) {
  const log = [];
  let configN = 0;
  let rowN = 0;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : null;
      log.push({ method: req.method, path: url.pathname + url.search, body });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        if (configDelayMs && configN > 0) {
          setTimeout(() => { configN += 1; if (!configOk(configN)) return json(503, { error: { code: 'down', message: 'config down' } }); json(200, { chain_id: 31337, ok: true }); }, configDelayMs);
          return;
        }
        configN += 1;
        if (!configOk(configN)) return json(503, { error: { code: 'down', message: 'config down' } });
        return json(200, {
          chain_id: 31337,
          chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }],
          sandbox_provider_addr: PROVIDER,
          sandbox_serving_addr: `0x${'55'.repeat(20)}`,
          tapp_registry_addr: `0x${'66'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox',
          sandbox_grantee: `0x${'ee'.repeat(20)}`,
          sandbox_broker: BROKER,
        });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') {
        if (url.searchParams.get('owner')) {
          if (!ownerOk()) return json(503, { error: { code: 'down', message: 'owner listing down' } });
          return json(200, ownerRows);
        }
        return json(200, publicRows);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        rowN += 1;
        if (!rowOk(rowN)) return json(503, { error: { code: 'down', message: 'row down' } });
        return json(200, { seal_id: SEAL, agent_id: 42, phase, settings_version: 2, ...detail });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) {
        return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        if (grantFails) return json(503, { error: { code: 'down', message: 'grant read down' } });
        return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: null });
      }
      if (req.method === 'GET' && (url.pathname === '/api/balance' || url.pathname === '/hello')) {
        return json(200, url.pathname === '/api/balance' ? { balanceWei: '0x1000000000000000000' } : {});
      }
      if (url.pathname === '/rpc') {
        const one = (r) => {
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === '0x0daa2b8d') return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          return { jsonrpc: '2.0', id: r.id, result: r.method === 'eth_chainId' ? '0x7a69' : `0x${'0'.repeat(64)}` };
        };
        return json(200, Array.isArray(body) ? body.map(one) : one(body));
      }
      if (req.method === 'POST') return json(200, { ok: true, seal_id: SEAL, agent_seal_addr: ME });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    log,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

// Asking for the account's money is a POST too, and changes nothing.
const posts = (log) => log.filter((r) => r.method === 'POST' && r.path !== '/rpc' && r.path !== '/sandbox-account').map((r) => r.path);
const signedTx = (log) => log.filter((r) => r.path === '/rpc' && Array.isArray(r.body) && r.body.some((c) => c.method === 'eth_sendRawTransaction')).length;

test('account: an attestor whose /config cannot be read is an error, never "takes no 0G account"; nothing signed, nothing POSTed', async () => {
  const att = await attestor({ configOk: (n) => n === 1 });
  try {
    const r = await run(att, 'account\nquit\n');
    assert.match(r.stdout, UNREADABLE, r.stdout);
    assert.match(r.stdout, /\/config/, 'the error names what could not be read');
    assert.doesNotMatch(r.stdout, /takes no 0G account/);
    assert.equal(posts(att.log).length, 0, `no POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('deploy: a broker that cannot be read is never silently "the deposit": the way is asked, and nothing is signed or POSTed', async () => {
  let down = false;
  const att = await attestor({ configOk: () => !down });
  try {
    const stdout = await new Promise((resolve, reject) => {
      const home = mkdtempSync(join(tmpdir(), 'pay-way-down-'));
      const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
        env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
      });
      let said = '';
      child.stdout.on('data', (d) => {
        said += d;
        if (down || !said.includes('bring it online now')) return;
        down = true;
        child.stdin.end('\n\n\n\nquit\n');
      });
      child.stderr.on('data', () => {});
      child.stdin.on('error', () => {});
      child.on('error', reject);
      const t = setTimeout(() => child.kill('SIGKILL'), 20000);
      child.on('close', () => { clearTimeout(t); resolve(said); });
      child.stdin.write('deploy\n\n\n\n');
    });
    assert.match(stdout, /who pays for its sandbox\?\n {2}1\) 0G account .* yours: could not be read\n/, stdout);
    assert.match(stdout, /error: GET \/config: .*\n {2}→ try again in a minute/, stdout);
    assert.doesNotMatch(stdout, /paid from the sandbox deposit|prepaid sandbox balance|deposit how much/, stdout);
    assert.deepEqual(posts(att.log), []);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('retry: a broker that cannot be read stops the retry; nothing signed, nothing POSTed', async () => {
  const att = await attestor({
    configOk: (n) => n === 1,
    publicRows: [{ seal_id: SEAL, agent_id: null, phase: 'failed', framework: '0g-harness', owner: ME, agent_card: { name: 'stuck' }, created_at: '2026-11-18T00:00:00Z' }],
  });
  try {
    const r = await run(att, 'retry 0x42\nquit\n');
    assert.match(r.stdout, UNREADABLE, r.stdout);
    assert.equal(posts(att.log).length, 0, `no POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('reset: a broker that cannot be read stops the reset of a sandbox-less agent; nothing signed, nothing POSTed', async () => {
  const att = await attestor({
    configOk: (n) => n === 1,
    publicRows: [{ seal_id: SEAL, agent_id: 42, phase: 'offline', framework: '0g-harness', owner: ME, agent_card: { name: 'off' }, created_at: '2026-11-18T00:00:00Z' }],
    ownerRows: [{ seal_id: SEAL, agent_id: 42, phase: 'offline', framework: '0g-harness', owner: ME, agent_card: { name: 'off' }, created_at: '2026-11-18T00:00:00Z' }],
  });
  try {
    const r = await run(att, 'reset 42\n\n\n\nquit\n');
    assert.match(r.stdout, UNREADABLE, r.stdout);
    assert.match(r.stdout, /\/config/);
    assert.equal(posts(att.log).length, 0, `no lifecycle POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('start: an owner listing that cannot be read stops the start with the sentence; nothing signed, nothing POSTed', async () => {
  const att = await attestor({ ownerOk: () => false });
  try {
    const r = await run(att, 'start 42\nquit\n');
    assert.match(r.stdout, UNREADABLE, r.stdout);
    assert.equal(posts(att.log).length, 0, `no lifecycle POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('/start: a row that cannot be read stops the start with the sentence; nothing signed, nothing POSTed', async () => {
  const att = await attestor({
    rowOk: () => false,
    publicRows: [{ seal_id: SEAL, agent_id: 42, phase: 'stopped', framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' }],
    ownerRows: [{ seal_id: SEAL, agent_id: 42, phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'account', placement: { payer: ME, preview_urls: { '8080': 'https://8080-sb-1.proxy.example' } }, framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' }],
  });
  try {
    const r = await run(att, 'use 42\n/start\nquit\n');
    assert.match(r.stdout, UNREADABLE, r.stdout);
    assert.equal(posts(att.log).length, 0, `no lifecycle POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('/reset: a row that cannot be read stops the reset; nothing signed, nothing POSTed', async () => {
  const att = await attestor({
    rowOk: (n) => n <= 1,
    publicRows: [{ seal_id: SEAL, agent_id: 42, phase: 'stopped', framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' }],
    ownerRows: [{ seal_id: SEAL, agent_id: 42, phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'account', placement: { payer: ME, preview_urls: { '8080': 'https://8080-sb-1.proxy.example' } }, framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' }],
    detail: { sandbox_id: 'sb-1', sandbox_way: 'account' },
  });
  try {
    const r = await run(att, 'use 42\n/reset\ny\n\n\n\n\nquit\n');
    assert.match(r.stdout, /cannot read \/deployment\/0x42[^\n]*HTTP 503/, r.stdout);
    assert.equal(posts(att.log).length, 0, `no lifecycle POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('five questions: a grant status that cannot be read is an error naming it; nothing signed, nothing POSTed', async () => {
  const att = await attestor({
    configOk: () => true,
    publicRows: [{ seal_id: SEAL, agent_id: 42, phase: 'stopped', framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' }],
    ownerRows: [{ seal_id: SEAL, agent_id: 42, phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'account', placement: { payer: ME, preview_urls: { '8080': 'https://8080-sb-1.proxy.example' } }, framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' }],
    grantFails: true,
  });
  try {
    const r = await run(att, 'start 42\nquit\n');
    assert.match(r.stdout, /sandbox-grant/, 'the error names what could not be read');
    assert.equal(posts(att.log).length, 0, `no lifecycle POST was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('five questions: Ctrl+C at the permission question cancels, nothing signed or sent', async () => {
  const att = await attestor({});
  let killed = false;
  const r = await new Promise((resolve, reject) => {
    const home = mkdtempSync(join(tmpdir(), 'pay-way-ctrlc-'));
    const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
      env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
    });
    let stdout = '';
    child.stdout.on('data', (d) => {
      stdout += d;
      if (/this lets AgentDNA/.test(d) && !killed) {
        killed = true;
        setTimeout(() => child.kill('SIGINT'), 400);
      }
    });
    child.stderr.on('data', () => {});
    child.on('error', reject);
    const t = setTimeout(() => { child.kill('SIGKILL'); }, 30000);
    child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout }); });
    child.stdin.on('error', () => {});
    child.stdin.end('deploy\n\n\n\n\n1\n\n');
  });
  try {
    assert.match(r.stdout, /this lets AgentDNA create, start, stop and delete sandboxes paid by this 0G account/, 'the permission question was reached');
    assert.equal(posts(att.log).length, 0, `nothing was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});

test('five questions: a /config that answers too late is the unreadable error, nothing signed or sent', async () => {
  const att = await attestor({ configOk: () => true, configDelayMs: 12000 });
  try {
    const r = await run(att, 'account\nquit\n');
    assert.match(r.stdout, UNREADABLE, r.stdout);
    assert.equal(posts(att.log).length, 0, `nothing was sent: ${JSON.stringify(posts(att.log))}`);
    assert.equal(signedTx(att.log), 0, 'no transaction was signed');
  } finally { att.close(); }
});
