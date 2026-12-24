import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { spawn } from 'node:child_process';

import { privateKeyToAccount } from 'viem/accounts';
import { toFunctionSelector } from 'viem';

/**
 * The words of a cancelled question: the days are asked before the
 * acknowledgement is sent, so a cancelled question leaves nothing signed and
 * nothing sent; the command says one line — deploy that nothing was created,
 * start, reset and retry that nothing was signed — with no error behind it.
 * The SDK's own sentences say "when the 0G account pays", never "the account
 * way".
 */

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'cancel-words-xdg'));

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const GRANTEE = `0x${'ee'.repeat(20)}`;

const askRejecting = async () => { throw new Error('cancelled'); };

// — the question helpers, in process —

test('pickPayFrom: a bare Enter without a remembered answer cancels and says nothing', async () => {
  const { pickPayFrom } = await import('../dist/cli/payFrom.js');
  const said = [];
  assert.equal(await pickPayFrom({ ask: async () => '', say: (t) => said.push(t) }, null), null);
  assert.deepEqual(said, [], 'the command says the line, not the question');
});

test('pickPayFrom: a rejected question (Ctrl+C) leaves nothing said, nothing signed', async () => {
  const { pickPayFrom } = await import('../dist/cli/payFrom.js');
  const said = [];
  await assert.rejects(() => pickPayFrom({ ask: askRejecting, say: (t) => said.push(t) }, null), /cancelled/);
  assert.deepEqual(said, []);
});

test('ensureAccountPermission: a covering grant asks nothing and signs nothing', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const allowed = [];
  await ensureAccountPermission({
    ag: { sandboxGrant: { status: async () => ({ grantee: GRANTEE, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: Math.floor(Date.now() / 1000) + 86400 } }), allow: async (o) => allowed.push(o) } },
    ask: async () => { throw new Error('not asked'); },
    say: () => {},
    ownerAddress: ME,
  });
  assert.deepEqual(allowed, []);
});

test('ensureAccountPermission: Enter at the days cancels and signs nothing, no line of its own', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const said = [];
  const allowed = [];
  const ok = await ensureAccountPermission({
    ag: { sandboxGrant: { status: async () => ({ grantee: GRANTEE, grant: null }), allow: async (o) => allowed.push(o) } },
    ask: async () => '',
    say: (t) => said.push(t),
    ownerAddress: ME,
  });
  assert.equal(ok, false);
  assert.deepEqual(allowed, [], 'no grant was signed');
  assert.ok(said.every((l) => !/cancelled/.test(l)), 'no cancelled line of its own');
});

test('ensureAccountPermission: a rejected days question (Ctrl+C) signs nothing and is heard by the caller', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const allowed = [];
  await assert.rejects(() => ensureAccountPermission({
    ag: { sandboxGrant: { status: async () => ({ grantee: GRANTEE, grant: null }), allow: async (o) => allowed.push(o) } },
    ask: askRejecting,
    say: () => {},
    ownerAddress: ME,
  }), /cancelled/);
  assert.deepEqual(allowed, []);
});

// — the SDK's sentences say it in the customer's words —

function grantMock(grant = null) {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push({ method: req.method, url: req.url });
    const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && url.pathname === '/config') return json(200, { sandbox_grantee: GRANTEE, sandbox_broker: BROKER, sandbox_provider_addr: `0x${'77'.repeat(20)}` });
    if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: GRANTEE, grant });
    if (req.method === 'POST') return json(200, {});
    json(404, {});
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

test('no message says "account way": the grant sentences speak of the 0G account', async () => {
  const { ensureSandboxGrant } = await import('../dist/index.js');
  const s = await grantMock();
  try {
    await assert.rejects(
      () => ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['create'], owner: ME }),
      (e) => /0G account/.test(e.message) && !/account way/.test(e.message),
    );
    await assert.rejects(
      () => ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['create'], validUntil: Math.floor(Date.now() / 1000) - 5, owner: ME }),
      (e) => /0G account always ends/.test(e.message) && !/account way/.test(e.message),
    );
  } finally { s.server.close(); }
});

test('an envelope ttl above 300 speaks of the 0G account, never of an account way', async () => {
  const { AttestorClient } = await import('../dist/index.js');
  const SIG = `0x${'ab'.repeat(65)}`;
  const server = createServer((req, res) => {
    const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && url.pathname === '/config') return json(200, { sandbox_grantee: GRANTEE, sandbox_broker: BROKER, sandbox_provider_addr: `0x${'77'.repeat(20)}` });
    if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return json(200, { seal_id: SEAL, sandbox_id: 'sb-1', sandbox_way: 'account', phase: 'running' });
    if (req.method === 'GET' && url.pathname === '/operator') { res.writeHead(404).end('{}'); return; }
    if (req.method === 'GET' && url.pathname === '/deployments') return json(200, []);
    json(404, {});
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const ctx = {
      attestorUrl: base, addresses: { agenticID: `0x${'cc'.repeat(20)}` }, chain: { id: 16602 },
      account: { address: ME }, walletClient: { signMessage: async () => SIG },
    };
    const c = new AttestorClient(ctx);
    await assert.rejects(
      () => c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' }, envelopeTtlSec: 301 }),
      (e) => /0G account pays/.test(e.message) && !/account way/.test(e.message),
    );
    await assert.rejects(
      () => c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1', payFrom: '0g-account', envelopeTtlSec: 301 }),
      (e) => /0G account pays/.test(e.message) && !/account way/.test(e.message),
    );
  } finally { server.close(); }
});

// — the commands, piped: one line, no error, nothing sent —

const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'cancel-words-'));
  const child = spawn(process.execPath, [MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let stdout = '';
  child.stderr.on('data', () => {});
  child.stdout.on('data', (d) => (stdout += d));
  child.on('error', reject);
  const t = setTimeout(() => { child.kill('SIGKILL'); }, 20000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout }); });
});

function attestor({ rows = [], broker = true } = {}) {
  const posts = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'POST' && url.pathname !== '/rpc') posts.push(url.pathname);
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          sandbox_grantee: GRANTEE, ...(broker ? { sandbox_broker: BROKER } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') return json(200, rows);
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        const r = rows.find((x) => x.seal_id === SEAL);
        return json(200, r ?? {});
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: GRANTEE, grant: null });
      if (url.pathname === '/rpc') {
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_sendRawTransaction') return { jsonrpc: '2.0', id: r.id, result: `0x${'ab'.repeat(32)}` };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x00' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('getSealId(uint256)')) return { jsonrpc: '2.0', id: r.id, result: SEAL };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('isAcknowledged(address,string)')) return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(320)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      if (req.method === 'POST') return json(202, { ok: true });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    posts: () => posts,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

test('deploy: Enter at who pays — one line, nothing was created, nothing sent', async () => {
  const att = await attestor({});
  try {
    const r = await run(att, 'deploy\n\n\n\n\n\n\nquit\n');
    assert.match(r.stdout, /deploy cancelled — nothing was created\n/);
    const after = r.stdout.split('deploy cancelled — nothing was created\n')[1];
    assert.doesNotMatch(after, /error: |cancelled|not chosen|reset <id>/, after);
    assert.deepEqual(att.posts().filter((p) => p.startsWith('/deploy')), []);
  } finally { att.close(); }
});

test('deploy: Enter at the days — the days are asked before anything is sent or signed', async () => {
  const att = await attestor({});
  try {
    const r = await run(att, 'deploy\n\n\n\ny\n1\n\n\nquit\n');
    assert.match(r.stdout, /for how many days\? \(1–366\) \[Enter cancels\]: /);
    assert.match(r.stdout, /deploy cancelled — nothing was created\n/);
    assert.deepEqual(att.posts().filter((p) => p === '/deploy' || p === '/sandbox-grant'), [], 'no grant, no deploy, no ack');
  } finally { att.close(); }
});

test('start, reset and retry: Enter at who pays — one line, nothing was signed', async () => {
  const row = { seal_id: SEAL, agent_id: 42, phase: 'stopped', framework: '0g-harness', owner: ME, agent_card: { name: 'st' }, settings_version: 2 };
  const failed = { seal_id: SEAL, agent_id: null, phase: 'failed', framework: '0g-harness', agent_card: { name: 'stuck' }, owner: ME, created_at: '2026-12-01T00:00:00Z' };
  const att = await attestor({ rows: [row] });
  const attFailed = await attestor({ rows: [failed] });
  try {
    const s = await run(att, 'start 42\n\nquit\n');
    assert.match(s.stdout, /start cancelled — nothing was signed\n/);
    const after = s.stdout.split('start cancelled — nothing was signed\n')[1];
    assert.doesNotMatch(after, /error: /);
    const r = await run(att, 'reset 42\n\n\n\n\nquit\n');
    assert.match(r.stdout, /reset cancelled — nothing was signed\n/);
    const y = await run(attFailed, 'retry 0x42424242\n\nquit\n');
    assert.match(y.stdout, /retry cancelled — nothing was signed\n/);
    assert.deepEqual(att.posts().filter((p) => p !== '/stop' && p !== '/start' && p !== '/reset' && p !== '/deploy'), []);
    assert.deepEqual(attFailed.posts().filter((p) => p !== '/stop' && p !== '/start' && p !== '/reset' && p !== '/deploy'), []);
  } finally { att.close(); attFailed.close(); }
});

test('retry: Enter at the days, after the pay way was chosen — nothing was signed', async () => {
  const failed = { seal_id: SEAL, agent_id: null, phase: 'failed', framework: '0g-harness', agent_card: { name: 'stuck' }, owner: ME, created_at: '2026-12-01T00:00:00Z' };
  const att = await attestor({ rows: [failed] });
  try {
    const r = await run(att, 'retry 0x42424242\n1\n\nquit\n');
    assert.match(r.stdout, /for how many days\? \(1–366\) \[Enter cancels\]: /);
    assert.match(r.stdout, /retry cancelled — nothing was signed\n/);
    assert.deepEqual(att.posts().filter((p) => p === '/sandbox-grant' || p === '/retry'), [], 'no grant, no retry request');
  } finally { att.close(); }
});
