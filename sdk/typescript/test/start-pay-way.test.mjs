import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { toFunctionSelector } from 'viem';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const MODEL_LIST = new URL('./model-list.mjs', import.meta.url).href;
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;

const run = (att, input, env = {}) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'start-pay-way-'));
  const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY, ...env },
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

function attestor({ rows, grant, offer } = {}) {
  const log = [];
  let allowedGrant = 0;
  const IS_ACKED = toFunctionSelector('isAcknowledged(address,string)');
  const nowSec = Math.floor(Date.now() / 1000);
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      let parsed = null;
      try { parsed = chunks.length ? JSON.parse(chunks.toString()) : null; } catch { parsed = null; }
      log.push({ method: req.method, path: url.pathname + url.search, body: parsed });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337,
          chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }],
          sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox',
          sandbox_grantee: `0x${'ee'.repeat(20)}`,
          sandbox_endpoint: `http://127.0.0.1:${server.address().port}`,
          sandbox_broker: { app_id: 'b', url: 'https://broker.example', signer: `0x${'3c'.repeat(20)}` },
        });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        if (offer === 'hang') return;
        if (offer === 'garbage') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('not json at all'); }
        if (offer === '503') return json(503, { error: { code: 'sandbox_broker_unavailable', message: 'the sandbox broker cannot be reached' } });
        if (offer === '404') return json(404, { error: 'not found' });
        return json(200, { snapshot: 'snap', hourly_micros: 36000, stopped_hourly_micros: 1000, providers: 1 });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') return json(200, rows);
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return json(200, rows[0]);
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: grant ?? (allowedGrant ? { owner: ME, grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec + 86400, created_at: 1 } : null) });
      }
      if (req.method === 'POST' && url.pathname === '/sandbox-grant') { allowedGrant += 1; return json(200, { ok: true }); }
      if (url.pathname === '/rpc') {
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === IS_ACKED) return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(64)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'POST') return json(200, { ok: true, seal_id: SEAL, agent_seal_addr: ME, agent_id: 42 });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    log,
    // Asking for the account's money is a POST too, and changes nothing.
    posts: () => log.filter((l) => l.method === 'POST' && l.path !== '/rpc' && l.path !== '/sandbox-account'),
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

const actionOf = (l) => {
  const env = l.body?.sandbox_envelope;
  assert.ok(env?.signed_message_b64, 'the start carried an owner-signed envelope');
  return JSON.parse(Buffer.from(env.signed_message_b64, 'base64').toString('utf8')).action;
};

const accountRow = () => ({
  seal_id: SEAL, agent_id: 42, phase: 'stopped', framework: '0g-harness', owner: ME,
  sandbox_id: 'sb-1', sandbox_way: 'account',
  placement: { payer: ME, preview_urls: { '8080': 'https://8080-sb-1.proxy.example' } },
  agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z',
});
const offlineRow = () => ({
  seal_id: SEAL, agent_id: 42, phase: 'offline', framework: '0g-harness', owner: ME,
  agent_card: { name: 'off', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z',
});

test('start: a pay= that differs from the sandbox\'s own way is refused before anything is signed', async () => {
  const att = await attestor({ rows: [accountRow()], grant: null });
  try {
    const r = await run(att, 'start 42 pay=deposit\nquit\n');
    assert.match(r.stdout, /this agent's sandbox is paid from the 0G account; only `reset 42 pay=…` moves it/, r.stdout);
    assert.equal(att.posts().length, 0, `nothing was sent: ${JSON.stringify(att.posts())}`);
  } finally { att.close(); }
});

test('start: an agent with a sandbox starts the stored sandbox on both ways', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const att = await attestor({ rows: [accountRow()], grant: { owner: ME, grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec + 86400, created_at: 1 } });
  try {
    const r = await run(att, 'start 42\nquit\n');
    assert.match(r.stdout, /starting agent 42…/);
    const startReq = att.posts().filter((l) => l.path === '/start');
    assert.ok(startReq.length, 'the start request was sent');
    assert.equal(actionOf(startReq[startReq.length - 1]), 'start');
  } finally { att.close(); }
});

test('start: an agent without a sandbox starts as reset does — the way is asked, create needed', async () => {
  const att = await attestor({ rows: [offlineRow()] });
  try {
    const r = await run(att, 'start 42\n1\n30\nquit\n');
    assert.match(r.stdout, /who pays for its sandbox\?\n {2}1\) 0G account .*\n {2}2\) deposit /, r.stdout);
    assert.match(r.stdout, /starting agent 42…/);
    const startReq = att.posts().filter((l) => l.path === '/start');
    assert.ok(startReq.length, 'the start request was sent');
    assert.equal(actionOf(startReq[startReq.length - 1]), 'create', 'a sandbox-less start is a create');
  } finally { att.close(); }
});

test('the usage text names pay= for reset and retry only', async () => {
  const att = await attestor({ rows: [accountRow()] });
  try {
    const r = await run(att, 'start\nreset\nretry\nquit\n');
    assert.match(r.stdout, /usage: start <agentId\|sealId>\n/);
    assert.match(r.stdout, /usage: reset <agentId\|sealId> \[pay=0g-account\|deposit\]\n/);
    assert.match(r.stdout, /usage: retry <agentId\|sealId> \[pay=0g-account\|deposit\]\n/);
    assert.doesNotMatch(r.stdout.slice(r.stdout.indexOf('usage: start')), /start <agentId\|sealId> \[pay/);
  } finally { att.close(); }
});

test('Enter at the pay question of a sandbox-less start takes the way that it names', async () => {
  const att = await attestor({ rows: [offlineRow()] });
  try {
    const r = await run(att, 'start 42\n\nquit\n');
    assert.match(r.stdout, /\[Enter = sandbox deposit\]: \nstarting agent 42…/, r.stdout);
    assert.doesNotMatch(r.stdout, /this lets AgentDNA/, 'the 0G account is not asked for anything');
    assert.deepEqual(att.posts().map((l) => l.path), ['/start']);
  } finally { att.close(); }
});

test('start: an offer that cannot be read cancels the command, nothing signed or sent, the reason shown', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const grant = { owner: ME, grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec + 86400, created_at: 1 };
  const reasons = {
    '503': /the sandbox broker cannot be reached/,
    hang: /timeout|aborted|no answer/i,
    '404': /sandbox-offer/,
    garbage: /no JSON/,
  };
  for (const [mode, why] of Object.entries(reasons)) {
    const att = await attestor({ rows: [offlineRow()], grant, offer: mode });
    try {
      const r = await run(att, 'start 42\n1\nquit\n', { AGENTIC_SANDBOX_OFFER_TIMEOUT_MS: '150' });
      assert.match(r.stdout, /start cancelled — nothing was signed/, `${mode}: ${r.stdout}`);
      assert.match(r.stdout, /error: /, `${mode}: ${r.stdout}`);
      assert.match(r.stdout, why, `${mode}: the reason is missing from ${r.stdout}`);
      assert.equal(att.posts().filter((l) => l.path === '/start').length, 0, `${mode}: nothing was sent: ${JSON.stringify(att.posts())}`);
    } finally { att.close(); }
  }
});
