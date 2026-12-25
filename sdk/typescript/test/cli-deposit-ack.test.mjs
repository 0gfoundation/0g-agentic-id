// The deposit_ack_app_ids attestor changes what the CLI says about acks:
// the shell's ack/whoami/doctor/banner/card lines, and the line printed
// before a deposit-way create or start. With an attestor without the field
// every one of these answers stays as it always was.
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

import { walletCardView, managerHelpFor } from '../dist/cli/commands/interactive.js';
import { explainError } from '../dist/cli/plain.js';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'cli-deposit-ack-xdg'));

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const PROVIDER = `0x${'77'.repeat(20)}`;
const GRANTEE = `0x${'ee'.repeat(20)}`;
const UNTIL = Math.floor(Date.parse('2027-03-01T00:00:00Z') / 1000);
const IS_ACKED = toFunctionSelector('isAcknowledged(address,string)');

const row = (phase, way = 'deposit') => ({
  seal_id: SEAL, agent_id: 42, phase, framework: '0g-harness', owner: ME,
  agent_card: { name: 'st' }, sandbox_id: 'sb-1', sandbox_way: way, payFrom: way === 'account' ? '0g-account' : 'deposit',
  ...(way === 'account' ? { placement: { payer: `0x${'12'.repeat(20)}`, provider_app_id: 'p' } } : {}),
  created_at: '2026-12-01T00:00:00Z', settings_version: 2,
});

const run = (att, args, input = 'quit\n') => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'cli-deposit-ack-'));
  const child = spawn(process.execPath, [MAIN, ...args], {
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

function attestor({ field, broker = false, depositAcked = true, grant = null, rows = [row('running')] } = {}) {
  const ackReads = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: PROVIDER,
          attestor_app_id: 'app-attestor', sandbox_app_id: 'app-sandbox', kms_app_id: 'app-kms',
          tapp_registry_addr: `0x${'11'.repeat(20)}`, sandbox_serving_addr: `0x${'22'.repeat(20)}`,
          sandbox_grantee: GRANTEE,
          ...(field !== undefined ? { deposit_ack_app_ids: field } : {}),
          ...(broker ? { sandbox_broker: BROKER } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') return json(200, rows);
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return json(200, rows[0] ?? {});
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: GRANTEE, grant });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        return json(200, { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 });
      }
      if (url.pathname === '/rpc') {
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x00' };
          if (r.method === 'eth_sendRawTransaction') return { jsonrpc: '2.0', id: r.id, result: `0x${'ab'.repeat(32)}` };
          if (r.method === 'eth_getTransactionReceipt') {
            return { jsonrpc: '2.0', id: r.id, result: { transactionHash: `0x${'ab'.repeat(32)}`, status: '0x1', blockHash: `0x${'cd'.repeat(32)}`, blockNumber: '0x1', from: ME, to: PROVIDER, gasUsed: '0x5208', cumulativeGasUsed: '0x5208', logs: [], contractAddress: null, type: '0x2', effectiveGasPrice: '0x1a13b8600', transactionIndex: '0x0', blobGasUsed: '0x0', blobGasPrice: '0x0' } };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === IS_ACKED) {
            ackReads.push(r.params[0].data);
            const notAcked = !depositAcked && (r.params[0].data ?? '').includes(Buffer.from('app-sandbox').toString('hex'));
            return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}${notAcked ? '0' : '1'}` };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('getSealId(uint256)')) {
            return { jsonrpc: '2.0', id: r.id, result: SEAL };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('getBalance(address,address)')) {
            return { jsonrpc: '2.0', id: r.id, result: `0x${'8ac7230489e7ffff'.padStart(64, '0')}${'0'.repeat(128)}` };
          }
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(320)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      if (req.method === 'POST') {
        rows[0] = { ...rows[0], phase: 'running', container_stage: { state: 'started', at: new Date().toISOString() }, url: 'https://8080-sb-1.proxy.example/hello' };
        return json(202, { ok: true });
      }
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    ackReads: () => ackReads.length,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

const FIELD = ['app-sandbox'];

// — ack —
test('ack with the field: nothing missing says so, without the old words', async () => {
  const att = await attestor({ field: FIELD });
  try {
    const r = await run(att, [], 'ack\nquit\n');
    assert.match(r.stdout, /nothing to acknowledge\n/);
    assert.doesNotMatch(r.stdout, /trust root already acknowledged/);
  } finally { att.close(); }
});

test('ack with the field: something missing and a broker says who needs it, then goes as today', async () => {
  const att = await attestor({ field: FIELD, broker: true, depositAcked: false });
  try {
    const r = await run(att, [], 'ack\nquit\n');
    const lead = r.stdout.indexOf('only who pays from a deposit needs this\n');
    assert.ok(lead >= 0, 'the lead line is there');
    assert.ok(r.stdout.indexOf('acknowledging: app-sandbox\n') > lead, 'the rest follows as today');
  } finally { att.close(); }
});

test('ack without the field: not one changed word', async () => {
  const ok = await attestor({});
  const missing = await attestor({ depositAcked: false });
  try {
    const a = await run(ok, [], 'ack\nquit\n');
    assert.match(a.stdout, /trust root already acknowledged — nothing to do\n/);
    const b = await run(missing, [], 'ack\nquit\n');
    assert.doesNotMatch(b.stdout, /only who pays from a deposit/);
    assert.match(b.stdout, /acknowledging: /);
  } finally { ok.close(); missing.close(); }
});

// — whoami —
test('whoami with the field: nothing missing prints no trust-root line at all', async () => {
  const att = await attestor({ field: FIELD, broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL } });
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.doesNotMatch(r.stdout, /^trust root/m);
    assert.match(r.stdout, /0G account  allowed until /, 'the account grant line stays');
  } finally { att.close(); }
});

test('whoami with the field: something missing names the deposit way and the app', async () => {
  const att = await attestor({ field: FIELD, broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL }, depositAcked: false });
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.match(r.stdout, /^deposit way  the sandbox provider's version is not acknowledged \(app-sandbox\) — run `ack`$/m);
    assert.doesNotMatch(r.stdout, /^trust root/m);
  } finally { att.close(); }
});

test('whoami without the field: the trust-root line stays as it is', async () => {
  const att = await attestor({ broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL } });
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.match(r.stdout, /^trust root  acknowledged/m);
  } finally { att.close(); }
});

// — banner and card —
test('the banner with the field: ready when nothing is missing, the warning when something is', async () => {
  const ok = await attestor({ field: FIELD });
  const missing = await attestor({ field: FIELD, depositAcked: false });
  try {
    const a = await run(ok, [], 'whoami\nquit\n');
    assert.match(a.stdout, /ack {8}ready\n/);
    assert.doesNotMatch(a.stdout, /ack ok/);
    const b = await run(missing, [], 'whoami\nquit\n');
    assert.match(b.stdout, /sandbox provider not acknowledged — ack/);
  } finally { ok.close(); missing.close(); }
});

test('the banner without the field stays as it is', async () => {
  const att = await attestor({});
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.match(r.stdout, /ack {8}ok\n/);
  } finally { att.close(); }
});

test('the card with the field: ready, or the warning by what runs on the deposit', () => {
  const W = '0x2AB7F05bA6560ef2B21Aa1b52FCc96DB51Cfa0B3';
  const data = { nativeWei: 1n, prepaidWei: 1n, depositRunning: 2, total: 3 };
  let c = walletCardView({ host: 'h', wallet: W, ack: 'ready', modelKey: true, notices: [], data });
  assert.equal(c.status, 'ready');
  assert.equal(c.tone, 'ok');
  c = walletCardView({ host: 'h', wallet: W, ack: 'sandbox provider not acknowledged — ack', modelKey: true, notices: [], data });
  assert.equal(c.status, 'sandbox provider not acknowledged — ack');
  assert.equal(c.tone, 'warn');
  c = walletCardView({ host: 'h', wallet: W, ack: 'sandbox provider not acknowledged — ack', modelKey: true, notices: [], data: { ...data, depositRunning: 0 }, broker: true });
  assert.equal(c.status, 'ready', 'a broker and nothing on the deposit: ready');
  assert.equal(c.tone, 'ok');
  c = walletCardView({ host: 'h', wallet: W, ack: 'sandbox provider not acknowledged — ack', modelKey: true, notices: [], data, broker: true });
  assert.equal(c.status, 'sandbox provider not acknowledged — ack');
  assert.equal(c.tone, 'warn');
});

// — doctor —
test('doctor with the field: the 0G account line says nothing of acknowledged, and reads no ack for it', async () => {
  const att = await attestor({ field: FIELD, broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL } });
  try {
    const r = await run(att, ['doctor']);
    assert.match(r.stdout, /✓ 0gAccount/);
    assert.doesNotMatch(r.stdout, /account roots acknowledged/);
    assert.equal(att.ackReads(), 1, 'one ack read (the deposit app), none for the account');
    assert.equal(r.code, 0, r.stdout);
  } finally { att.close(); }
});

test('doctor with the field: the ack line passes by the new name, or says there is nothing', async () => {
  const ok = await attestor({ field: FIELD });
  const none = await attestor({ field: [] });
  try {
    const a = await run(ok, ['doctor']);
    assert.match(a.stdout, /✓ ack +the sandbox provider's version is acknowledged/);
    const b = await run(none, ['doctor']);
    assert.match(b.stdout, /✓ ack +nothing to acknowledge/);
    assert.equal(none.ackReads(), 0, 'nothing to acknowledge is read nowhere');
    assert.equal(b.code, 0, b.stdout);
  } finally { ok.close(); none.close(); }
});

// — before a deposit-way create or start —
test('a deposit-way start with the field says what it is acknowledging', async () => {
  const att = await attestor({ field: FIELD, depositAcked: false, rows: [row('stopped')] });
  try {
    const r = await run(att, [], 'start 42\nquit\n');
    assert.match(r.stdout, /acknowledging the sandbox provider's version \(tx 0x[0-9a-f]+, waiting…\)/);
    assert.equal(att.ackReads(), 2, 'one read at the banner, one before the start — nothing else');
  } finally { att.close(); }
});

test('a start without the field keeps the old line', async () => {
  const att = await attestor({ depositAcked: false, rows: [row('stopped')] });
  try {
    const r = await run(att, [], 'start 42\nquit\n');
    assert.match(r.stdout, /acknowledging the trust root \(tx 0x[0-9a-f]+, waiting…\)/);
  } finally { att.close(); }
});

test('an account-way start with the field reads no acknowledgement and prints no ack line', async () => {
  const att = await attestor({ field: FIELD, broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL }, rows: [row('stopped', 'account')] });
  try {
    const r = await run(att, [], 'start 42\nquit\n');
    assert.equal(att.ackReads(), 1, 'only the banner read the deposit app — the account way itself read none');
    assert.doesNotMatch(r.stdout, /acknowledging the/);
  } finally { att.close(); }
});

test('an account-way start without the field still reads the account roots', async () => {
  const att = await attestor({ broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL }, rows: [row('stopped', 'account')] });
  try {
    const r = await run(att, [], 'start 42\nquit\n');
    assert.equal(att.ackReads(), 5, 'the banner\'s three and the account\'s two, as today');
  } finally { att.close(); }
});

// — the attestor's trust_roots_not_acked, as plain.ts renders it —
test('trust_roots_not_acked reads as the sandbox provider, whatever attestor sent it', () => {
  const e = explainError(new Error('deploy: HTTP 402 {"error":{"code":"trust_roots_not_acked","message":"no"}}'));
  assert.equal(e.message, 'the sandbox provider has a new version that this wallet has not acknowledged');
  assert.match(e.remedy ?? '', /`ack`/);
});

// — help —
test("help says what ack is for now", () => {
  const e = managerHelpFor('ack', 200);
  assert.ok(e, 'ack has an entry');
  assert.match(e.replace(/\s+/g, ' '), /acknowledge the sandbox provider's version \(only needed to pay from a deposit; deploy\/start\/reset do it when it is needed\)/);
});

test('the one-shot help says what ack is for now', async () => {
  const r = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MAIN, 'help'], { env: { ...process.env, NO_COLOR: '1' } });
    let stdout = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', () => {});
    child.on('error', reject);
    child.on('close', () => resolve({ stdout }));
  });
  assert.match(r.stdout.replace(/\s+/g, ' '), /acknowledge the sandbox provider's version \(only needed to pay from a deposit; deploy\/start\/reset do it when it is needed\)/);
});
