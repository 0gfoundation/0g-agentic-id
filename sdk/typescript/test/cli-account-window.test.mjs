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
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const PROVIDER = `0x${'77'.repeat(20)}`;
const UNTIL = Math.floor(Date.parse('2027-03-01T00:00:00Z') / 1000);

const run = (att, args, input = 'quit\n') => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'cli-account-window-'));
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

function attestor({ broker = false, way = 'deposit', grant = null, grantFails = false, depositAcked = true, rootsAcked = true, accountAgent = false, balanceLow = false } = {}) {
  const row = (owner) => ({
    seal_id: SEAL, agent_id: 42, phase: 'running', framework: '0g-harness', owner,
    agent_card: { name: 'st' }, sandbox_id: 'sb-1', sandbox_way: way, created_at: '2026-12-01T00:00:00Z', settings_version: 2,
    ...(accountAgent ? { url: 'https://8080-sb-1.proxy.example/hello' } : {}),
    ...(way === 'account' ? { placement: { payer: `0x${'12'.repeat(20)}`, provider_app_id: 'p' } } : {}),
  });
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: PROVIDER,
          attestor_app_id: 'app-attestor', sandbox_app_id: 'app-sandbox', kms_app_id: 'app-kms',
          tapp_registry_addr: `0x${'11'.repeat(20)}`, sandbox_serving_addr: `0x${'22'.repeat(20)}`,
          sandbox_grantee: `0x${'ee'.repeat(20)}`,
          ...(broker ? { sandbox_broker: BROKER } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') return json(200, [row(ME)]);
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return json(200, row(ME));
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        if (grantFails) return json(500, { error: 'down' });
        return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant });
      }
      if (url.pathname === '/rpc') {
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x00' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('isAcknowledged(address,string)')) {
            const sandboxSlot = Buffer.from('app-sandbox').toString('hex');
            const isSandbox = (r.params[0].data ?? '').includes(sandboxSlot);
            const notAcked = isSandbox ? !depositAcked : !rootsAcked;
            return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}${notAcked ? '0' : '1'}` };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('getSealId(uint256)')) {
            return { jsonrpc: '2.0', id: r.id, result: SEAL };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('getBalance(address,address)')) {
            const bal = balanceLow ? `0x${'0'.repeat(63)}1` : '0x8ac7230489e7ffff';
            return { jsonrpc: '2.0', id: r.id, result: `0x${bal.slice(2).padStart(64, '0')}${'0'.repeat(128)}` };
          }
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
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

const fullGrant = { actions: ['create', 'start', 'stop', 'delete'], valid_until: UNTIL };
const untilText = new Date(UNTIL * 1000).toLocaleString();

test('status: the text names the purse only an agent the 0G account pays for', async () => {
  const att = await attestor({ broker: true, way: 'account' });
  try {
    const r = await run(att, [], 'status 42\nquit\n');
    assert.match(r.stdout, /paid by:   0G account\n/);
  } finally { att.close(); }
});

test('status: a deposit-paid agent has no paid-by line and the rest as today', async () => {
  const att = await attestor();
  try {
    const r = await run(att, [], 'status 42\nquit\n');
    assert.doesNotMatch(r.stdout, /paid by:/);
    assert.match(r.stdout, /agentId:\s+42/);
    assert.match(r.stdout, /phase:\s+running/);
  } finally { att.close(); }
});

test('status: --json carries payFrom from the row', async () => {
  const acc = await attestor({ broker: true, way: 'account' });
  const dep = await attestor();
  try {
    const a = JSON.parse((await run(acc, ['status', '42', '--json'])).stdout.split('\n').filter((l) => l.startsWith('{'))[0]);
    assert.equal(a.data ? a.data.payFrom : a.payFrom, '0g-account');
    const d = JSON.parse((await run(dep, ['status', '42', '--json'])).stdout.split('\n').filter((l) => l.startsWith('{'))[0]);
    assert.equal(d.data ? d.data.payFrom : d.payFrom, 'deposit');
  } finally { acc.close(); dep.close(); }
});

test('whoami: with a broker and a grant, the 0G account line says until when and what', async () => {
  const att = await attestor({ broker: true, grant: fullGrant });
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.match(r.stdout, new RegExp(`0G account  allowed until ${untilText.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}: create, start, stop, delete\n`));
  } finally { att.close(); }
});

test('whoami: no grant, or one that ended or names no create — nothing allowed, with the way to allow it', async () => {
  for (const grant of [null, { actions: ['start', 'stop'], valid_until: UNTIL }, { actions: ['create', 'start', 'stop', 'delete'], valid_until: Math.floor(Date.now() / 1000) - 10 }]) {
    const att = await attestor({ broker: true, grant });
    try {
      const r = await run(att, [], 'whoami\nquit\n');
      assert.match(r.stdout, /0G account  nothing allowed — account allow <days> allows it\n/, JSON.stringify(grant));
    } finally { att.close(); }
  }
});

test('whoami: a grant answer that cannot be read says so', async () => {
  const att = await attestor({ broker: true, grantFails: true });
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.match(r.stdout, /0G account  \(could not be read/);
  } finally { att.close(); }
});

test('whoami: with a broker the trust root line is about the account roots, the deposit-only ones in brackets', async () => {
  const att = await attestor({ broker: true, grant: fullGrant, depositAcked: false });
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    const line = r.stdout.split('\n').find((l) => l.startsWith('trust root'));
    assert.ok(line, 'no trust root line');
    assert.match(line, /^trust root  acknowledged/, `the line is about the account roots: ${line}`);
    assert.match(line, /deposit: missing .*— run `ack`/, `the deposit-only roots in brackets: ${line}`);
  } finally { att.close(); }
});

test('whoami: without a broker, not one changed word', async () => {
  const att = await attestor();
  try {
    const r = await run(att, [], 'whoami\nquit\n');
    assert.doesNotMatch(r.stdout, /0G account/);
    assert.match(r.stdout, /trust root  acknowledged\n|trust root  missing .*— run `ack`\n/);
  } finally { att.close(); }
});

test('doctor: a grant that covers create and acked account roots pass, the deposit-only failures skip, exit 0', async () => {
  const att = await attestor({ broker: true, grant: fullGrant, depositAcked: false, balanceLow: true });
  try {
    const r = await run(att, ['doctor']);
    assert.match(r.stdout, /✓ 0gAccount/);
    assert.match(r.stdout, /the money on the 0G account is not looked at here/);
    assert.match(r.stdout, /⊘ sandboxBalance +skipped \(only for the sandbox deposit: /);
    assert.match(r.stdout, /⊘ ack +skipped \(only for the sandbox deposit: not acknowledged: app-sandbox\)/);
    assert.equal(r.code, 0, r.stdout);
  } finally { att.close(); }
});

test('doctor: an attestor that names no deposit list wants its roots acknowledged for the account too', async () => {
  const acked = await attestor({ broker: true, grant: fullGrant });
  const missing = await attestor({ broker: true, grant: fullGrant, rootsAcked: false });
  try {
    const a = await run(acked, ['doctor']);
    assert.match(a.stdout, /✓ 0gAccount .*; account roots acknowledged \(/);
    const m = await run(missing, ['doctor']);
    assert.match(m.stdout, /⊘ 0gAccount +skipped \(the roots the 0G account needs are not acknowledged: run `ack`\)/);
    assert.match(m.stdout, /✗ ack +not acknowledged: /, 'the deposit way is judged by itself');
  } finally { acked.close(); missing.close(); }
});

test('doctor: a grant missing, ended, without create or unreadable skips 0gAccount and says what to do', async () => {
  for (const [name, opts, want] of [
    ['no grant', { broker: true, grant: null }, /account allow <days>/],
    ['ended', { broker: true, grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: Math.floor(Date.now() / 1000) - 10 } }, /account allow <days>/],
    ['no create', { broker: true, grant: { actions: ['start', 'stop'], valid_until: UNTIL } }, /account allow <days>/],
    ['unreadable', { broker: true, grantFails: true }, /0G account grant could not be read/],
  ]) {
    const att = await attestor(opts);
    try {
      const r = await run(att, ['doctor']);
      assert.match(r.stdout, /⊘ 0gAccount +skipped \(/), `${name}: ${r.stdout}`;
      assert.match(r.stdout, want), `${name}: ${r.stdout}`;
      assert.equal(r.code, 0, 'a skipped 0G account check changes nothing else');
    } finally { att.close(); }
  }
});

test('doctor: without a broker, byte for byte as today, JSON too', async () => {
  const att = await attestor({});
  const attLow = await attestor({ balanceLow: true });
  try {
    const r = await run(att, ['doctor']);
    assert.match(r.stdout, /✓ attestor/);
    assert.match(r.stdout, /✓ sandboxBalance/);
    assert.doesNotMatch(r.stdout, /0gAccount/);
    const lines = r.stdout.split('\n').filter((l) => /^[✓✗⊘]/.test(l)).map((l) => l.replace(/  +.*$/, '').trim());
    assert.deepEqual(lines, ['✓ attestor', '✓ rpc', '✓ wallet', '✓ gas', '✓ ack', '✓ sandboxBalance']);
    const low = await run(attLow, ['doctor', '--json']);
    const parsed = JSON.parse(low.stdout.split('\n').filter((l) => l.startsWith('{'))[0]);
    const checks = parsed.data?.checks ?? parsed.error?.details?.checks ?? parsed.error?.details?.summary?.checks;
    assert.ok(Array.isArray(checks), low.stdout);
    assert.deepEqual(checks.map((c) => c.name), ['attestor', 'rpc', 'wallet', 'gas', 'ack', 'sandboxBalance'], JSON.stringify(checks));
  } finally { att.close(); attLow.close(); }
});
