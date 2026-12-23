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

/**
 * A deposit customer, and an attestor without a broker, sees not one
 * changed word, question, request or signature: one parity test per
 * command this round touches, against an attestor whose /config names no
 * broker and whose rows say the deposit way.
 */

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const CONTAINER = 'https://8080-sb-1.proxy.example';

const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'parity-deposit-'));
  const child = spawn(process.execPath, [MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (d) => (stdout += d));
  child.stderr.on('data', (d) => (stderr += d));
  child.on('error', reject);
  const t = setTimeout(() => { child.kill('SIGKILL'); }, 20000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout, stderr }); });
});

function attestor({ publicRows = [], ownerRows = [], detail = {}, phase = 'stopped' } = {}) {
  const log = [];
  let booted = false;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      log.push({ method: req.method, path: url.pathname + url.search, body: parsed });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337,
          chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }],
          sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox',
          sandbox_grantee: `0x${'ee'.repeat(20)}`, sandbox_endpoint: `http://127.0.0.1:${server.address().port}`,
        });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') {
        if (url.searchParams.get('owner')) return json(200, ownerRows);
        return json(200, publicRows);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { seal_id: SEAL, agent_id: 42, phase: booted ? 'running' : phase, url: booted ? `${CONTAINER}` : undefined, settings_version: 2, sandbox_id: 'sb-1', sandbox_way: 'deposit', ...detail });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: null });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      if (url.pathname === '/rpc') {
        const receipt = (h) => ({
          transactionHash: h, status: '0x1', blockHash: `0x${'cd'.repeat(32)}`, blockNumber: '0x1',
          from: ME, to: `0x${'77'.repeat(20)}`, gasUsed: '0x5208', cumulativeGasUsed: '0x5208',
          logs: [], contractAddress: null, type: '0x2', effectiveGasPrice: '0x1a13b8600',
          transactionIndex: '0x0', blobGasUsed: '0x0', blobGasPrice: '0x0',
        });
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_sendRawTransaction') return { jsonrpc: '2.0', id: r.id, result: `0x${'ab'.repeat(32)}` };
          if (r.method === 'eth_getTransactionReceipt') return { jsonrpc: '2.0', id: r.id, result: receipt(`0x${'ab'.repeat(32)}`) };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('isAcknowledged(address,string)')) {
            return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          }
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(64)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'POST') { booted = true; return json(200, { ok: true, seal_id: SEAL, agent_seal_addr: ME, agent_id: 42 }); }
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    log,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

const pubRow = () => ({ seal_id: SEAL, agent_id: 42, phase: 'stopped', framework: '0g-harness', owner: ME, agent_card: { name: 'st', url: `${CONTAINER}/hello` }, created_at: '2026-11-18T00:00:00Z' });
const ownRow = () => ({ ...pubRow(), owner: ME, agent_card: { name: 'st', url: `${CONTAINER}/hello` }, sandbox_id: 'sb-1', sandbox_way: 'deposit' });

const payQuestion = /pay for the sandbox from/;

test('account: an attestor without a broker still says so, one line, nothing asked', async () => {
  const att = await attestor();
  try {
    const r = await run(att, 'account\nquit\n');
    assert.match(r.stdout, /this attestor takes no 0G account/);
    assert.doesNotMatch(r.stdout, payQuestion);
  } finally { att.close(); }
});

test('deploy: without a broker the deposit way is taken silently, no pay question', async () => {
  const att = await attestor();
  try {
    const r = await run(att, 'deploy\n\n\n\n\n\n\n\n\nquit\n');
    assert.doesNotMatch(r.stdout, payQuestion, 'no question where there never was one');
    assert.match(r.stdout, /deploying chat-0g-harness/);
    const deploy = att.log.find((l) => l.method === 'POST' && l.path === '/deploy');
    assert.ok(deploy, `no POST /deploy: ${JSON.stringify(att.log.map((l) => l.method + ' ' + l.path))}\n${r.stdout}`);
    assert.doesNotMatch(JSON.stringify(deploy.body), /0g-account/, 'the request names no account way');
  } finally { att.close(); }
});

test('start: a deposit-way agent starts with the stored key form and the same words', async () => {
  const att = await attestor({ publicRows: [pubRow()], ownerRows: [ownRow()], detail: { phase: 'stopped' } });
  try {
    const r = await run(att, 'start 42\n\n\nquit\n');
    assert.match(r.stdout, /starting agent 42…/);
    assert.doesNotMatch(r.stdout, payQuestion);
    const startReq = att.log.filter((l) => l.method === 'POST' && (l.path === '/start'));
    assert.ok(startReq.length, 'the start request was sent');
  } finally { att.close(); }
});

test('reset: a deposit-way agent resets with the same single question flow, no pay question', async () => {
  const att = await attestor({ publicRows: [pubRow()], ownerRows: [ownRow()] });
  try {
    const r = await run(att, 'reset 42\n\n\n\nquit\n');
    assert.match(r.stdout, /resetting agent 42…/);
    assert.doesNotMatch(r.stdout, payQuestion);
    const resetReq = att.log.filter((l) => l.method === 'POST' && l.path === '/reset');
    assert.ok(resetReq.length, 'the reset request was sent');
    assert.doesNotMatch(JSON.stringify(resetReq[resetReq.length - 1].body), /0g-account/);
  } finally { att.close(); }
});

test('retry: a failed deploy retries on the deposit way with the same words, no pay question', async () => {
  const att = await attestor({
    publicRows: [{ seal_id: SEAL, agent_id: null, phase: 'failed', framework: '0g-harness', agent_card: { name: 'stuck', url: `${CONTAINER}/hello` }, owner: ME, created_at: '2026-11-18T00:00:00Z' }],
    ownerRows: [{ seal_id: SEAL, agent_id: null, phase: 'failed', framework: '0g-harness', agent_card: { name: 'stuck', url: `${CONTAINER}/hello` }, owner: ME, created_at: '2026-11-18T00:00:00Z' }],
  });
  try {
    const r = await run(att, 'retry 0x42424242\nquit\n');
    assert.match(r.stdout, /retry cancelled — no seller chosen|retrying agent/);
    assert.doesNotMatch(r.stdout, payQuestion);
  } finally { att.close(); }
});

test('/start and /reset: in-session, the deposit-way agent sees the same questions as before', async () => {
  const att = await attestor({ publicRows: [pubRow()], ownerRows: [ownRow()] });
  try {
    const r = await run(att, 'use 42\n/start\n/reset\nn\nquit\n');
    assert.match(r.stdout, /starting…/, r.stdout);
    assert.doesNotMatch(r.stdout, payQuestion);
  } finally { att.close(); }
});
