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
 * Z7: words that belong to the deposit way must not appear on the account
 * way. A declined permission on the account way reads "the permission was
 * not given" with `account allow` as the remedy; retry's cancel reads "no
 * way to pay chosen". The deposit way's texts are unchanged.
 */

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;

const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'z7-words-'));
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

function attestor({ broker, balance = '0x0', failedRow = false } = {}) {
  const log = [];
  const IS_ACKED = toFunctionSelector('isAcknowledged(address,string)');
  const OWNER_OF = toFunctionSelector('ownerOf(uint256)');
  const GET_AGENT_SEAL = toFunctionSelector('getAgentSeal(uint256)');
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      let parsed = null;
      try { parsed = chunks.length ? JSON.parse(chunks.toString()) : null; } catch { parsed = null; }
      log.push({ method: req.method, path: url.pathname, body: parsed });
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
          ...(broker ? { sandbox_broker: { app_id: 'b', url: 'https://broker.example', signer: `0x${'3c'.repeat(20)}` } } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') {
        const row = failedRow
          ? { seal_id: SEAL, agent_id: null, phase: 'failed', framework: '0g-harness', agent_card: { name: 'stuck', url: 'https://8080-sb-1.proxy.example/hello' }, owner: ME, created_at: '2026-11-18T00:00:00Z' }
          : { seal_id: SEAL, agent_id: 42, phase: 'running', framework: '0g-harness', agent_card: { name: 'st', url: 'https://8080-sb-1.proxy.example/hello' }, owner: ME, created_at: '2026-11-18T00:00:00Z' };
        return json(200, [row]);
      }
      if (req.method === 'GET' && url.pathname === '/api/balance') {
        return json(200, { balance, reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: balance });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: null });
      if (url.pathname === '/rpc') {
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x' };
          if (r.method === 'eth_sendRawTransaction') return { jsonrpc: '2.0', id: r.id, result: `0x${'ab'.repeat(32)}` };
          if (r.method === 'eth_getTransactionReceipt') {
            return { jsonrpc: '2.0', id: r.id, result: { transactionHash: `0x${'ab'.repeat(32)}`, status: '0x1', blockHash: `0x${'cd'.repeat(32)}`, blockNumber: '0x1', from: ME, to: `0x${'77'.repeat(20)}`, gasUsed: '0x5208', cumulativeGasUsed: '0x5208', logs: [], contractAddress: null, type: '0x2', effectiveGasPrice: '0x1a13b8600', transactionIndex: '0x0', blobGasUsed: '0x0', blobGasPrice: '0x0' } };
          }
          if (r.method === 'eth_call') {
            const sel = (r.params?.[0]?.data ?? '').slice(0, 10);
            if (sel === IS_ACKED) return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
            if (sel === OWNER_OF) return { jsonrpc: '2.0', id: r.id, result: '0x' + ME.slice(2).toLowerCase().padStart(64, '0') };
            if (sel === GET_AGENT_SEAL) return { jsonrpc: '2.0', id: r.id, result: '0x' + '33'.repeat(20).padStart(64, '0') };
          }
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(64)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'POST') return json(200, { ok: true, seal_id: `0x${'99'.repeat(32)}`, agent_seal_addr: ME, agent_id: 43 });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    log,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

test('deploy on the account way: a declined permission is its own text, never the deposit\'s', async () => {
  const att = await attestor({ broker: true });
  try {
    const r = await run(att, 'deploy\n\n\n\n\n1\n\n\nquit\n');
    assert.match(r.stdout, /deploy cancelled — the permission was not given/, r.stdout);
    assert.match(r.stdout, /`account allow <days>`, then `deploy` again/, r.stdout);
    assert.doesNotMatch(r.stdout, /prepaid balance too low|run `deposit`/);
    assert.equal(att.log.filter((l) => l.method === 'POST' && l.path !== '/rpc').length, 0, 'nothing was sent');
  } finally { att.close(); }
});

test('deploy on the deposit way: a low balance keeps its text of today', async () => {
  const att = await attestor({ broker: false });
  try {
    const r = await run(att, 'deploy\n\n\n\n\n\n\nquit\n');
    assert.match(r.stdout, /deploy cancelled — prepaid balance too low/, r.stdout);
    assert.match(r.stdout, /`deposit`, then `deploy` again|run `deposit`, then `deploy` again/);
  } finally { att.close(); }
});

test('retry with the pay question cancelled: "no way to pay chosen", never a seller', async () => {
  const att = await attestor({ broker: true, failedRow: true });
  try {
    const r = await run(att, 'retry 0x42424242\n\nquit\n');
    assert.match(r.stdout, /retry cancelled — no way to pay chosen/, r.stdout);
    assert.equal(att.log.filter((l) => l.method === 'POST' && l.path !== '/rpc').length, 0, 'nothing was sent');
  } finally { att.close(); }
});
