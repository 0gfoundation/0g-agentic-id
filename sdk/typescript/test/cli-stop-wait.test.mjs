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
 * Stop at both prompts: the request is taken on (202) and the attestor's
 * worker carries it out — the command says what is so: `stopping agent N…`,
 * then `agent N stopped` only once the row says it; a stop the worker
 * refused says that the agent still runs and is still paid for.
 */

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const CONTAINER = 'https://8080-sb-1.proxy.example';
const REFUSED = 'the sandbox broker is not available right now; try again';
const at = (sec) => new Date(Date.parse('2026-12-24T10:00:00Z') + sec * 1000).toISOString();
const BROKER = {
  app_id: 'broker-app',
  url: 'https://broker.example',
  signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
};

const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'cli-stop-wait-'));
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
  const t = setTimeout(() => { child.kill('SIGKILL'); }, 25000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout, stderr }); });
});

/** An attestor whose /deployment row for SEAL starts `running`; `reads`
 * scripts its GET answers (per read, falling back to the row a POST /stop
 * changed); POST /stop returns 202 and applies what `onStop` returns. */
function attestor({ broker = false, before = {}, after = [], refuseAfter = false, onStop = undefined } = {}) {
  const log = [];
  let row = {
    seal_id: SEAL, agent_id: 42, phase: 'running', sandbox_id: 'sb-1',
    sandbox_way: broker ? 'account' : 'deposit', settings_version: 2, framework: '0g-harness',
  };
  let stopCount = 0;
  let stopped = false;
  let afterIdx = 0;
  let refusedAt = 0;
  const ownRows = () => [{ ...row, owner: ME, agent_card: { name: 'st', url: `${CONTAINER}/hello` } }];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      log.push({ method: req.method, path: url.pathname + url.search });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337,
          chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }],
          sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox',
          sandbox_grantee: `0x${'ee'.repeat(20)}`, sandbox_endpoint: `http://127.0.0.1:${server.address().port}`,
          ...(broker ? { sandbox_broker: BROKER } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/agentcard/42') {
        return json(200, { url: `${CONTAINER}/hello` });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') return json(200, ownRows());
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        // The row as it is until a stop is taken on; then the worker's writes, in order.
        if (!stopped) return json(200, { ...row, ...before });
        const scripted = after[Math.min(afterIdx, after.length - 1)];
        afterIdx += 1;
        return json(200, { ...row, ...(refuseAfter ? refusal(refusedAt) : onStop ? onStop(stopCount) : { phase: 'stopped' }), ...scripted });
      }
      if (url.pathname === '/rpc') {
        const encStr = (s) => {
          const h = Buffer.from(s, 'utf8').toString('hex');
          return '0x' + '20'.padStart(64, '0') + BigInt(s.length).toString(16).padStart(64, '0') + h;
        };
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_sendRawTransaction') return { jsonrpc: '2.0', id: r.id, result: `0x${'ab'.repeat(32)}` };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x00' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('tokenURI(uint256)')) {
            return { jsonrpc: '2.0', id: r.id, result: encStr(`http://127.0.0.1:${server.address().port}/agentcard/42`) };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('isAcknowledged(address,string)')) {
            return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          }
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(64)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'POST' && url.pathname === '/stop') {
        stopCount += 1;
        stopped = true;
        afterIdx = 0;
        refusedAt += 600;
        return json(202, { ok: true });
      }
      if (req.method === 'POST') return json(202, { ok: true, seal_id: SEAL, agent_seal_addr: ME, agent_id: 42 });
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: null });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    log,
    stops: () => stopCount,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

const landed = () => ({ phase: 'stopped' });
const refusal = (sec) => ({ last_provision_error: `stop refused: ${REFUSED}`, last_provision_error_at: at(sec) });

test('stop <id>: stopping first, stopped once the row says so (deposit way)', async () => {
  const att = await attestor({ after: [landed()] });
  try {
    const r = await run(att, 'stop 42\nquit\n');
    assert.match(r.stdout, /stopping agent 42…\n/);
    assert.match(r.stdout, /agent 42 stopped\n/);
    assert.equal(att.stops(), 1);
  } finally { att.close(); }
});

test('stop <id>: the same words while the 0G account pays for the sandbox (account way)', async () => {
  const att = await attestor({ broker: true, after: [landed()] });
  try {
    const r = await run(att, 'stop 42\nquit\n');
    assert.match(r.stdout, /stopping agent 42…\n/);
    assert.match(r.stdout, /agent 42 stopped\n/);
    assert.equal(att.stops(), 1);
  } finally { att.close(); }
});

test('stop <id>: a refused stop says the agent still runs and is still paid for', async () => {
  const att = await attestor({ refuseAfter: true });
  try {
    const r = await run(att, 'stop 42\nquit\n');
    assert.doesNotMatch(r.stdout, /agent 42 stopped/);
    assert.match(r.stdout, /agent 42 still runs and is still paid for: the sandbox broker is not available right now; try again — run `stop 42` again\n/);
    assert.equal(att.stops(), 1);
  } finally { att.close(); }
});

test('stop <id>: a refusal that already sat in the row before does not count', async () => {
  const att = await attestor({ before: refusal(0), after: [refusal(0), landed()], onStop: () => ({}) });
  try {
    const r = await run(att, 'stop 42\nquit\n');
    assert.doesNotMatch(r.stdout, /still runs and is still paid for/, r.stdout);
    assert.match(r.stdout, /agent 42 stopped\n/);
  } finally { att.close(); }
});

test('/stop: keeps the session until the row says stopped, then releases it', async () => {
  const att = await attestor({ after: [landed()] });
  try {
    const r = await run(att, 'use 42\n/stop\n/back\nquit\n');
    assert.match(r.stdout, /stopping agent 42…\n/);
    assert.match(r.stdout, /agent 42 stopped\. \/start brings it back\.\n/);
    assert.equal(att.stops(), 1);
  } finally { att.close(); }
});

test('/stop: the account way, the same words in the session', async () => {
  const att = await attestor({ broker: true, after: [landed()] });
  try {
    const r = await run(att, 'use 42\n/stop\n/back\nquit\n');
    assert.match(r.stdout, /stopping agent 42…\n/);
    assert.match(r.stdout, /agent 42 stopped\. \/start brings it back\.\n/);
  } finally { att.close(); }
});

test('/stop: a refused stop leaves the session usable', async () => {
  const att = await attestor({ refuseAfter: true });
  try {
    const r = await run(att, 'use 42\n/stop\n/stop\n/back\nquit\n');
    assert.match(r.stdout, /agent 42 still runs and is still paid for: the sandbox broker is not available right now; try again — run `\/stop` again\n/);
    assert.doesNotMatch(r.stdout, /agent 42 stopped/);
    assert.equal(att.stops(), 2, 'the second /stop in the same session was taken on');
  } finally { att.close(); }
});
