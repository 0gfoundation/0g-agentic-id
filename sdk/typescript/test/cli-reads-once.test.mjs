import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { keccak256, toBytes, toFunctionSelector } from 'viem';
import { signServeProof, taskHashOf } from '../dist/index.js';
import { baselineWhile } from '../dist/cli/commands/interactive.js';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const MODEL_LIST = new URL('./model-list.mjs', import.meta.url).href;
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const agentSeal = privateKeyToAccount(`0x${'5a'.repeat(32)}`);
const REGISTRY = `0x${'66'.repeat(20)}`;
const NFT = `0x${'44'.repeat(20)}`;
const OTHER = `0x${'99'.repeat(20)}`;
const word = (hex) => `0x${hex.replace(/^0x/, '').toLowerCase().padStart(64, '0')}`;

async function proofHeader(body) {
  const now = BigInt(Math.floor(Date.now() / 1000));
  const params = {
    chainId: 31337n, verifyingContract: NFT, validator: REGISTRY, submitter: ME, agentId: 42n, timestamp: now, deadline: now + 3600n,
    taskHash: taskHashOf({ method: 'GET', uri: '/hello', reqBodyHash: keccak256(toBytes('')), respBodyHash: keccak256(toBytes(body)), statusCode: 200 }),
    dataHashes: [], frameworkHash: `0x${'22'.repeat(32)}`,
  };
  const { signature } = await signServeProof(params, (hash) => agentSeal.sign({ hash }));
  const env = { agent_id: '42', submitter: ME, timestamp: Number(now), deadline: Number(now + 3600n), task_hash: params.taskHash, data_hashes: [], framework_hash: params.frameworkHash, validator: REGISTRY };
  return `${signature}.${Buffer.from(JSON.stringify(env)).toString('base64url')}`;
}

async function world({ phase = 'running', owner = ME, startsAfter = 2_300, upAfter, signs = true, ends } = {}) {
  const asked = [];
  let startedAt = 0; let sealReads = 0; let firstRead = 0; let endedAt = 0;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      let body = null;
      try { body = JSON.parse(Buffer.concat(chunks).toString()); } catch { body = null; }
      const base = `http://127.0.0.1:${server.address().port}`;
      const json = (status, o, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(o)); };
      if (url.pathname === '/rpc') {
        const one = (r) => {
          const to = (sig) => (r.params?.[0]?.data ?? '').startsWith(toFunctionSelector(sig));
          if (r.method === 'eth_call' && to('getSealId(uint256)')) sealReads += 1;
          const result = r.method === 'eth_chainId' ? '0x7a69'
            : r.method === 'eth_getBalance' ? '0x8ac7230489e80000'
              : r.method !== 'eth_call' ? word('1')
                : to('getAgentSeal(uint256)') ? word(agentSeal.address)
                  : to('getSealId(uint256)') ? SEAL
                    : to('ownerOf(uint256)') ? word(owner)
                      : to('isAcknowledged(address,string)') ? word('1') : word('0');
          return { jsonrpc: '2.0', id: r.id, result };
        };
        return json(200, Array.isArray(body) ? body.map(one) : one(body));
      }
      asked.push({ at: `${req.method} ${url.pathname}${url.searchParams.has('owner') ? '?owner' : ''}`, when: Date.now() });
      if (url.pathname === `/deployment/${SEAL}`) firstRead ||= Date.now();
      const isUp = phase === 'running' || (startedAt > 0 && Date.now() - startedAt >= startsAfter) || (upAfter !== undefined && firstRead > 0 && Date.now() - firstRead >= upAfter);
      const since = startedAt || firstRead;
      if (ends && !endedAt && since > 0 && Date.now() - since >= ends.after) endedAt = Date.now();
      const isStarting = phase === 'deploying' || startedAt > 0;
      const row = {
        seal_id: SEAL, agent_id: '42', owner, framework: '0g-harness', phase: isUp ? 'running' : endedAt ? 'stopped' : isStarting ? 'deploying' : phase, sandbox_id: 'sb-1', sandbox_way: 'deposit',
        agent_card: { name: 'once', url: `${base}/hello` }, created_at: '2026-12-29T00:00:00Z', agent_seal_addr: agentSeal.address,
        container_stage: { state: isUp ? 'confirmed' : endedAt || !isStarting ? 'stopped' : 'submitted', at: new Date(endedAt || startedAt || 1_766_000_000_000).toISOString(), ...(endedAt ? { reason: ends.reason } : {}) },
        ...(endedAt && ends.told ? { last_provision_error: ends.told, last_provision_error_at: new Date(endedAt + 3).toISOString() } : { last_provision_error: 'start refused: an old story', last_provision_error_at: '2026-12-28T00:00:00Z' }),
      };
      const answers = {
        'GET /config': () => ({ chain_id: 31337, chain_rpc: `${base}/rpc`, agentic_id_addr: NFT, verified_feedback_addr: REGISTRY, frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: `0x${'77'.repeat(20)}`, sandbox_serving_addr: `0x${'78'.repeat(20)}`, sandbox_endpoint: base }),
        'GET /deployments': () => (url.searchParams.has('owner') && owner !== ME ? [] : [row]),
        [`GET /deployment/${SEAL}`]: () => row,
        'GET /operator': () => ({ owner, operator: null, version: 0, allow_recreate: false, expires_at: 0 }),
        'GET /api/balance': () => ({ balance: '9000000000000000000', reserved: '0', outstanding_debt: '0', pending_settlement: '0', available: '9000000000000000000' }),
        'POST /start': () => { startedAt = Date.now(); return { ok: true }; },
        'POST /_seal/claim': () => ({ displaced: false }),
        'POST /_seal/auth': () => ({ token: 'tok' }),
      };
      if (url.pathname === '/hello') {
        const hello = { agent: agentSeal.address, owner, public_url: base, services: [], routes: [{ prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false }] };
        const text = JSON.stringify(hello);
        res.writeHead(200, { 'content-type': 'application/json', ...(signs ? { 'X-Agent-Proof': await proofHeader(text) } : {}) });
        return res.end(text);
      }
      const answer = answers[`${req.method} ${url.pathname}`];
      return answer ? json(200, answer()) : json(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, asked, sealReads: () => sealReads, becomes: (now) => { phase = now; }, count: (at) => asked.filter((x) => x.at === at).length, close: () => { server.closeAllConnections?.(); server.close(); } };
}

const shell = (w, input, ...later) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'reads-once-'));
  const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: w.url, AGENTIC_PRIVATE_KEY: KEY },
  });
  child.stdin.on('error', () => {});
  if (later.length) child.stdin.write(input); else child.stdin.end(input);
  let out = '';
  child.stdout.on('data', (d) => {
    out += d;
    if (!later.length || !later[0].seen.test(out)) return;
    const next = later.shift();
    next.then?.();
    if (later.length) child.stdin.write(next.type); else child.stdin.end(next.type);
  });
  child.stderr.on('data', (d) => (out += d));
  child.on('error', reject);
  const t = setTimeout(() => child.kill('SIGKILL'), 30_000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, out }); });
});

test('entering your own running agent reads your rows, one signed hello, and nothing twice', async () => {
  const w = await world();
  try {
    const r = await shell(w, 'use 42\n/quit\nquit\n');
    assert.match(r.out, /agent 42 · once/, r.out);
    assert.equal(w.count('GET /hello'), 1, w.asked.map((x) => x.at).join('\n'));
    assert.equal(w.count('GET /deployments'), 0, 'the listing of everybody\'s agents is not read');
    assert.ok(w.count('GET /config') <= 3, `${w.count('GET /config')} reads of /config\n${w.asked.map((x) => `${x.when - w.asked[0].when} ${x.at}`).join('\n')}`);
    const at = w.asked.map((x) => x.at);
    assert.ok(at.indexOf('GET /hello') < at.indexOf('POST /_seal/claim'), 'who it is, before anything is signed for it');
    assert.equal(w.sealReads(), 1, 'its seal is read from the chain once');
  } finally { w.close(); }
});

test('an agent whose hello is not signed is entered the way it was before', async () => {
  const w = await world({ signs: false });
  try {
    const r = await shell(w, 'use 42\n/quit\nquit\n');
    assert.doesNotMatch(r.out, /\n {4}at /, r.out);
    assert.ok(w.count('GET /hello') >= 2);
  } finally { w.close(); }
});

test('somebody else\'s agent is refused before anything is signed for it', async () => {
  const w = await world({ owner: OTHER });
  try {
    const r = await shell(w, 'use 42\nquit\n');
    assert.match(r.out, /agent 42 is not yours/, r.out);
    assert.equal(w.count('GET /hello') + w.count('POST /_seal/claim') + w.count('POST /_seal/auth'), 0);
  } finally { w.close(); }
});

test('a start is looked at every second, by its own record', async () => {
  const w = await world({ phase: 'stopped' });
  try {
    const r = await shell(w, 'start 42\nquit\n');
    assert.match(r.out, /running — enter with: use 42/, r.out);
    const start = w.asked.find((x) => x.at === 'POST /start').when;
    const looks = w.asked.filter((x) => x.at === `GET /deployment/${SEAL}` && x.when >= start).map((x) => x.when - start);
    assert.ok(looks.length >= 3 && looks.at(-1) < 4_000, `looked at ${looks} ms`);
    const gaps = looks.slice(1).map((ms, i) => ms - looks[i]);
    assert.ok(gaps.every((ms) => ms > 850 && ms < 1_600), `${gaps} ms between the looks`);
    const knocks = w.asked.filter((x) => x.at === 'GET /hello').map((x) => x.when - start);
    assert.ok(knocks.length === 1 && knocks[0] < 2_300, `the way to it is opened once, while it starts: ${knocks} ms`);
  } finally { w.close(); }
});

test('a /start of an agent that is starting already waits for it and asks for nothing', async () => {
  const w = await world({ phase: 'deploying', upAfter: 3_000 });
  try {
    const r = await shell(w, 'use 42\n/start\n/quit\nquit\n');
    assert.match(r.out, /it is starting already — waiting for it…[\s\S]*running — type to chat/, r.out);
    assert.doesNotMatch(r.out, /use \/reset/, r.out);
    assert.equal(w.count('POST /start') + w.count('POST /reset'), 0, w.asked.map((x) => x.at).join('\n'));
    assert.ok(w.count('POST /_seal/claim') >= 1, 'the session is connected to it');
  } finally { w.close(); }
});

test('a /start of an agent whose start ends without it says why, and the session goes on', async () => {
  for (const [ends, says] of [
    [{ after: 2_000, reason: 'resume_not_started', told: 'start refused: the sandbox provider has no room' }, /agent 42 did not start: the sandbox provider has no room/],
    [{ after: 2_000, reason: 'the agent reported an error: its model key is refused' }, /agent 42 did not start: the agent reported an error: its model key is refused/],
    [{ after: 2_000, reason: 'user_stop' }, /agent 42 did not start: it was stopped before it was up/],
  ]) {
    const w = await world({ phase: 'deploying', ends });
    try {
      const r = await shell(w, 'use 42\n/start\n/quit\nquit\n');
      assert.equal(r.code, 0, r.out);
      assert.match(r.out, says);
      assert.match(r.out, /run `\/start` again/, r.out);
      assert.doesNotMatch(r.out, /an old story/, r.out);
      assert.ok(r.out.indexOf('did not start') < r.out.lastIndexOf('agent 42 › /quit'), `the session goes on\n${r.out}`);
      assert.equal(w.count('POST /start') + w.count('POST /reset'), 0);
    } finally { w.close(); }
  }
});

test('a start that ends as stopped is not waited for until the time is up', async () => {
  const w = await world({ phase: 'stopped', ends: { after: 1_500, reason: 'the agent reported an error: its model key is refused' }, startsAfter: 60_000 });
  try {
    const r = await shell(w, 'start 42\nquit\n');
    assert.match(r.out, /agent 42 did not start: the agent reported an error: its model key is refused/, r.out);
    assert.match(r.out, /run `start 42` again/, r.out);
    assert.equal(w.count('POST /start'), 1);
  } finally { w.close(); }
});

test('a /start goes by what the agent is now, not by what it was at the prompt', async () => {
  const w = await world({ phase: 'deploying' });
  try {
    const r = await shell(w, 'use 42\n', { seen: /agent 42 › $/, then: () => w.becomes('stopped'), type: '/start\n/quit\nquit\n' });
    assert.doesNotMatch(r.out, /it is starting already/, r.out);
    assert.match(r.out, /running — type to chat/, r.out);
    assert.equal(w.count('POST /start'), 1, w.asked.map((x) => x.at).join('\n'));
  } finally { w.close(); }
});

test('the row before a start is read beside the checks, and again after a question that took its time', async () => {
  const w = await world({ phase: 'stopped' });
  const pause = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    const began = Date.now();
    const row = await baselineWhile(async () => { await pause(300); return true; }, w.url, SEAL);
    assert.equal(row.sandboxId, 'sb-1');
    assert.ok(w.asked[0].when - began < 250);
    assert.equal(w.asked.length, 1);
    assert.equal(await baselineWhile(async () => false, w.url, SEAL), null);
    await pause(100);
    w.asked.length = 0;
    await baselineWhile(async () => { await pause(5_100); return true; }, w.url, SEAL);
    assert.equal(w.asked.length, 2);
    await assert.rejects(baselineWhile(async () => { throw new Error('no'); }, w.url, SEAL), /no/);
  } finally { w.close(); }
});
