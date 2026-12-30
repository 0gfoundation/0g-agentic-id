import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { keccak256, toFunctionSelector } from 'viem';
import { credentialSetTypes, CREDENTIALS_DOMAIN_NAME, CREDENTIALS_DOMAIN_VERSION } from '../dist/index.js';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const MODEL_LIST = new URL('./model-list.mjs', import.meta.url).href;
const KEY = `0x${'11'.repeat(32)}`;
const owner = privateKeyToAccount(KEY);
const SEAL = `0x${'42'.repeat(32)}`;
const NFT = `0x${'44'.repeat(20)}`;
const CHAIN = 31337;
const TAKES = 250;

async function storedSet(name) {
  const value = Buffer.from('sealed');
  const def = Buffer.from(JSON.stringify({ v: 1, name, hosts: [], positions: [], use: 'inject', inference: { provider: name.slice('model.'.length) }, value_hash: keccak256(value) }));
  const set = { seal_id: SEAL, owner_epoch: 5, version: 3, entries: [{ name, def_hash: keccak256(def) }] };
  const signature = await owner.signTypedData({
    domain: { name: CREDENTIALS_DOMAIN_NAME, version: CREDENTIALS_DOMAIN_VERSION, chainId: CHAIN, verifyingContract: NFT },
    types: credentialSetTypes, primaryType: 'CredentialSet',
    message: { sealId: SEAL, ownerEpoch: 5n, version: 3n, entries: [{ name, defHash: keccak256(def) }] },
  });
  return { version: 3, owner_epoch: 5, writebacks: {}, document: { set, signature, defs: { [name]: def.toString('base64') }, values: { [name]: value.toString('base64') } } };
}

async function world({ way = 'deposit', phase = 'stopped', version = '0.7.0', later = false } = {}) {
  let there = !later;
  const asked = [];
  const credentials = await storedSet('model.0g-compute');
  let sentAt = 0;
  let comesUp = 'sb-1';
  const server = createServer((req, res) => {
    const chunks = [];
    const one = { from: Date.now(), at: '' };
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString();
      const body = text ? JSON.parse(text) : null;
      one.at = `${req.method} ${url.pathname}`;
      one.body = body;
      asked.push(one);
      await new Promise((r) => setTimeout(r, TAKES));
      const base = `http://127.0.0.1:${server.address().port}`;
      const json = (status, o) => { one.to = Date.now(); res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (url.pathname === '/rpc') {
        const answer = (r) => {
          const to = (sig) => (r.params?.[0]?.data ?? '').startsWith(toFunctionSelector(sig));
          const yes = `0x${'1'.padStart(64, '0')}`;
          const result = r.method === 'eth_chainId' ? '0x7a69' : r.method === 'eth_getBalance' ? '0x8ac7230489e80000'
            : r.method === 'eth_call' && !to('isAcknowledged(address,string)') ? `0x${'0'.repeat(64)}` : yes;
          return { jsonrpc: '2.0', id: r.id, result };
        };
        return json(200, Array.isArray(body) ? body.map(answer) : answer(body));
      }
      const isUp = sentAt > 0 && Date.now() - sentAt > 600;
      const stage = isUp ? { state: 'confirmed', at: new Date(sentAt + 600).toISOString() }
        : { state: sentAt ? 'submitted' : phase === 'running' ? 'confirmed' : 'stopped', at: new Date(sentAt || 1_766_000_000_000).toISOString() };
      const row = {
        seal_id: SEAL, agent_id: '42', owner: owner.address, framework: '0g-harness', phase: isUp ? 'running' : sentAt ? 'deploying' : phase,
        sandbox_id: isUp ? comesUp : 'sb-1', sandbox_way: way === '0g-account' ? 'account' : 'deposit', ...(way === '0g-account' ? { placement: { payer: owner.address, hourly_micros: 36_000 } } : {}),
        agent_card: { name: 'one', url: `${base}/hello` }, created_at: '2026-12-29T00:00:00Z', container_stage: stage,
      };
      const nowSec = Math.floor(Date.now() / 1000);
      const answers = {
        'GET /config': () => ({
          attestor_version: version, chain_id: CHAIN, chain_rpc: `${base}/rpc`, agentic_id_addr: NFT, tapp_registry_addr: `0x${'79'.repeat(20)}`,
          frameworks: [{ name: '0g-harness' }], sandbox_snapshot: 'snap', sandbox_provider_addr: `0x${'77'.repeat(20)}`, sandbox_serving_addr: `0x${'78'.repeat(20)}`,
          attestor_app_id: 'a', kms_app_id: 'k', sandbox_app_id: 's', sandbox_endpoint: base, sandbox_grantee: `0x${'ee'.repeat(20)}`,
          ...(way === '0g-account' ? { sandbox_broker: { app_id: 'b', url: 'https://broker.example', signer: `0x${'3c'.repeat(20)}` } } : {}),
        }),
        'GET /deployments': () => (there ? [row] : []),
        [`GET /deployment/${SEAL}`]: () => row,
        'GET /operator': () => ({ owner: owner.address, operator: null, version: 0, allow_recreate: false, expires_at: 0 }),
        'GET /settings': () => ({ settings: { model: 'glm-5.3', provider: '0g-compute' }, version: 3 }),
        'GET /credentials': () => credentials,
        'GET /api/balance': () => ({ balance: '9000000000000000000', reserved: '0', outstanding_debt: '0', pending_settlement: '0', available: '9000000000000000000' }),
        'GET /sandbox-offer': () => ({ snapshot: 'snap', hourly_micros: 36_000, stopped_hourly_micros: 1_000, providers: 1 }),
        'GET /sandbox-grant': () => ({ grantee: `0x${'ee'.repeat(20)}`, grant: { owner: owner.address, grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec + 86_400, created_at: 1 } }),
        'POST /sandbox-account': () => ({ serve: true, account_id: 'acc', key_id: null, reason: '', sponsored: false, balance_micros: 9_000_000, left_micros: 9_000_000, running_hourly_micros: 0, spent: {} }),
        'POST /start': () => { sentAt = Date.now(); return { ok: true }; },
        'POST /reset': () => { sentAt = Date.now(); comesUp = 'sb-2'; return { ok: true }; },
      };
      const answer = answers[one.at];
      return answer ? json(200, answer()) : json(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, asked, appear: () => { there = true; }, close: () => { server.closeAllConnections?.(); server.close(); } };
}

async function typed(w, command, { listed = true } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'one-round-'));
  const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: w.url, AGENTIC_PRIVATE_KEY: KEY, AGENTDNA_API_KEY: 'sk-here', AGENTDNA_API_KEY_PROVIDER: '0g-compute' },
  });
  let out = '';
  child.stdout.on('data', (d) => (out += d));
  child.stderr.on('data', (d) => (out += d));
  child.stdin.on('error', () => {});
  const ended = new Promise((resolve) => child.on('close', resolve));
  const limit = setTimeout(() => child.kill('SIGKILL'), 40_000);
  const until = async (what) => { while (!what() && child.exitCode === null && child.signalCode === null) await new Promise((r) => setTimeout(r, 20)); };
  child.stdin.write(listed ? 'list\n' : 'help\n');
  await until(() => (listed ? w.asked.some((x) => x.at === 'GET /deployments' && x.to) : /help all: every command/.test(out)));
  await until(() => w.asked.every((x) => x.to));
  await new Promise((r) => setTimeout(r, 400));
  w.appear();
  const before = w.asked.length;
  child.stdin.end(`${command}\nquit\n`);
  await ended;
  clearTimeout(limit);
  const asked = w.asked.slice(before);
  asked.forEach((x, i) => { x.round = 1 + Math.max(0, ...asked.slice(0, i).filter((y) => y.to <= x.from).map((y) => y.round)); });
  const sent = asked.find((x) => x.at === `POST /${command.split(' ')[0]}`);
  const first = asked[0]?.from ?? 0;
  return { out, sent, until: asked.slice(0, asked.indexOf(sent)), story: `${asked.map((x) => `${x.from - first}–${x.to - first} round ${x.round} ${x.at}`).join('\n')}\n${out}` };
}

const payloadOf = (sent) => JSON.parse(Buffer.from(sent.body.sandbox_envelope.signed_message_b64, 'base64').toString()).payload;
const once = (r, what) => assert.equal(r.until.filter((x) => x.at === what).length, 1, `${what}\n${r.story}`);

for (const way of ['deposit', '0g-account']) {
  test(`start: everything is asked in one round, then the request goes out (${way})`, async () => {
    const w = await world({ way });
    try {
      const r = await typed(w, 'start 42');
      assert.ok(r.sent, r.story);
      assert.equal(r.sent.round, 2, r.story);
      for (const what of ['GET /deployments', `GET /deployment/${SEAL}`, 'GET /operator']) once(r, what);
      assert.match(r.out, /running — enter with: use 42/, r.story);
    } finally { w.close(); }
  });

  test(`reset: everything is asked in one round, then the request goes out (${way})`, async () => {
    const w = await world({ way, phase: 'running' });
    try {
      const r = await typed(w, 'reset 42');
      assert.ok(r.sent, r.story);
      assert.equal(r.sent.round, 2, r.story);
      for (const what of ['GET /deployments', `GET /deployment/${SEAL}`, 'GET /operator', 'GET /settings', 'GET /credentials']) once(r, what);
      assert.equal(payloadOf(r.sent).env, undefined, 'the key is in the agent\'s set: none goes with the request');
      assert.match(r.out, /the agent uses model\.0g-compute from cred/);
      assert.match(r.out, /running — enter with: use 42/, r.story);
    } finally { w.close(); }
  });
}

test('an agent made elsewhere since the shell opened costs one round more', async () => {
  const w = await world({ later: true });
  try {
    const r = await typed(w, 'start 42', { listed: false });
    assert.ok(r.sent, r.story);
    assert.equal(r.sent.round, 3, r.story);
  } finally { w.close(); }
});

test('an attestor from before 0.6.0 still gets the key with the request', async () => {
  for (const version of ['0.5.3', null]) {
    const w = await world({ phase: 'running', version });
    try {
      const r = await typed(w, 'reset 42');
      assert.ok(r.sent, r.story);
      assert.ok(payloadOf(r.sent).env, r.story);
    } finally { w.close(); }
  }
});
