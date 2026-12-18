import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { createWalletClient, getAddress, http, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { AgentDNA, AgentApi, SESSION_PRESET, checkDelegation, delegationTypedData, parseDelegationRecord } from '../dist/index.js';
import { buildCtx } from '../dist/context.js';
import { signServeProof } from '../dist/ServeProof.js';

const TABLE = JSON.parse(readFileSync(new URL('../../../docs/delegation-permissions.json', import.meta.url), 'utf8'));
const AGENTIC_ID = '0x00000000000000000000000000000000000000A9';
const REGISTRY = '0x00000000000000000000000000000000000000F7';
const DOMAIN = { chainId: 16602, contract: AGENTIC_ID };
const ADDRESSES = { agenticID: AGENTIC_ID, teeDataVerifier: '0x' + '01'.repeat(20), verifiedFeedback: REGISTRY };
const OWNER = privateKeyToAccount('0x' + 'ab'.repeat(32));
const HOLDER_KEY = `0x${'cd'.repeat(32)}`;
const HOLDER = privateKeyToAccount(HOLDER_KEY);
const AGENT_SEAL = privateKeyToAccount(`0x${'a1'.repeat(32)}`);
const AGENT_ID = 61n;
const SEAL = `0x${'5e'.repeat(32)}`;
const OTHER_SEAL = `0x${'6f'.repeat(32)}`;
const GRANTEE = `0x${'9a'.repeat(20)}`;
const PROVIDER = `0x${'9b'.repeat(20)}`;
const now = Math.floor(Date.now() / 1000);

async function issued(kind, permissions, agents = [SEAL]) {
  const raw = { owner: OWNER.address, holder: HOLDER.address, kind, agents, permissions, expires_at: kind === 'session' ? now + 3600 : 0, issued_at: now, id: `0x${'44'.repeat(32)}` };
  return { record: parseDelegationRecord(raw), signature: await OWNER.signTypedData(delegationTypedData(raw, DOMAIN)) };
}

async function signedBy(headers, body) {
  if (headers['x-auth-message']) {
    return getAddress(await recoverMessageAddress({ message: headers['x-auth-message'], signature: headers['x-auth-signature'] }));
  }
  const env = JSON.parse(body).sandbox_envelope;
  return getAddress(await recoverMessageAddress({ message: Buffer.from(env.signed_message_b64, 'base64').toString('utf8'), signature: env.wallet_signature }));
}

async function recordRefusal(headers, body, permission, sealId) {
  const b64 = headers['x-delegation-record'];
  const sig = headers['x-delegation-signature'];
  if (!!b64 !== !!sig) return 'a record and its signature go together';
  if (!b64) return (await signedBy(headers, body)) === getAddress(OWNER.address) ? null : 'neither owner-signed nor carrying a record';
  const record = parseDelegationRecord(JSON.parse(Buffer.from(b64, 'base64').toString('utf8')));
  const verdict = await checkDelegation(record, sig, DOMAIN, await signedBy(headers, body), sealId ?? record.agents[0] ?? `0x${'00'.repeat(32)}`, AGENT_SEAL.address, OWNER.address, 0, permission, Math.floor(Date.now() / 1000), () => false);
  return verdict.allow ? null : verdict.refusal;
}

const deployment = (seal, agentBase, { settingsVersion = 2, sandboxId = `sbx-${seal.slice(-2)}` } = {}) => ({
  seal_id: seal,
  agent_seal_addr: AGENT_SEAL.address.toLowerCase(),
  owner: OWNER.address.toLowerCase(),
  agent_id: '61',
  agent_uri: 'ipfs://card',
  agent_card: { url: `${agentBase}/hello`, name: 'agent' },
  phase: 'running',
  storage_stage: { state: 'done' },
  mint_stage: { state: 'done' },
  container_stage: { state: 'done' },
  sandbox_id: sandboxId,
  provisioned_at: '2025-12-16T02:26:40Z',
  settings_version: settingsVersion,
});

const LIFECYCLE_PERMISSION = { '/start': 'start', '/stop': 'stop', '/reset': 'recreate', '/retry': 'retry' };

async function mockAttestor({ grant = true, agentBase = 'http://127.0.0.1:1', settingsVersion = 2, sandboxId } = {}) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body, headers: req.headers });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      const refuse = (why) => json(403, { error: { code: 'forbidden', message: why } });
      const admits = async (permission, sealId) => {
        const why = await recordRefusal(req.headers, body, permission, sealId).catch((e) => String(e));
        if (why) refuse(why);
        return !why;
      };
      if (url.pathname === '/config') {
        return json(200, { chain_id: 16602, sandbox_grantee: GRANTEE, sandbox_provider_addr: PROVIDER, sandbox_snapshot: '0g-test-sealed', frameworks: [{ name: '0g-harness' }] });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/deployment/')) {
        const seal = url.pathname.slice('/deployment/'.length);
        if (seal !== SEAL && seal !== OTHER_SEAL) return json(404, { error: { code: 'not_found', message: 'deployment not found' } });
        return json(200, deployment(seal, agentBase, { settingsVersion, ...(sandboxId === undefined ? {} : { sandboxId }) }));
      }
      if (req.method === 'GET' && url.pathname === '/deployments') {
        if (!(await admits('status'))) return;
        return json(200, [deployment(SEAL, agentBase), deployment(OTHER_SEAL, agentBase)]);
      }
      if (req.method === 'POST' && LIFECYCLE_PERMISSION[url.pathname]) {
        const sealId = JSON.parse(body).seal_id;
        if (!(await admits(LIFECYCLE_PERMISSION[url.pathname], sealId))) return;
        if (url.pathname === '/start' && !grant) {
          return json(409, { error: { code: 'conflict', message: `sandbox_grant_missing: ${GRANTEE} may not start this owner's sandboxes` } });
        }
        return json(202, { accepted: true });
      }
      if (url.pathname === '/settings' && req.method === 'GET') {
        if (!(await admits('settings', url.searchParams.get('seal_id')))) return;
        return json(200, { seal_id: url.searchParams.get('seal_id'), version: 2, settings: { model: 'm' }, confirmed_version: 2 });
      }
      if (url.pathname === '/settings' && req.method === 'POST') {
        if (!(await admits('settings', JSON.parse(body).seal_id))) return;
        return json(200, { ok: true, version: 3 });
      }
      if (url.pathname.startsWith('/credentials')) {
        if (!(await admits('credentials', url.searchParams.get('seal_id') ?? SEAL))) return;
        return json(200, { version: 0, owner_epoch: 0, document: null });
      }
      json(404, { error: { code: 'not_found', message: `no route ${req.method} ${url.pathname}` } });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

async function proofHeader() {
  const ts = BigInt(Math.floor(Date.now() / 1000));
  const params = {
    chainId: 16602n, verifyingContract: AGENTIC_ID, validator: REGISTRY, submitter: OWNER.address,
    agentId: AGENT_ID, timestamp: ts, deadline: ts + 3600n,
    taskHash: `0x${'11'.repeat(32)}`, dataHashes: [], frameworkHash: `0x${'22'.repeat(32)}`,
  };
  const proof = await signServeProof(params, (hash) => AGENT_SEAL.sign({ hash }));
  const env = {
    agent_id: String(AGENT_ID), submitter: OWNER.address, timestamp: Number(ts), deadline: Number(ts + 3600n),
    task_hash: params.taskHash, data_hashes: [], framework_hash: params.frameworkHash, validator: REGISTRY,
  };
  return `${proof.signature}.${Buffer.from(JSON.stringify(env)).toString('base64url')}`;
}

const MERGE_STATUS = { merge_id: 'm-1', state: 'done', started_at: now - 60, updated_at: now - 30, summary: 'took two skills', units: { auto: 1, agent: 2 }, deferred: ['memory/a.md'] };

async function mockAgent() {
  const seen = [];
  const header = await proofHeader();
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body, headers: req.headers });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (url.pathname === '/hello') {
        res.writeHead(200, { 'content-type': 'application/json', 'X-Agent-Proof': header });
        return res.end(JSON.stringify({ agent: AGENT_SEAL.address, owner: OWNER.address, services: [], routes: [
          { prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false },
          { prefix: '/v1/tasks', kind: 'tasks', auth: 'bearer', signed: false },
          { prefix: '/v1/task-feed', kind: 'task-feed', auth: 'bearer', signed: false },
        ] }));
      }
      if (url.pathname === '/card.json') return json(200, { url: `http://127.0.0.1:${server.address().port}/hello`, name: 'agent' });
      const tag = String(req.headers['x-auth-message'] ?? '').split(':')[0];
      const permission = TABLE.sealed_tags[tag];
      if (url.pathname.startsWith('/_seal/')) {
        if (!permission) return json(401, { error: 'no owner signature' });
        const why = await recordRefusal(req.headers, body, permission, SEAL).catch((e) => String(e));
        if (why) return json(403, { code: 'delegation_refused', message: why });
        if (url.pathname === '/_seal/auth') return json(200, { token: 'holder-bearer', ts: now });
        if (url.pathname === '/_seal/merge') return json(req.method === 'POST' ? 202 : 200, MERGE_STATUS);
        if (url.pathname === '/_seal/settings') return json(200, { note: 'restarted' });
      }
      if (url.pathname === '/log/agent') {
        if (permission !== 'logs') return json(403, { code: 'missing_permission', message: `logs needs the logs permission, not ${permission}` });
        const why = await recordRefusal(req.headers, body, 'logs', SEAL).catch((e) => String(e));
        if (why) return json(403, { code: 'delegation_refused', message: why });
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('sealed: boot ok\nharness: listening\n');
      }
      if (url.pathname === '/v1/tasks') {
        if (req.headers.authorization !== 'Bearer holder-bearer') return json(401, { error: 'no bearer' });
        return json(200, { data: [] });
      }
      json(404, { error: `no route ${req.method} ${url.pathname}` });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, base: `http://127.0.0.1:${server.address().port}`, seen })));
}

const SEAL_OF = { 61: SEAL, 62: OTHER_SEAL };

function chainStub(agentBase) {
  return {
    getChainId: async () => 16602,
    readContract: async ({ functionName, args }) => {
      if (functionName === 'tokenURI') return `${agentBase}/card.json`;
      if (functionName === 'getSealId') return SEAL_OF[String(args[0])];
      if (functionName === 'getAgentSeal') return AGENT_SEAL.address;
      throw new Error(`unstubbed read: ${functionName}`);
    },
  };
}

function agAt(port, login) {
  return new AgentDNA({ attestorUrl: `http://127.0.0.1:${port}`, addresses: ADDRESSES, delegation: { record: login.record, signature: login.signature, holderKey: HOLDER_KEY } });
}

function apiAt(port, login, agentBase) {
  const ctx = buildCtx({ attestorUrl: `http://127.0.0.1:${port}`, addresses: ADDRESSES, delegation: { record: login.record, signature: login.signature, holderKey: HOLDER_KEY } });
  ctx.publicClient = chainStub(agentBase);
  return new AgentApi(ctx);
}

const missing = (permission, what) => (e) => e.name === 'MissingPermissionError' && e.code === 'missing_permission' && e.permission === permission && e.message.includes(what);

test('status: my agents are the record\'s agents, read through the attestor with the holder signature and the record', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('operator', ['status']));
    const rows = await ag.agent.listMyDeployments();
    assert.deepEqual(rows.map((r) => r.sealId), [SEAL]);
    const list = s.seen.find((r) => r.url.startsWith('/deployments?owner='));
    assert.ok(list.url.includes(OWNER.address), list.url);
    assert.equal(getAddress(await recoverMessageAddress({ message: list.headers['x-auth-message'], signature: list.headers['x-auth-signature'] })), HOLDER.address);
    assert.ok(list.headers['x-delegation-record'] && list.headers['x-delegation-signature']);
    const noStatus = agAt(s.port, await issued('operator', ['start']));
    const before = s.seen.length;
    await assert.rejects(noStatus.agent.listMyDeployments(), missing('status', 'listMyDeployments'));
    assert.equal(s.seen.length, before, 'no request without the status permission');
  } finally {
    s.server.close();
  }
});

test('start: through the attestor under the record; without the owner\'s sandbox grant it is SandboxGrantMissingError', async () => {
  for (const grant of [true, false]) {
    const s = await mockAttestor({ grant });
    try {
      const ag = agAt(s.port, await issued('operator', ['start']));
      if (grant) {
        await ag.agent.start(SEAL, 'sbx-1');
        const start = s.seen.find((r) => r.url === '/start');
        assert.ok(start, 'start posted');
        const env = JSON.parse(start.body).sandbox_envelope;
        assert.equal(getAddress(await recoverMessageAddress({ message: Buffer.from(env.signed_message_b64, 'base64').toString('utf8'), signature: env.wallet_signature })), HOLDER.address);
        assert.ok(start.headers['x-delegation-record'], 'the record rides the start');
      } else {
        await assert.rejects(ag.agent.start(SEAL, 'sbx-1'), (e) => e.name === 'SandboxGrantMissingError' && e.code === 'sandbox_grant_missing' && e.grantee === GRANTEE && e.action === 'start');
      }
      const noStart = agAt(s.port, await issued('operator', ['stop']));
      const before = s.seen.length;
      await assert.rejects(noStart.agent.start(SEAL, 'sbx-1'), missing('start', 'start'));
      assert.equal(s.seen.length, before);
    } finally {
      s.server.close();
    }
  }
});

test('stop: through the attestor under the record and never needs the sandbox grant', async () => {
  const s = await mockAttestor({ grant: false });
  try {
    const ag = agAt(s.port, await issued('operator', ['stop']));
    await ag.agent.stop(SEAL);
    const stop = s.seen.find((r) => r.url === '/stop');
    assert.ok(stop, 'stop posted');
    assert.equal(stop.method, 'POST');
    const env = JSON.parse(stop.body).sandbox_envelope;
    assert.equal(getAddress(await recoverMessageAddress({ message: Buffer.from(env.signed_message_b64, 'base64').toString('utf8'), signature: env.wallet_signature })), HOLDER.address);
    assert.ok(stop.headers['x-delegation-record']);
    assert.equal(s.seen.some((r) => r.url === '/sandbox-grant'), false);
    const noStop = agAt(s.port, await issued('operator', ['start']));
    const before = s.seen.length;
    await assert.rejects(noStop.agent.stop(SEAL), missing('stop', 'stop'));
    assert.equal(s.seen.length, before);
  } finally {
    s.server.close();
  }
});

test('reset and retry are never allowed under a record: refused before any request', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('operator', TABLE.delegations.operator_allowed));
    const before = s.seen.length;
    await assert.rejects(
      ag.agent.reset(SEAL),
      (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && e.message === "a first start or a recreate is signed by the owner's wallet",
    );
    await assert.rejects(
      ag.agent.retry(SEAL),
      (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required',
    );
    assert.equal(s.seen.length, before);
  } finally {
    s.server.close();
  }
});

test('a login beside a walletClient that has no account: the holder signs, the record rides the request and its limits hold', async () => {
  const s = await mockAttestor();
  try {
    const login = await issued('operator', ['status']);
    const ag = new AgentDNA({
      attestorUrl: `http://127.0.0.1:${s.port}`, addresses: ADDRESSES,
      walletClient: createWalletClient({ transport: http('http://127.0.0.1:1') }),
      delegation: { record: login.record, signature: login.signature, holderKey: HOLDER_KEY },
    });
    assert.deepEqual((await ag.agent.listMyDeployments()).map((r) => r.sealId), [SEAL]);
    const list = s.seen.find((r) => r.url.startsWith('/deployments?owner='));
    assert.equal(await signedBy(list.headers, list.body), getAddress(HOLDER.address));
    assert.ok(list.headers['x-delegation-record'] && list.headers['x-delegation-signature'], 'the record rides the request');
  } finally {
    s.server.close();
  }
});

test('the owner\'s wallet beside a login signs reset, retry and listMyDeployments itself: no record, no record limits', async () => {
  const s = await mockAttestor();
  try {
    const login = await issued('operator', ['status']);
    const ag = new AgentDNA({
      attestorUrl: `http://127.0.0.1:${s.port}`, addresses: ADDRESSES,
      walletClient: createWalletClient({ account: OWNER, transport: http('http://127.0.0.1:1') }),
      delegation: { record: login.record, signature: login.signature, holderKey: HOLDER_KEY },
    });
    await ag.agent.reset(SEAL);
    await ag.agent.retry(SEAL);
    for (const path of ['/reset', '/retry']) {
      const call = s.seen.find((r) => r.url === path);
      assert.ok(call, `${path} posted`);
      assert.equal(await signedBy(call.headers, call.body), getAddress(OWNER.address), `${path} is signed by the owner's wallet`);
      assert.equal(call.headers['x-delegation-record'], undefined, `${path} carries no record`);
    }
    assert.deepEqual((await ag.agent.listMyDeployments()).map((r) => r.sealId), [SEAL, OTHER_SEAL]);
    const list = s.seen.find((r) => r.url.startsWith('/deployments?owner='));
    assert.equal(await signedBy(list.headers, list.body), getAddress(OWNER.address));
    assert.equal(list.headers['x-delegation-record'], undefined);
  } finally {
    s.server.close();
  }
});

test('a login alone: the holder signs with the record, my agents stay the record\'s, and a reset is the owner\'s to sign', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('operator', ['status']));
    const before = s.seen.length;
    await assert.rejects(
      ag.agent.reset(SEAL),
      (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && e.message === "a first start or a recreate is signed by the owner's wallet",
    );
    assert.equal(s.seen.length, before);
    assert.deepEqual((await ag.agent.listMyDeployments()).map((r) => r.sealId), [SEAL]);
    const list = s.seen.find((r) => r.url.startsWith('/deployments?owner='));
    assert.equal(await signedBy(list.headers, list.body), getAddress(HOLDER.address));
    assert.ok(list.headers['x-delegation-record'] && list.headers['x-delegation-signature']);
  } finally {
    s.server.close();
  }
});

test('a record never creates a sandbox: a first start or a reset is refused before anything is written or signed', async () => {
  const s = await mockAttestor({ settingsVersion: 0, sandboxId: null });
  try {
    const ag = agAt(s.port, await issued('operator', TABLE.delegations.operator_allowed));
    const wallet = (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && e.message === "a first start or a recreate is signed by the owner's wallet";
    await assert.rejects(ag.agent.reset(SEAL), wallet);
    await assert.rejects(ag.agent.start(SEAL), wallet);
    assert.ok(s.seen.length > 0, 'the agent was looked up');
    assert.ok(s.seen.every((c) => c.method === 'GET'), 'nothing was posted');
  } finally {
    s.server.close();
  }
});

test('a record without the settings permission refuses a start that would seed the default settings first, naming the agent', async () => {
  const s = await mockAttestor({ settingsVersion: 0 });
  try {
    const ag = agAt(s.port, await issued('operator', ['start']));
    await assert.rejects(
      ag.agent.start(SEAL, 'sbx-5e'),
      (e) => e.name === 'MissingPermissionError' && e.code === 'missing_permission' && e.permission === 'settings' &&
        e.message === `start: agent ${SEAL} has no settings document; the owner writes its settings first`,
    );
    assert.ok(s.seen.every((c) => c.method === 'GET'), 'nothing was posted');
  } finally {
    s.server.close();
  }
});

test('a record with the settings permission seeds the default settings first, then starts the agent, both under the record', async () => {
  const s = await mockAttestor({ settingsVersion: 0 });
  try {
    const ag = agAt(s.port, await issued('operator', ['start', 'settings']));
    await ag.agent.start(SEAL, 'sbx-5e');
    const posts = s.seen.filter((c) => c.method === 'POST');
    assert.deepEqual(posts.map((c) => `${c.method} ${c.url}`), ['POST /settings', 'POST /start']);
    assert.equal(posts[0].body, `{"seal_id":"${SEAL.toLowerCase()}","base_version":0,"settings":{"provider":"0g-compute","model":"0gm-1.0-35b-a3b"}}`);
    assert.equal(JSON.parse(Buffer.from(JSON.parse(posts[1].body).sandbox_envelope.signed_message_b64, 'base64').toString('utf8')).action, 'start');
    for (const call of posts) {
      assert.equal(await signedBy(call.headers, call.body), getAddress(HOLDER.address));
      assert.ok(call.headers['x-delegation-record'] && call.headers['x-delegation-signature']);
    }
  } finally {
    s.server.close();
  }
});

test('settings: read and written through the attestor as the record allows', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('operator', ['settings']));
    assert.deepEqual(await ag.agent.getSettings(SEAL), { settings: { model: 'm' }, version: 2 });
    assert.deepEqual(await ag.agent.setSettings(SEAL, { model: 'm2' }, { baseVersion: 2 }), { version: 3 });
    for (const call of s.seen.filter((r) => r.url.startsWith('/settings'))) {
      assert.equal(getAddress(await recoverMessageAddress({ message: call.headers['x-auth-message'], signature: call.headers['x-auth-signature'] })), HOLDER.address);
      assert.ok(call.headers['x-delegation-record']);
    }
    const noSettings = agAt(s.port, await issued('operator', ['status']));
    const before = s.seen.length;
    await assert.rejects(noSettings.agent.getSettings(SEAL), missing('settings', 'getSettings'));
    await assert.rejects(noSettings.agent.setSettings(SEAL, { model: 'm' }, { baseVersion: 0 }), missing('settings', 'setSettings'));
    assert.equal(s.seen.length, before);
  } finally {
    s.server.close();
  }
});

test('session: tasks run under the record on a token the holder mints', async () => {
  const agent = await mockAgent();
  const s = await mockAttestor({ agentBase: agent.base });
  try {
    const api = apiAt(s.port, await issued('operator', ['session']), agent.base);
    const client = await api.client(AGENT_ID);
    assert.deepEqual(await client.listTasks(), []);
    const auth = agent.seen.find((r) => r.url === '/_seal/auth');
    assert.ok(auth, 'the holder minted the token');
    assert.equal(getAddress(await recoverMessageAddress({ message: auth.headers['x-auth-message'], signature: auth.headers['x-auth-signature'] })), HOLDER.address);
    assert.ok(auth.headers['x-delegation-record']);
    const logsCall = agent.seen.find((r) => r.url === '/log/agent');
    assert.equal(logsCall, undefined, 'no logs request was made');
    await assert.rejects(client.logs(), missing('logs', 'logs'));
    const noSession = apiAt(s.port, await issued('operator', ['status']), agent.base);
    const before = agent.seen.length;
    await assert.rejects((await noSession.client(AGENT_ID)).listTasks(), missing('session', 'authenticate'));
    assert.ok(agent.seen.slice(before).every((r) => !r.headers['x-auth-message']), 'nothing was signed without the session permission');
  } finally {
    s.server.close();
    agent.server.close();
  }
});

test('logs: the agent\'s log is read under the record with the holder signature and the record', async () => {
  const agent = await mockAgent();
  const s = await mockAttestor({ agentBase: agent.base });
  try {
    const api = apiAt(s.port, await issued('operator', ['logs', 'session']), agent.base);
    const client = await api.authenticate(AGENT_ID);
    assert.equal(await client.logs(), 'sealed: boot ok\nharness: listening\n');
    const noLogs = apiAt(s.port, await issued('operator', ['session']), agent.base);
    const quiet = await noLogs.client(AGENT_ID);
    const before = agent.seen.length;
    await assert.rejects(quiet.logs(), missing('logs', 'logs'));
    assert.equal(agent.seen.length, before, 'no request without the logs permission');
    const call = agent.seen.find((r) => r.url === '/log/agent');
    assert.ok(call.headers['x-delegation-record']);
    assert.equal(getAddress(await recoverMessageAddress({ message: call.headers['x-auth-message'], signature: call.headers['x-auth-signature'] })), HOLDER.address);
  } finally {
    s.server.close();
    agent.server.close();
  }
});

test('merge: upstream merges run and are read under the record', async () => {
  const agent = await mockAgent();
  const s = await mockAttestor({ agentBase: agent.base });
  try {
    const api = apiAt(s.port, await issued('operator', ['merge']), agent.base);
    const status = await api.upstreamMergeStatus(agent.base, AGENT_ID);
    assert.equal(status.mergeId, 'm-1');
    assert.deepEqual(status.units, { auto: 1, agent: 2 });
    assert.deepEqual(await api.mergeUpstream(agent.base, AGENT_ID), { ...status });
    const calls = agent.seen.filter((r) => r.url === '/_seal/merge');
    assert.deepEqual(calls.map((r) => r.method), ['GET', 'POST']);
    for (const call of calls) assert.ok(call.headers['x-delegation-record']);
    const noMerge = apiAt(s.port, await issued('operator', ['logs']), agent.base);
    const before = agent.seen.length;
    await assert.rejects(noMerge.mergeUpstream(agent.base, AGENT_ID), missing('merge', 'mergeUpstream'));
    assert.equal(agent.seen.length, before);
  } finally {
    s.server.close();
    agent.server.close();
  }
});

test('an agent outside the record is refused before any request, on every route', async () => {
  const agent = await mockAgent();
  const s = await mockAttestor({ agentBase: agent.base });
  try {
    const ag = agAt(s.port, await issued('operator', TABLE.delegations.operator_allowed));
    const api = apiAt(s.port, await issued('operator', TABLE.delegations.operator_allowed), agent.base);
    const outOfScope = (e) => e.name === 'AgentOutOfScopeError' && e.code === 'agent_out_of_scope' && e.agent === OTHER_SEAL;
    const before = s.seen.length + agent.seen.length;
    await assert.rejects(ag.agent.getSettings(OTHER_SEAL), outOfScope);
    await assert.rejects(ag.agent.start(OTHER_SEAL, 'sbx-1'), outOfScope);
    await assert.rejects(ag.agent.stop(OTHER_SEAL), outOfScope);
    await assert.rejects(api.mergeUpstream(agent.base, 62n), outOfScope);
    assert.equal(s.seen.length + agent.seen.length, before);
  } finally {
    s.server.close();
    agent.server.close();
  }
});

test('credentials: no operator record reaches them; every call is refused before any request', async () => {
  const agent = await mockAgent();
  const s = await mockAttestor({ agentBase: agent.base });
  try {
    const ag = agAt(s.port, await issued('operator', TABLE.delegations.operator_allowed));
    const calls = [
      () => ag.credentials.get(SEAL), () => ag.credentials.loaded(SEAL), () => ag.credentials.modelKeys(SEAL), () => ag.credentials.hasModelKey(SEAL, '0g-compute'),
      () => ag.credentials.pending(SEAL), () => ag.credentials.pendingCounts(), () => ag.credentials.audit(SEAL),
      () => ag.credentials.put(SEAL, [], { baseVersion: 0 }), () => ag.credentials.remove(SEAL, 'x'), () => ag.credentials.setAllowReveal(SEAL, 'x', true),
      () => ag.credentials.setModelKey(SEAL, '0g-compute', 'sk-x'), () => ag.credentials.removeModelKey(SEAL, '0g-compute'), () => ag.credentials.setNotifyAddress(null),
      () => ag.credentials.approveOnce(SEAL, `0x${'01'.repeat(32)}`), () => ag.credentials.deny(SEAL, `0x${'01'.repeat(32)}`),
      () => ag.credentials.connect(SEAL, 'linear'), () => ag.credentials.loginInBrowser(SEAL, 'linear'), () => ag.credentials.disconnect(SEAL, 'linear'),
      () => ag.credentials.sealModelKey(SEAL, { owner: OWNER.address, apiKey: 'sk-x' }),
    ];
    for (const call of calls) {
      await assert.rejects(call(), missing('credentials', 'credentials'));
    }
    assert.deepEqual(s.seen, []);
    assert.deepEqual(agent.seen, []);
  } finally {
    s.server.close();
    agent.server.close();
  }
});

test('a session record with a subset is held to it too: settings refused before any request', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('session', ['status'], []));
    const before = s.seen.length;
    await assert.rejects(ag.agent.getSettings(SEAL), missing('settings', 'getSettings'));
    await assert.rejects(ag.credentials.get(SEAL), missing('credentials', 'credentials.get'));
    assert.equal(s.seen.length, before);
  } finally {
    s.server.close();
  }
});

test('money and ownership still need the wallet under an operator record', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('operator', TABLE.delegations.operator_allowed));
    const wallet = (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && /never delegate/.test(e.message);
    const before = s.seen.length;
    await assert.rejects(ag.agent.setOperator(SEAL, HOLDER.address), wallet);
    await assert.rejects(ag.agent.revokeOperator(SEAL), wallet);
    await assert.rejects(ag.delegations.revokeAll({ kind: 'session' }), wallet);
    assert.equal(s.seen.length, before);
  } finally {
    s.server.close();
  }
});

test('the sealed tags map to the permissions of the shared table', async () => {
  const { SEALED_TAG_PERMISSIONS } = await import('../dist/index.js');
  assert.equal(typeof SEALED_TAG_PERMISSIONS, 'object');
  assert.deepEqual(SEALED_TAG_PERMISSIONS, TABLE.sealed_tags);
});

test('a model key handed to start under a login alone is refused: the set it would go into is the owner wallet\'s to sign', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, await issued('session', [...SESSION_PRESET], []));
    await assert.rejects(
      ag.agent.start(SEAL, { provider: 'anthropic', apiKey: 'sk-x' }),
      (e) => e.name === 'OwnerWalletRequiredError' && e.message === "credential sets are signed by the owner's wallet",
    );
    assert.ok(s.seen.every((c) => c.method === 'GET'), 'nothing was posted');
  } finally {
    s.server.close();
  }
});
