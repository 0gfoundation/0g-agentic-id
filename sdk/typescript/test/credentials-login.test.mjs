// The owner's credentials under a browser login: a session record signs the
// reads and the agent routes as every other login request, and only the
// owner's wallet signs a credential set.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { keccak256, recoverTypedDataAddress, getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { gcm } from '@noble/ciphers/aes';
import {
  CredentialsApi, CredentialsUnverifiedError, credentialSetTypes, approvalTypes, CREDENTIALS_DOMAIN_NAME, CREDENTIALS_DOMAIN_VERSION,
  delegationTypedData, parseDelegationRecord, checkDelegation, SESSION_PRESET, CREDENTIAL_SETS_WALLET_MESSAGE,
} from '../dist/index.js';
import { buildCtx } from '../dist/context.js';

const SEAL_PRIV = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const SEAL_PUB = '0x024e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e';
const SEAL_ID = '0x0fb3604de692a0a2ceae1d9e655d0dc28a8a81340534df4ba5c9a66a375f7c8f';
const CHAIN_ID = 16602;
const CONTRACT = '0x5BB5000000000000000000000000000000000001';
const OWNER = privateKeyToAccount('0x' + '11'.repeat(32));
const STRANGER = privateKeyToAccount('0x' + 'ee'.repeat(32));
const HOLDER_KEY = `0x${'cd'.repeat(32)}`;
const HOLDER = privateKeyToAccount(HOLDER_KEY);
const DELEGATION_DOMAIN = { chainId: CHAIN_ID, contract: CONTRACT };
const AGENT_SEAL = `0x${'a1'.repeat(20)}`;
const SET_DOMAIN = { name: CREDENTIALS_DOMAIN_NAME, version: CREDENTIALS_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT };
const now = Math.floor(Date.now() / 1000);
const WALLET_MESSAGE = "credential sets are signed by the owner's wallet";
assert.equal(CREDENTIAL_SETS_WALLET_MESSAGE, WALLET_MESSAGE);

async function login(permissions = [...SESSION_PRESET], signer = OWNER) {
  const raw = { owner: OWNER.address, holder: HOLDER.address, kind: 'session', agents: [], permissions, expires_at: now + 3600, issued_at: now, id: `0x${'55'.repeat(32)}` };
  return { record: parseDelegationRecord(raw), signature: await signer.signTypedData(delegationTypedData(raw, DELEGATION_DOMAIN)) };
}

async function signed(doc, signer = OWNER) {
  doc.signature = await signer.signTypedData({
    domain: SET_DOMAIN, types: credentialSetTypes, primaryType: 'CredentialSet',
    message: { sealId: doc.set.seal_id, ownerEpoch: BigInt(doc.set.owner_epoch), version: BigInt(doc.set.version), entries: doc.set.entries.map((e) => ({ name: e.name, defHash: e.def_hash })) },
  });
  return doc;
}

async function storedSet(defs, signer = OWNER) {
  const doc = { set: { seal_id: SEAL_ID, owner_epoch: 5, version: 3, entries: [] }, signature: '0x', defs: {}, values: {} };
  for (const d of defs) {
    const ct = Buffer.from(`ciphertext-of-${d.name}`);
    const def = { v: 1, hosts: [], positions: [], use: 'inject', ...d, value_hash: keccak256(ct) };
    const raw = Buffer.from(JSON.stringify(def));
    doc.defs[d.name] = raw.toString('base64');
    if (d.inference) doc.values[d.name] = ct.toString('base64');
    doc.set.entries.push({ name: d.name, def_hash: keccak256(raw) });
  }
  return { version: 3, owner_epoch: 5, writebacks: {}, document: await signed(doc, signer) };
}

const DEFS = [
  { name: 'linear', use: 'inject', hosts: ['mcp.linear.app'], mcp: { url: 'https://mcp.linear.app/mcp' } },
  { name: 'model.0g-compute', use: 'model', inference: { provider: '0g-compute' } },
];

const PENDING = {
  auth_req_id: `0x${'a1'.repeat(32)}`, op: 'reveal', name: 'linear', params: { host: 'mcp.linear.app' },
  facts: { source: 'credentials', hosts: ['mcp.linear.app'] }, reason: 'to post an issue',
  request_digest: `0x${'b2'.repeat(32)}`, boot_id: `0x${'c3'.repeat(32)}`, created_at: now - 10, expires_at: now + 600, status: 'pending',
};

async function recordRefusal(headers, permission, sealId) {
  const b64 = headers['x-delegation-record'];
  const sig = headers['x-delegation-signature'];
  const signer = headers['x-auth-message'] ? getAddress(await recoverMessageAddressOf(headers['x-auth-message'], headers['x-auth-signature'])) : null;
  if (!b64 || !sig) return signer === OWNER.address ? null : 'neither owner-signed nor carrying a record';
  const record = parseDelegationRecord(JSON.parse(Buffer.from(b64, 'base64').toString('utf8')));
  const verdict = await checkDelegation(record, sig, DELEGATION_DOMAIN, signer, sealId ?? SEAL_ID, AGENT_SEAL, OWNER.address, 0, permission, Math.floor(Date.now() / 1000), () => false);
  return verdict.allow ? null : verdict.refusal;
}

async function recoverMessageAddressOf(message, signature) {
  const { recoverMessageAddress } = await import('viem');
  return recoverMessageAddress({ message, signature });
}

function open(data) {
  const bytes = Buffer.from(data, 'base64');
  const eph = bytes.subarray(0, 65);
  const nonce = bytes.subarray(65, 81);
  const tag = bytes.subarray(81, 97);
  const ct = bytes.subarray(97);
  const shared = secp256k1.getSharedSecret(SEAL_PRIV, eph, false);
  const key = hkdf(sha256, Buffer.concat([eph, shared]), undefined, undefined, 32);
  return JSON.parse(Buffer.from(gcm(key, nonce).decrypt(Buffer.concat([ct, tag]))).toString('utf8'));
}

async function stub({ stored, pending = [PENDING], session } = {}) {
  const seen = { attestor: [], agent: [] };
  let current = stored ?? await storedSet(DEFS);
  const agent = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      const headers = req.headers;
      const call = { method: req.method, url: req.url, body, headers };
      seen.agent.push(call);
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (!url.pathname.startsWith('/_seal/credentials')) return json(404, { error: 'no route' });
      const why = await recordRefusal(headers, 'credentials').catch((e) => String(e));
      if (why) return json(403, { code: 'delegation_refused', message: why });
      if (req.method === 'GET' && url.pathname === '/_seal/credentials') {
        return json(200, { version: current.version, entries: [{ name: 'linear', source: 'credentials', use: 'inject', hosts: ['mcp.linear.app'], logged_in_at: now - 5 }], model: { provider: '0g-compute', source: 'credentials', value_hash: keccak256(Buffer.from(`ciphertext-of-model.0g-compute`)) } });
      }
      if (req.method === 'POST' && url.pathname === '/_seal/credentials') return json(200, { ok: true });
      if (req.method === 'GET' && url.pathname === '/_seal/credentials/pending') return json(200, pending);
      if (req.method === 'GET' && url.pathname === '/_seal/credentials/audit') return json(200, [{ ts: new Date(now * 1000).toISOString(), op: 'reveal', names: ['linear'], host: 'mcp.linear.app', method: 'POST', result: 'ok' }]);
      if (req.method === 'POST' && url.pathname === '/_seal/credentials/login') return json(200, { authorize_url: 'https://auth.linear.app/authorize?state=s' });
      if (req.method === 'POST' && url.pathname === '/_seal/credentials/browser') return json(200, { name: JSON.parse(body).name, source: 'credentials', use: 'inject', hosts: ['linear.app'], sites: ['linear.app'], logged_in_at: now, saved_by: 'owner' });
      if (req.method === 'POST' && url.pathname === '/_seal/credentials/disconnect') return json(200, { revoked: true });
      if (req.method === 'POST' && url.pathname === '/_seal/credentials/decide') return json(200, { ok: true });
      json(404, { error: 'no route' });
    });
  });
  await new Promise((r) => agent.listen(0, '127.0.0.1', r));
  const agentBase = `http://127.0.0.1:${agent.address().port}`;
  const attestor = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      const headers = req.headers;
      const call = { method: req.method, url: req.url, body, headers };
      seen.attestor.push(call);
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      const signerOf = async () => (headers['x-auth-message'] ? getAddress(await recoverMessageAddressOf(headers['x-auth-message'], headers['x-auth-signature'])) : null);
      if (url.pathname === '/config') return json(200, { chain_id: CHAIN_ID });
      if (url.pathname === `/deployment/${SEAL_ID}`) return json(200, { phase: 'running', agent_card: { url: `${agentBase}/hello` } });
      if (req.method === 'GET' && url.pathname === '/credentials') {
        const why = await recordRefusal(headers, 'credentials', url.searchParams.get('seal_id')).catch((e) => String(e));
        if (why) return json(403, { error: { code: 'forbidden', message: why } });
        return json(200, current);
      }
      if (req.method === 'POST' && url.pathname === '/credentials') {
        const doc = JSON.parse(body).document;
        const setSigner = getAddress(await recoverTypedDataAddress({
          domain: SET_DOMAIN, types: credentialSetTypes, primaryType: 'CredentialSet',
          message: { sealId: doc.set.seal_id, ownerEpoch: BigInt(doc.set.owner_epoch), version: BigInt(doc.set.version), entries: doc.set.entries.map((e) => ({ name: e.name, defHash: e.def_hash })) },
          signature: doc.signature,
        }));
        if ((await signerOf()) !== OWNER.address || setSigner !== OWNER.address) {
          return json(403, { error: { code: 'owner_signature_required', message: "a credential set is signed by the agent's owner only" } });
        }
        current = { ...current, version: doc.set.version, document: doc };
        return json(200, { ok: true, version: doc.set.version });
      }
      if (req.method === 'GET' && url.pathname === '/credentials/pending') {
        const why = await recordRefusal(headers, 'credentials').catch((e) => String(e));
        if (why) return json(403, { error: { code: 'unauthorized', message: why } });
        const who = headers['x-auth-message'].split(':')[1];
        assert.equal(getAddress(who), OWNER.address, 'the pending message names the record owner');
        return json(200, [{ seal_id: SEAL_ID, agent_id: '61', pending: 1, updated_at: now }]);
      }
      if (url.pathname === '/credentials/notify' && req.method === 'GET') {
        const why = await recordRefusal(headers, 'credentials').catch((e) => String(e));
        if (why) return json(403, { error: { code: 'unauthorized', message: why } });
        assert.equal(getAddress(headers['x-auth-message'].split(':')[1]), OWNER.address, 'the notify message names the record owner');
        return json(200, { email: 'owner@example.org', enabled: true });
      }
      if (url.pathname === '/credentials/notify' && req.method === 'POST') {
        if ((await signerOf()) !== OWNER.address) return json(401, { error: { code: 'unauthorized', message: 'the notification address is the owner\'s own signature' } });
        return json(200, { email: JSON.parse(body).email, enabled: true });
      }
      json(404, { error: { code: 'not_found', message: 'no route' } });
    });
  });
  await new Promise((r) => attestor.listen(0, '127.0.0.1', r));
  const attestorUrl = `http://127.0.0.1:${attestor.address().port}`;
  const close = async () => {
    agent.closeAllConnections?.();
    attestor.closeAllConnections?.();
    agent.close();
    attestor.close();
  };
  return { seen, close, attestorUrl, current: () => current };
}

function api(s, session, extra = {}) {
  const ctx = buildCtx({ attestorUrl: s.attestorUrl, addresses: { agenticID: CONTRACT }, ...(session ? { delegation: { record: session.record, signature: session.signature, holderKey: HOLDER_KEY } } : {}), ...extra });
  const attestor = { agentSealPubkey: async () => SEAL_PUB, agentSealPubkeyFor: async () => SEAL_PUB, chainOwner: async () => OWNER.address, sealApiKey: async () => undefined };
  return new CredentialsApi(ctx, attestor);
}

const holderSigned = async (call) => {
  assert.ok(call.headers['x-auth-message'], `${call.method} ${call.url} is signed`);
  assert.equal(getAddress(await recoverMessageAddressOf(call.headers['x-auth-message'], call.headers['x-auth-signature'])), HOLDER.address, `${call.method} ${call.url} signed by the holder`);
  assert.ok(call.headers['x-delegation-record'] && call.headers['x-delegation-signature'], `${call.method} ${call.url} carries the record`);
};

test('under a session record the reads are holder-signed with the record and never ask the wallet', async () => {
  const s = await stub();
  try {
    const cred = api(s, await login());
    const got = await cred.get(SEAL_ID);
    assert.equal(got.version, 3);
    assert.deepEqual(got.definitions.map((d) => d.name), ['linear', 'model.0g-compute']);
    assert.ok(!('others' in got), 'no per-holder sets in the answer');
    const loaded = await cred.loaded(SEAL_ID);
    assert.equal(loaded.entries[0].name, 'linear');
    assert.deepEqual(await cred.modelKeys(SEAL_ID), { stored: [{ provider: '0g-compute', valueHash: keccak256(Buffer.from('ciphertext-of-model.0g-compute')) }], inUse: { provider: '0g-compute', source: 'credentials', value_hash: keccak256(Buffer.from('ciphertext-of-model.0g-compute')) } });
    assert.equal(await cred.hasModelKey(SEAL_ID, '0g-compute'), true);
    assert.equal(await cred.hasModelKey(SEAL_ID, 'anthropic'), false);
    assert.deepEqual(await cred.pending(SEAL_ID), [PENDING]);
    assert.deepEqual(await cred.pendingCounts(), [{ seal_id: SEAL_ID, agent_id: '61', pending: 1, updated_at: now }]);
    assert.equal((await cred.audit(SEAL_ID)).length, 1);
    assert.deepEqual(await cred.notifyAddress(), { email: 'owner@example.org', enabled: true });
    for (const call of [...s.seen.attestor.filter((c) => c.url.startsWith('/credentials')), ...s.seen.agent]) await holderSigned(call);
    assert.ok(s.seen.attestor.every((c) => c.method === 'GET'), 'a read only');
  } finally {
    await s.close();
  }
});

test('under the record a set is trusted only when the record\'s owner signed it', async () => {
  const stranger = await stub({ stored: await storedSet(DEFS, STRANGER) });
  try {
    await assert.rejects(api(stranger, await login()).get(SEAL_ID), (e) => e instanceof CredentialsUnverifiedError && /its signature is not this wallet's/.test(e.message));
    assert.equal(stranger.seen.attestor.filter((c) => c.url.startsWith('/credentials')).length, 1);
  } finally {
    await stranger.close();
  }
});

test('approveOnce signs the approval as the holder and deny refuses: both reach the agent with the record', async () => {
  const s = await stub();
  try {
    const cred = api(s, await login());
    await cred.approveOnce(SEAL_ID, PENDING.auth_req_id, { agentUrl: undefined });
    const decided = s.seen.agent.filter((c) => c.url === '/_seal/credentials/decide');
    assert.equal(decided.length, 1);
    const once = JSON.parse(decided[0].body);
    assert.equal(once.decision, 'once');
    assert.equal(getAddress(await recoverTypedDataAddress({ domain: SET_DOMAIN, types: approvalTypes, primaryType: 'Approval', message: { sealId: once.approval.seal_id, bootId: once.approval.boot_id, authReqId: once.approval.auth_req_id, requestDigest: once.approval.request_digest, expiresAt: BigInt(once.approval.expires_at) }, signature: once.signature })), HOLDER.address);
    await cred.deny(SEAL_ID, PENDING.auth_req_id);
    const denied = s.seen.agent.filter((c) => c.url === '/_seal/credentials/decide')[1];
    assert.deepEqual(JSON.parse(denied.body), { auth_req_id: PENDING.auth_req_id, decision: 'deny' });
    for (const call of s.seen.agent) await holderSigned(call);
  } finally {
    await s.close();
  }
});

test('connect, loginInBrowser and saveBrowserLogin run under the record; the browser login is sealed for the record\'s owner', async () => {
  const s = await stub();
  try {
    const cred = api(s, await login());
    assert.deepEqual(await cred.connect(SEAL_ID, 'linear'), { authorizeUrl: 'https://auth.linear.app/authorize?state=s' });
    assert.deepEqual(await cred.loginInBrowser(SEAL_ID, 'linear'), { standbyUrl: 'https://auth.linear.app/authorize?state=s' });
    const saved = await cred.saveBrowserLogin(SEAL_ID, 'linear', { cookies: [], origins: [] });
    assert.equal(saved.saved_by, 'owner');
    const sent = s.seen.agent.find((c) => c.url === '/_seal/credentials/browser');
    const plain = open(JSON.parse(sent.body).value);
    assert.deepEqual(plain, { v: 1, type: 'credential', owner: OWNER.address, seal_id: SEAL_ID, chain_id: CHAIN_ID, name: 'linear', value: JSON.stringify({ cookies: [], origins: [] }) });
    for (const call of s.seen.agent) await holderSigned(call);
  } finally {
    await s.close();
  }
});

test('disconnect under the record makes the agent forget the login; the entry stays in the owner\'s set', async () => {
  const s = await stub();
  try {
    const cred = api(s, await login());
    const out = await cred.disconnect(SEAL_ID, 'linear');
    assert.deepEqual(out, { version: 3, revoked: true, forgotten: true, removed: false });
    assert.ok(s.seen.agent.some((c) => c.url === '/_seal/credentials/disconnect'));
    assert.ok(s.seen.attestor.every((c) => c.method === 'GET'), 'the set was not written');
  } finally {
    await s.close();
  }
});

test('the writes need the owner\'s wallet: under the login alone each is refused with that message before any request', async () => {
  const s = await stub();
  try {
    const cred = api(s, await login());
    const needsWallet = (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && e.message === WALLET_MESSAGE;
    const writes = [
      () => cred.put(SEAL_ID, [{ name: 'github', hosts: ['api.github.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], use: 'inject', value: 'v' }], { baseVersion: 3 }),
      () => cred.remove(SEAL_ID, 'linear'),
      () => cred.setAllowReveal(SEAL_ID, 'linear', false),
      () => cred.setModelKey(SEAL_ID, '0g-compute', 'sk-x'),
      () => cred.removeModelKey(SEAL_ID, '0g-compute'),
      () => cred.sealModelKey(SEAL_ID, { owner: OWNER.address, apiKey: 'sk-x' }),
    ];
    for (const write of writes) await assert.rejects(write(), needsWallet);
    await assert.rejects(cred.setNotifyAddress(null), (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && /wallet/.test(e.message));
    assert.deepEqual(s.seen.attestor, []);
    assert.deepEqual(s.seen.agent, []);
  } finally {
    await s.close();
  }
});

test('with the wallet beside the record the writes are the owner\'s: wallet-signed request, wallet-signed set', async () => {
  const s = await stub();
  try {
    const session = await login();
    const walletClient = { signMessage: ({ message }) => OWNER.signMessage({ message }), signTypedData: (a) => OWNER.signTypedData(a) };
    const cred = api(s, session, { account: OWNER, walletClient });
    const out = await cred.put(SEAL_ID, [{ name: 'github', hosts: ['api.github.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], use: 'inject', value: 'v' }], { baseVersion: 3, agentUrl: `http://127.0.0.1:1` });
    assert.equal(out.version, 4);
    assert.ok(!('notice' in out));
    const post = s.seen.attestor.find((c) => c.method === 'POST');
    assert.equal(getAddress(await recoverMessageAddressOf(post.headers['x-auth-message'], post.headers['x-auth-signature'])), OWNER.address);
    assert.equal(post.headers['x-delegation-record'], undefined, 'a wallet-signed request carries no record');
    assert.ok(s.seen.attestor.every((c) => c.headers['x-delegation-record'] === undefined), 'nothing is holder-signed while the wallet is connected');
    assert.deepEqual(await cred.notifyAddress(), { email: 'owner@example.org', enabled: true });
    assert.deepEqual(await cred.setNotifyAddress(null), { email: null, enabled: true });
  } finally {
    await s.close();
  }
});

test('the per-holder model is gone: one mark per agent, no holder on a sealed key', async () => {
  const sdk = await import('../dist/index.js');
  assert.equal('HeldCredentialSet' in sdk, false);
  const marks = [];
  const s = await stub();
  try {
    const walletClient = { signMessage: ({ message }) => OWNER.signMessage({ message }), signTypedData: (a) => OWNER.signTypedData(a) };
    const credentialMarks = { seen: async () => undefined, record: async (key) => { marks.push(key); }, where: 'test marks' };
    const cred = api(s, await login(), { account: OWNER, walletClient, credentialMarks });
    await cred.get(SEAL_ID);
    const sealed = await cred.sealModelKey(SEAL_ID, { owner: OWNER.address, apiKey: 'sk-x' });
    assert.equal('holder' in sealed, false);
  } finally {
    await s.close();
  }
  assert.deepEqual(marks, [`${CHAIN_ID}:${CONTRACT.toLowerCase()}:${SEAL_ID}`]);
});
