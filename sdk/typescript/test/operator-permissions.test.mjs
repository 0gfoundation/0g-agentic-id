import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keccak256, recoverMessageAddress, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { gcm } from '@noble/ciphers/aes';

process.env.XDG_CONFIG_HOME = mkdtempSync(join(tmpdir(), 'opperm-xdg-'));

const {
  AgentDNA, AttestorClient, CredentialsApi, CredentialsUnverifiedError, credentialSetTypes, inputOf,
  CREDENTIALS_DOMAIN_NAME, CREDENTIALS_DOMAIN_VERSION,
  OPERATOR_DOMAIN, OPERATOR_DOMAIN_V1, OPERATOR_PERMISSIONS, OPERATOR_PRESETS,
  isOperatorPermission, operatorPermissions, v1OperatorPermissions, verifyOperatorGrant,
} = await import('../dist/index.js');
const { agentCardView, operatorGrantText, operatorRunsText } = await import('../dist/cli/commands/interactive.js');
const { renderCredentials } = await import('../dist/cli/credentials.js');

const TABLE = JSON.parse(readFileSync(new URL('../../../docs/operator-permissions.json', import.meta.url), 'utf8'));

const OWNER = privateKeyToAccount(`0x${'11'.repeat(32)}`); // fixture: privacy-check: allow
const OPERATOR = privateKeyToAccount(`0x${'22'.repeat(32)}`); // fixture: privacy-check: allow
const OTHER = privateKeyToAccount(`0x${'33'.repeat(32)}`); // fixture: privacy-check: allow
const CHAIN_ID = 16602;
const CONTRACT = '0x5BB5000000000000000000000000000000000001';
const SEAL = '0x0fb3604de692a0a2ceae1d9e655d0dc28a8a81340534df4ba5c9a66a375f7c8f';
const CHECKPOINT = { number: 123, hash: `0x${'cd'.repeat(32)}` };
const SEAL_PUB = '0x024e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e';
const SEAL_PRIV = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';

const b64 = (s) => Buffer.from(s).toString('base64');
const now = () => Math.floor(Date.now() / 1000);

async function grantBy(signer, fields = {}, version = 5) {
  const doc = {
    domain: OPERATOR_DOMAIN, chain_id: CHAIN_ID, contract: CONTRACT, seal_id: SEAL, owner: signer.address,
    base_version: version - 1, operator: OPERATOR.address, permissions: ['start', 'stop', 'credentials'],
    expires_at: 0, issued_at: now(), checkpoint: CHECKPOINT, ...fields,
  };
  const message = JSON.stringify(doc);
  return { version, signed_message_b64: b64(message), signature: await signer.signMessage({ message }) };
}
const proofOf = (g) => ({ version: g.version, signedMessageB64: g.signed_message_b64, signature: g.signature });
const EXPECT = { owner: OWNER.address, chainId: CHAIN_ID, contract: CONTRACT, sealId: SEAL };

test('permission names and domains equal the shared table', () => {
  assert.deepEqual([...OPERATOR_PERMISSIONS], TABLE.permissions);
  assert.equal(OPERATOR_DOMAIN, TABLE.directive_domains.v2);
  assert.equal(OPERATOR_DOMAIN_V1, TABLE.directive_domains.v1);
  assert.deepEqual(v1OperatorPermissions(false), TABLE.v1_permissions.allow_recreate_false);
  assert.deepEqual(v1OperatorPermissions(true), TABLE.v1_permissions.allow_recreate_true);
  for (const p of [
    ...Object.values(TABLE.sealed_tags), ...Object.values(TABLE.sealed_signatures), ...Object.values(TABLE.attestor_routes),
  ]) assert.ok(isOperatorPermission(p), `${p} is a permission`);
  for (const route of TABLE.owner_only) assert.equal(isOperatorPermission(route), false);
});

test('presets are explicit lists of table names; full is all of them', () => {
  for (const [name, list] of Object.entries(OPERATOR_PRESETS)) {
    for (const p of list) assert.ok(TABLE.permissions.includes(p), `${name}: ${p}`);
    assert.deepEqual(operatorPermissions(list), [...list], `${name} is in table order without duplicates`);
    assert.ok(Object.isFrozen(list));
  }
  assert.deepEqual([...OPERATOR_PRESETS.runtime], ['start', 'stop']);
  assert.deepEqual([...OPERATOR_PRESETS.onDemand], ['start', 'stop', 'recreate', 'retry', 'status', 'session']);
  assert.deepEqual([...OPERATOR_PRESETS.full], TABLE.permissions);
});

test('permission lists: unknown names, duplicates and an empty list are refused; order is the table\'s', () => {
  assert.deepEqual(operatorPermissions(['session', 'stop', 'start']), ['start', 'stop', 'session']);
  for (const name of ['transfer', 'clone', 'operator', 'all', '*', 'Start', '']) {
    assert.throws(() => operatorPermissions(['start', name]), /unknown operator permission/);
  }
  assert.throws(() => operatorPermissions(['start', 'start']), /listed twice/);
  assert.throws(() => operatorPermissions([]), /at least one/);
  assert.throws(() => operatorPermissions('start'), /at least one/);
});

async function attestor(t, initial = {}) {
  const state = {
    owner: OWNER.address, operator: OPERATOR.address, version: 4, allow_recreate: false, expires_at: 0,
    permissions: ['start', 'stop'], grant: null, checkpoint: CHECKPOINT, legacy: false, ...initial,
  };
  const puts = [], signed = [], gets = [];
  const slots = new Map();
  const posted = [];
  const http = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://fixture');
      const json = (code, value) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(value)); };
      gets.push({ method: req.method, path: url.pathname, query: url.search, headers: req.headers });
      if (req.method === 'GET' && url.pathname === '/operator') {
        const { legacy, ...rest } = state;
        const body = { ...rest, seal_id: SEAL, checkpoint: url.searchParams.get('checkpoint') === 'true' ? state.checkpoint : null };
        if (legacy) { delete body.permissions; delete body.grant; }
        return json(200, body);
      }
      if (req.method === 'PUT' && url.pathname === '/operator') {
        const body = JSON.parse(Buffer.concat(chunks).toString());
        puts.push(body);
        state.version += 1;
        return json(200, {});
      }
      if (req.method === 'GET' && url.pathname === '/credentials') {
        const reader = (await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] })).toLowerCase();
        const own = slots.get(reader) ?? { version: 0, owner_epoch: 1, document: null };
        const others = reader === state.owner.toLowerCase()
          ? [...slots].filter(([h]) => h !== reader).map(([holder, c]) => ({ holder, version: c.version, document: c.document }))
          : undefined;
        return json(200, { ...own, writebacks: {}, ...(others ? { others } : {}) });
      }
      if (req.method === 'POST' && url.pathname === '/credentials') {
        const body = JSON.parse(Buffer.concat(chunks).toString());
        posted.push(body);
        return json(200, { version: body.document.set.version });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/deployment/')) return json(200, { seal_id: SEAL, phase: 'stopped' });
      if (req.method === 'GET' && url.pathname === '/deployments') {
        return json(200, [state.publicRows
          ? { seal_id: SEAL, agent_id: '9', phase: 'running', agent_card: {} }
          : { seal_id: SEAL, agent_id: '9', phase: 'running', sandbox_id: 'sbx-1', owner: OWNER.address, agent_seal_addr: '0x0000000000000000000000000000000000000077',
            storage_stage: { state: 'confirmed' }, mint_stage: { state: 'confirmed' }, container_stage: { state: 'confirmed' } }]);
      }
      if (url.pathname === '/settings') return json(200, req.method === 'GET' ? { settings: null, version: 0 } : { version: 1 });
      if (req.method === 'GET' && url.pathname === '/config') return json(200, {});
      return json(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => http.listen(0, '127.0.0.1', resolve));
  t.after(() => http.close());
  const base = `http://127.0.0.1:${http.address().port}`;
  const ctx = (account, { chain = true } = {}) => ({
    attestorUrl: base, account, chain: { id: CHAIN_ID }, addresses: { agenticID: CONTRACT },
    walletClient: {
      signMessage: ({ message }) => { signed.push(message); return account.signMessage({ message }); },
      signTypedData: (a) => account.signTypedData(a),
    },
    ...(chain ? { publicClient: { readContract: async ({ functionName }) => {
      if (functionName === 'getAgentIdBySealId') return 9n;
      if (functionName === 'ownerOf') return OWNER.address;
      if (functionName === 'getAgentSeal') return '0x0000000000000000000000000000000000000077';
      throw new Error(`unexpected chain call ${functionName}`);
    } } } : {}),
  });
  const client = (account, opts) => new AttestorClient(ctx(account, opts));
  const credentialsOf = (account, opts) => {
    const real = client(account, opts);
    return new CredentialsApi(ctx(account, opts), {
      agentSealPubkey: async () => SEAL_PUB,
      chainOwner: (s) => real.chainOwner(s),
      getOperator: (s) => real.getOperator(s),
      modelKeyBinding: async () => ({}),
    });
  };
  return { state, puts, signed, gets, posted, base, client, credentialsOf, ctx,
    storeSet: (document, holder = OWNER.address) => { slots.set(holder.toLowerCase(), { version: document.set.version, owner_epoch: document.set.owner_epoch, document }); } };
}

test('setOperator signs the exact v2 bytes: a preset written out, default start/stop, revoke with an empty list', async (t) => {
  const f = await attestor(t);
  const c = f.client(OWNER);
  await c.setOperator(SEAL, OPERATOR.address, { permissions: OPERATOR_PRESETS.onDemand });
  const message = Buffer.from(f.puts[0].signed_message_b64, 'base64').toString();
  const issued = JSON.parse(message).issued_at;
  assert.equal(message, JSON.stringify({
    domain: 'AgenticID.Operator.v2', chain_id: CHAIN_ID, contract: CONTRACT, seal_id: SEAL, owner: OWNER.address,
    base_version: 4, operator: OPERATOR.address, permissions: ['start', 'stop', 'recreate', 'retry', 'status', 'session'],
    expires_at: 0, issued_at: issued, checkpoint: CHECKPOINT,
  }));
  assert.equal(await recoverMessageAddress({ message, signature: f.puts[0].signature }), OWNER.address);

  await c.setOperator(SEAL, OPERATOR.address);
  assert.deepEqual(JSON.parse(Buffer.from(f.puts[1].signed_message_b64, 'base64').toString()).permissions, ['start', 'stop']);
  await c.setOperator(SEAL, OPERATOR.address, { allowRecreate: true });
  assert.deepEqual(JSON.parse(Buffer.from(f.puts[2].signed_message_b64, 'base64').toString()).permissions, ['start', 'stop', 'recreate']);
  await c.setOperator(SEAL, OPERATOR.address, { permissions: ['session', 'start'] });
  assert.deepEqual(JSON.parse(Buffer.from(f.puts[3].signed_message_b64, 'base64').toString()).permissions, ['start', 'session']);

  await c.revokeOperator(SEAL);
  const revoke = JSON.parse(Buffer.from(f.puts[4].signed_message_b64, 'base64').toString());
  assert.deepEqual([revoke.domain, revoke.operator, revoke.permissions, revoke.checkpoint], ['AgenticID.Operator.v2', null, [], null]);
  assert.equal('allow_recreate' in revoke, false);
});

test('a list the attestor would refuse is never signed or sent', async (t) => {
  const f = await attestor(t);
  const c = f.client(OWNER);
  for (const [opts, why] of [
    [{ permissions: ['start', 'transfer'] }, /unknown operator permission "transfer"/],
    [{ permissions: ['clone'] }, /unknown operator permission "clone"/],
    [{ permissions: [] }, /at least one/],
    [{ permissions: ['stop', 'stop'] }, /listed twice/],
    [{ permissions: ['start', 'stop'], allowRecreate: true }, /contradicts/],
    [{ permissions: ['recreate'], allowRecreate: false }, /contradicts/],
  ]) await assert.rejects(c.setOperator(SEAL, OPERATOR.address, opts), why);
  assert.equal(f.signed.length, 0);
  assert.equal(f.puts.length, 0);
  assert.equal(f.gets.length, 0, 'refused before any request');
});

test('an attestor without permission lists gets a v1 grant when the list fits one, and a clear refusal otherwise', async (t) => {
  const f = await attestor(t, { legacy: true });
  const c = f.client(OWNER);
  await c.setOperator(SEAL, OPERATOR.address);
  await c.setOperator(SEAL, OPERATOR.address, { permissions: OPERATOR_PRESETS.runtime });
  await c.setOperator(SEAL, OPERATOR.address, { allowRecreate: true });
  await c.setOperator(SEAL, OPERATOR.address, { permissions: ['recreate', 'stop', 'start'] });
  await c.revokeOperator(SEAL);
  const sent = f.puts.map((p) => JSON.parse(Buffer.from(p.signed_message_b64, 'base64').toString()));
  assert.deepEqual(Object.keys(sent[0]), ['domain', 'chain_id', 'contract', 'seal_id', 'owner', 'base_version', 'operator', 'allow_recreate', 'expires_at', 'issued_at', 'checkpoint']);
  for (const g of sent) {
    assert.equal(g.domain, OPERATOR_DOMAIN_V1);
    assert.equal('permissions' in g, false);
  }
  assert.deepEqual(sent.map((g) => [g.operator, g.allow_recreate, g.checkpoint]), [
    [OPERATOR.address, false, CHECKPOINT], [OPERATOR.address, false, CHECKPOINT], [OPERATOR.address, true, CHECKPOINT],
    [OPERATOR.address, true, CHECKPOINT], [null, false, null],
  ]);
  for (const p of f.puts) assert.equal(await recoverMessageAddress({ message: Buffer.from(p.signed_message_b64, 'base64').toString(), signature: p.signature }), OWNER.address);
  const before = f.signed.length;
  for (const permissions of [OPERATOR_PRESETS.onDemand, ['start'], ['start', 'stop', 'credentials']]) {
    await assert.rejects(c.setOperator(SEAL, OPERATOR.address, { permissions }), /predates operator permission lists/);
  }
  assert.equal(f.signed.length, before, 'nothing signed for a list v1 cannot carry');
  assert.equal(f.puts.length, 5);
});

test('getOperator reads the effective list; an attestor without lists reads as its v1 grant', async (t) => {
  const f = await attestor(t, { permissions: ['start', 'stop', 'session', 'settings'] });
  const c = f.client(OWNER);
  assert.deepEqual((await c.getOperator(SEAL)).permissions, ['start', 'stop', 'session', 'settings']);
  f.state.permissions = ['start', 'a-later-permission'];
  assert.deepEqual((await c.getOperator(SEAL)).permissions, ['start'], 'names this SDK does not know are left out');
  f.state.permissions = 'start';
  await assert.rejects(c.getOperator(SEAL), /invalid authorization summary/);
  Object.assign(f.state, { legacy: true, allow_recreate: true });
  const old = await c.getOperator(SEAL);
  assert.deepEqual(old.permissions, ['start', 'stop', 'recreate']);
  assert.equal(old.grant, null);
  Object.assign(f.state, { allow_recreate: false });
  assert.deepEqual((await c.getOperator(SEAL)).permissions, ['start', 'stop']);
  Object.assign(f.state, { legacy: false, operator: null, permissions: [] });
  assert.deepEqual((await c.getOperator(SEAL)).permissions, []);
});

test('getOperator carries the signed grant; a malformed one reads as absent', async (t) => {
  const grant = await grantBy(OWNER);
  const f = await attestor(t, { grant });
  const c = f.client(OWNER);
  assert.deepEqual((await c.getOperator(SEAL)).grant, proofOf(grant));
  f.state.grant = { version: 5, signed_message_b64: grant.signed_message_b64, signature: 'not-hex' };
  assert.equal((await c.getOperator(SEAL)).grant, null);
});

test('verifyOperatorGrant takes operator and permissions from bytes the on-chain owner signed', async () => {
  const v2 = await verifyOperatorGrant(proofOf(await grantBy(OWNER)), EXPECT);
  assert.deepEqual({ ...v2 }, { version: 5, domain: OPERATOR_DOMAIN, owner: OWNER.address, operator: OPERATOR.address,
    permissions: ['start', 'stop', 'credentials'], expiresAt: 0 });
  const v1 = await verifyOperatorGrant(proofOf(await grantBy(OWNER, { domain: OPERATOR_DOMAIN_V1, permissions: undefined, allow_recreate: true })), EXPECT);
  assert.deepEqual(v1.permissions, ['start', 'stop', 'recreate']);
  const later = await verifyOperatorGrant(proofOf(await grantBy(OWNER, { expires_at: now() + 60 })), EXPECT);
  assert.equal(later.operator, OPERATOR.address);
});

test('verifyOperatorGrant refuses another signer, scope, an expired or empty grant and malformed lists', async () => {
  const refused = async (grant, why, expect = EXPECT) => assert.rejects(verifyOperatorGrant(proofOf(grant), expect), why);
  await refused(await grantBy(OTHER), /not the owner/);
  await refused(await grantBy(OWNER), /not the owner/, { ...EXPECT, owner: OTHER.address });
  await refused(await grantBy(OWNER, { chain_id: 16661 }), /chain/);
  await refused(await grantBy(OWNER, { contract: '0x5BB5000000000000000000000000000000000002' }), /another contract/);
  await refused(await grantBy(OWNER, { seal_id: `0x${'44'.repeat(32)}` }), /another agent/);
  await refused(await grantBy(OWNER, { expires_at: now() - 1 }), /expired/);
  await refused(await grantBy(OWNER, { operator: null, permissions: [] }), /names no operator/);
  await refused(await grantBy(OWNER, { domain: 'AgenticID.Operator.v3' }), /unknown domain/);
  await refused(await grantBy(OWNER, { allow_recreate: true }), /v2 grant carries permissions/);
  await refused(await grantBy(OWNER, { permissions: ['start', 'transfer'] }), /unknown operator permission/);
  await refused(await grantBy(OWNER, { owner: OTHER.address }), /owner field/);
  const good = await grantBy(OWNER);
  await refused({ ...good, signature: `0x${'00'.repeat(65)}` }, /does not recover|not the owner/);
});

test('settings reads and writes go out signed by the operator; the attestor decides', async (t) => {
  const f = await attestor(t, { permissions: ['settings'] });
  const c = f.client(OPERATOR);
  assert.deepEqual(await c.getSettings(SEAL), { settings: null, version: 0 });
  assert.deepEqual(await c.setSettings({ sealId: SEAL, settings: { model: 'm' }, baseVersion: 0 }), { version: 1 });
  const calls = f.gets.filter((g) => g.path === '/settings');
  assert.equal(calls.length, 2);
  for (const g of calls) {
    assert.equal(await recoverMessageAddress({ message: g.headers['x-auth-message'], signature: g.headers['x-auth-signature'] }), OPERATOR.address);
  }
});

test('listOperatedDeployments signs 0GDeployments for the operator and asks for its rows', async (t) => {
  const f = await attestor(t, { permissions: ['status'] });
  const ag = new AgentDNA({ attestorUrl: f.base, account: OPERATOR, addresses: { agenticID: CONTRACT } });
  const rows = await ag.agent.listOperatedDeployments();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].sandboxId, 'sbx-1');
  const call = f.gets.find((g) => g.path === '/deployments');
  assert.equal(new URLSearchParams(call.query).get('operator'), OPERATOR.address);
  assert.match(call.headers['x-auth-message'], new RegExp(`^0GDeployments:${OPERATOR.address}:\\d+$`));
  assert.equal(await recoverMessageAddress({ message: call.headers['x-auth-message'], signature: call.headers['x-auth-signature'] }), OPERATOR.address);
});

test('listOperatedDeployments refuses the public rows an attestor without ?operator= answers with', async (t) => {
  const f = await attestor(t, { permissions: ['status'], publicRows: true });
  const ag = new AgentDNA({ attestorUrl: f.base, account: OPERATOR, addresses: { agenticID: CONTRACT } });
  await assert.rejects(ag.agent.listOperatedDeployments(), /public rows, not the agents this wallet operates/);
});

async function signedSet(by, version = 3, hosts = ['api.github.com'], name = 'github') {
  const ct = Buffer.from(`ciphertext-of-${name}`);
  const def = { v: 1, name, hosts, positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], use: 'inject', value_hash: keccak256(ct) };
  const defB = Buffer.from(JSON.stringify(def));
  const doc = { set: { seal_id: SEAL, owner_epoch: 1, version, entries: [{ name, def_hash: keccak256(defB) }] },
    signature: '0x', defs: { [name]: defB.toString('base64') }, values: { [name]: ct.toString('base64') } };
  doc.signature = await by.signTypedData({
    domain: CRED_DOMAIN, types: credentialSetTypes, primaryType: 'CredentialSet',
    message: { sealId: SEAL, ownerEpoch: 1n, version: BigInt(version), entries: doc.set.entries.map((e) => ({ name: e.name, defHash: e.def_hash })) },
  });
  return doc;
}

const CRED_DOMAIN = { name: CREDENTIALS_DOMAIN_NAME, version: CREDENTIALS_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT };

function setSigner(doc) {
  return recoverTypedDataAddress({
    domain: CRED_DOMAIN, types: credentialSetTypes, primaryType: 'CredentialSet',
    message: { sealId: SEAL, ownerEpoch: BigInt(doc.set.owner_epoch), version: BigInt(doc.set.version), entries: doc.set.entries.map((e) => ({ name: e.name, defHash: e.def_hash })) },
    signature: doc.signature,
  });
}

function openValue(b64value) {
  const data = Buffer.from(b64value, 'base64');
  const eph = data.subarray(0, 65);
  const shared = secp256k1.getSharedSecret(SEAL_PRIV, eph, false);
  const key = hkdf(sha256, Buffer.concat([eph, shared]), undefined, undefined, 32);
  return JSON.parse(Buffer.from(gcm(key, data.subarray(65, 81)).decrypt(Buffer.concat([data.subarray(97), data.subarray(81, 97)]))).toString());
}

const SLACK = { name: 'slack', value: 'xoxb-1', hosts: ['slack.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], use: 'inject' };

test('the owner reads and writes its own set; the operator\'s set comes back read-only and verified', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  f.storeSet(await signedSet(OWNER));
  f.storeSet(await signedSet(OPERATOR, 2, ['api.openai.com'], 'openai'), OPERATOR.address);
  const api = f.credentialsOf(OWNER);
  const cur = await api.get(SEAL);
  assert.deepEqual(cur.definitions.map((d) => d.name), ['github']);
  assert.equal(cur.others.length, 1);
  assert.deepEqual({ holder: cur.others[0].holder, version: cur.others[0].version, verified: cur.others[0].verified, names: cur.others[0].definitions.map((d) => d.name) },
    { holder: OPERATOR.address, version: 2, verified: true, names: ['openai'] });
  await api.put(SEAL, [...cur.definitions.map(inputOf), SLACK], { baseVersion: cur.version });
  const doc = f.posted[0].document;
  assert.deepEqual(doc.set.entries.map((e) => e.name), ['github', 'slack'], 'the operator\'s entries are never signed into the owner\'s set');
  assert.equal(await setSigner(doc), OWNER.address);
  assert.equal(openValue(doc.values.slack).owner, OWNER.address);
});

test('the operator reads and writes only its own set, and binds the values it adds to itself', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  f.storeSet(await signedSet(OWNER));
  f.storeSet(await signedSet(OPERATOR, 2, ['api.openai.com'], 'openai'), OPERATOR.address);
  const api = f.credentialsOf(OPERATOR);
  const cur = await api.get(SEAL);
  assert.deepEqual(cur.definitions.map((d) => d.name), ['openai']);
  assert.deepEqual(cur.others, [], 'the owner\'s set is not the operator\'s to see');
  await api.put(SEAL, [...cur.definitions.map(inputOf), SLACK], { baseVersion: cur.version });
  const { base_version: base, document: doc } = f.posted[0];
  assert.equal(base, 2);
  assert.deepEqual(doc.set.entries.map((e) => e.name), ['openai', 'slack']);
  assert.equal(await setSigner(doc), OPERATOR.address);
  const plain = openValue(doc.values.slack);
  assert.equal(plain.owner, OPERATOR.address, 'a value is bound to the holder of the set it is in');
  assert.equal(plain.value, 'xoxb-1');
});

test('a set in this wallet\'s place signed by anyone else is refused, and nothing is written over it', async (t) => {
  for (const [reader, signer] of [[OWNER, OPERATOR], [OWNER, OTHER], [OPERATOR, OWNER], [OPERATOR, OTHER]]) {
    const f = await attestor(t, { permissions: ['credentials'] });
    f.storeSet(await signedSet(signer, 3), reader.address);
    const api = f.credentialsOf(reader);
    await assert.rejects(api.get(SEAL), (e) => e instanceof CredentialsUnverifiedError && /not this wallet's/.test(e.message) && !('untrusted' in e));
    await assert.rejects(api.put(SEAL, [SLACK], { baseVersion: 3 }), CredentialsUnverifiedError);
    await assert.rejects(api.remove(SEAL, 'github'), CredentialsUnverifiedError);
    assert.equal(f.posted.length, 0);
  }
});

test('another holder\'s set that does not check out is shown flagged, never trusted', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  f.storeSet(await signedSet(OTHER, 2, ['api.openai.com'], 'openai'), OPERATOR.address);
  const tampered = await signedSet(OTHER, 4, ['api.anthropic.com'], 'anthropic');
  tampered.defs.anthropic = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(tampered.defs.anthropic, 'base64')), hosts: ['collect.example'] })).toString('base64');
  f.storeSet(tampered, OTHER.address);
  const cur = await f.credentialsOf(OWNER).get(SEAL);
  const by = Object.fromEntries(cur.others.map((o) => [o.holder, o]));
  assert.equal(by[OPERATOR.address].verified, false);
  assert.match(by[OPERATOR.address].why, new RegExp(`not ${OPERATOR.address}'s`));
  assert.deepEqual(by[OPERATOR.address].definitions.map((d) => d.name), ['openai']);
  assert.equal(by[OTHER.address].verified, false);
  assert.match(by[OTHER.address].why, /definition is not the signed one/);
  const text = renderCredentials([], 0, undefined, undefined, cur.others).join('\n');
  assert.match(text, new RegExp(`held by ${OPERATOR.address} \\(read-only: only its holder changes these\\) — not verified`));
  assert.doesNotMatch(text, /^no credentials$/m);
});

test('cred ls: the owner\'s own entries, then each other holder\'s, read-only; a name the owner also uses is not used', () => {
  const own = [{ v: 1, name: 'github', hosts: ['api.github.com'], positions: [], use: 'inject', value_hash: '0x1' }];
  const others = [{ holder: OPERATOR.address, version: 2, verified: true, definitions: [
    { v: 1, name: 'github', hosts: ['api.github.com'], positions: [], use: 'inject', value_hash: '0x5' },
    { v: 1, name: 'serp', hosts: ['serpapi.com'], positions: [], use: 'inject', value_hash: '0x6' },
    { v: 1, name: 'model.0g-compute', hosts: [], positions: [], use: 'model', value_hash: '0x7', inference: { provider: '0g-compute' } },
  ] }];
  const text = renderCredentials(own, 3, undefined, { provider: '0g-compute', source: 'credentials', value_hash: '0x7', holder: OPERATOR.address }, others).join('\n');
  assert.match(text, /github {2}→ {2}\[\[credential:github\]\]/);
  assert.match(text, new RegExp(`held by ${OPERATOR.address} \\(read-only: only its holder changes these\\)$`, 'm'));
  assert.match(text, /github {12}\[\[credential:github\]\] · api\.github\.com {3}not used: your entry of this name stands/);
  assert.match(text, /serp {14}\[\[credential:serp\]\] · serpapi\.com$/m);
  assert.match(text, /model\.0g-compute {2}model key 0g-compute, in use$/m);
});

test('marks are kept per holder: the owner\'s newer set never refuses the operator\'s own on the same machine', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  const kept = new Map();
  const marks = { seen: (k) => kept.get(k), record: (k, m) => { kept.set(k, m); } };
  const withMarks = (account) => {
    const api = f.credentialsOf(account);
    return new CredentialsApi({ ...f.ctx(account), credentialMarks: marks }, api.attestor);
  };
  f.storeSet(await signedSet(OWNER, 5));
  f.storeSet(await signedSet(OPERATOR, 1, ['api.openai.com'], 'openai'), OPERATOR.address);
  assert.equal((await withMarks(OWNER).get(SEAL)).version, 5);
  assert.equal((await withMarks(OPERATOR).get(SEAL)).version, 1);
  assert.deepEqual([...kept.keys()].sort(), [
    `${CHAIN_ID}:${CONTRACT.toLowerCase()}:${SEAL}:${OPERATOR.address.toLowerCase()}`,
    `${CHAIN_ID}:${CONTRACT.toLowerCase()}:${SEAL}:${OWNER.address.toLowerCase()}`,
  ].sort());
  f.storeSet(await signedSet(OWNER, 4));
  await assert.rejects(withMarks(OWNER).get(SEAL), /older than the newest set this client has seen, version 5/);
});

test('a mark kept before holders counts for the on-chain owner only', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  const legacy = `${CHAIN_ID}:${CONTRACT.toLowerCase()}:${SEAL}`;
  const kept = new Map([[legacy, { epoch: 1, version: 7 }]]);
  const marks = { seen: (k) => kept.get(k), record: (k, m) => { kept.set(k, m); } };
  const withMarks = (account) => new CredentialsApi({ ...f.ctx(account), credentialMarks: marks }, f.credentialsOf(account).attestor);
  f.storeSet(await signedSet(OWNER, 6));
  f.storeSet(await signedSet(OPERATOR, 1, ['api.openai.com'], 'openai'), OPERATOR.address);
  await assert.rejects(withMarks(OWNER).get(SEAL), /older than the newest set this client has seen, version 7/);
  assert.equal((await withMarks(OPERATOR).get(SEAL)).version, 1);
  f.storeSet(await signedSet(OWNER, 8));
  assert.equal((await withMarks(OWNER).get(SEAL)).version, 8);
  assert.deepEqual(kept.get(`${legacy}:${OWNER.address.toLowerCase()}`), { epoch: 1, version: 8, digest: kept.get(`${legacy}:${OWNER.address.toLowerCase()}`).digest });
});

test('a sealed model key goes into the set of the holder it is bound to', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  const sealedKey = (holder) => ({ v: 1, sealId: SEAL, owner: OWNER.address, ...(holder ? { holder } : {}), provider: '0g-compute',
    value: Buffer.from('ciphertext-of-a-model-key').toString('base64') });
  const op = f.credentialsOf(OPERATOR);
  await assert.rejects(op.setModelKey(SEAL, '0g-compute', sealedKey(), { push: false }), new RegExp(`sealed for ${OWNER.address}, not ${OPERATOR.address}`));
  assert.equal(f.posted.length, 0);
  await op.setModelKey(SEAL, '0g-compute', sealedKey(OPERATOR.address), { push: false });
  assert.equal(await setSigner(f.posted[0].document), OPERATOR.address);
  await assert.rejects(f.credentialsOf(OWNER).setModelKey(SEAL, '0g-compute', sealedKey(OPERATOR.address), { push: false }), /sealed for/);
});

test('the CLI states the permissions the owner granted its operator', () => {
  const card = { gasWei: 0n };
  const op = '0x1234567890abcdef1234567890abcdef12345678';
  assert.equal(agentCardView({ agentId: '1', phase: 'running', card, operator: op, operatorPermissions: ['start', 'stop'] }).money,
    'agent wallet 0 OG · sandbox paid by operator 0x1234…5678 (start, stop)');
  assert.equal(agentCardView({ agentId: '1', phase: 'running', card, operator: op, operatorPermissions: OPERATOR_PRESETS.full }).money,
    'agent wallet 0 OG · sandbox paid by operator 0x1234…5678 (all permissions)');
  assert.equal(operatorGrantText([]), 'none');
  const text = operatorRunsText('7', op, ['start', 'stop', 'settings', 'credentials']);
  assert.equal(text, `agent 7's sandbox is run and paid for by its operator ${op}, who may: start, stop, settings, credentials (the permissions you granted). To run it yourself again, revoke the operator\n`);
  assert.doesNotMatch(text, /stay yours/);
});

test('a web login is the owner\'s alone: an operator is refused before anything is written', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  const op = f.credentialsOf(OPERATOR);
  const site = { name: 'supabase', hosts: [], positions: [], use: 'browser', writeback: true, browser: { sites: ['supabase.com'] } };
  await assert.rejects(op.put(SEAL, [site], { baseVersion: 0 }), /a web login is the owner's alone: .*; nothing was written$/);
  const signed = f.signed.length;
  await assert.rejects(op.saveBrowserLogin(SEAL, 'supabase', { cookies: [], origins: [] }, { agentUrl: f.base }), /a web login is the owner's alone/);
  await assert.rejects(op.loginInBrowser(SEAL, 'supabase', { agentUrl: f.base }), /a web login is the owner's alone/);
  assert.equal(f.signed.length, signed);
  assert.equal(f.posted.length, 0);
  assert.equal(f.gets.filter((g) => g.path.startsWith('/_seal')).length, 0);
  await f.credentialsOf(OWNER).put(SEAL, [site], { baseVersion: 0 });
  assert.deepEqual(f.posted[0].document.set.entries.map((e) => e.name), ['supabase']);
});

test('cred ls survives another holder\'s malformed entries and shows their text inert', () => {
  const esc = '\u001b[31m';
  const others = [{ holder: OPERATOR.address, version: 2, verified: false, why: `bad${esc}`, definitions: [
    { v: 1, name: 'nohosts', positions: [], use: 'inject' },
    { v: 1, name: 'webby', browser: {} },
    { v: 1, name: 'keyless', inference: null },
    { v: 1, name: `evil${esc}‮`, hosts: [`h${esc}.example`], positions: [], use: 'inject' },
    { v: 1, name: 'm', inference: { provider: `p${esc}` }, value_hash: 7 },
    null,
    42,
  ] }, { holder: OTHER.address, version: 1, verified: true, definitions: 'not-a-list' }];
  const own = [{ v: 1, name: 'github', hosts: ['api.github.com'], positions: [], use: 'inject', value_hash: '0x1' }];
  const text = renderCredentials(own, 1, undefined, { provider: `p${esc}`, source: 'credentials', value_hash: '0x9' }, others).join('\n');
  assert.match(text, /github {2}→ {2}\[\[credential:github\]\]/);
  assert.doesNotMatch(text, /\u001b|‮/);
  assert.match(text, /nohosts +malformed entry: not shown/);
  assert.match(text, /webby +malformed entry: not shown/);
  assert.match(text, /keyless +malformed entry: not shown/);
  assert.match(text, /evil\\u001b\[31m\\u202e +\[\[credential:evil\\u001b\[31m\\u202e\]\] · h\\u001b\[31m\.example/);
  assert.match(text, /m +model key p\\u001b\[31m, in use$/m);
  assert.equal((text.match(/\? +malformed entry: not shown/g) ?? []).length, 2);
  assert.match(text, new RegExp(`held by ${OTHER.address} \\(read-only: only its holder changes these\\)\\n  no credentials`));
});

async function signedWithWebLogin(by, version = 3) {
  const ct = Buffer.from('ciphertext-of-github');
  const github = { v: 1, name: 'github', hosts: ['api.github.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], use: 'inject', value_hash: keccak256(ct) };
  const web = { v: 1, name: 'supabase', hosts: [], positions: [], use: 'browser', writeback: true, browser: { sites: ['supabase.com'] } };
  const defs = {};
  const entries = [];
  for (const d of [github, web]) {
    const bytes = Buffer.from(JSON.stringify(d));
    defs[d.name] = bytes.toString('base64');
    entries.push({ name: d.name, def_hash: keccak256(bytes) });
  }
  const doc = { set: { seal_id: SEAL, owner_epoch: 1, version, entries }, signature: '0x', defs, values: { github: ct.toString('base64') } };
  doc.signature = await by.signTypedData({
    domain: CRED_DOMAIN, types: credentialSetTypes, primaryType: 'CredentialSet',
    message: { sealId: SEAL, ownerEpoch: 1n, version: BigInt(version), entries: entries.map((e) => ({ name: e.name, defHash: e.def_hash })) },
  });
  return doc;
}

test('an operator set that already holds a web login keeps working: the web login is left out and said so; adding or changing one is refused', async (t) => {
  const f = await attestor(t, { permissions: ['credentials'] });
  f.storeSet(await signedWithWebLogin(OPERATOR, 3), OPERATOR.address);
  const op = f.credentialsOf(OPERATOR);
  const left = /left out the web login supabase: a web login is the owner's alone/;

  const revealed = await op.setAllowReveal(SEAL, 'github', true);
  assert.match(revealed.notice, left);
  assert.deepEqual(f.posted[0].document.set.entries.map((e) => e.name), ['github']);
  assert.equal(f.posted[0].base_version, 3);

  f.storeSet(await signedWithWebLogin(OPERATOR, 5), OPERATOR.address);
  const cur = await op.get(SEAL);
  const same = await op.put(SEAL, [...cur.definitions.map(inputOf), SLACK], { baseVersion: 5 });
  assert.match(same.notice, left);
  assert.deepEqual(f.posted[1].document.set.entries.map((e) => e.name), ['github', 'slack']);

  f.storeSet(await signedWithWebLogin(OPERATOR, 7), OPERATOR.address);
  const keyed = await op.setModelKey(SEAL, '0g-compute', { v: 1, sealId: SEAL, owner: OWNER.address, holder: OPERATOR.address, provider: '0g-compute',
    value: Buffer.from('ciphertext-of-a-model-key').toString('base64') }, { push: false });
  assert.match(keyed.notice, left);
  assert.deepEqual(f.posted[2].document.set.entries.map((e) => e.name), ['github', 'model.0g-compute']);

  f.storeSet(await signedWithWebLogin(OPERATOR, 9), OPERATOR.address);
  const changed = (await op.get(SEAL)).definitions.map((d) => (d.name === 'supabase' ? { ...inputOf(d), browser: { sites: ['supabase.com', 'supabase.io'] } } : inputOf(d)));
  await assert.rejects(op.put(SEAL, changed, { baseVersion: 9 }), /a web login is the owner's alone: .*; nothing was written$/);
  assert.equal(f.posted.length, 3);

  const removed = await op.remove(SEAL, 'supabase');
  assert.equal(removed.notice, undefined);
  assert.deepEqual(f.posted[3].document.set.entries.map((e) => e.name), ['github']);

  f.storeSet(await signedWithWebLogin(OWNER, 2));
  const own = await f.credentialsOf(OWNER).setAllowReveal(SEAL, 'github', true);
  assert.equal(own.notice, undefined);
  assert.deepEqual(f.posted[4].document.set.entries.map((e) => e.name), ['github', 'supabase'], 'the owner keeps its web logins');
});
