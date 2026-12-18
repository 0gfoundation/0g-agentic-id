import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress, keccak256, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { readFile } from 'node:fs/promises';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-wire-xdg';

const { AgentDNA } = await import('../dist/index.js');

const VECTORS = JSON.parse(await readFile(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));
const WIRE = VECTORS.wire;
const REVOKE_HOLDER = WIRE.routes.find((r) => r.name === 'revoke_holder');
const REVOKE_OWNER = WIRE.routes.find((r) => r.name === 'revoke_owner');
const REVOKE_SESSIONS = WIRE.routes.find((r) => r.name === 'revoke_sessions');
const LIST_OWNER = WIRE.routes.find((r) => r.name === 'list_owner');
const REVOKED = WIRE.routes.find((r) => r.name === 'revoked');
assert.ok(REVOKE_HOLDER && REVOKE_OWNER && REVOKE_SESSIONS && LIST_OWNER && REVOKED, 'the wire section pins every route');

const vectorKey = (role) => keccak256(new TextEncoder().encode(`AgentDNA delegation ${role} test key`));
const OWNER = privateKeyToAccount(vectorKey('owner'));
const HOLDER = privateKeyToAccount(vectorKey('holder'));
assert.equal(OWNER.address, getAddress(VECTORS.keys.owner));
assert.equal(HOLDER.address, getAddress(VECTORS.keys.holder));

const LOGIN_RECORD = JSON.parse(Buffer.from(REVOKE_HOLDER.headers['X-Delegation-Record'], 'base64').toString('utf8'));
const ADDRESSES = {
  agenticID: '0x' + 'aa'.repeat(20),
  teeDataVerifier: '0x' + '01'.repeat(20),
  verifiedFeedback: '0x' + '02'.repeat(20),
};
const CONTRACT = ADDRESSES.agenticID;

function pinNow(t) {
  t.mock.timers.enable({ apis: ['Date'] });
  t.mock.timers.setTime(WIRE.now * 1000);
}

async function mockAttestor(responses) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      const answer = responses.find((r) => req.url.startsWith(r.match));
      if (!answer) {
        res.writeHead(404).end('{}');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(answer.json));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    seen,
    close: () => new Promise((resolve) => server.close(resolve)),
    port: server.address().port,
  };
}

const agAt = (port, config) => new AgentDNA({
  attestorUrl: `http://127.0.0.1:${port}`,
  addresses: ADDRESSES,
  ...config,
});

test('the pinned revoke example still names the holder the record expects', async () => {
  const signer = await recoverMessageAddress({
    message: REVOKE_HOLDER.headers['X-Auth-Message'],
    signature: REVOKE_HOLDER.headers['X-Auth-Signature'],
  });
  assert.equal(signer, getAddress(VECTORS.keys.holder));
  assert.equal(REVOKE_HOLDER.body.owner, getAddress(LOGIN_RECORD.owner));
  assert.equal(REVOKE_HOLDER.body.id, LOGIN_RECORD.id);
});

test('a login revoking itself reproduces the pinned holder-signed request byte for byte', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke', json: REVOKE_HOLDER.response }]);
  try {
    const ag = agAt(s.port, {
      delegation: { record: LOGIN_RECORD, signature: REVOKE_HOLDER.headers['X-Delegation-Signature'], holderKey: vectorKey('holder') },
    });
    await ag.delegations.revoke();
    const req = s.seen.find((r) => r.url === '/delegations/revoke');
    assert.ok(req, 'no revoke request reached the attestor');
    assert.equal(req.method, 'POST');
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegationRevoke:16602:${CONTRACT}:${getAddress(LOGIN_RECORD.owner)}:${LOGIN_RECORD.id}:${WIRE.now}`);
    assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), getAddress(VECTORS.keys.holder));
  } finally {
    await s.close();
  }
});

test('revoke by id reproduces the owner-signed request, chain and contract in the message', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke', json: REVOKE_OWNER.response }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await ag.delegations.revoke(LOGIN_RECORD.id);
    const req = s.seen.find((r) => r.url === '/delegations/revoke');
    assert.ok(req, 'no revoke request reached the attestor');
    assert.equal(req.method, 'POST');
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegationRevoke:16602:${CONTRACT}:${getAddress(LOGIN_RECORD.owner)}:${LOGIN_RECORD.id}:${WIRE.now}`);
    assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), getAddress(VECTORS.keys.owner));
  } finally {
    await s.close();
  }
});

test('sign out everywhere reproduces the revoke-all request for every session', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke-all', json: REVOKE_SESSIONS.response }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await ag.delegations.revokeAll({ kind: 'session' });
    const req = s.seen.find((r) => r.url === '/delegations/revoke-all');
    assert.ok(req, 'no revoke-all request reached the attestor');
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegationRevokeAll:16602:${CONTRACT}:${getAddress(OWNER.address)}:session:${WIRE.now}`);
    assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), OWNER.address);
    assert.deepEqual(JSON.parse(req.body), { owner: OWNER.address, kind: 'session' });
  } finally {
    await s.close();
  }
});

test('the owner-signed list reproduces the pinned list request byte for byte', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations?', json: LIST_OWNER.response }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    const listed = await ag.delegations.list(OWNER.address);
    const req = s.seen.find((r) => r.url.startsWith('/delegations?'));
    assert.ok(req, 'no list request reached the attestor');
    assert.equal(req.url, LIST_OWNER.path);
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegations:16602:${CONTRACT}:${getAddress(OWNER.address)}:${WIRE.now}`);
    assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), OWNER.address);
    assert.equal(listed.length, 1);
    assert.deepEqual(listed[0].record, LOGIN_RECORD);
    assert.equal(listed[0].state, 'active');
    assert.equal(listed[0].revokedAt, undefined);
  } finally {
    await s.close();
  }
});

test('list under the login is holder-signed over the record owner, its message pinned byte for byte', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations?', json: LIST_OWNER.response }]);
  try {
    const ag = agAt(s.port, {
      delegation: { record: LOGIN_RECORD, signature: REVOKE_HOLDER.headers['X-Delegation-Signature'], holderKey: vectorKey('holder') },
    });
    const listed = await ag.delegations.list();
    const req = s.seen.find((r) => r.url.startsWith('/delegations?'));
    assert.ok(req, 'no list request reached the attestor');
    assert.equal(req.url, LIST_OWNER.path);
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegations:16602:${CONTRACT}:${getAddress(LOGIN_RECORD.owner)}:${WIRE.now}`);
    assert.equal(
      await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] }),
      HOLDER.address,
    );
    assert.equal(listed[0].state, 'active');
  } finally {
    await s.close();
  }
});

test('the revoked pull is public: no auth headers, the pinned path, the pinned ids', async (t) => {
  const s = await mockAttestor([{ match: '/delegations/revoked', json: REVOKED.response }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    const revoked = await ag.delegations.revoked(0);
    const req = s.seen.find((r) => r.url.startsWith('/delegations/revoked'));
    assert.ok(req, 'no revoked pull reached the attestor');
    assert.equal(req.url, `/delegations/revoked?owner=${OWNER.address}&since=0`);
    assert.equal(req.headers['x-auth-message'], undefined);
    assert.equal(req.headers['x-auth-signature'], undefined);
    assert.deepEqual(revoked.ids, REVOKED.response.revoked);
    assert.equal(revoked.sessionCutoff, REVOKED.response.session_cutoff);
  } finally {
    await s.close();
  }
});
