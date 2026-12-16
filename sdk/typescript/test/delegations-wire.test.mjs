import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress, recoverMessageAddress } from 'viem';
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

const HOLDER = privateKeyToAccount('0x' + 'ef'.repeat(32));
const LOGIN_RECORD = JSON.parse(Buffer.from(REVOKE_HOLDER.headers['X-Delegation-Record'], 'base64').toString('utf8'));
const OWNER = privateKeyToAccount('0x' + 'cd'.repeat(32));
const ADDRESSES = {
  agenticID: '0x' + 'aa'.repeat(20),
  teeDataVerifier: '0x' + '01'.repeat(20),
  verifiedFeedback: '0x' + '02'.repeat(20),
};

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

const holderLogin = () => ({
  record: { ...LOGIN_RECORD, holder: HOLDER.address },
  signature: REVOKE_HOLDER.headers['X-Delegation-Signature'],
  holderKey: '0x' + 'ef'.repeat(32),
});

test('the pinned revoke example signs exactly the attestor message, by the vector holder', async () => {
  const signer = await recoverMessageAddress({
    message: REVOKE_HOLDER.headers['X-Auth-Message'],
    signature: REVOKE_HOLDER.headers['X-Auth-Signature'],
  });
  assert.equal(signer, getAddress(VECTORS.keys.holder));
  assert.equal(REVOKE_HOLDER.auth_message_format, '0GDelegationRevoke:<owner>:<id>:<unix-seconds>');
  assert.equal(REVOKE_HOLDER.body.owner, getAddress(LOGIN_RECORD.owner));
  assert.equal(REVOKE_HOLDER.body.id, LOGIN_RECORD.id);
});

test('a login revoking itself signs the record owner, not the holder, and sends {owner,id}', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke', json: REVOKE_HOLDER.response }]);
  try {
    const ag = agAt(s.port, { delegation: holderLogin() });
    await ag.delegations.revoke();
    const req = s.seen.find((r) => r.url === '/delegations/revoke');
    assert.ok(req, 'no revoke request reached the attestor');
    assert.equal(req.method, 'POST');
    assert.equal(req.headers['x-auth-message'], REVOKE_HOLDER.headers['X-Auth-Message']);
    const wireRecord = JSON.parse(Buffer.from(req.headers['x-delegation-record'], 'base64').toString('utf8'));
    assert.deepEqual(wireRecord, { ...LOGIN_RECORD, holder: HOLDER.address });
    assert.equal(req.body, JSON.stringify(REVOKE_HOLDER.body));
    assert.equal(
      await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] }),
      HOLDER.address,
    );
    const message = req.headers['x-auth-message'].split(':');
    assert.equal(message[0], '0GDelegationRevoke');
    assert.equal(message[1], getAddress(LOGIN_RECORD.owner));
  } finally {
    await s.close();
  }
});

test('revoke by id is owner-signed over record owner, id and timestamp, in that order', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke', json: REVOKE_OWNER.response }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await ag.delegations.revoke(LOGIN_RECORD.id);
    const req = s.seen.find((r) => r.url === '/delegations/revoke');
    assert.ok(req, 'no revoke request reached the attestor');
    const message = req.headers['x-auth-message'].split(':');
    assert.equal(message[0], '0GDelegationRevoke');
    assert.equal(message[1], OWNER.address);
    assert.equal(message[2], LOGIN_RECORD.id);
    assert.equal(Number(message[3]), WIRE.now);
    assert.equal(message.length, 4);
    assert.equal(
      await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] }),
      OWNER.address,
    );
    assert.deepEqual(JSON.parse(req.body), { owner: OWNER.address, id: LOGIN_RECORD.id });
  } finally {
    await s.close();
  }
});

test('sign out everywhere carries the attestor revoke-sessions message and the owner in the body', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke-sessions', json: REVOKE_SESSIONS.response }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await ag.delegations.revokeSessions();
    const req = s.seen.find((r) => r.url === '/delegations/revoke-sessions');
    assert.ok(req, 'no revoke-sessions request reached the attestor');
    const pinned = REVOKE_SESSIONS.headers['X-Auth-Message'].split(':');
    const message = req.headers['x-auth-message'].split(':');
    assert.equal(message[0], pinned[0]);
    assert.equal(message[0], '0GDelegationRevokeSessions');
    assert.equal(message[1], OWNER.address);
    assert.equal(Number(message[2]), WIRE.now);
    assert.equal(message.length, 3);
    assert.equal(
      await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] }),
      OWNER.address,
    );
    assert.deepEqual(JSON.parse(req.body), { owner: OWNER.address });
  } finally {
    await s.close();
  }
});

test('list under the login reproduces the pinned list request byte for byte and parses the pinned response', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations?', json: LIST_OWNER.response }]);
  try {
    const ag = agAt(s.port, { delegation: holderLogin() });
    const listed = await ag.delegations.list();
    const req = s.seen.find((r) => r.url.startsWith('/delegations?'));
    assert.ok(req, 'no list request reached the attestor');
    assert.equal(req.url, LIST_OWNER.path);
    assert.equal(req.headers['x-auth-message'], LIST_OWNER.headers['X-Auth-Message']);
    const wireRecord = JSON.parse(Buffer.from(req.headers['x-delegation-record'], 'base64').toString('utf8'));
    assert.deepEqual(wireRecord, { ...LOGIN_RECORD, holder: HOLDER.address });
    assert.equal(listed.length, 1);
    assert.deepEqual(listed[0].record, LOGIN_RECORD);
    assert.equal(listed[0].state, 'active');
    assert.equal(listed[0].revokedAt, undefined);
  } finally {
    await s.close();
  }
});

test('the owner-signed list request is pinned against the attestor example', async () => {
  const signer = await recoverMessageAddress({
    message: LIST_OWNER.headers['X-Auth-Message'],
    signature: LIST_OWNER.headers['X-Auth-Signature'],
  });
  assert.equal(signer, getAddress(VECTORS.keys.owner));
  assert.equal(LIST_OWNER.auth_message_format, '0GDelegations:<owner>:<unix-seconds>');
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
    assert.deepEqual(revoked, REVOKED.response.revoked);
  } finally {
    await s.close();
  }
});
