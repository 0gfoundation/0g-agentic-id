import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { getAddress, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/operator-v1-only-xdg';

const sdk = await import('../dist/index.js');
const { AgentDNA } = sdk;

const OWNER = privateKeyToAccount('0x' + 'ab'.repeat(32));
const SEAL = `0x${'5e'.repeat(32)}`;
const OPERATOR = `0x${'77'.repeat(20)}`;
const CHECKPOINT = { number: 12, hash: `0x${'11'.repeat(32)}` };
const CONTRACT = `0x${'aa'.repeat(20)}`;
const ADDRESSES = { agenticID: CONTRACT, teeDataVerifier: `0x${'01'.repeat(20)}`, verifiedFeedback: `0x${'02'.repeat(20)}` };

function mockAttestor() {
  const seen = [];
  let current = { owner: OWNER.address, operator: null, version: 0, allow_recreate: false, expires_at: 0 };
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (url.pathname !== '/operator') return json(404, { error: 'not found' });
      if (req.method === 'GET') {
        const withCheckpoint = url.searchParams.get('checkpoint') === 'true';
        return json(200, { ...current, ...(withCheckpoint ? { checkpoint: CHECKPOINT } : {}) });
      }
      const msg = JSON.parse(Buffer.from(JSON.parse(body).signed_message_b64, 'base64').toString('utf8'));
      current = {
        owner: msg.owner, operator: msg.operator, version: msg.base_version + 1, allow_recreate: msg.allow_recreate,
        expires_at: msg.expires_at, checkpoint: msg.checkpoint,
      };
      return json(200, current);
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

const signedMessage = (call) => JSON.parse(Buffer.from(JSON.parse(call.body).signed_message_b64, 'base64').toString('utf8'));

test("the 0.6.3 operator mode is gone from the SDK surface; v0.6.2's v1 names remain", () => {
  assert.equal(sdk.OPERATOR_DOMAIN, 'AgenticID.Operator.v1');
  for (const name of [
    'OPERATOR_DOMAIN_V1', 'OPERATOR_PERMISSIONS', 'isOperatorPermission', 'operatorPermissions', 'v1AllowRecreate', 'v1OperatorPermissions',
    'grantPermissions', 'verifyOperatorGrant', 'permits', 'requireOperatorPermission', 'assertOperatorKeyOptions', 'delegationFromOperatorGrant',
    'HeldCredentialSet',
  ]) {
    assert.equal(name in sdk, false, name);
  }
  for (const name of ['OPERATOR_DOMAIN', 'OperatorConflictError', 'OperatorCheckpointSupersededError', 'AgentApi', 'AgentDNA']) {
    assert.equal(name in sdk, true, name);
  }
  assert.equal(typeof sdk.AgentApi.prototype.setOperator, 'function');
  assert.equal(typeof sdk.AgentApi.prototype.revokeOperator, 'function');
  assert.equal('listOperatedDeployments' in sdk.AgentApi.prototype, false);
  const vectors = JSON.parse(readFileSync(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));
  assert.equal(typeof vectors.operator_v2_grant.signed_message_b64, 'string');
  assert.equal(vectors.cases.length, 29);
});

test('setOperator signs an AgenticID.Operator.v1 grant as v0.6.2 does: allow_recreate and a checkpoint, never permissions', async () => {
  const s = await mockAttestor();
  try {
    const ag = new AgentDNA({ attestorUrl: `http://127.0.0.1:${s.port}`, addresses: ADDRESSES, account: OWNER });
    const state = await ag.agent.setOperator(SEAL, OPERATOR, { allowRecreate: true, expiresAt: 0 });
    const put = s.seen.find((c) => c.method === 'PUT');
    assert.equal(put.url, '/operator');
    const msg = signedMessage(put);
    assert.deepEqual(Object.keys(msg), ['domain', 'chain_id', 'contract', 'seal_id', 'owner', 'base_version', 'operator', 'allow_recreate', 'expires_at', 'issued_at', 'checkpoint']);
    assert.equal(msg.domain, 'AgenticID.Operator.v1');
    assert.equal(msg.chain_id, 16602);
    assert.equal(msg.contract, CONTRACT);
    assert.equal(msg.seal_id, SEAL);
    assert.equal(msg.owner, OWNER.address);
    assert.equal(msg.base_version, 0);
    assert.equal(msg.operator, OPERATOR);
    assert.equal(msg.allow_recreate, true);
    assert.equal(msg.expires_at, 0);
    assert.deepEqual(msg.checkpoint, CHECKPOINT);
    assert.ok(s.seen.some((c) => c.url === `/operator?seal_id=${SEAL}&checkpoint=true`), 'the checkpoint was asked for');
    assert.equal(getAddress(await recoverMessageAddress({ message: Buffer.from(JSON.parse(put.body).signed_message_b64, 'base64').toString('utf8'), signature: JSON.parse(put.body).signature })), OWNER.address);
    assert.deepEqual(state, { sealId: SEAL, owner: OWNER.address, operator: OPERATOR, version: 1, allowRecreate: true, expiresAt: 0, checkpoint: CHECKPOINT });

    const revoked = await ag.agent.revokeOperator(SEAL, { baseVersion: 1 });
    const revocation = signedMessage(s.seen.filter((c) => c.method === 'PUT')[1]);
    assert.equal(revocation.operator, null);
    assert.equal(revocation.allow_recreate, false);
    assert.equal(revocation.checkpoint, null);
    assert.equal(revocation.base_version, 1);
    assert.equal(revoked.operator, null);
    assert.equal(revoked.allowRecreate, false);
  } finally {
    s.server.close();
  }
});

test('setOperator refuses, before the wallet is asked, a non-boolean allowRecreate and a past expiresAt', async () => {
  const s = await mockAttestor();
  try {
    const ag = new AgentDNA({ attestorUrl: `http://127.0.0.1:${s.port}`, addresses: ADDRESSES, account: OWNER });
    const before = s.seen.length;
    await assert.rejects(ag.agent.setOperator(SEAL, OPERATOR, { allowRecreate: 'yes' }), /allowRecreate must be a boolean/);
    await assert.rejects(ag.agent.setOperator(SEAL, OPERATOR, { expiresAt: 1 }), /expiresAt must be 0 or a future Unix timestamp/);
    await assert.rejects(ag.agent.setOperator(SEAL, '0x' + '00'.repeat(20)), /nonzero wallet address/);
    assert.equal(s.seen.filter((c) => c.method === 'PUT').length, 0);
    assert.ok(s.seen.length >= before);
  } finally {
    s.server.close();
  }
});
