import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { getAddress, keccak256 } from 'viem';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-xdg';

const {
  DELEGATION_DOMAIN_NAME, DELEGATION_DOMAIN_VERSION, DELEGATION_REFUSALS,
  SESSION_MAX_SECONDS, SESSION_PRESET, delegationTypedData, delegationDigest,
  delegationFromOperatorGrant, parseDelegationRecord, checkDelegation,
} = await import('../dist/index.js');

const VECTORS = JSON.parse(readFileSync(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));
const TABLE = JSON.parse(readFileSync(new URL('../../../docs/operator-permissions.json', import.meta.url), 'utf8'));

test('the vectors file and the shared table agree with the module constants', () => {
  assert.ok(VECTORS.domain.name === DELEGATION_DOMAIN_NAME);
  assert.ok(VECTORS.domain.version === DELEGATION_DOMAIN_VERSION);
  assert.ok(VECTORS.session_max_duration_seconds === SESSION_MAX_SECONDS);
  assert.deepEqual(VECTORS.session_preset, SESSION_PRESET);
  assert.deepEqual(TABLE.delegations.session_preset, SESSION_PRESET);
  assert.equal(TABLE.delegations.domain, DELEGATION_DOMAIN_NAME);
  assert.equal(TABLE.delegations.session_max_duration_seconds, SESSION_MAX_SECONDS);
  assert.deepEqual(VECTORS.cases.map((c) => c.expect).filter((e) => e !== 'allow').every((e) => DELEGATION_REFUSALS.includes(e)), true);
});

test('check disagrees with the exact typed-data digest when the encoding drifts', async () => {
  const c = VECTORS.cases.find((x) => x.name === 'allow_session_all_agents');
  const digest = delegationDigest(parseDelegationRecord(c.record), {
    chainId: VECTORS.domain.chain_id,
    contract: VECTORS.domain.verifying_contract,
  });
  assert.equal(digest, c.digest);
  const drifted = structuredClone(c.record);
  drifted.permissions = [...drifted.permissions].reverse();
  assert.notEqual(delegationDigest(parseDelegationRecord(drifted), {
    chainId: VECTORS.domain.chain_id,
    contract: VECTORS.domain.verifying_contract,
  }), c.digest);
});

test('every vector case answers with the pinned refusal or allow', async () => {
  for (const c of VECTORS.cases) {
    const record = parseDelegationRecord(c.record);
    const revoked = new Set(c.revoked);
    const verdict = await checkDelegation(
      record,
      c.signature,
      { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract },
      getAddress(c.signer),
      c.agent_seal_id,
      getAddress(c.agent_seal),
      getAddress(c.live_owner),
      c.permission,
      c.now,
      (id) => revoked.has(id.toLowerCase()),
    );
    if (c.expect === 'allow') {
      assert.deepEqual(verdict, { allow: true }, c.name);
    } else {
      assert.deepEqual(verdict, { allow: false, refusal: c.expect }, c.name);
    }
  }
});

test('malformed records are refused, not thrown from checkDelegation', async () => {
  const good = VECTORS.cases[0];
  for (const mutate of [
    (r) => { delete r.id; },
    (r) => { r.extra = 1; },
    (r) => { r.expires_at = -1; },
    (r) => { r.issued_at = 0; },
    (r) => { r.agents = ['0x1234']; },
  ]) {
    const bad = structuredClone(good.record);
    mutate(bad);
    assert.throws(() => parseDelegationRecord(bad));
    const verdict = await checkDelegation(
      bad,
      good.signature,
      { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract },
      getAddress(good.signer),
      good.agent_seal_id,
      getAddress(good.agent_seal),
      getAddress(good.live_owner),
      good.permission,
      good.now,
      () => false,
    );
    assert.equal(verdict.allow, false, JSON.stringify(bad));
    assert.equal(verdict.refusal, 'malformed_record');
  }
});

test('a stored 0.6.3 operator grant v2 reads as a kind:operator record for its one agent', () => {
  const g = VECTORS.operator_v2_grant;
  const record = delegationFromOperatorGrant({ signedMessageB64: g.signed_message_b64 }, { chainId: g.chain_id, contract: getAddress(g.contract) });
  for (const [key, expected] of Object.entries(g.expected_record)) {
    assert.deepEqual(record[key], expected, key);
  }
  const bytes = Buffer.from(g.signed_message_b64, 'base64');
  assert.equal(record.id, keccak256(new Uint8Array(bytes)));
  assert.equal(record.kind, 'operator');
  assert.deepEqual(record.agents, [g.seal_id]);
  assert.doesNotThrow(() => delegationDigest(record, { chainId: g.chain_id, contract: getAddress(g.contract) }));
  assert.throws(
    () => delegationFromOperatorGrant({ signedMessageB64: Buffer.from('{"domain":"AgenticID.Operator.v1"}').toString('base64') }, { chainId: g.chain_id, contract: getAddress(g.contract) }),
    /Operator\.v2/,
  );
});
