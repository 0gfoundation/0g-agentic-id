import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { getAddress, keccak256 } from 'viem';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-xdg';

const {
  DELEGATION_DOMAIN_NAME, DELEGATION_DOMAIN_VERSION, DELEGATION_REFUSALS,
  SESSION_MAX_SECONDS, SESSION_PRESET, ISSUED_AT_MAX_FUTURE_SECONDS, RECORD_TIMESTAMP_MAX,
  delegationTypedData, delegationDigest, delegationFromOperatorGrant,
  parseDelegationRecord, checkDelegation, checkDelegationRules, verifyDelegationSignature,
} = await import('../dist/index.js');
const { verifyOperatorGrant } = await import('../dist/index.js');

const VECTORS = JSON.parse(readFileSync(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));
const TABLE = JSON.parse(readFileSync(new URL('../../../docs/delegation-permissions.json', import.meta.url), 'utf8'));

test('the vectors file and the shared table agree with the module constants', () => {
  assert.ok(VECTORS.domain.name === DELEGATION_DOMAIN_NAME);
  assert.ok(VECTORS.domain.version === DELEGATION_DOMAIN_VERSION);
  assert.ok(VECTORS.session_max_duration_seconds === SESSION_MAX_SECONDS);
  assert.ok(VECTORS.issued_at_max_future_seconds === ISSUED_AT_MAX_FUTURE_SECONDS);
  assert.deepEqual(VECTORS.session_preset, SESSION_PRESET);
  assert.deepEqual(TABLE.delegations.session_preset, SESSION_PRESET);
  assert.equal(TABLE.delegations.domain, DELEGATION_DOMAIN_NAME);
  assert.equal(TABLE.delegations.session_max_duration_seconds, SESSION_MAX_SECONDS);
  assert.equal(TABLE.delegations.issued_at_max_future_seconds, ISSUED_AT_MAX_FUTURE_SECONDS);
  assert.equal(TABLE.delegations.record_timestamp_max, RECORD_TIMESTAMP_MAX);
  assert.ok(VECTORS.record_timestamp_max === RECORD_TIMESTAMP_MAX);
  assert.deepEqual(VECTORS.cases.map((c) => c.expect).filter((e) => e !== 'allow').every((e) => DELEGATION_REFUSALS.includes(e)), true);
  assert.deepEqual(TABLE.delegations.refusals, DELEGATION_REFUSALS);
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

test('the shared malformed_records list is refused by the parser', () => {
  for (const m of VECTORS.malformed_records) {
    assert.throws(() => parseDelegationRecord(structuredClone(m.record)), m.name);
  }
});

test('the check is split: the signature function recovers the owner, the rules function decides the rest', async () => {
  const allow = VECTORS.cases.find((c) => c.name === 'allow_session_all_agents');
  const wrong = VECTORS.cases.find((c) => c.name === 'wrong_signer_not_owner_signed');
  const domain = { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract };
  assert.deepEqual(await verifyDelegationSignature(parseDelegationRecord(allow.record), allow.signature, domain), { allow: true });
  assert.deepEqual(await verifyDelegationSignature(parseDelegationRecord(wrong.record), wrong.signature, domain),
    { allow: false, refusal: 'not_owner_signed' });
  const record = parseDelegationRecord(allow.record);
  const revoked = new Set(allow.revoked);
  assert.deepEqual(
    checkDelegationRules(record, getAddress(allow.signer), allow.agent_seal_id, getAddress(allow.agent_seal),
      getAddress(allow.live_owner), allow.permission, allow.now, (id) => revoked.has(id.toLowerCase())),
    { allow: true });
});

async function grantCheck(c) {
  const g = VECTORS.operator_v2_grant;
  const verified = await verifyOperatorGrant(
    { version: 4, signedMessageB64: g.signed_message_b64, signature: g.signature },
    { owner: getAddress(g.expected_record.owner), chainId: g.chain_id, contract: getAddress(g.contract), sealId: g.seal_id, now: c.now },
  );
  const record = delegationFromOperatorGrant({ signedMessageB64: g.signed_message_b64 }, { chainId: g.chain_id, contract: getAddress(g.contract) });
  assert.equal(getAddress(verified.owner), getAddress(record.owner));
  assert.equal(getAddress(verified.operator), getAddress(record.holder));
  const revoked = new Set(c.revoked);
  return checkDelegationRules(record, getAddress(c.signer), c.agent_seal_id, getAddress(c.agent_seal),
    getAddress(c.live_owner), c.permission, c.now, (id) => revoked.has(id.toLowerCase()));
}

test('a converted 0.6.3 grant is verified by the grant code and goes through the check rules', async () => {
  const g = VECTORS.operator_v2_grant;
  for (const [name, c] of [['check', g.check], ['check_missing', g.check_missing]]) {
    assert.deepEqual(await grantCheck(c), c.expect === 'allow' ? { allow: true } : { allow: false, refusal: c.expect }, name);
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
