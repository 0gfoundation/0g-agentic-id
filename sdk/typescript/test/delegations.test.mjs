import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { getAddress, keccak256, toBytes } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-xdg';

const {
  DELEGATION_DOMAIN_NAME, DELEGATION_DOMAIN_VERSION, DELEGATION_REFUSALS,
  SESSION_MAX_SECONDS, SESSION_PRESET, OPERATOR_ALLOWED, ISSUED_AT_MAX_FUTURE_SECONDS, RECORD_TIMESTAMP_MAX,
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
  assert.deepEqual(TABLE.delegations.operator_allowed, OPERATOR_ALLOWED);
  assert.deepEqual(VECTORS.cases.filter((c) => c.expect === 'allow' && c.record.kind === 'operator').flatMap((c) => c.record.permissions).filter((p) => !OPERATOR_ALLOWED.includes(p)), []);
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

const domain = { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract };
const vectorOwner = privateKeyToAccount(keccak256(toBytes('AgentDNA delegation owner test key')));

test('every vector case answers with the pinned refusal or allow, with its owner_since', async () => {
  assert.equal(VECTORS.cases.length, 29);
  assert.ok(VECTORS.cases.every((c) => Number.isSafeInteger(c.owner_since) && c.owner_since >= 0));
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
      c.owner_since,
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
      good.owner_since,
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
      getAddress(allow.live_owner), allow.owner_since, allow.permission, allow.now, (id) => revoked.has(id.toLowerCase())),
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
    getAddress(c.live_owner), c.owner_since ?? 0, c.permission, c.now, (id) => revoked.has(id.toLowerCase()));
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

test('owner_since is unix seconds: a value the check cannot hold throws instead of skipping the rule', async () => {
  const c = VECTORS.cases.find((x) => x.name === 'session_issued_before_owner');
  const record = parseDelegationRecord(c.record);
  const rules = (ownerSince) => checkDelegationRules(
    record, getAddress(c.signer), c.agent_seal_id, getAddress(c.agent_seal), getAddress(c.live_owner),
    ownerSince, c.permission, c.now, () => false,
  );
  const signed = (ownerSince) => checkDelegation(
    record, c.signature, domain, getAddress(c.signer), c.agent_seal_id, getAddress(c.agent_seal), getAddress(c.live_owner),
    ownerSince, c.permission, c.now, () => false,
  );
  for (const bad of [undefined, null, -1, 1.5, NaN, Infinity, RECORD_TIMESTAMP_MAX + 1, '1765851401']) {
    assert.throws(() => rules(bad), RangeError, String(bad));
    await assert.rejects(signed(bad), RangeError, String(bad));
  }
  assert.deepEqual(rules(0), { allow: true });
});

test('a record issued before the owner acquired the agent is refused; issued at the same second is not', () => {
  const c = VECTORS.cases.find((x) => x.name === 'session_issued_before_owner');
  const record = parseDelegationRecord(c.record);
  const rules = (ownerSince) => checkDelegationRules(
    record, getAddress(c.signer), c.agent_seal_id, getAddress(c.agent_seal), getAddress(c.live_owner),
    ownerSince, c.permission, c.now, () => false,
  );
  assert.deepEqual(rules(record.issued_at + 1), { allow: false, refusal: 'issued_before_owner' });
  assert.deepEqual(rules(record.issued_at), { allow: true });
  assert.deepEqual(rules(record.issued_at - 1), { allow: true });
});

test('an operator record carries no permission outside operator_allowed, whatever the request asks', async () => {
  const c = VECTORS.cases.find((x) => x.name === 'allow_operator_full_set');
  assert.deepEqual(parseDelegationRecord(c.record).permissions, TABLE.delegations.operator_allowed);
  for (const name of ['credentials', 'recreate', 'retry']) {
    const raw = { ...structuredClone(c.record), permissions: [...c.record.permissions, name] };
    const record = parseDelegationRecord(raw);
    for (const asked of ['start', name]) {
      assert.deepEqual(
        checkDelegationRules(record, getAddress(c.signer), c.agent_seal_id, getAddress(c.agent_seal), getAddress(c.live_owner), 0, asked, c.now, () => false),
        { allow: false, refusal: 'outside_operator_set' },
        `${name}, asking ${asked}`,
      );
    }
    const signature = await vectorOwner.signTypedData(delegationTypedData(record, domain));
    assert.deepEqual(
      await checkDelegation(record, signature, domain, getAddress(c.signer), c.agent_seal_id, getAddress(c.agent_seal), getAddress(c.live_owner), 0, 'start', c.now, () => false),
      { allow: false, refusal: 'outside_operator_set' },
      `${name}, signed`,
    );
  }
});

test('the first failing rule in the shared order names the refusal', () => {
  const c = VECTORS.cases.find((x) => x.name === 'session_issued_before_owner');
  const record = parseDelegationRecord(c.record);
  const since = c.owner_since;
  const rules = (r, signer, ownerSince, now, revoked = () => false) => checkDelegationRules(
    r, signer, c.agent_seal_id, getAddress(c.agent_seal), getAddress(c.live_owner), ownerSince, c.permission, now, revoked,
  );
  const other = getAddress(VECTORS.keys.other);
  assert.deepEqual(rules(record, other, since, c.now), { allow: false, refusal: 'issued_before_owner' });
  assert.deepEqual(rules(record, other, 0, c.now), { allow: false, refusal: 'signer_not_holder' });
  assert.deepEqual(rules(record, getAddress(c.signer), since, record.expires_at + 1, () => true), { allow: false, refusal: 'issued_before_owner' });
  assert.deepEqual(rules(record, getAddress(c.signer), 0, record.expires_at + 1, () => true), { allow: false, refusal: 'expired' });
  const future = parseDelegationRecord({ ...structuredClone(c.record), issued_at: c.now + ISSUED_AT_MAX_FUTURE_SECONDS + 1, expires_at: c.now + ISSUED_AT_MAX_FUTURE_SECONDS + 1 + SESSION_MAX_SECONDS });
  assert.deepEqual(rules(future, getAddress(c.signer), future.issued_at + 1, c.now), { allow: false, refusal: 'issued_in_future' });
  const stranger = parseDelegationRecord({ ...structuredClone(c.record), owner: VECTORS.keys.other });
  assert.deepEqual(rules(stranger, getAddress(c.signer), future.issued_at + 1, c.now), { allow: false, refusal: 'owner_not_live_owner' });
  const outside = parseDelegationRecord({ ...structuredClone(c.record), permissions: ['status', 'recreate'] });
  assert.deepEqual(rules(outside, getAddress(c.signer), since, c.now), { allow: false, refusal: 'outside_session_preset' });
});
