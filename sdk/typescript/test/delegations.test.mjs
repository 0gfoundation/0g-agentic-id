import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { getAddress, keccak256, toBytes } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-xdg';

const {
  DELEGATION_DOMAIN_NAME, DELEGATION_DOMAIN_VERSION, DELEGATION_REFUSALS,
  SESSION_MAX_SECONDS, SESSION_PRESET, OPERATOR_ALLOWED, DELEGATION_PERMISSIONS, isDelegationPermission, ISSUED_AT_MAX_FUTURE_SECONDS, RECORD_TIMESTAMP_MAX,
  delegationTypedData, delegationDigest, delegationRecordWireB64,
  parseDelegationRecord, parseDelegationRecordB64, checkDelegation, checkDelegationRules, verifyDelegationSignature,
} = await import('../dist/index.js');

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
  assert.deepEqual(TABLE.permissions, DELEGATION_PERMISSIONS);
  for (const name of TABLE.permissions) assert.equal(isDelegationPermission(name), true, name);
  for (const name of ['', 'owner', 'credentials ', 'Start', 'deploy', 'transfer']) assert.equal(isDelegationPermission(name), false, JSON.stringify(name));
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
  assert.equal(VECTORS.cases.length, 31);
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
    if ('header' in m) {
      assert.throws(() => parseDelegationRecordB64(m.header), /malformed_record/, m.name);
      continue;
    }
    if (m.raw) {
      assert.throws(() => parseDelegationRecordB64(Buffer.from(m.raw, 'utf8').toString('base64')), /malformed_record/, m.name);
      continue;
    }
    if (m.raw_hex) {
      assert.throws(() => parseDelegationRecordB64(Buffer.from(m.raw_hex, 'hex').toString('base64')), /malformed_record/, m.name);
      continue;
    }
    const json = JSON.stringify(m.record) + ' '.repeat(m.pad_spaces ?? 0);
    const wire = Buffer.from(json, 'utf8').toString('base64');
    if (m.record && !m.pad_spaces) {
      assert.throws(() => parseDelegationRecordB64(wire), Error, m.name);
      assert.throws(() => parseDelegationRecord(structuredClone(m.record)), Error, m.name);
    } else {
      assert.throws(() => parseDelegationRecordB64(wire), /malformed_record/, m.name);
    }
  }
});

const sealIds = (n) => Array.from({ length: n }, (_, i) => '0x' + 'cd'.repeat(31) + i.toString(16).padStart(2, '0'));

test('a record listing more than 64 agents or one agent twice is refused by the parser as malformed, before the signature is read', async () => {
  const good = VECTORS.cases[0];
  const base = structuredClone(good.record);
  const malformed = { name: 'Error', message: 'malformed_record: the delegation record is not well formed' };
  assert.equal(parseDelegationRecord({ ...base, agents: sealIds(64) }).agents.length, 64);
  for (const m of [
    { name: '65 distinct agents', record: { ...base, agents: sealIds(65) } },
    { name: 'one agent listed twice', record: { ...base, agents: ['0x' + 'ab'.repeat(32), '0x' + 'ab'.repeat(32)] } },
    { name: 'one agent listed twice in two spellings', record: { ...base, agents: ['0x' + 'ab'.repeat(32), '0x' + 'AB'.repeat(32)] } },
  ]) {
    assert.throws(() => parseDelegationRecord(structuredClone(m.record)), malformed, m.name);
    assert.throws(() => parseDelegationRecordB64(delegationRecordWireB64(m.record)), malformed, `${m.name}, on the wire`);
    const verdict = await checkDelegation(
      structuredClone(m.record),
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
    assert.deepEqual(verdict, { allow: false, refusal: 'malformed_record' }, m.name);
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

test('a repeated key in the record JSON is refused as malformed, on the wire and in the vector raw', () => {
  const good = VECTORS.cases[0].record;
  const raw = JSON.stringify(good).replace('"kind":"session"', '"kind":"session","kind":"session"');
  assert.ok(raw.length > 0);
  assert.throws(() => parseDelegationRecordB64(Buffer.from(raw, 'utf8').toString('base64')), /malformed_record/);
  const vector = VECTORS.malformed_records.find((m) => m.name === 'agents_key_repeated');
  assert.ok(vector.raw, 'the repeated-key entry is carried as raw');
  assert.throws(() => parseDelegationRecordB64(Buffer.from(vector.raw, 'utf8').toString('base64')), /malformed_record/);
});

test('two keys that decode to the same string are a repeat, however each is escaped', () => {
  const good = VECTORS.cases[0].record;
  const escaped = JSON.stringify(good).replace('"permissions"', '"\\u0070ermissions":1,"permissions"');
  assert.ok(escaped.includes('\\u0070ermissions'));
  assert.throws(() => parseDelegationRecordB64(Buffer.from(escaped, 'utf8').toString('base64')),
    /malformed_record: repeated key permissions/, 'an escape-coded repeat is named before JSON.parse');
  const differently = JSON.stringify(good).replace('"permissions"', '"\\u0070ermissions":1,"p\\u0065rmissions":2');
  assert.throws(() => parseDelegationRecordB64(Buffer.from(differently, 'utf8').toString('base64')),
    /malformed_record: repeated key permissions/, 'two keys escaped in different ways are one repeat');
  const quoted = JSON.stringify(good).replace('"permissions"', '"permiss\\"ions":1,"permissions"');
  assert.ok(quoted.includes('permiss\\"ions'));
  assert.throws(() => parseDelegationRecordB64(Buffer.from(quoted, 'utf8').toString('base64')),
    /unknown field permiss"ions/, 'a quote escape decodes to a real quote character');
});

test('a record with session and escaped strings is accepted', () => {
  const good = VECTORS.cases[0].record;
  const raw = JSON.stringify(good)
    .replace('"kind":"session"', '"kind":"sessio\\u006e"')
    .replace('"permissions"', '"\\u0070ermissions"')
    .replace('"status"', '"st\\u0061tus"');
  const record = parseDelegationRecordB64(Buffer.from(raw, 'utf8').toString('base64'));
  assert.equal(record.kind, 'session');
  assert.deepEqual(record.permissions, good.permissions);
  assert.equal(record.id, good.id);
});

test('the signature refusals answer their pinned refusal', async () => {
  const good = VECTORS.cases[0];
  const domain = { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract };
  const record = parseDelegationRecord(structuredClone(good.record));
  assert.ok(Array.isArray(VECTORS.signature_refusals), 'the vectors file carries signature_refusals');
  const names = [];
  for (const refusal of VECTORS.signature_refusals) {
    names.push(refusal.name);
    const verdict = await verifyDelegationSignature(record, refusal.signature, domain);
    assert.deepEqual(verdict, { allow: false, refusal: refusal.expect }, refusal.name);
  }
  assert.ok(names.includes('signature_recovery_byte_37'), 'the recovery byte 37 vector is pinned');
  assert.ok(names.includes('signature_high_s'), 'the high-s vector is pinned');
  const verdict = await verifyDelegationSignature(record, good.signature, domain);
  assert.deepEqual(verdict, { allow: true }, 'the pinned good signature still allows');
});

test('every signed_objects vector pins a canonical the parsers refuse', () => {
  assert.ok(Array.isArray(VECTORS.signed_objects) && VECTORS.signed_objects.length > 0, 'the vectors file carries signed_objects');
  const names = [];
  for (const object of VECTORS.signed_objects) {
    names.push(object.name);
    assert.equal(object.expect, 'malformed_record', object.name);
    assert.ok(typeof object.raw === 'string' && object.raw.length > 0, object.name);
    const lead = object.raw.match(/^[\t\n\r ]*(.)/);
    assert.notEqual(lead?.[1], '{', `${object.name}: a pinned canonical is not an object`);
  }
  assert.ok(names.includes('envelope_as_array'), 'the array-form envelope vector is pinned');
});

test('a record that is a JSON array is malformed_record', () => {
  const vector = VECTORS.malformed_records.find((m) => m.name === 'record_as_array');
  assert.ok(vector && vector.raw, 'the vectors file carries record_as_array as raw');
  assert.throws(() => parseDelegationRecordB64(Buffer.from(vector.raw, 'utf8').toString('base64')),
    /malformed_record/, 'an array is not a JSON object');
});

test('a leading byte-order mark is malformed_record', () => {
  const good = VECTORS.cases[0].record;
  const withBom = Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from(JSON.stringify(good), 'utf8')]);
  assert.throws(() => parseDelegationRecordB64(withBom.toString('base64')),
    /malformed_record: a byte-order mark precedes the record/, 'a BOM is a byte before the JSON object');
});

test('numbers that are not plain decimal integers are malformed before JSON.parse', () => {
  const good = VECTORS.cases[0].record;
  const withNumbers = (expiresAt, issuedAt) =>
    JSON.stringify(good)
      .replace(/"expires_at":\d+/, `"expires_at":${expiresAt}`)
      .replace(/"issued_at":\d+/, `"issued_at":${issuedAt}`);
  for (const [name, expiresAt, issuedAt] of [
    ['expires_at with a fraction', '1766369800.0', '1765851400'],
    ['expires_at with an exponent', '1.7663698e9', '1765851400'],
    ['expires_at negative zero', '-0', '1765851400'],
    ['issued_at negative zero', '1766369800', '-0'],
  ]) {
    const raw = withNumbers(expiresAt, issuedAt);
    assert.throws(() => parseDelegationRecordB64(Buffer.from(raw, 'utf8').toString('base64')), /malformed_record/, name);
  }
});

test('a signature header that is not exactly 0x plus 130 hex digits is malformed_record', async () => {
  const good = VECTORS.cases[0];
  const domain = { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract };
  const record = parseDelegationRecord(structuredClone(good.record));
  for (const [name, signature] of [
    ['without 0x', 'ab'.repeat(65)],
    ['64 bytes', '0x' + 'ab'.repeat(64)],
    ['66 bytes', '0x' + 'ab'.repeat(66)],
    ['upper-case 0X', '0X' + 'ab'.repeat(65)],
  ]) {
    const verdict = await verifyDelegationSignature(record, signature, domain);
    assert.deepEqual(verdict, { allow: false, refusal: 'malformed_record' }, name);
  }
  const verdict = await verifyDelegationSignature(record, good.signature, domain);
  assert.deepEqual(verdict, { allow: true });
});

test('addresses in a record are accepted in any case, checksummed or not', () => {
  const c = VECTORS.cases.find((x) => x.name === 'allow_wrong_eip55_checksum_owner');
  const record = parseDelegationRecord(c.record);
  assert.equal(record.owner, c.record.owner);
  const checksummed = structuredClone(c.record);
  checksummed.owner = getAddress(checksummed.owner);
  assert.equal(parseDelegationRecord(checksummed).owner, getAddress(c.record.owner));
});
