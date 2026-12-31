import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseDelegationRecordB64, parseDelegationRecord } from '../dist/Delegations.js';

const VALID = JSON.stringify({
  owner: '0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A',
  holder: '0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7',
  kind: 'session',
  agents: [],
  permissions: ['status'],
  expires_at: 1766369800,
  issued_at: 1765851400,
  id: `0x${'11'.repeat(31)}01`,
});
const wire = (raw) => Buffer.from(raw, 'utf8').toString('base64');

function refuseWithCode(fn) {
  let thrown;
  try { fn(); } catch (e) { thrown = e; }
  assert.ok(thrown, 'the parser refused');
  assert.equal(thrown.code, 'malformed_record');
  assert.match(thrown.message, /malformed_record/);
}

test('a record JSON.parse rejects carries the malformed_record code', () => {
  const syntaxCases = {
    'a raw TAB inside a string': VALID.replace('"session"', '"ses\tsion"'),
    'a 0x01 inside a string': VALID.replace('"session"', '"ses\x01sion"'),
    'a trailing {}': `${VALID}{}`,
    'a leading + on a number': VALID.replace('"expires_at":1766369800', '"expires_at":+1766369800'),
    'a form feed before the colon': VALID.replace('"owner":', '"owner"\u000C:'),
  };
  for (const [name, raw] of Object.entries(syntaxCases)) {
    try { refuseWithCode(() => parseDelegationRecordB64(wire(raw))); } catch (e) { e.message = `${name}: ${e.message}`; throw e; }
  }
});

test('every field refusal carries the malformed_record code', () => {
  const fieldCases = {
    'a missing field': { owner: '0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A' },
    'an unknown field': { ...JSON.parse(VALID), extra: 1 },
    'a badly formed field': { ...JSON.parse(VALID), owner: 'not-an-address' },
    'a non-object record': [1, 2, 3],
  };
  for (const [name, value] of Object.entries(fieldCases)) {
    try { refuseWithCode(() => parseDelegationRecord(value)); } catch (e) { e.message = `${name}: ${e.message}`; throw e; }
    try { refuseWithCode(() => parseDelegationRecordB64(wire(JSON.stringify(value)))); } catch (e) { e.message = `${name} (on the wire): ${e.message}`; throw e; }
  }
});

test('the wire and pre-parse refusals carry the malformed_record code', () => {
  const preCases = {
    'not base64': () => parseDelegationRecordB64('a!b'),
    'not a JSON object': () => parseDelegationRecordB64(wire('[1,2]')),
    'a byte-order mark': () => parseDelegationRecordB64(wire(`\uFEFF${VALID}`)),
    'not UTF-8': () => parseDelegationRecordB64(Buffer.from('ff00', 'hex').toString('base64')),
    'a repeated key': () => parseDelegationRecordB64(wire(VALID.replace('"kind":"session"', '"kind":"session","kind":"session"'))),
  };
  for (const [name, fn] of Object.entries(preCases)) {
    try { refuseWithCode(fn); } catch (e) { e.message = `${name}: ${e.message}`; throw e; }
  }
  const record = parseDelegationRecordB64(wire(VALID));
  assert.equal(record.kind, 'session');
});
