import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseDelegationRecord } from '../dist/Delegations.js';
import { isAddress } from 'viem';

const OWNER = '0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A';
const HOLDER = '0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7';
const base = {
  owner: OWNER,
  holder: HOLDER,
  kind: 'session',
  agents: [],
  permissions: ['status'],
  expires_at: 1766369800,
  issued_at: 1765851400,
  id: `0x${'11'.repeat(31)}01`,
};

function refuseWithCode(value, name) {
  let thrown;
  try { parseDelegationRecord(value); } catch (e) { thrown = e; }
  assert.ok(thrown, name);
  assert.equal(thrown.code, 'malformed_record', name);
  assert.match(thrown.message, /malformed_record/, name);
}

test('a non-string address field is malformed_record even after the same address was checked as a string', () => {
  assert.equal(isAddress(OWNER, { strict: false }), true);
  const cases = {
    'an array owner': { ...base, owner: [OWNER] },
    'a number owner': { ...base, owner: 42 },
    'an object holder': { ...base, holder: { address: HOLDER } },
    'an array agents entry': { ...base, agents: [`0x${'22'.repeat(32)}`, [OWNER]], kind: 'operator' },
    'a number id': { ...base, id: 7 },
  };
  for (const [name, value] of Object.entries(cases)) {
    refuseWithCode(value, name);
    refuseWithCode(value, `${name} (repeat, after the cache answered true)`);
  }
  assert.equal(parseDelegationRecord(base).owner, OWNER);
});
