import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'whopays-xdg'));

const { whoPaysQuestion, enterPayFrom, canPayNow, noServeWords, pickPayFrom, priceMicros, ogWei, ensureAccountPermission, readWhoPays } = await import('../dist/cli/payFrom.js');
const { AccountRefusedError } = await import('../dist/index.js');
const { explainError } = await import('../dist/cli/plain.js');
const { momentWords } = await import('../dist/cli/moment.js');

const base = {
  account: { serve: true, reason: '', balanceMicros: 19930000, leftMicros: 19930000 },
  hourlyMicros: 83000,
  stoppedHourlyMicros: 3000,
  perHourWei: 60000000000000000n,
  depositWei: 420000000000000000n,
  walletWei: 3100000000000000000n,
  lastPayFrom: null,
};

test('the question names both ways, their prices and whose money', () => {
  const q = whoPaysQuestion(base, '0g-account');
  const lines = q.split('\n');
  assert.match(lines[0], /^who pays for its sandbox\?$/);
  assert.match(lines[1], /^  1\) 0G account\s+US dollars, by the minute\s+\$0\.083 an hour, \$0\.003 while stopped\s+yours: \$19\.93$/);
  assert.match(lines[2], /^  2\) deposit\s+OG, paid in advance to the provider\s+0\.06 OG an hour\s+yours: 0\.42 OG, wallet 3\.1 OG$/);
  assert.match(lines[3], /^\[Enter = 0G account\]: $/);
});

test('no account behind the wallet says so in the question', () => {
  const q = whoPaysQuestion({ ...base, account: null }, '0g-account');
  assert.match(q, /yours: none yet, opened in a minute/);
});

test('what could not be read says so, never a made-up number', () => {
  const q = whoPaysQuestion({ ...base, account: 'unreadable' }, '0g-account');
  assert.match(q, /yours: could not be read/);
});

test('a member of a sponsored account is told what it may spend', () => {
  const q = whoPaysQuestion({ ...base, account: { serve: true, reason: '', balanceMicros: null, leftMicros: 4980000 } }, '0g-account');
  assert.match(q, /yours to spend: \$4\.98/);
  const none = whoPaysQuestion({ ...base, account: { serve: true, reason: '', balanceMicros: null, leftMicros: null } }, '0g-account');
  assert.doesNotMatch(none.split('\n')[1], /yours/);
});

test('a debt shows with its minus', () => {
  const q = whoPaysQuestion({ ...base, account: { serve: true, reason: '', balanceMicros: -400000, leftMicros: -400000 } }, '0g-account');
  assert.match(q, /yours: \$-0\.40/);
});

test('prices that did not come are left out, not shown as $0.00', () => {
  const q = whoPaysQuestion({ ...base, hourlyMicros: null, stoppedHourlyMicros: null, perHourWei: null, depositWei: null, walletWei: null }, '0g-account');
  const line1 = q.split('\n')[1];
  assert.doesNotMatch(line1, /\$0\.00/);
  assert.doesNotMatch(q.split('\n')[2], /an hour/);
});

test('Enter takes the way chosen last time, when it can pay now', () => {
  assert.equal(enterPayFrom({ ...base, lastPayFrom: 'deposit' }), 'deposit');
  assert.equal(enterPayFrom({ ...base, lastPayFrom: '0g-account' }), '0g-account');
});

test('Enter takes the only way that can pay', () => {
  assert.equal(enterPayFrom({ ...base, lastPayFrom: 'deposit', depositWei: 0n }), '0g-account');
  assert.equal(enterPayFrom({ ...base, lastPayFrom: 'deposit', account: { serve: false, reason: 'closed', balanceMicros: 0, leftMicros: 0 } }), 'deposit');
  assert.equal(enterPayFrom({ ...base, lastPayFrom: null }), '0g-account');
});

test('Enter falls back to the 0G account when neither way can pay', () => {
  assert.equal(enterPayFrom({ ...base, account: { serve: false, reason: 'no_funds', balanceMicros: 0, leftMicros: 0 }, depositWei: 0n }), '0g-account');
});

test('a deposit can pay with at least 0.1 OG, and one cent less cannot', () => {
  assert.equal(canPayNow('deposit', { ...base, depositWei: 100000000000000000n }), true);
  assert.equal(canPayNow('deposit', { ...base, depositWei: 99999999999999999n }), false);
});

test('an unreadable account cannot be said to pay', () => {
  assert.equal(canPayNow('0g-account', { ...base, account: 'unreadable' }), false);
});

test('a way that answers serve can pay', () => {
  assert.equal(canPayNow('0g-account', { ...base, account: { serve: true, reason: '', balanceMicros: 1, leftMicros: 1 } }), true);
  assert.equal(canPayNow('0g-account', { ...base, account: { serve: false, reason: 'closed', balanceMicros: 1, leftMicros: 1 } }), false);
});

test('another answer than 1, 2, a word or Enter is refused', async () => {
  await assert.rejects(() => pickPayFrom({ ask: async () => '3', say: () => {} }, null), /answer 1 \(0G account\) or 2 \(sandbox deposit\)/);
});

test('prices in the question: dollars to three places when they matter, trimmed when they do not', () => {
  assert.equal(priceMicros(83000), '$0.083');
  assert.equal(priceMicros(3000), '$0.003');
  assert.equal(priceMicros(50000), '$0.05');
  assert.equal(priceMicros(20000000), '$20.00');
});

test('OG prices in the question', () => {
  assert.equal(ogWei(60000000000000000n), '0.06 OG');
  assert.equal(ogWei(420000000000000000n), '0.42 OG');
  assert.equal(ogWei(3100000000000000000n), '3.1 OG');
});

test('no_funds: the account is empty, and the way out is money', () => {
  assert.deepEqual(noServeWords({ reason: 'no_funds' }), { lead: 'this 0G account is empty', next: 'topup' });
});

test('sponsor_ending: the account needs money of its own', () => {
  assert.deepEqual(noServeWords({ reason: 'sponsor_ending' }), { lead: 'whoever paid for this account has stopped: it needs money of its own', next: 'topup' });
});

for (const reason of ['account_budget', 'principal_budget', 'key_budget']) {
  test(`a spent limit (${reason}) names when it is free again`, () => {
    const at = Math.floor(Date.now() / 1000) + 40 * 86400;
    assert.deepEqual(noServeWords({ reason, resetsAt: at }, momentWords), { lead: `a spending limit of this 0G account is used up, free again on ${momentWords(at)}`, next: 'end' });
  });
}

test('a spent sponsor cap names its limit', () => {
  assert.equal(noServeWords({ reason: 'sponsor_cap' }).lead, 'whoever pays for this account has set a monthly limit, and it is used up');
});

test('a closed account says so and ends', () => {
  assert.deepEqual(noServeWords({ reason: 'closed' }), { lead: 'this 0G account is closed', next: 'end' });
});

test('an unknown refusal names its reason and ends', () => {
  assert.deepEqual(noServeWords({ reason: 'frog_season' }), { lead: 'the account service refuses this account (frog_season)', next: 'end' });
});

test('explainError: a wallet with no account hears how to get one', () => {
  const p = explainError(new AccountRefusedError('unknown_key', 'refused'));
  assert.equal(p.message, 'this wallet has no 0G account');
  assert.equal(p.remedy, 'run account: it opens one or adds this wallet to yours');
});

test('explainError: an empty account hears how to add money', () => {
  const p = explainError(new AccountRefusedError('no_funds', 'refused'));
  assert.equal(p.message, 'this 0G account is empty');
  assert.equal(p.remedy, 'account topup');
});

test('explainError: every other refusal is as before', () => {
  const p = explainError(new AccountRefusedError('closed', 'the account is closed'));
  assert.match(p.message, /the account is closed \(reason: closed\)/);
});
