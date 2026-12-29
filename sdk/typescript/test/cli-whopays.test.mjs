import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'whopays-xdg'));

const { whoPaysWays, enterPayFrom, canPayNow, noServeWords, pickPayFrom, price, dollars, lastsWords, ogWei, ensureAccountPermission, readWhoPays } = await import('../dist/cli/payFrom.js');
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
  const lines = whoPaysWays(base).split('\n');
  assert.match(lines[0], /^who pays for its sandbox\?$/);
  assert.match(lines[1], /^  1\) 0G account\s+US dollars, by the minute\s+\$0\.083 an hour, \$0\.003 while stopped\s+yours: \$19\.93$/);
  assert.match(lines[2], /^  2\) deposit\s+OG, paid in advance to the provider\s+0\.06 OG an hour\s+yours: 0\.42 OG, wallet 3\.1 OG$/);
  assert.deepEqual(lines.slice(3), ['']);
});

test('no account behind the wallet says so in the question', () => {
  const q = whoPaysWays({ ...base, account: null });
  assert.match(q, /yours: none yet, opened in a minute/);
});

test('what could not be read says so, never a made-up number', () => {
  const q = whoPaysWays({ ...base, account: 'unreadable' });
  assert.match(q, /yours: could not be read/);
});

test('a member of a sponsored account is told what it may spend', () => {
  const q = whoPaysWays({ ...base, account: { serve: true, reason: '', balanceMicros: null, leftMicros: 4980000 } });
  assert.match(q, /yours to spend: \$4\.98/);
  const none = whoPaysWays({ ...base, account: { serve: true, reason: '', balanceMicros: null, leftMicros: null } });
  assert.doesNotMatch(none.split('\n')[1], /yours/);
});

test('a debt shows with its minus', () => {
  const q = whoPaysWays({ ...base, account: { serve: true, reason: '', balanceMicros: -400000, leftMicros: -400000 } });
  assert.match(q, /yours: \$-0\.40/);
});

test('prices that did not come are left out, not shown as $0.00', () => {
  const q = whoPaysWays({ ...base, hourlyMicros: null, stoppedHourlyMicros: null, perHourWei: null, depositWei: null, walletWei: null });
  const line1 = q.split('\n')[1];
  assert.doesNotMatch(line1, /\$0\.00/);
  assert.doesNotMatch(q.split('\n')[2], /an hour|wallet/);
  assert.match(q.split('\n')[2], /yours: could not be read$/);
});

test('Enter takes the way of last time unless it cannot pay and the other can; without one the way that can, first the 0G account', () => {
  const shut = { serve: false, reason: 'no_funds', balanceMicros: 0, leftMicros: 0 };
  for (const [last, account, depositWei, enter] of [
    ['deposit', base.account, 10n ** 18n, 'deposit'],
    ['0g-account', base.account, 10n ** 18n, '0g-account'],
    [null, base.account, 10n ** 18n, '0g-account'],
    ['deposit', base.account, 0n, '0g-account'],
    [null, base.account, 0n, '0g-account'],
    ['0g-account', shut, 10n ** 18n, 'deposit'],
    [null, shut, 10n ** 18n, 'deposit'],
    [null, null, 10n ** 18n, 'deposit'],
    [null, 'unreadable', 10n ** 18n, 'deposit'],
    ['0g-account', null, 10n ** 18n, 'deposit'],
    ['deposit', shut, 0n, 'deposit'],
    ['0g-account', shut, 0n, '0g-account'],
    [null, shut, 0n, '0g-account'],
    [null, null, null, '0g-account'],
    // What could not be read is not empty.
    ['deposit', base.account, null, 'deposit'],
    ['deposit', 'unreadable', 0n, 'deposit'],
    ['0g-account', 'unreadable', 10n ** 18n, '0g-account'],
    ['0g-account', shut, null, '0g-account'],
  ]) assert.equal(enterPayFrom({ ...base, lastPayFrom: last, account, depositWei }), enter, JSON.stringify([last, account, String(depositWei)]));
});

test('a deposit can pay with at least 0.1 OG, and one cent less cannot', () => {
  assert.equal(canPayNow('deposit', { ...base, depositWei: 100000000000000000n }), true);
  assert.equal(canPayNow('deposit', { ...base, depositWei: 99999999999999999n }), false);
});

test('whether a way can pay that could not be read, nobody knows', () => {
  assert.equal(canPayNow('0g-account', { ...base, account: 'unreadable' }), null);
  assert.equal(canPayNow('deposit', { ...base, depositWei: null }), null);
  assert.equal(canPayNow('0g-account', { ...base, account: null }), false);
});

test('a way that answers serve can pay', () => {
  assert.equal(canPayNow('0g-account', { ...base, account: { serve: true, reason: '', balanceMicros: 1, leftMicros: 1 } }), true);
  assert.equal(canPayNow('0g-account', { ...base, account: { serve: false, reason: 'closed', balanceMicros: 1, leftMicros: 1 } }), false);
});

test('who pays: a number or a word names a way, Enter takes the one it names, anything else is asked again', async () => {
  const pick = async (reads, ...answers) => {
    const asked = [];
    const said = [];
    const now = { ...base, ...reads };
    const way = await pickPayFrom({ ask: async (q) => { asked.push(q); return answers.shift(); }, say: (t) => said.push(t) }, now);
    assert.deepEqual([answers, said.shift()], [[], whoPaysWays(now)]);
    return { way, asked, said: said.join('') };
  };
  for (const [answer, way] of [['1', '0g-account'], ['account', '0g-account'], ['0G Account', '0g-account'], ['2', 'deposit'], ['deposit', 'deposit']]) {
    assert.equal((await pick({}, answer)).way, way, answer);
  }
  for (const [lastPayFrom, label] of [['0g-account', '0G account'], ['deposit', 'sandbox deposit']]) {
    const r = await pick({ lastPayFrom, account: { serve: true, reason: '', balanceMicros: 5, leftMicros: 5 }, depositWei: 10n ** 18n }, '');
    assert.equal(r.way, lastPayFrom);
    assert.deepEqual(r.asked, [`1 or 2? [Enter = ${label}]: `]);
  }
  const twice = await pick({}, '3', '2');
  assert.deepEqual([twice.way, twice.asked.length, twice.said], ['deposit', 2, 'answer 1 (0G account) or 2 (sandbox deposit)\n']);
});

test('a price is never written smaller than it is, a sum of money to the cent', () => {
  for (const [micros, text] of [[83000, '$0.083'], [3000, '$0.003'], [50000, '$0.05'], [20000000, '$20.00'], [60, '$0.00006'], [1, '$0.000001'], [0, '$0.00'], [1234567, '$1.24']]) assert.equal(price(micros), text);
  for (const [micros, text] of [[19930000, '$19.93'], [19934999, '$19.93'], [10000, '$0.01'], [9999, '$0.009999'], [60, '$0.00006'], [0, '$0.00'], [-400000, '$-0.40']]) assert.equal(dollars(micros), text);
});

test('how long a sum lasts', () => {
  for (const [micros, hourly, text] of [[20_000_000, 83_333, 'about 10 days'], [250_000, 83_333, 'about 3 hours'], [83_333, 83_333, 'about 1 hour'], [50_000, 83_333, 'about 36 minutes'], [1_389, 83_333, 'about 1 minute'], [1_000, 83_333, 'less than a minute'], [-5, 83_333, 'less than a minute']]) {
    assert.equal(lastsWords(micros, hourly), text);
  }
});

test('OG prices in the question', () => {
  assert.equal(ogWei(60000000000000000n), '0.06 OG');
  assert.equal(ogWei(420000000000000000n), '0.42 OG');
  assert.equal(ogWei(3100000000000000000n), '3.1 OG');
});

test('no_funds: the account is empty, and the way out is money; where another account pays, that one is', () => {
  assert.deepEqual(noServeWords({ reason: 'no_funds' }), { lead: 'this 0G account is empty', next: 'topup' });
  assert.deepEqual(noServeWords({ reason: 'no_funds', sponsored: true }), { lead: 'the 0G account that pays for this one is empty', next: 'sponsor' });
});

test('sponsor_ending: money of its own helps only when that has ended', () => {
  assert.deepEqual(noServeWords({ reason: 'sponsor_ending' }), { lead: 'whoever pays for this account has stopped, and nothing new starts until that has ended', next: 'sponsor' });
});

for (const reason of ['account_budget', 'principal_budget', 'key_budget']) {
  test(`a spent limit (${reason}) names when it is free again`, () => {
    const at = Math.floor(Date.now() / 1000) + 40 * 86400;
    assert.deepEqual(noServeWords({ reason, resetsAt: at }, momentWords), { lead: `a spending limit of this 0G account is used up, free again on ${momentWords(at)}`, next: 'end' });
  });
}

test('a spent sponsor cap names its limit', () => {
  assert.deepEqual(noServeWords({ reason: 'sponsor_cap' }), { lead: 'whoever pays for this account has set a monthly limit, and it is used up', next: 'sponsor' });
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
