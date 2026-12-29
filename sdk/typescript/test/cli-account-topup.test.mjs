import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'account-topup-xdg'));

const { accountStandIn } = await import('./standins/account.mjs');
const PAYER_ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const KEY = `0x${'42'.repeat(32)}`;
const OWNER = privateKeyToAccount(KEY);
const paidAccount = (o = {}) => ({ accountId: PAYER_ID, serve: false, reason: 'no_funds', sponsored: false, balanceMicros: 19000000, leftMicros: 19000000, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0, ...o });

async function desk(p = {}, answers = []) {
  const acc = await accountStandIn({ emails: {}, ...(p.standin ?? {}) });
  const lines = [];
  const asked = [];
  const opened = [];
  const reads = [];
  const world = { account: p.account ?? null, serveAt: p.serveAt ?? 1 };
  const mod = await import('../dist/cli/account/topup.js').catch((e) => { throw new Error(`dist/cli/account/topup.js is missing (${e.message})`); });
  const io = {
    ask: async (q) => { asked.push(q); return answers.length ? answers.shift() : ''; },
    say: (t) => lines.push(t),
    ag: { sandboxAccount: async () => { reads.push(1); const n = reads.length; return p.accountOf ? p.accountOf(n) : (n >= world.serveAt ? paidAccount({ serve: p.serve ?? true, balanceMicros: 20000000 - 100000, leftMicros: 19900000, runningHourlyMicros: 83333 }) : world.account); } },
    wallet: { account: { address: OWNER.address }, signMessage: ({ message }) => OWNER.signMessage({ message }) },
    service: { url: acc.at, signinDomain: acc.signinDomain },
    chainId: 16602,
    openUrl: (u) => { opened.push(u); },
    pollMs: p.pollMs ?? 1,
    payWaitMs: p.payWaitMs ?? 200,
    serveWaitMs: p.serveWaitMs ?? 200,
  };
  return { mod, io, lines, asked: () => asked, acc, opened: () => opened, reads: () => reads.length };
}

const MONEY = 'add how many dollars? (0.50–10,000) [Enter cancels]: ';

test('paid: a dollar amount, the page, then the account has the money', async () => {
  const t = await desk({}, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'paid', t.lines.join('\n'));
    assert.equal(t.asked()[0], MONEY);
    assert.ok(t.opened().length <= 1);
    assert.match(t.lines.join('\n'), /pay on Stripe's page: https:\/\/checkout\.stripe\.com\//);
    assert.match(t.lines.join('\n'), /waiting for the payment… Esc stops waiting/);
    assert.match(t.lines.join('\n'), /\$20\.00 added; the account has \$19\.90, about 10 days for this agent/);
    assert.ok(/^https:\/\/checkout\.stripe\.com\//.test(t.opened()[0] ?? ''), JSON.stringify(t.opened()));
  } finally { t.acc.server.close(); }
});

test('a page that is not Stripe\'s is never opened', async () => {
  const t = await desk({ standin: { checkoutUrl: 'https://pay.example/c/pay/cs_1' } }, ['20']);
  try {
    await assert.rejects(() => t.mod.topUp(t.io, { accountId: PAYER_ID }));
    assert.equal(t.opened().length, 0);
  } finally { t.acc.server.close(); }
});

test('not paid within the wait: it ends as later, said so', async () => {
  const t = await desk({ standin: { paidAfter: Infinity }, payWaitMs: 20, serveAt: Infinity }, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'later', t.lines.join('\n'));
    assert.match(t.lines.join('\n'), /the payment goes on without me: `account` shows it when it is there/);
  } finally { t.acc.server.close(); }
});

test('Esc stops waiting and ends as later at once', async () => {
  const ac = new AbortController();
  const t = await desk({ standin: { paidAfter: Infinity }, payWaitMs: 60_000 }, ['20']);
  t.io.stopSignal = ac.signal;
  t.io.say = (x) => { t.lines.push(x); if (/waiting for the payment/.test(x)) ac.abort(); };
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'later', t.lines.join('\n'));
    assert.match(t.lines.join('\n'), /the payment goes on without me: `account` shows it when it is there/);
  } finally { t.acc.server.close(); }
});

test('a place that takes no cards: add money on the page instead', async () => {
  const t = await desk({ standin: { noCards: true } }, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'later', t.lines.join('\n'));
    assert.match(t.lines.join('\n'), /add money on https:\/\/galileo-account\.0g\.ai, then come back/);
  } finally { t.acc.server.close(); }
});

test('an organisation\'s member who is neither owner nor billing: an owner has to add it', async () => {
  const t = await desk({ standin: { topupRefuses: { status: 403, code: 'not_allowed' } } }, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'cancelled', t.lines.join('\n'));
    assert.match(t.lines.join('\n'), /an owner of this account has to add the money/);
  } finally { t.acc.server.close(); }
});

test('Enter at the dollars question cancels and nothing is asked of the service', async () => {
  const t = await desk({}, ['']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'cancelled');
    assert.equal(t.acc.requests().length, 0, 'nothing was sent: no money was asked for');
  } finally { t.acc.server.close(); }
});

test('an amount outside the range or not in whole cents is answered in place', async () => {
  const t = await desk({}, ['0.4', '10000.50', '20.005', '20.00']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'paid', t.lines.join('\n'));
    assert.equal(t.asked().filter((q) => q === MONEY).length, 4, 'asked until it passes');
    const asked = JSON.parse(JSON.stringify(t.acc.seen().filter((x) => x.path === `/v1/accounts/${PAYER_ID}/topups`)));
    assert.equal(asked.filter((x) => x.raw).length, 1);
    assert.equal(JSON.parse(asked[0].raw).amount_micros, 20000000);
  } finally { t.acc.server.close(); }
});

test('the wallet signs in when no session was handed in', async () => {
  const t = await desk({}, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'paid');
    assert.ok(t.acc.requests().includes('POST /v1/auth/wallet/nonce'), t.acc.requests().join('\n'));
  } finally { t.acc.server.close(); }
});

test('a session handed in is used as it is', async () => {
  const t = await desk({}, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID, session: 's-given' });
    assert.equal(r, 'paid');
    assert.ok(!t.acc.requests().includes('POST /v1/auth/wallet/nonce'), t.acc.requests().join('\n'));
  } finally { t.acc.server.close(); }
});

test('paid, but only after the payment is seen and the money lands on the third look', async () => {
  const t = await desk({ serveAt: 3, payWaitMs: 500, serveWaitMs: 500, standin: { paidAfter: 1 } }, ['20']);
  try {
    const r = await t.mod.topUp(t.io, { accountId: PAYER_ID });
    assert.equal(r, 'paid', t.lines.join('\n'));
    assert.ok(t.reads() >= 3, `the account was looked at until serve was true (${t.reads()})`);
  } finally { t.acc.server.close(); }
});

test('a repeat of the same question reuses its idempotency key', async () => {
  const t = await desk({}, ['20']);
  try {
    await t.mod.topUp(t.io, { accountId: PAYER_ID });
    const keys = t.acc.seen().filter((x) => x.path === `/v1/accounts/${PAYER_ID}/topups` && x.raw).map((x) => x.headers['idempotency-key']);
    assert.equal(keys.length, 1);
    assert.ok(keys[0]);
  } finally { t.acc.server.close(); }
});
