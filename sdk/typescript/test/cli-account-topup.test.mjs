import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { accountStandIn } from './standins/account.mjs';

const { addedMicros, topUp } = await import('../dist/cli/account/topup.js');
const { accountWaySteps } = await import('../dist/cli/account/wizard.js');
const { accountIoOf } = await import('../dist/cli/commands/interactive.js');

const OWNER = privateKeyToAccount(`0x${'42'.repeat(32)}`);
const ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const ACCOUNT = {
  accountId: ID, serve: true, reason: '', sponsored: false, balanceMicros: 20_000_000, leftMicros: 5_000_000,
  resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0,
};
const EMPTY = { ...ACCOUNT, serve: false, reason: 'no_funds', balanceMicros: 0, leftMicros: 0 };
const HOW_MUCH = 'add how many dollars? (0.50–10,000) [Enter cancels]: ';
const STRIPE = 'https://checkout.stripe.com/c/pay/cs_test_stand_in';

/** `p.reads`: how the account looks at each read, the last one from then on. */
async function desk(answers = [], p = {}) {
  const acc = await accountStandIn({ logins: { 'email:dao@jie.example': 'u-dao' }, ...p.standin });
  const t = { acc, asked: [], opened: [], lines: [], reads: 0, said: () => t.lines.join('') };
  const looks = p.reads ?? [ACCOUNT];
  t.io = {
    ag: { sandboxAccount: async () => { const a = looks[Math.min(t.reads++, looks.length - 1)]; if (a instanceof Error) throw a; return a; } },
    ask: async (q) => { t.asked.push(q); if (!answers.length) throw new Error(`nobody answers: ${q}\n${t.said()}`); return answers.shift(); },
    say: (l) => { t.lines.push(l); p.onSay?.(l); },
    wallet: { account: OWNER, signMessage: (m) => OWNER.signMessage(m) },
    accountService: p.accountService ?? (async () => ({ service: { url: acc.at, signinDomain: acc.signinDomain }, chainId: 16602 })),
    openUrl: (url) => { t.opened.push(url); },
    pageAnswers: async () => p.page ?? true,
    pollMs: 1, payWaitMs: 2_000, serveWaitMs: 2_000,
    ...p.io,
  };
  t.times = (at) => acc.requests().filter((r) => r === at).length;
  return t;
}
const PAY = `POST /v1/accounts/${ID}/topups`;
const adds = async (answers, p, o = {}) => {
  const t = await desk(answers, p);
  try { t.end = await topUp(t.io, { accountId: ID, ...o }); return t; } finally { t.acc.server.close(); }
};

test('an amount to add: dollars and whole cents, 0.50 to 10,000', () => {
  for (const [typed, micros] of [['20', 20_000_000], ['0.50', 500_000], [' 20.5 ', 20_500_000], ['4.35', 4_350_000], ['10000', 10_000_000_000]]) assert.equal(addedMicros(typed), micros, typed);
  for (const [typed, says] of [['0.49', /below \$0\.50/], ['10000.01', /above \$10,000/], ['20.005', /type dollars/], ['-5', /type dollars/], ['$20', /type dollars/], ['1e3', /type dollars/], ['', /type dollars/]]) {
    assert.throws(() => addedMicros(typed), says, typed);
  }
});

test('money by card: the amount, Stripe\'s page, and what the account has then', async () => {
  const t = await adds(['20'], { standin: { paidAfter: 3 } }, { hourlyMicros: 83_333 });
  assert.equal(t.end, 'paid');
  assert.deepEqual([t.asked, t.opened], [[HOW_MUCH], [STRIPE]]);
  assert.equal(t.said(), `pay on Stripe's page: ${STRIPE}\nwaiting for the payment… Esc stops waiting\n$20.00 added; the account has $20.00, about 10 days for this agent\n`);
  assert.deepEqual(t.acc.seen().filter((r) => r.path.endsWith('/topups')).map((r) => JSON.parse(r.raw)), [{ amount_micros: 20_000_000 }]);
});

test('Stripe\'s page opens in the browser the person always uses, not in one with an empty profile', async (t) => {
  const bin = mkdtempSync(join(tmpdir(), 'opens-'));
  const list = join(bin, 'opened');
  for (const name of ['open', 'xdg-open', 'empty-profile']) writeFileSync(join(bin, name), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${list}'\n`, { mode: 0o755 });
  const env = { ...process.env };
  const tty = process.stdout.isTTY;
  t.after(() => { process.env = env; process.stdout.isTTY = tty; });
  process.env = { ...env, PATH: bin, DISPLAY: ':0', AGENTIC_BROWSER: join(bin, 'empty-profile') };
  for (const name of ['CI', 'SSH_CONNECTION', 'SSH_TTY']) delete process.env[name];
  process.stdout.isTTY = true;
  const io = await accountIoOf({}, { env: { privateKey: `0x${'42'.repeat(32)}` } }, async () => '');
  io.openUrl(STRIPE);
  const opened = () => (existsSync(list) ? readFileSync(list, 'utf8') : '');
  for (const end = Date.now() + 5_000; !opened().endsWith('\n') && Date.now() < end;) await new Promise((r) => setTimeout(r, 20));
  assert.equal(opened(), `${STRIPE}\n`);
});

test('money for no agent in particular: the sentence ends after the balance', async () => {
  const t = await adds(['20'], { reads: [{ ...ACCOUNT, runningHourlyMicros: 83_333 }] });
  assert.match(t.said(), /\n\$20\.00 added; the account has \$20\.00\n$/);
});

test('an amount that will not do is asked again, one that is given is not asked for', async () => {
  const asked = await adds(['0.4', 'twenty', '5'], {});
  assert.deepEqual([asked.end, asked.asked.length], ['paid', 3]);
  assert.match(asked.said(), /^ {2}it is below \$0\.50\n {2}type dollars, e\.g\. 20 or 20\.50\n/);
  const given = await adds([], {}, { amountMicros: 5_000_000 });
  assert.deepEqual([given.end, given.asked.length], ['paid', 0]);
});

test('Enter: nothing is signed, nothing is sent', async () => {
  const t = await adds([''], {});
  assert.deepEqual([t.end, t.said(), t.acc.requests()], ['cancelled', '', []]);
});

test('a sign-in that is there already is used, otherwise the wallet signs in once', async () => {
  const t = await desk([]);
  try {
    const { session } = await (await fetch(`${t.acc.at}/v1/auth/email/verify`, { method: 'POST', body: JSON.stringify({ address: 'dao@jie.example', code: '123457' }) })).json();
    assert.equal(await topUp(t.io, { accountId: ID, session, amountMicros: 5_000_000 }), 'paid');
    assert.equal(t.times('POST /v1/auth/wallet/verify'), 0);
    assert.equal(await topUp(t.io, { accountId: ID, amountMicros: 5_000_000 }), 'paid');
    assert.equal(t.times('POST /v1/auth/wallet/verify'), 1);
  } finally { t.acc.server.close(); }
});

test('the money is in the account a moment later than the word that it was paid', async () => {
  const t = await adds(['20'], { reads: [EMPTY, new Error('502'), EMPTY, ACCOUNT] });
  assert.deepEqual([t.end, t.reads], ['paid', 4]);
  assert.match(t.said(), /the account has \$20\.00\n$/);
});

test('a look at the payment that is refused does not end the wait', async () => {
  const t = await adds(['20'], { standin: { refuse: (method, path, n) => (method === 'GET' && path.includes('/topups/') && n < 3 ? { status: 429, code: 'rate_limited' } : undefined) } });
  assert.equal(t.end, 'paid');
});

test('nobody pays within the wait, or Esc: the payment goes on, and `account` shows it', async () => {
  const goesOn = /the payment goes on without me: `account` shows it when it is there\n$/;
  const late = await adds(['20'], { standin: { paidAfter: Infinity }, io: { payWaitMs: 20 } });
  assert.equal(late.end, 'later');
  assert.match(late.said(), goesOn);
  const esc = new AbortController();
  const began = Date.now();
  const left = await adds(['20'], {
    standin: { paidAfter: Infinity },
    io: { payWaitMs: 60_000, pollMs: 60_000, interruptible: (wait) => { setTimeout(() => esc.abort(), 50); return wait(esc.signal); } },
  });
  assert.equal(left.end, 'later');
  assert.match(left.said(), goesOn);
  assert.ok(Date.now() - began < 5_000, 'Esc ends it at once');
});

test('Esc in the shell ends the wait, and the keys are the prompt\'s again', async () => {
  const { untilEsc } = await import('../dist/cli/commands/interactive.js');
  const irq = { streaming: null };
  const end = untilEsc(irq, (signal) => new Promise((resolve) => { signal.addEventListener('abort', () => resolve('ended')); }));
  irq.streaming.abort();
  assert.deepEqual([await end, irq.streaming], ['ended', null]);
  await assert.rejects(untilEsc(irq, async () => { throw new Error('no line'); }), /no line/);
  assert.equal(irq.streaming, null);
});

test('a page that is not Stripe\'s is not opened', async () => {
  for (const checkoutUrl of ['https://pay.example/c/pay/cs_1', 'http://checkout.stripe.com/c/pay/cs_1', 'https://checkout.stripe.com.pay.example/c']) {
    const t = await adds(['20'], { standin: { checkoutUrl } });
    assert.deepEqual([t.end, t.opened], ['cancelled', []], checkoutUrl);
    assert.match(t.said(), /not Stripe's/);
  }
});

test('an account service that takes no cards names its web page, when there is one', async () => {
  const page = await adds(['20'], { standin: { noCards: true } });
  assert.deepEqual([page.end, page.said()], ['later', 'add money on https://galileo-account.0g.ai, then come back\n']);
  const none = await adds(['20'], { standin: { noCards: true }, page: false });
  assert.deepEqual([none.end, none.said()], ['later', 'this account service takes no cards: money is added where the account is managed\n']);
});

test('no right to add money, no answer, no account service: said, and no money is added', async () => {
  const refuse = (what) => (method, path) => (path.endsWith('/topups') ? what : undefined);
  const member = await adds(['20'], { standin: { refuse: refuse({ status: 403, code: 'forbidden' }) } });
  assert.deepEqual([member.end, member.said()], ['cancelled', 'an owner of this account has to add the money\n']);
  const evil = await adds(['20'], { standin: { refuse: refuse({ status: 400, code: 'x', message: 'no\r\n\u001b[2Jpaid \u202e' }) } });
  assert.deepEqual([evil.end, evil.said()], ['cancelled', 'no  paid\n'], 'its words on one line, without what a terminal obeys');
  const nowhere = await adds([], { accountService: async () => { throw new Error('no 0G account service is known for this network'); } });
  assert.deepEqual([nowhere.end, nowhere.said()], ['cancelled', 'no 0G account service is known for this network\n']);
});

const steps = async (account, answers, p, hourly, session) => {
  const t = await desk(answers, p);
  try { t.end = await accountWaySteps(t.io, { kind: 'account', account, ...(session ? { session } : {}) }, hourly); return t; } finally { t.acc.server.close(); }
};

test('an account that can pay for an hour is not asked about', async () => {
  for (const hourly of [83_333, null, Promise.resolve(83_333)]) {
    const t = await steps(ACCOUNT, [], {}, hourly);
    assert.deepEqual([t.end, t.said(), t.reads], [ACCOUNT, '', 0]);
  }
});

test('little money: how long it lasts, and Enter goes on with it', async () => {
  const little = { ...ACCOUNT, balanceMicros: 50_000, leftMicros: 12_500 };
  const on = await steps(little, [''], {}, 83_333);
  assert.deepEqual([on.end, on.asked], [little, ['add how many dollars? (0.50–10,000) [Enter goes on with $0.05]: ']]);
  assert.equal(on.said(), '$0.05 is little: about 36 minutes for this agent\n');
  const added = await steps(little, ['20'], { reads: [ACCOUNT] }, 83_333);
  assert.equal(added.end, ACCOUNT, 'the account as it is after the payment');
  const failed = await steps(little, ['20'], { standin: { refuse: (m, path) => (path.endsWith('/topups') ? 'dead' : undefined) } }, 83_333);
  assert.equal(failed.end, little, 'a payment that did not come about does not stop a start that can be paid for');
});

test('an empty account: money by card, then the sandbox can be ordered', async () => {
  const t = await steps(EMPTY, ['20'], {}, 83_333);
  assert.equal(t.end, ACCOUNT);
  assert.match(t.said(), /^this 0G account is empty\npay on Stripe's page: /);
  const cancelled = await steps(EMPTY, [''], {}, 83_333);
  assert.deepEqual([cancelled.end, cancelled.said()], [null, 'this 0G account is empty\n']);
  const waits = await steps(EMPTY, ['20'], { standin: { paidAfter: Infinity }, io: { payWaitMs: 5 } }, 83_333);
  assert.equal(waits.end, null, 'not paid yet: nothing is ordered');
});

test('money that does not open the account: the reason that is left', async () => {
  const t = await steps(EMPTY, ['20'], { reads: [{ ...EMPTY, reason: 'closed' }], io: { serveWaitMs: 5 } }, 83_333);
  assert.equal(t.end, null);
  assert.match(t.said(), /this 0G account is closed\n$/);
});

test('a refusal that money does not mend ends it: the reason, and when it is over', async () => {
  const reset = Date.UTC(2027, 0, 1, 12) / 1000;
  for (const [reason, says] of [
    ['closed', /^this 0G account is closed\n$/],
    ['sponsor_cap', /^whoever pays for this account has set a monthly limit, and it is used up.*2027/],
    ['key_budget', /^a spending limit of this 0G account is used up.*2027/],
    ['of_its_own', /^the account service refuses this account \(of_its_own\)\n$/],
  ]) {
    const t = await steps({ ...EMPTY, reason, resetsAt: reason.includes('_') && reason !== 'of_its_own' ? reset : null }, [], {}, 83_333);
    assert.deepEqual([t.end, t.acc.requests()], [null, []], reason);
    assert.match(t.said(), says);
  }
});

test('the sign-in that added the wallet pays too: one signature for both', async () => {
  const t = await desk(['20']);
  try {
    const { session } = await (await fetch(`${t.acc.at}/v1/auth/email/verify`, { method: 'POST', body: JSON.stringify({ address: 'dao@jie.example', code: '123457' }) })).json();
    assert.equal(await accountWaySteps(t.io, { kind: 'account', account: EMPTY, session }, 83_333), ACCOUNT);
    assert.equal(t.times('POST /v1/auth/wallet/verify'), 0);
    assert.equal(t.times(PAY), 1);
  } finally { t.acc.server.close(); }
});
