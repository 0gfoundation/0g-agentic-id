import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'account-email-xdg'));

const { AccountService, AccountServiceError } = await import('../dist/cli/account/service.js');
const { accountStandIn } = await import('./standins/account.mjs');

const WALLET = { account: { address: '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad' }, signMessage: async () => '0x' + 'ab'.repeat(32) };
const DAOJIE = 'dao@jie.example';
const svcOf = async (p = {}, wallet = WALLET, opts = {}) => {
  const s = await accountStandIn(p);
  return { svc: new AccountService(s.at, { wallet, ...opts }), s };
};
const refuses = (code, status) => (e) => e instanceof AccountServiceError && e.code === code && e.status === status;

test('emailStart posts the address and takes 202 with no answer', async () => {
  const t = await svcOf();
  try {
    await t.svc.emailStart(DAOJIE);
    const asked = t.s.seen().find((r) => r.path === '/v1/auth/email/start');
    assert.ok(asked, t.s.requests().join('\n'));
    assert.deepEqual(JSON.parse(asked.raw), { address: DAOJIE });
  } finally { t.s.server.close(); }
});

test('emailStart keeps a refusal named rate_limited', async () => {
  const t = await svcOf({ emailStartRefuses: { status: 429, code: 'rate_limited' } });
  try {
    await assert.rejects(() => t.svc.emailStart(DAOJIE), refuses('rate_limited', 429));
  } finally { t.s.server.close(); }
});

test('emailVerify answers a session and whether the account is new', async () => {
  const t = await svcOf({ emailCreated: false, emails: { [DAOJIE]: { created: false } } });
  try {
    const a = await t.svc.emailVerify(DAOJIE, '123457');
    assert.equal(typeof a.session, 'string');
    assert.equal(a.created, false);
    const asked = t.s.seen().find((r) => r.path === '/v1/auth/email/verify');
    assert.deepEqual(JSON.parse(asked.raw), { address: DAOJIE, code: '123457' });
  } finally { t.s.server.close(); }
});

test('a wrong code is refused under its own name, bad_code', async () => {
  const t = await svcOf();
  try {
    await assert.rejects(() => t.svc.emailVerify(DAOJIE, '000000'), refuses('bad_code', 401));
  } finally { t.s.server.close(); }
});

test('an answer of the wrong shape is bad_answer, never a crash', async () => {
  let answered = 0;
  const broken = await new Promise((resolve) => {
    const s = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ session: 7 }));
      answered++;
    });
    s.unref();
    s.listen(0, '127.0.0.1', () => resolve({ server: s, at: `http://127.0.0.1:${s.address().port}` }));
  });
  try {
    const svc = new AccountService(broken.at, { wallet: WALLET });
    await assert.rejects(() => svc.emailVerify(DAOJIE, '123457'), (e) => e instanceof AccountServiceError && e.code === 'bad_answer');
    assert.equal(answered, 1);
  } finally { broken.server.close(); }
});

test('bindWallet signs the sign-in text and posts it under the session', async () => {
  const t = await svcOf();
  try {
    await t.svc.bindWallet('sess-1', 'galileo-account.0g.ai', 16602);
    const nonce = t.s.seen().find((r) => r.path === '/v1/auth/wallet/nonce');
    const login = t.s.seen().find((r) => r.path === '/v1/me/logins');
    assert.ok(nonce && login, t.s.requests().join('\n'));
    const body = JSON.parse(login.raw);
    assert.equal(body.kind, 'wallet');
    assert.equal(body.message.split('\n')[0], 'galileo-account.0g.ai wants you to sign in with your Ethereum account:');
    assert.equal(typeof body.signature, 'string');
    assert.equal(login.headers.authorization, 'Bearer sess-1');
  } finally { t.s.server.close(); }
});

test('bindWallet keeps the refusals of who one may sign in as', async () => {
  const loginTaken = await svcOf({ bindRefuses: { status: 409, code: 'login_taken' } });
  try { await assert.rejects(() => loginTaken.svc.bindWallet('sess-1', 'galileo-account.0g.ai', 16602), refuses('login_taken', 409)); }
  finally { loginTaken.s.server.close(); }
  const disabled = await svcOf({ bindRefuses: { status: 403, code: 'login_disabled' } });
  try { await assert.rejects(() => disabled.svc.bindWallet('sess-1', 'galileo-account.0g.ai', 16602), refuses('login_disabled', 403)); }
  finally { disabled.s.server.close(); }
});

test('a top-up posts whole cents with an idempotency key, and a repeat of the same answer reuses it', async () => {
  const t = await svcOf();
  try {
    const idem = await import('node:crypto').then((c) => c.randomBytes(16).toString('hex'));
    const a = await t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 2_000_000_00, idem);
    const b = await t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 2_000_000_00, idem);
    assert.equal(a.id, b.id, 'the same key answers the same top-up');
    const asked = t.s.seen().filter((r) => r.path.endsWith('/topups') && r.raw);
    assert.equal(asked.length, 2);
    assert.deepEqual(JSON.parse(asked[0].raw), { amount_micros: 2_000_000_00 });
    assert.equal(asked[0].headers['idempotency-key'], idem);
    assert.equal(asked[1].headers['idempotency-key'], idem);
    assert.match(a.url, /^https:\/\/checkout\.stripe\.com\//);
  } finally { t.s.server.close(); }
});

test('a checkout page that is not Stripe\'s is bad_answer and is never handed back', async () => {
  const t = await svcOf({ checkoutUrl: 'https://pay.example/c/pay/cs_1' });
  try {
    await assert.rejects(() => t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 500000, undefined), (e) => e instanceof AccountServiceError && e.code === 'bad_answer');
  } finally { t.s.server.close(); }
  const http = await svcOf({ checkoutUrl: 'http://checkout.stripe.com/c/pay/cs_1' });
  try {
    await assert.rejects(() => http.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 500000, undefined), (e) => e instanceof AccountServiceError && e.code === 'bad_answer');
  } finally { http.s.server.close(); }
});

test('a place that takes no cards answers 404, and the error keeps its status', async () => {
  const t = await svcOf({ noCards: true });
  try {
    await assert.rejects(() => t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 500000, undefined), (e) => e instanceof AccountServiceError && e.status === 404);
  } finally { t.s.server.close(); }
});

test('topUpPaid reads paid and pending as plain truth', async () => {
  const t = await svcOf();
  try {
    const { id } = await t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 500000, 'k1');
    assert.equal(await t.svc.topUpPaid('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', id), false);
    t.s.payTopup(id);
    assert.equal(await t.svc.topUpPaid('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', id), true);
  } finally { t.s.server.close(); }
});

test('an amount outside 0.50–10,000 or not in whole cents is refused by the service', async () => {
  const t = await svcOf();
  try {
    await assert.rejects(() => t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 499999, 'k2'), (e) => e instanceof AccountServiceError && e.status === 422);
    await assert.rejects(() => t.svc.topUp('sess-1', '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4', 10_000_000_001, 'k3'), (e) => e instanceof AccountServiceError && e.status === 422);
  } finally { t.s.server.close(); }
});
