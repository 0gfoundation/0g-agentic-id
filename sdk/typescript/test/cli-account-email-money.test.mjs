import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';
import { accountStandIn } from './standins/account.mjs';

const { AccountService, AccountServiceError } = await import('../dist/cli/account/service.js');

const OWNER = privateKeyToAccount(`0x${'42'.repeat(32)}`);
const EMAIL = 'dao@jie.example';
const ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const refused = (status, code) => (e) => e instanceof AccountServiceError && e.status === status && e.code === code;

async function client(t, p = {}) {
  const acc = await accountStandIn({ logins: { [`email:${EMAIL}`]: 'u-dao' }, ...p });
  t.after(() => acc.server.close());
  return { acc, svc: new AccountService(acc.at, { wallet: { account: OWNER, signMessage: (m) => OWNER.signMessage(m) } }) };
}

test('an address and its code sign in; a wrong code is told by its name', async (t) => {
  const { acc, svc } = await client(t);
  await svc.emailStart(EMAIL);
  await assert.rejects(svc.emailVerify(EMAIL, '000000'), refused(401, 'bad_code'));
  const known = await svc.emailVerify(EMAIL, '123457');
  assert.deepEqual([known.created, acc.world.sessions.get(known.session)], [false, 'u-dao']);
  assert.equal((await svc.emailVerify('new@jie.example', '123457')).created, true);
  assert.deepEqual(acc.seen().slice(0, 2).map((r) => JSON.parse(r.raw)), [{ address: EMAIL }, { address: EMAIL, code: '000000' }]);
});

test('a wallet is bound under the session, with the text that it signs in with', async (t) => {
  const { acc, svc } = await client(t);
  const { session } = await svc.emailVerify(EMAIL, '123457');
  await svc.bindWallet(session, 'galileo-account.0g.ai', 16602);
  assert.equal(acc.userOf(`wallet:${OWNER.address}`), 'u-dao');
  const { message } = JSON.parse(acc.seen().at(-1).raw);
  assert.match(message, new RegExp(`^galileo-account\\.0g\\.ai wants you to sign in with your Ethereum account:\n${OWNER.address}\n`));
  assert.match(message, /\nChain ID: 16602\n/);
  await assert.rejects(svc.bindWallet('none', 'galileo-account.0g.ai', 16602), refused(401, 'invalid_credential'));
  await svc.emailBindStart(session, 'too@jie.example');
  await svc.emailBind(session, 'too@jie.example', '123457');
  assert.equal(acc.userOf('email:too@jie.example'), 'u-dao');
});

test('a payment whose answer is lost is asked for again under the same key: one payment', async (t) => {
  const { acc, svc } = await client(t, { paidAfter: 2, refuse: (method, path, n) => (path.endsWith('/topups') && n === 1 ? 'dead' : undefined) });
  const { session } = await svc.emailVerify(EMAIL, '123457');
  const { id, url } = await svc.topUp(session, ID, 20_000_000);
  assert.equal(url, 'https://checkout.stripe.com/c/pay/cs_test_stand_in');
  const keys = acc.seen().filter((r) => r.path.endsWith('/topups')).map((r) => r.headers['idempotency-key']);
  assert.equal(keys.length, 2);
  assert.ok(keys[0] && keys[0] === keys[1]);
  assert.deepEqual([await svc.topUpPaid(session, ID, id), await svc.topUpPaid(session, ID, id)], [false, true]);
  await svc.topUp(session, ID, 20_000_000);
  assert.equal(acc.world.topups.length, 2, 'a second payment is one of its own');
});

test('a code is ordered and sent in once: when the answer is lost, whoever types it decides', async (t) => {
  const { acc, svc } = await client(t, { refuse: (method, path, n) => (path.startsWith('/v1/auth/email/') && n === 1 ? 'dead' : undefined) });
  await assert.rejects(svc.emailStart(EMAIL), refused(0, 'no_answer'));
  await assert.rejects(svc.emailVerify(EMAIL, '123457'), refused(0, 'no_answer'));
  assert.deepEqual(acc.requests(), ['POST /v1/auth/email/start', 'POST /v1/auth/email/verify']);
});

test('amounts that the service does not take', async (t) => {
  const { svc } = await client(t);
  const { session } = await svc.emailVerify(EMAIL, '123457');
  for (const [micros, code] of [[490_000, 'topup_below_minimum'], [10_000_010_000, 'topup_above_maximum'], [505_000, 'bad_amount']]) {
    await assert.rejects(svc.topUp(session, ID, micros), refused(400, code), code);
  }
});

test('an answer that says something else than it should is no answer', async (t) => {
  let answer = {};
  const server = createServer((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(answer)); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const svc = new AccountService(`http://127.0.0.1:${server.address().port}`, { wallet: { account: OWNER, signMessage: (m) => OWNER.signMessage(m) } });
  for (const [what, says, call] of [
    ['a session that is no text', { session: 7, created: true }, () => svc.emailVerify(EMAIL, '123457')],
    ['nothing about the account', { session: 's' }, () => svc.emailVerify(EMAIL, '123457')],
    ['a payment of another shape', { status: 'paid', credited_micros: 20_000_000 }, () => svc.topUpPaid('s', ID, 'topup-1')],
    ['no page', { id: 'topup-1' }, () => svc.topUp('s', ID, 20_000_000)],
    ['a page of somebody else', { id: 'topup-1', url: 'https://pay.example/' }, () => svc.topUp('s', ID, 20_000_000)],
  ]) {
    answer = says;
    await assert.rejects(call(), (e) => refused(e.status, 'bad_answer')(e), what);
  }
});
