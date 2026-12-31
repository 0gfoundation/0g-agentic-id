import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import { readFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'account-service-xdg'));

const GIVER = JSON.parse(readFileSync(fileURLToPath(new URL('./assets/storage-giver-answers.json', import.meta.url)), 'utf8'));
const entryOf = (name) => GIVER.find((e) => e.name === name);

const mod = () => import('../dist/cli/account/service.js').catch((e) => {
  throw new Error(`dist/cli/account/service.js is missing (${e.message})`);
});
let cached = null;
const loadOnce = async () => { cached ??= await mod(); return cached; };

const FIRM = entryOf('sign in: verify (firm)');
const ACCOUNT_ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const BENEFICIARY = '01a2ad12-bbd6-75f7-bba9-ed32da3b4745';
const FIRM_WALLET = { address: FIRM.body.message.split('\n')[1] };

function recordingServer(script) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const raw = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, path: url.pathname, headers: req.headers, raw });
      const step = script.find((s) => s.method === req.method && (!s.path || s.path === url.pathname));
      if (!step) { res.writeHead(404).end('{}'); return; }
      if (step.consumed) step.consumed++;
      else step.consumed = 1;
      step.handle(req, res, { raw, url, seen });
    });
  });
  server.unref();
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, port: server.address().port, seen: () => seen,
  })));
}

const answer = (entry) => (req, res) => {
  res.writeHead(entry.status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(entry.answer));
};

const signInAnswer = (res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ nonce: '16383ee8b3539a74217d3e354a33df85' }));
};

const svc = async (port, wallet, opts = {}) => {
  const { AccountService } = await loadOnce();
  return new AccountService(`http://127.0.0.1:${port}`, {
    ...opts,
    wallet: wallet ?? { account: { address: FIRM_WALLET.address }, signMessage: async () => '0x' + 'ab'.repeat(32) },
  });
};

test('the sign-in text is the recording\'s, byte for byte, with no newline at its end', async () => {
  const { AccountService } = await loadOnce();
  const port = await recordingServer([
    { method: 'POST', path: '/v1/auth/wallet/nonce', handle: (req, res) => signInAnswer(res) },
    { method: 'POST', path: '/v1/auth/wallet/verify', handle: answer(FIRM) },
  ]);
  const s = new AccountService(`http://127.0.0.1:${port.port}`, {
    wallet: { account: { address: FIRM_WALLET.address }, signMessage: async () => '0x' + 'ab'.repeat(32) },
    now: () => Date.parse('2026-12-25T12:00:15Z'),
  });
  assert.deepEqual(await s.signIn('console.example.com', 16602), { session: 'session-3', created: true });
  const verify = port.seen().find((r) => r.path === '/v1/auth/wallet/verify');
  assert.equal(JSON.parse(verify.raw).message, FIRM.body.message);
  assert.ok(!FIRM.body.message.endsWith('\n'));
  assert.equal(verify.headers['content-type'], 'application/json');
  port.server.close();
});

test('the recorded giver calls replay: accounts, balance, cards, offer, withdraw, change', async () => {
  const { AccountService } = await loadOnce();
  const port = await recordingServer([
    { method: 'GET', path: '/v1/accounts', handle: answer(entryOf('giver: accounts')) },
    { method: 'GET', path: `/v1/accounts/${ACCOUNT_ID}/balance`, handle: answer(entryOf('giver: balance, never paid in')) },
    { method: 'GET', path: `/v1/accounts/${ACCOUNT_ID}/sponsorships`, handle: answer(entryOf('giver: cards, one offered')) },
    { method: 'POST', path: '/v1/sponsorships', handle: answer(entryOf('offer: one dollar')) },
    { method: 'POST', path: `/v1/sponsorships/${entryOf('offer: one dollar').answer.sponsorship.id}/withdraw`, handle: answer(entryOf('withdraw')) },
    { method: 'PATCH', path: `/v1/sponsorships/${entryOf('offer: two dollars').answer.sponsorship.id}`, handle: (req, res) => { res.writeHead(200).end('{}'); } },
  ]);
  const s = await svc(port.port);
  const accounts = await s.accounts('session-9');
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].id, ACCOUNT_ID);
  assert.equal(accounts[0].role, 'owner');
  assert.equal(accounts[0].status, 'active');
  const balances = await s.balance('session-9', ACCOUNT_ID);
  const storage = balances.find((b) => b.product === 'storage');
  assert.equal(storage.spendableMicros, 0);
  assert.equal(storage.runwaySecs, 0);
  const cards = await s.sponsorships('session-9', ACCOUNT_ID);
  assert.equal(cards.length, 1);
  assert.equal(cards[0].id, '01a2ad12-bbdf-7914-b66d-f07df44c6bbb');
  assert.equal(cards[0].status, 'offered');
  assert.equal(cards[0].capMicros, 1000000);
  const offered = await s.offer('session-9', { sponsorId: ACCOUNT_ID, beneficiaryId: BENEFICIARY, capMicros: 1000000 });
  assert.equal(offered.id, '01a2ad12-bbdf-7914-b66d-f07df44c6bbb');
  assert.equal(offered.sponsorId, ACCOUNT_ID);
  assert.equal(offered.beneficiaryId, BENEFICIARY);
  const req = port.seen().find((r) => r.method === 'POST' && r.path === '/v1/sponsorships');
  assert.deepEqual(JSON.parse(req.raw), { sponsor_id: ACCOUNT_ID, beneficiary_id: BENEFICIARY, products: ['storage'], cap_micros: 1000000 });
  assert.match(req.headers['idempotency-key'], /^[0-9a-f]{32}$/, 'a change carries a 16-byte hex idempotency key');
  await s.withdraw('session-9', '01a2ad12-bbdf-7914-b66d-f07df44c6bbb');
  const w = port.seen().find((r) => r.path.endsWith('/withdraw'));
  assert.match(w.headers['idempotency-key'], /^[0-9a-f]{32}$/);
  await s.changeCap('session-9', '01a2ad12-bbfd-7a44-9e41-fdc56ef50f4e', 3000000);
  const c = port.seen().find((r) => r.method === 'PATCH');
  assert.deepEqual(JSON.parse(c.raw), { cap_micros: 3000000 });
  assert.match(c.headers['idempotency-key'], /^[0-9a-f]{32}$/);
  for (const r of port.seen()) assert.equal(r.headers.authorization, 'Bearer session-9');
  port.server.close();
});

test('a balance with no runway_secs reads as null: no cost', async () => {
  const { AccountService } = await loadOnce();
  const port = await recordingServer([
    { method: 'GET', path: `/v1/accounts/${ACCOUNT_ID}/balance`, handle: answer(entryOf('giver: balance, five dollars')) },
  ]);
  const balances = await (await svc(port.port)).balance('session-9', ACCOUNT_ID);
  const storage = balances.find((b) => b.product === 'storage');
  assert.equal(storage.spendableMicros, 5000000);
  assert.equal(storage.runwaySecs, null);
  port.server.close();
});

test('a lost answer to an offer makes one offer, the same key going out again', async () => {
  const { AccountService } = await loadOnce();
  const offers = new Map();
  let attempts = 0;
  let first = true;
  const port = await recordingServer([
    { method: 'POST', path: '/v1/sponsorships', handle: (req, res, ctx) => {
      attempts++;
      const key = req.headers['idempotency-key'];
      if (!offers.has(key)) offers.set(key, entryOf('offer: one dollar').answer.sponsorship);
      if (first) { first = false; res.destroy(); return; }
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ sponsorship: offers.get(key) }));
    } },
  ]);
  const s = await svc(port.port);
  const offered = await s.offer('session-9', { sponsorId: ACCOUNT_ID, beneficiaryId: BENEFICIARY, capMicros: 1000000 });
  const posts = port.seen().filter((r) => r.method === 'POST' && r.path === '/v1/sponsorships');
  assert.equal(posts.length, 2, 'the lost answer went out once more');
  assert.equal(attempts, 2);
  assert.equal(posts[0].headers['idempotency-key'], posts[1].headers['idempotency-key'], 'the same key');
  assert.equal(offers.size, 1, 'one offer');
  assert.equal(offered.id, entryOf('offer: one dollar').answer.sponsorship.id);
  port.server.close();
});

test('offer_pending, sponsorship_state and forbidden are AccountServiceError with status and code', async () => {
  const { AccountServiceError } = await loadOnce();
  const cases = [
    [entryOf('offer: a second one').status, entryOf('offer: a second one').answer],
    [entryOf('change: an offer that waits').status, entryOf('change: an offer that waits').answer],
    [entryOf('withdraw again').status, entryOf('withdraw again').answer],
  ];
  for (const [status, answerBody] of cases) {
    const port = await recordingServer([
      { method: 'POST', path: '/v1/sponsorships', handle: (req, res) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(answerBody)); } },
    ]);
    const s = await svc(port.port);
    const err = await s.offer('session-9', { sponsorId: ACCOUNT_ID, beneficiaryId: BENEFICIARY, capMicros: 2000000 }).then(() => null, (e) => e);
    assert.ok(err instanceof AccountServiceError, 'the refusal is an AccountServiceError');
    assert.equal(err.status, status);
    assert.equal(err.code, answerBody.error.code);
    port.server.close();
  }
  for (const name of ['company: a billing offers', 'company: a member offers']) {
    const e = entryOf(name);
    const port = await recordingServer([
      { method: 'POST', path: '/v1/sponsorships', handle: (req, res) => { res.writeHead(e.status, { 'content-type': 'application/json' }); res.end(JSON.stringify(e.answer)); } },
    ]);
    const err = await (await svc(port.port)).offer('session-9', { sponsorId: ACCOUNT_ID, beneficiaryId: BENEFICIARY, capMicros: 1000000 }).then(() => null, (x) => x);
    assert.ok(err instanceof AccountServiceError);
    assert.equal(err.status, 403);
    assert.equal(err.code, 'forbidden');
    port.server.close();
  }
});

test('never a session, a signature or a body in the error, and no redirect is followed', async () => {
  const { AccountServiceError } = await loadOnce();
  const evil = 'session-' + '9'.repeat(40);
  const port = await recordingServer([
    { method: 'GET', path: '/v1/accounts', handle: (req, res) => { res.writeHead(401, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: { code: 'invalid_credential', message: 'this session is no good' } })); } },
  ]);
  const err = await (await svc(port.port)).accounts(evil).then(() => null, (e) => e);
  assert.ok(err instanceof AccountServiceError);
  assert.equal(err.status, 401);
  assert.equal(err.code, 'invalid_credential');
  assert.ok(!err.message.includes(evil), 'the error names no session');
  port.server.close();

  let followed = 0;
  const target = createServer((req, res) => { followed++; res.writeHead(200).end('{}'); });
  target.unref();
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const port2 = await recordingServer([
    { method: 'GET', path: '/v1/accounts', handle: (req, res) => { res.writeHead(302, { location: `http://127.0.0.1:${target.address().port}/v1/accounts` }); res.end(); } },
  ]);
  const refused = await (await svc(port2.port)).accounts('session-9').then(() => null, (e) => e);
  assert.ok(refused instanceof Error);
  assert.equal(followed, 0, 'the redirect is not followed');
  port2.server.close();
  target.close();
});

test('an answer over 1 MiB, or not of the expected shape, is an error', async () => {
  const port = await recordingServer([
    { method: 'GET', path: '/v1/accounts', handle: (req, res) => {
      const big = { accounts: [{ id: 'x', kind: 'personal', name: '', status: 'active', role: 'owner', principal_id: 'y', padding: 'p'.repeat(1024 * 1024 * 2) }] };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(big));
    } },
  ]);
  const err = await (await svc(port.port)).accounts('session-9').then(() => null, (e) => e);
  assert.ok(err instanceof Error, 'a huge answer is an error');
  port.server.close();

  const port2 = await recordingServer([
    { method: 'GET', path: '/v1/accounts', handle: (req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"weird": true}'); } },
  ]);
  const err2 = await (await svc(port2.port)).accounts('session-9').then(() => null, (e) => e);
  assert.ok(err2 instanceof Error, 'a shapeless answer is an error');
  port2.server.close();
});

test('409 idempotency_in_progress is a lost attempt, not a refusal: sent again within the three', async () => {
  const { AccountServiceError } = await loadOnce();
  const attempts = [];
  const port = await recordingServer([
    { method: 'POST', path: '/v1/sponsorships', handle: (req, res) => {
      attempts.push(req.headers['idempotency-key']);
      if (attempts.length === 1) {
        res.writeHead(409, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { code: 'idempotency_in_progress', message: 'the first one is still at work' } }));
        return;
      }
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify(entryOf('offer: one dollar').answer));
    } },
  ]);
  const err = await (await svc(port.port)).offer('session-9', { sponsorId: ACCOUNT_ID, beneficiaryId: BENEFICIARY, capMicros: 1000000 }).then(() => null, (e) => e);
  assert.ok(!err, `the in-progress answer is not a refusal (${err && err.message})`);
  void AccountServiceError;
  assert.equal(attempts.length, 2);
  assert.equal(attempts[0], attempts[1]);
  port.server.close();
});

test('an offer answered with no sponsorship or no id is bad_answer', async () => {
  for (const bad of [{ sponsorship: null }, { sponsorship: { sponsor_id: 'x' } }, {}]) {
    const port = await recordingServer([
      { method: 'POST', path: '/v1/sponsorships', handle: (req, res) => { res.writeHead(201, { 'content-type': 'application/json' }); res.end(JSON.stringify(bad)); } },
    ]);
    const err = await (await svc(port.port)).offer('session-9', { sponsorId: ACCOUNT_ID, beneficiaryId: BENEFICIARY, capMicros: 1000000 }).then(() => null, (e) => e);
    assert.ok(err instanceof Error, JSON.stringify(bad));
    assert.match(String((err).code ?? ''), /bad_answer/, JSON.stringify(bad));
    port.server.close();
  }
});

test('nobody there at all is AccountServiceError(0, no_answer), not a TypeError', async () => {
  const { AccountService, AccountServiceError } = await loadOnce();
  const s = new AccountService('http://127.0.0.1:1', {
    wallet: { account: { address: FIRM_WALLET.address }, signMessage: async () => '0x' + 'ab'.repeat(32) },
  });
  const err = await s.accounts('session-9').then(() => null, (e) => e);
  assert.ok(err instanceof AccountServiceError, `the error is an AccountServiceError, not ${(err || {}).constructor && String(err)}`);
  assert.equal(err.status, 0);
  assert.equal(err.code, 'no_answer');
});

test('a verify whose answer was lost begins again with a new nonce, once', async () => {
  const { AccountService, AccountServiceError } = await loadOnce();
  let verifies = 0;
  let nonces = 0;
  const port = await recordingServer([
    { method: 'POST', path: '/v1/auth/wallet/nonce', handle: (req, res) => { nonces++; res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ nonce: 'a-' + nonces })); } },
    { method: 'POST', path: '/v1/auth/wallet/verify', handle: (req, res) => { verifies++; res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ session: 'session-3', expires_at: 9 })); } },
  ]);
  const port2 = await recordingServer([
    { method: 'POST', path: '/v1/auth/wallet/nonce', handle: (req, res) => { nonces++; res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ nonce: 'b-' + nonces })); } },
    { method: 'POST', path: '/v1/auth/wallet/verify', handle: (req, res) => {
      verifies++;
      if (verifies === 1) { res.destroy(); return; }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ session: 'session-4', expires_at: 9 }));
    } },
  ]);
  const s2 = new AccountService(`http://127.0.0.1:${port2.port}`, {
    wallet: { account: { address: FIRM_WALLET.address }, signMessage: async () => '0x' + 'ab'.repeat(32) },
  });
  assert.deepEqual(await s2.signIn('console.example.com', 16602), { session: 'session-4', created: false });
  assert.equal(verifies, 2, 'the verify went out twice');
  assert.equal(nonces, 2, 'each verify had its own nonce');
  const p2verify = port2.seen().filter((r) => r.path === '/v1/auth/wallet/verify').map((r) => JSON.parse(r.raw).message);
  assert.notEqual(p2verify[0], p2verify[1], 'the second verify signs a new nonce, not the spent one');
  void port; void AccountServiceError;
  port.server.close(); port2.server.close();
});

test('a sign-in and a binding end, however slowly the service answers', async () => {
  const { AccountServiceError } = await loadOnce();
  const silent = await recordingServer([{ method: 'POST', path: '/v1/auth/wallet/nonce', handle: () => {} }]);
  const s = await svc(silent.port, undefined, { signInLimitMs: 200 });
  for (const waits of [() => s.signIn('console.example.com', 16602), () => s.bindWallet('session-3', 'console.example.com', 16602)]) {
    const began = Date.now();
    await assert.rejects(waits(), (e) => e instanceof AccountServiceError && e.code === 'no_answer');
    assert.ok(Date.now() - began < 3_000);
  }
  silent.server.closeAllConnections();
  silent.server.close();
});

test('a service that does not answer is said once while it is tried again, and a quick one is not', async () => {
  const { AccountService } = await loadOnce();
  for (const [delay, told] of [[60, 1], [0, 0]]) {
    let said = 0, asked = 0;
    const server = createServer((req, res) => {
      asked += 1;
      if (asked < 3) { setTimeout(() => res.destroy(), delay); return; }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ accounts: [] }));
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const s = new AccountService(`http://127.0.0.1:${server.address().port}`, { wallet: { account: FIRM_WALLET, signMessage: async () => '0x' }, slow: () => { said += 1; }, slowAfterMs: 30 });
    assert.deepEqual(await s.accounts('session', { at: Date.now() + 5_000 }), []);
    assert.equal(asked, 3);
    assert.equal(said, told, `answered after ${delay} ms`);
    server.close();
  }
});
