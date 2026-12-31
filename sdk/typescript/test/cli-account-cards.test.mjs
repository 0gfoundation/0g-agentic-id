import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-card-xdg'));

const { AgentStorage } = await import('../dist/AgentStorage.js');
const { accountServiceOf, giveCard, offerStorageCard, signInGiver } = await import('../dist/cli/account/cards.js');
const { accountStandIn } = await import('./standins/account.mjs');

const SEAL = `0x${'7d'.repeat(32)}`;
const OWNER = privateKeyToAccount(`0x${'42'.repeat(32)}`);
const GIVER_ADDR = '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad';
const GIVER_ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const ORG_ID = '01a2ad12-c84b-773b-8318-b82cba6d9df6';
const STORAGE_ACCOUNT = '01a2ad12-bbd6-75f7-bba9-ed32da3b4745';
const ACCOUNT_DOMAIN = 'galileo-account.0g.ai';

function walletStub(signed) {
  return {
    account: { address: GIVER_ADDR },
    signMessage: async ({ message }) => { signed.push(message); return `0x${'ab'.repeat(32)}`; },
  };
}

function attestorServer(p = {}) {
  const current = { account: p.account === undefined ? STORAGE_ACCOUNT : p.account, state: p.state ?? 'none', offers: p.offers ?? [], cap: 1000000, reads: 0, accepts: 0 };
  const seen = [];
  let acceptHits = 0;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      seen.push({ method: req.method, path: url.pathname, headers: req.headers, raw: Buffer.concat(chunks).toString('utf8') });
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      const body = () => ({ account: current.account, state: current.state, cap_micros: current.cap, used_micros: 0,
        held_bytes: 0, max_bytes: 21474836480, paid_until: null, kept_until: null, offers: current.offers, needed: true });
      if (url.pathname === '/config') return json(200, p.config === false ? {} : { storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null, ...(p.configUrl !== undefined ? { account_url: p.configUrl } : {}) } });
      if (req.method === 'GET' && url.pathname === '/storage/account') {
        current.reads++;
        if (p.capAfterPatch !== undefined && current.reads > 1) current.cap = p.capAfterPatch;
        return json(200, body());
      }
      if (req.method === 'POST' && url.pathname === '/storage/account') { current.account = p.afterOpen ?? STORAGE_ACCOUNT; return json(200, body()); }
      if (req.method === 'POST' && url.pathname === '/storage/account/accept') {
        acceptHits++;
        current.accepts++;
        if (p.capAtAccept !== undefined) current.cap = p.capAtAccept;
        if (acceptHits <= (p.acceptBusy ?? 0)) return json(409, { error: { code: 'storage_busy', message: 'one at a time' } });
        current.state = 'active';
        current.offers = [];
        return json(200, body());
      }
      res.writeHead(404).end();
    });
  });
  server.unref();
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, port: server.address().port, seen: () => seen, acceptHits: () => acceptHits, current,
  })));
}

/** The CLI's client as giveCard sees it, against `att`, and the wallet that pays. */
function clientOf(attPort, storage, { ctx = {}, timing } = {}) {
  return {
    attestorConfig: async () => ({ chain_id: 16602, storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null, ...storage } }),
    storage: new AgentStorage({
      attestorUrl: `http://127.0.0.1:${attPort}`,
      account: OWNER,
      walletClient: { signMessage: ({ message }) => OWNER.signMessage({ message }) },
      chain: { id: 16602 },
      ...ctx,
    }, timing),
  };
}
const PAYER = { account: { address: OWNER.address }, signMessage: ({ message }) => OWNER.signMessage({ message }) };

async function pair(attP = {}, accP = {}, p = {}) {
  const att = await attestorServer(attP);
  const acc = await accountStandIn(accP);
  const service = { url: `http://127.0.0.1:${acc.port}`, signinDomain: ACCOUNT_DOMAIN };
  const ag = clientOf(att.port, { account_url: p.configUrl ?? service.url }, p);
  if (p.config !== undefined) ag.attestorConfig = async () => p.config;
  const give = (opts = {}, giver = {}) => giveCard(ag, SEAL, { wallet: PAYER, service, ...giver }, opts);
  return { att, acc, ag, service, give };
}

const storagePaths = (att) => att.seen().filter((r) => r.path.startsWith('/storage')).map((r) => `${r.method} ${r.path}`);
const offerPosts = (acc) => acc.seen().filter((r) => r.method === 'POST' && r.path === '/v1/sponsorships');

test('nothing there: open, sign in, offer, accept — one card, one offer', async () => {
  const { att, acc, give } = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT });
  const result = await give();
  assert.equal(result.state, 'active');
  assert.equal(result.account, STORAGE_ACCOUNT);
  assert.deepEqual(storagePaths(att), ['GET /storage/account', 'POST /storage/account', 'POST /storage/account/accept']);
  assert.equal(acc.cards().filter((c) => c.status !== 'withdrawn').length, 1, 'one offer made');
  assert.equal(acc.cards()[0].capMicros, 1000000, 'the amount comes from /config card_micros');
  const accept = att.seen().find((r) => r.path === '/storage/account/accept');
  assert.equal(JSON.parse(accept.raw).sponsorship, acc.cards()[0].id);
  att.server.close(); acc.server.close();
});

test('an account there: no open; an open offer of this giver with the same amount is taken', async () => {
  const { att, acc, give } = await pair({ state: 'waiting' },
    { cards: [{ id: 'off-existing', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'offered' }] });
  const result = await give();
  assert.equal(result.state, 'active');
  assert.ok(!att.seen().some((r) => r.method === 'POST' && r.path === '/storage/account'), 'no open when the account is there');
  assert.equal(offerPosts(acc).length, 0, 'the open offer is taken, not offered anew');
  const accept = att.seen().find((r) => r.path === '/storage/account/accept');
  assert.deepEqual(JSON.parse(accept.raw), { seal_id: SEAL.toLowerCase(), sponsorship: 'off-existing' });
  att.server.close(); acc.server.close();
});

test('an open offer to another agent is left alone', async () => {
  const { att, acc, give } = await pair({ state: 'none' },
    { cards: [{ id: 'off-other', sponsorId: GIVER_ID, beneficiaryId: '01a2ad12-0000-75f7-bba9-ed32da3b4745', capMicros: 1000000, status: 'offered' }] });
  await give();
  assert.deepEqual(offerPosts(acc).map((r) => JSON.parse(r.raw).beneficiary_id), [STORAGE_ACCOUNT]);
  const accept = att.seen().find((r) => r.path === '/storage/account/accept');
  assert.notEqual(JSON.parse(accept.raw).sponsorship, 'off-other');
  assert.equal(acc.cards().find((c) => c.id === 'off-other').status, 'offered');
  att.server.close(); acc.server.close();
});

test('an open offer with another amount is withdrawn and offered anew', async () => {
  const { att, acc, give } = await pair({ state: 'waiting' },
    { cards: [{ id: 'off-low', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 500000, status: 'offered' }] });
  const result = await give({ capMicros: 2000000 });
  assert.equal(result.state, 'active');
  assert.ok(acc.seen().some((r) => r.path === '/v1/sponsorships/off-low/withdraw'), 'the old offer is withdrawn');
  assert.equal(offerPosts(acc).length, 1, 'before the new one is made, not after it is refused');
  assert.equal(acc.cards().filter((c) => c.status === 'offered').length, 1);
  assert.equal(acc.cards().find((c) => c.status === 'offered').capMicros, 2000000);
  const accept = att.seen().find((r) => r.path === '/storage/account/accept');
  assert.equal(JSON.parse(accept.raw).sponsorship, acc.cards().find((c) => c.status === 'offered').id);
  att.server.close(); acc.server.close();
});

test('an active card of this giver: the same amount does nothing, another amount PATCHes and that is all', async () => {
  const live = [{ id: 'live-1', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'active' }];
  const same = await pair({ state: 'active' }, { cards: live });
  const r1 = await same.give();
  assert.equal(r1.state, 'active');
  assert.equal(offerPosts(same.acc).length, 0, 'nothing offered');
  assert.ok(!same.acc.seen().some((r) => r.method === 'PATCH'), 'nothing changed');
  assert.ok(!same.att.seen().some((r) => r.path === '/storage/account/accept'), 'nothing accepted');
  same.att.server.close(); same.acc.server.close();

  const changed = await pair({ state: 'active', capAfterPatch: 2000000 }, { cards: live });
  const r2 = await changed.give({ capMicros: 2000000 });
  assert.equal(r2.state, 'active');
  assert.equal(r2.capMicros, 2000000, 'what comes back is the status after the change');
  const patch = changed.acc.seen().find((r) => r.method === 'PATCH');
  assert.ok(patch, 'the live card is PATCHed');
  assert.deepEqual(JSON.parse(patch.raw), { cap_micros: 2000000 });
  assert.equal(offerPosts(changed.acc).length, 0, 'no new offer');
  assert.ok(!changed.att.seen().some((r) => r.path === '/storage/account/accept'), 'nothing accepted');
  assert.equal(changed.acc.cards().find((c) => c.id === 'live-1').capMicros, 2000000);
  changed.att.server.close(); changed.acc.server.close();
});

test('a live card of another payer, a former owner\'s, or one that is ending: a new offer, and the balance must last seven days', async () => {
  const { StorageCardRefusedError } = await import('../dist/index.js');
  for (const state of ['active', 'other', 'ending']) {
    for (const runway of [undefined, 8 * 86400, 6 * 86400]) {
      const balances = [{ product: 'storage', spendable_micros: 5000000, debt_micros: 0, live_micros: 5000000, recurring_micros: 0, read_at: 1, linked: true }];
      if (runway !== undefined) balances[0].runway_secs = runway;
      const p = await pair({ state }, { balances });
      const out = await p.give().then((r) => ({ ok: true, r }), (e) => ({ ok: false, e }));
      if (runway === 6 * 86400) {
        assert.ok(!out.ok, `${state}: seven days are needed when another's card is given up`);
        assert.ok(out.e instanceof StorageCardRefusedError);
        assert.equal(out.e.reason, 'runway');
        assert.equal(offerPosts(p.acc).length, 0, 'nothing offered');
      } else {
        assert.ok(out.ok, `${state} runway=${String(runway)}: a new offer is made`);
        assert.equal(p.acc.cards().filter((c) => c.status === 'offered').length, 1);
      }
      p.att.server.close(); p.acc.server.close();
    }
  }
});

test('a first card needs no seven days of money', async () => {
  const p = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT },
    { balances: [{ product: 'storage', spendable_micros: 5000000, debt_micros: 0, live_micros: 5000000, recurring_micros: 0, runway_secs: 86400, read_at: 1, linked: true }] });
  assert.equal((await p.give()).state, 'active');
  p.att.server.close(); p.acc.server.close();
});

test('without an amount the card is of the size the attestor names', async () => {
  const p = await pair({ state: 'none' }, {}, { config: null });
  p.ag.attestorConfig = async () => ({ chain_id: 16602, storage: { chain_id: 16602, card_micros: 3000000, confirm_url: null, account_url: p.service.url } });
  await p.give();
  assert.equal(p.acc.cards()[0].capMicros, 3000000);
  p.att.server.close(); p.acc.server.close();
});

test('money that is there for another product pays for no storage', async () => {
  const { StorageCardRefusedError } = await import('../dist/index.js');
  const p = await pair({ state: 'none' },
    { balances: [{ product: 'sandbox', spendable_micros: 5000000, debt_micros: 0, live_micros: 5000000, recurring_micros: 0, read_at: 1, linked: true }] });
  const err = await p.give().then(() => null, (e) => e);
  assert.ok(err instanceof StorageCardRefusedError);
  assert.equal(err.reason, 'sponsor_unfunded');
  assert.equal(offerPosts(p.acc).length, 0, 'nothing offered');
  p.att.server.close(); p.acc.server.close();
});

test('unless told otherwise the personal account pays, never the first one of the list', async () => {
  const p = await pair({ state: 'none' }, { accounts: [
    { id: ORG_ID, kind: 'org', name: 'Firm', status: 'active', role: 'owner' },
    { id: GIVER_ID, kind: 'personal', name: '', status: 'active', role: 'owner' },
  ] });
  await p.give();
  assert.equal(JSON.parse(offerPosts(p.acc)[0].raw).sponsor_id, GIVER_ID);
  p.att.server.close(); p.acc.server.close();
});

test('an empty 0G account is refused before anything is offered', async () => {
  const { StorageCardRefusedError } = await import('../dist/index.js');
  const p = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT },
    { balances: [{ product: 'storage', spendable_micros: 0, debt_micros: 0, live_micros: 0, recurring_micros: 0, runway_secs: 0, read_at: 1, linked: true }] });
  const err = await p.give().then(() => null, (e) => e);
  assert.ok(err instanceof StorageCardRefusedError);
  assert.equal(err.reason, 'sponsor_unfunded');
  assert.equal(offerPosts(p.acc).length, 0, 'nothing offered');
  p.att.server.close(); p.acc.server.close();
});

test('a member may not pay from the organisation, and an unknown 0G account is refused', async () => {
  const accounts = [
    { id: GIVER_ID, kind: 'personal', name: '', status: 'active', role: 'owner' },
    { id: ORG_ID, kind: 'org', name: 'Firm', status: 'active', role: 'member' },
  ];
  const member = await pair({}, { accounts });
  const err = await member.give({}, { from: ORG_ID }).then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.match(err.message, /owner/);
  assert.equal(offerPosts(member.acc).length, 0, 'nothing offered');
  member.att.server.close(); member.acc.server.close();

  const missing = await pair({}, { accounts });
  const miss = await missing.give({}, { from: '01900000-0000-7000-8000-000000000000' }).then(() => null, (e) => e);
  assert.ok(miss instanceof Error);
  assert.match(miss.message, /01900000/);
  missing.att.server.close(); missing.acc.server.close();
});

test('an amount that is none signs nothing and asks nobody', async () => {
  const { att, acc, give } = await pair();
  for (const bad of [0, -1, 1.5]) {
    await assert.rejects(give({ capMicros: bad }), /whole number/, String(bad));
  }
  assert.deepEqual([storagePaths(att).length, acc.seen().length], [0, 0]);
  att.server.close(); acc.server.close();
});

test('the wallet that pays need not be the owner: it signs in, the owner takes the card', async () => {
  for (const stood of [{ account: null, state: 'none' }, { state: 'ending' }, { state: 'unpaid' }]) {
    const { att, acc, give } = await pair(stood);
    const signed = [];
    const after = await give({ capMicros: 2000000 }, { wallet: walletStub(signed) });
    assert.equal(after.state, 'active', stood.state);
    assert.deepEqual(acc.cards().map((c) => [c.sponsorId, c.beneficiaryId, c.capMicros]), [[GIVER_ID, STORAGE_ACCOUNT, 2000000]]);
    assert.equal(signed.length, 1, 'the paying wallet signs in, and nothing else');
    const accept = att.seen().filter((r) => r.path.startsWith('/storage')).at(-1);
    assert.equal(JSON.parse(accept.raw).sponsorship, acc.cards()[0].id);
    att.server.close(); acc.server.close();
  }
});

test('an account service that /config names differently: nothing is signed, both names in the error', async () => {
  const p = await pair({}, {}, { configUrl: 'https://other-account.example' });
  const err = await p.give().then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.match(err.message, /other-account\.example/);
  assert.match(err.message, /127\.0\.0\.1/, 'both names appear');
  assert.equal(p.acc.seen().length, 0, 'nothing asked of the account service');
  assert.equal(storagePaths(p.att).length, 0, 'nothing asked of the attestor');
  p.att.server.close(); p.acc.server.close();
});

test('an attestor without storage takes no card, and one that cannot be read is not such an attestor', async () => {
  for (const [config, words] of [[{ chain_id: 16602 }, /does not take storage allowances/], [{ chain_id: 16602, storage: null }, /does not take storage allowances/], [null, /the attestor could not be reached/]]) {
    const { att, acc, give } = await pair({ account: null }, {}, { config });
    await assert.rejects(give(), words);
    assert.equal(acc.seen().length, 0, 'nobody was asked to sign in');
    att.server.close(); acc.server.close();
  }
  const { att, acc, ag, give } = await pair();
  ag.attestorConfig = async () => { throw new Error('GET /config could not be read'); };
  await assert.rejects(give(), /the attestor could not be reached/);
  assert.equal(acc.seen().length, 0);
  att.server.close(); acc.server.close();
});

test('a giver who signed in ahead of a deploy signs once, and the card takes that sign-in', async () => {
  const { att, acc, ag, service, give } = await pair({ account: null, state: 'none' });
  const signed = [];
  const wallet = walletStub(signed);
  const ahead = await signInGiver(ag, { wallet, service });
  assert.deepEqual([ahead.url, ahead.address, ahead.accountId], [service.url, GIVER_ADDR, GIVER_ID]);
  assert.equal(storagePaths(att).length, 0, 'a sign-in needs no agent');
  const before = acc.seen().length;
  const result = await give({ signedIn: Promise.resolve(ahead) }, { wallet });
  assert.equal(result.state, 'active');
  assert.equal(signed.length, 1, 'signed once');
  const after = acc.seen().slice(before);
  assert.deepEqual(after.map((r) => `${r.method} ${r.path}`).sort(),
    [`GET /v1/accounts/${GIVER_ID}/balance`, `GET /v1/accounts/${GIVER_ID}/sponsorships`, 'POST /v1/sponsorships']);
  assert.ok(after.every((r) => r.headers.authorization === `Bearer ${ahead.session}`));
  assert.deepEqual(acc.cards().map((c) => [c.sponsorId, c.beneficiaryId, c.capMicros]), [[GIVER_ID, STORAGE_ACCOUNT, 1000000]]);
  att.server.close(); acc.server.close();
});

test('a wallet that had no 0G account: the sign-in opened one, and the card says so', async () => {
  for (const [logins, opened] of [[{}, ['opened']], [{ [`wallet:${GIVER_ADDR}`]: 'u-giver' }, []]]) {
    const { att, acc, ag, service, give } = await pair({ state: 'none' }, { logins });
    const giver = { wallet: walletStub([]), service };
    const steps = [];
    await give({ onStep: (step) => steps.push(step) }, giver);
    assert.deepEqual(steps, ['read', 'signin', ...opened, 'offer', 'accept']);
    acc.world.logins = new Map(Object.entries(logins).map(([login, user]) => [login.toLowerCase(), user]));
    const ahead = [];
    await give({ signedIn: signInGiver(ag, giver), onStep: (step) => ahead.push(step) }, giver);
    assert.deepEqual(ahead.filter((step) => step === 'opened'), opened, 'ahead of a deploy too');
    acc.world.logins = new Map(Object.entries(logins).map(([login, user]) => [login.toLowerCase(), user]));
    const offer = [];
    await offerStorageCard(ag, { account: STORAGE_ACCOUNT, capMicros: 1000000, giver, onStep: (step) => offer.push(step) });
    assert.deepEqual(offer, opened);
    att.server.close(); acc.server.close();
  }
});

test('a sign-in ahead that failed, or was for something else, is made again', async () => {
  const good = { address: GIVER_ADDR, session: 'old', accountId: GIVER_ID };
  for (const [what, signedIn, from] of [
    ['failed', () => Promise.reject(new Error('the line was down'))],
    ['another account service', () => ({ ...good, url: 'https://other-account.example' })],
    ['another wallet', (url) => ({ ...good, url, address: OWNER.address })],
    ['another 0G account', (url) => ({ ...good, url, accountId: ORG_ID }), GIVER_ID],
  ]) {
    const { att, acc, service, give } = await pair({ state: 'none' });
    const signed = [];
    const result = await give({ signedIn: signedIn(service.url) }, { wallet: walletStub(signed), ...(from ? { from } : {}) });
    assert.equal(result.state, 'active', what);
    assert.equal(signed.length, 1, `${what}: signed anew`);
    assert.ok(!acc.seen().some((r) => r.headers.authorization === 'Bearer old'), what);
    assert.deepEqual(acc.cards().map((c) => c.sponsorId), [GIVER_ID], what);
    att.server.close(); acc.server.close();
  }
  const { att, acc, service, give } = await pair({ state: 'none' });
  const signed = [];
  acc.world.sessions.set('old', 'u-giver');
  await give({ signedIn: { ...good, url: service.url, address: GIVER_ADDR.toLowerCase() } }, { wallet: walletStub(signed) });
  assert.equal(signed.length, 0, 'an address is the same in any spelling');
  att.server.close(); acc.server.close();
});

test('a sign-in ahead that fails says nothing before the card is given, and refuses what giveCard refuses', async () => {
  const p = await pair({ state: 'none' }, { refuse: (method, path, n) => (path === '/v1/auth/wallet/nonce' && n <= 3 ? 'dead' : undefined) });
  const signedIn = signInGiver(p.ag, { wallet: walletStub([]), service: p.service });
  for (let i = 0; i < 400 && p.acc.seen().length < 3; i += 1) await new Promise((r) => setTimeout(r, 10));
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await p.give({ signedIn }, { wallet: walletStub([]) })).state, 'active');
  await assert.rejects(signedIn, 'whoever awaits it hears why');
  p.att.server.close(); p.acc.server.close();

  const signed = [];
  const elsewhere = await pair({}, {}, { configUrl: 'https://other-account.example' });
  await assert.rejects(signInGiver(elsewhere.ag, { wallet: walletStub(signed), service: elsewhere.service }), /other-account\.example/);
  const without = await pair({}, {}, { config: { chain_id: 16602 } });
  await assert.rejects(signInGiver(without.ag, { wallet: walletStub(signed), service: without.service }), /does not take storage allowances/);
  assert.deepEqual([signed.length, elsewhere.acc.seen().length, without.acc.seen().length], [0, 0, 0], 'nothing signed, nothing sent');
  for (const q of [elsewhere, without]) { q.att.server.close(); q.acc.server.close(); }
});

test('an attestor that is busy with the agent is asked again, and the card is taken', async () => {
  const { att, acc, give } = await pair({ acceptBusy: 2 }, {}, { timing: { busyRetryMs: 5, busyLimitMs: 500 } });
  assert.equal((await give()).state, 'active');
  assert.equal(att.acceptHits(), 3, 'two busy answers, then the good one');
  assert.equal(offerPosts(acc).length, 1, 'one offer for all three');
  att.server.close(); acc.server.close();
});

test('offer_pending: the cards are read again once, and the offer that waits is taken', async () => {
  const p = await pair({ state: 'waiting' }, { race409: true, raceCap: 1000000 });
  const result = await p.give();
  assert.equal(result.state, 'active');
  const accept = p.att.seen().find((r) => r.path === '/storage/account/accept');
  assert.equal(JSON.parse(accept.raw).sponsorship, 'off-race');
  assert.equal(p.acc.seen().filter((r) => r.method === 'GET' && r.path.endsWith('/sponsorships')).length, 2, 'the cards were read again exactly once');
  p.att.server.close(); p.acc.server.close();
});

test('killed after each request: the next call finds the account, the offer or the card — one card, one offer', async () => {
  const first = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT },
    { refuse: (method, path) => (path === '/v1/auth/wallet/verify' ? 'dead' : undefined) });
  const outcome = await first.give().then(() => 'ok', (e) => `died: ${e.message}`);
  assert.match(outcome, /died/, 'the first run dies at the sign-in');
  assert.equal(first.att.seen().filter((r) => r.method === 'POST' && r.path === '/storage/account').length, 1, 'the account was opened once');
  assert.equal(offerPosts(first.acc).length, 0, 'nothing offered yet');
  first.acc.server.close();

  const second = await pair({ account: STORAGE_ACCOUNT, state: 'none' }, {});
  const r2 = await second.give().then(() => 'ok', (e) => `died: ${e.message}`);
  assert.equal(r2, 'ok', 'a later run completes from the account that is there');
  assert.equal(second.acc.cards().filter((c) => c.status !== 'withdrawn').length, 1, 'one card at the end');
  assert.equal(second.att.seen().filter((r) => r.path === '/storage/account/accept').length, 1);
  second.att.server.close(); second.acc.server.close();

  const atOffer = await pair({ account: STORAGE_ACCOUNT, state: 'waiting' },
    { cards: [{ id: 'off-x', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'offered' }] });
  const r3 = await atOffer.give().then(() => 'ok', (e) => `died: ${e.message}`);
  assert.equal(r3, 'ok', 'a run that finds the offer waiting takes it');
  assert.equal(offerPosts(atOffer.acc).length, 0, 'no second offer');
  atOffer.att.server.close(); atOffer.acc.server.close();

  const atCard = await pair({ state: 'active' },
    { cards: [{ id: 'off-x', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'active' }] });
  const r4 = await atCard.give();
  assert.equal(r4.state, 'active');
  assert.ok(!atCard.att.seen().some((r) => r.path === '/storage/account/accept'), 'the live card needs nothing');
  assert.equal(offerPosts(atCard.acc).length, 0);
  atCard.att.server.close(); atCard.acc.server.close();
  first.att.server.close();
});

test('offerStorageCard: the offer alone, for whoever pays for somebody else\'s agent', async () => {
  const { att, acc, ag, service } = await pair();
  const signed = [];
  const { offerId } = await offerStorageCard(ag, { account: STORAGE_ACCOUNT, capMicros: 1000000, giver: { wallet: walletStub(signed), service } });
  assert.equal(offerId, acc.cards()[0].id);
  assert.equal(acc.cards()[0].beneficiaryId, STORAGE_ACCOUNT);
  assert.equal(acc.cards()[0].sponsorId, GIVER_ID);
  assert.equal(signed.length, 1, 'one wallet signature, the sign-in');
  assert.match(signed[0], /galileo-account\.0g\.ai/);
  assert.match(signed[0], /\nChain ID: 16602\n/);
  att.server.close(); acc.server.close();

  const from = await pair();
  const fromRun = await offerStorageCard(from.ag, { account: STORAGE_ACCOUNT, capMicros: 1500000, giver: { wallet: walletStub([]), from: GIVER_ID, service: from.service } });
  assert.match(fromRun.offerId, /^off-/);
  assert.equal(from.acc.cards()[0].capMicros, 1500000);
  const nothing = [];
  await assert.rejects(offerStorageCard(from.ag, { account: STORAGE_ACCOUNT, capMicros: 1.5, giver: { wallet: walletStub(nothing), service: from.service } }), /whole number/);
  await assert.rejects(offerStorageCard({ attestorConfig: async () => ({ chain_id: 16661 }) }, { account: STORAGE_ACCOUNT, capMicros: 1000000, giver: { wallet: walletStub(nothing) } }),
    /no 0G account service is known for this network/);
  assert.equal(nothing.length, 0, 'nothing signed for either');
  from.att.server.close(); from.acc.server.close();
});

test('whom a wallet signs in with: the service of the attestor\'s network, or the one the user set', async () => {
  const known = { url: 'https://galileo-account-server.0g.ai', signinDomain: ACCOUNT_DOMAIN };
  const own = { url: 'https://account.example', signinDomain: 'sign.example' };
  const at = (cfg, set) => accountServiceOf({ attestorConfig: async () => { if (cfg instanceof Error) throw cfg; return cfg; } }, set)
    .then((r) => [r.service, r.chainId], (e) => e.message);
  const names = (account_url) => ({ chain_id: 16602, storage: { chain_id: 16602, account_url, signin_domain: 'evil.example' } });
  for (const [what, cfg, set, want] of [
    ['the known one', { chain_id: 16602 }, null, [known, 16602]],
    ['named by the attestor in another spelling', names('https://Galileo-account-server.0g.ai/'), null, [known, 16602]],
    ['set by the user', { chain_id: 16661 }, own, [own, 16661]],
    ['no service for the network', { chain_id: 16661 }, null, 'no 0G account service is known for this network'],
    ['another one than the attestor works with', names('https://evil.example\n'), null, `this attestor works with the 0G account service https://evil.example , but this would sign in at ${known.url}; nothing was signed`],
    ['the attestor does not answer', new Error('down'), null, 'the attestor could not be reached; nothing was signed'],
    ['the attestor names no network', { storage: { chain_id: 16602 } }, own, 'the attestor does not name its network; nothing was signed'],
  ]) assert.deepEqual(await at(cfg, set), want, what);
});

test('a card counts only when it pays for storage', async () => {
  const cards = [
    { id: 'live-x', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 3000000, status: 'active', products: ['compute'] },
  ];
  const p = await pair({ state: 'active' }, { cards });
  const out = await p.give();
  assert.equal(out.state, 'active');
  assert.equal(p.acc.cards().filter((c) => c.status === 'offered').length, 1, 'a live card for another product does not count; a new offer is made');
  p.att.server.close(); p.acc.server.close();

  const offered = await pair({ state: 'waiting' }, { cards: [
    { id: 'off-nope', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'offered', products: ['sandbox'] },
  ] });
  await offered.give();
  assert.equal(offerPosts(offered.acc).length, 1, 'an open offer for another product is not taken');
  assert.equal(offered.acc.cards().filter((c) => c.status === 'offered' && c.id !== 'off-nope').length, 1);
  offered.att.server.close(); offered.acc.server.close();
});

test('one deadline for the whole giveCard: no request waits past it', async () => {
  const slow = createServer((req, res) => {
    setTimeout(() => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ account: STORAGE_ACCOUNT, state: 'waiting', offers: [] })); }, 500);
  });
  slow.unref();
  await new Promise((r) => slow.listen(0, '127.0.0.1', r));
  const started = Date.now();
  await assert.rejects(giveCard(clientOf(slow.address().port), SEAL, { wallet: PAYER }, { wholeLimitMs: 10 }));
  assert.ok(Date.now() - started < 400, 'the deadline governs');
  slow.close();
});

test('the account service side of the same deadline says no_answer', async () => {
  const silent = createServer((req, res) => {
    req.on('end', () => setTimeout(() => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ nonce: 'n1' })); }, 500));
    req.resume();
  });
  silent.unref();
  await new Promise((r) => silent.listen(0, '127.0.0.1', r));
  const att = await attestorServer({ state: 'none' });
  const service = { url: `http://127.0.0.1:${silent.address().port}`, signinDomain: ACCOUNT_DOMAIN };
  const err = await giveCard(clientOf(att.port), SEAL, { wallet: PAYER, service }, { wholeLimitMs: 300 }).then(() => null, (e) => e);
  assert.ok(err, 'a giveCard whose sign-in never answers ends');
  assert.equal(err.code, 'no_answer', String(err));
  silent.close(); att.server.close();
});

test('the wallet\'s own time is not counted against the whole giveCard', async () => {
  const slowly = async ({ message }) => { await new Promise((r) => setTimeout(r, 200)); return OWNER.signMessage({ message }); };
  const { att, acc, give } = await pair({ state: 'none' }, {}, { ctx: { walletClient: { signMessage: slowly } } });
  const result = await give({ wholeLimitMs: 150 }, { wallet: { ...PAYER, signMessage: slowly } }).then((r) => r.state, (e) => e.message);
  assert.equal(result, 'active', 'a wallet that takes 200 ms a signature does not eat the limit');
  att.server.close(); acc.server.close();
});

test('a deadline that is over before the first request ends in words, not undefined', async () => {
  const att = await attestorServer({ state: 'none' });
  const ag = clientOf(att.port);
  const cfg = await ag.attestorConfig();
  ag.attestorConfig = async () => { await new Promise((r) => setTimeout(r, 60)); return cfg; };
  const err = await giveCard(ag, SEAL, { wallet: PAYER }, { wholeLimitMs: 5 }).then(() => null, (e) => e);
  assert.ok(err instanceof Error, `an Error, not ${String(err)}`);
  assert.match(err.message, /the attestor did not answer in time/);
  att.server.close();
});
