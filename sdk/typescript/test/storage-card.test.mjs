import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-card-xdg'));

const mod = () => import('../dist/AgentStorage.js').catch((e) => {
  throw new Error(`giveCard is missing — red until S3 lands (${e.message})`);
});
let cached = null;
const loadOnce = async () => { cached ??= await mod(); return cached; };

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

function accountServer(p = {}) {
  const world = {
    accounts: p.accounts ?? [{ id: GIVER_ID, kind: 'personal', name: '', status: 'active', role: 'owner' }],
    balances: p.balances ?? [{ product: 'storage', spendable_micros: 5000000, debt_micros: 0, live_micros: 5000000, recurring_micros: 0, read_at: 1, linked: true }],
    cards: (p.cards ?? []).map((c) => ({ ...c })),
  };
  const seen = [];
  let offerSeq = 0;
  let raceInjected = false;
  const wireOf = (c) => ({ id: c.id, sponsor_id: c.sponsorId, beneficiary_id: c.beneficiaryId, products: c.products ?? ['storage'],
    cap_micros: c.capMicros, status: c.status, cause: '', created_at: 1, accepted_at: c.status === 'offered' ? 0 : 1, ends_at: c.endsAt ?? 0, expires_at: 9 });
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const raw = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, path: url.pathname, raw, headers: req.headers });
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (p.kill && p.kill(req.method, url.pathname, seen.length - 1)) { res.destroy(); return; }
      if (req.method === 'POST' && url.pathname === '/v1/auth/wallet/nonce') return json(200, { nonce: 'n' + seen.length });
      if (req.method === 'POST' && url.pathname === '/v1/auth/wallet/verify') return json(200, { session: 's' + seen.length, expires_at: 9, user_id: 'u', created: true, email_bound: false });
      if (req.method === 'GET' && url.pathname === '/v1/accounts') return json(200, { accounts: world.accounts.map((a) => ({ ...a, principal_id: 'p' + a.id })) });
      if (req.method === 'GET' && url.pathname === `/v1/accounts/${GIVER_ID}/balance`) return json(200, { balances: world.balances });
      if (req.method === 'GET' && url.pathname === `/v1/accounts/${GIVER_ID}/sponsorships`) {
        if (p.injectAfterFirstRead) {
          const reads = seen.filter((r) => r.method === 'GET' && r.path.endsWith('/sponsorships')).length;
          if (reads >= 2 && !raceInjected) {
            raceInjected = true;
            world.cards.unshift({ id: 'off-race', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: p.raceCap ?? 1000000, status: 'offered' });
          }
        }
        return json(200, { sponsorships: world.cards.map(wireOf) });
      }
      if (req.method === 'POST' && url.pathname === '/v1/sponsorships') {
        const bp = JSON.parse(raw);
        if (p.race409 && !raceInjected) {
          raceInjected = true;
          world.cards.unshift({ id: 'off-race', sponsorId: bp.sponsor_id, beneficiaryId: bp.beneficiary_id, capMicros: p.raceCap ?? 1000000, status: 'offered' });
          return json(409, { error: { code: 'offer_pending', message: 'the sponsor has an offer pending to this account' } });
        }
        const open = world.cards.find((c) => c.status === 'offered' && c.beneficiaryId === bp.beneficiary_id && (c.products === undefined || c.products.includes('storage')));
        if (open) {
          if (open.capMicros === bp.cap_micros) return json(201, { sponsorship: wireOf(open) });
          return json(409, { error: { code: 'offer_pending', message: 'the sponsor has an offer pending to this account' } });
        }
        const created = { id: `off-${++offerSeq}`, sponsorId: bp.sponsor_id, beneficiaryId: bp.beneficiary_id, capMicros: bp.cap_micros, status: 'offered', products: bp.products ?? ['storage'] };
        world.cards.unshift(created);
        return json(201, { sponsorship: wireOf(created) });
      }
      const withdraw = /^\/v1\/sponsorships\/([^/]+)\/withdraw$/.exec(url.pathname);
      if (req.method === 'POST' && withdraw) {
        const card = world.cards.find((c) => c.id === withdraw[1] && c.status === 'offered');
        if (!card) return json(409, { error: { code: 'sponsorship_state', message: 'the sponsorship\'s state does not allow this' } });
        card.status = 'withdrawn';
        return json(200, { sponsorship: wireOf(card) });
      }
      const patch = /^\/v1\/sponsorships\/([^/]+)$/.exec(url.pathname);
      if (req.method === 'PATCH' && patch) {
        const card = world.cards.find((c) => c.id === patch[1]);
        if (!card) return json(404, { error: { code: 'not_found', message: 'no such sponsorship' } });
        card.capMicros = JSON.parse(raw).cap_micros;
        return json(200, {});
      }
      res.writeHead(404).end('{}');
    });
  });
  server.unref();
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, port: server.address().port, seen: () => seen, cards: () => world.cards,
  })));
}

async function pair(attP = {}, accP = {}, ctx = {}) {
  const { AgentStorage } = await loadOnce();
  const att = await attestorServer(attP);
  const acc = await accountServer(accP);
  const url = `http://127.0.0.1:${acc.port}`;
  const ag = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${att.port}`,
    account: OWNER,
    walletClient: { signMessage: ({ message }) => OWNER.signMessage({ message }) },
    chain: { id: 16602 },
    attestorConfig: async () => (ctx.config === false ? {} : { storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null,
      account_url: ctx.configUrl !== undefined ? ctx.configUrl : url } }),
    ...ctx.extra,
  }, ctx.timing);
  return { att, acc, ag, accountService: { url, signinDomain: ACCOUNT_DOMAIN } };
}

const storagePaths = (att) => att.seen().filter((r) => r.path.startsWith('/storage')).map((r) => `${r.method} ${r.path}`);
const offerPosts = (acc) => acc.seen().filter((r) => r.method === 'POST' && r.path === '/v1/sponsorships');

test('nothing there: open, sign in, offer, accept — one card, one offer', async () => {
  const { att, acc, ag, accountService } = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT });
  const result = await ag.giveCard(SEAL, { accountService });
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
  const { att, acc, ag, accountService } = await pair({ state: 'waiting' },
    { cards: [{ id: 'off-existing', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'offered' }] });
  const result = await ag.giveCard(SEAL, { accountService });
  assert.equal(result.state, 'active');
  assert.ok(!att.seen().some((r) => r.method === 'POST' && r.path === '/storage/account'), 'no open when the account is there');
  assert.equal(offerPosts(acc).length, 0, 'the open offer is taken, not offered anew');
  const accept = att.seen().find((r) => r.path === '/storage/account/accept');
  assert.deepEqual(JSON.parse(accept.raw), { seal_id: SEAL.toLowerCase(), sponsorship: 'off-existing' });
  att.server.close(); acc.server.close();
});

test('an open offer with another amount is withdrawn and offered anew', async () => {
  const { att, acc, ag, accountService } = await pair({ state: 'waiting' },
    { cards: [{ id: 'off-low', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 500000, status: 'offered' }] });
  const result = await ag.giveCard(SEAL, { capMicros: 2000000, accountService });
  assert.equal(result.state, 'active');
  assert.ok(acc.seen().some((r) => r.path === '/v1/sponsorships/off-low/withdraw'), 'the old offer is withdrawn');
  assert.equal(acc.cards().filter((c) => c.status === 'offered').length, 1);
  assert.equal(acc.cards().find((c) => c.status === 'offered').capMicros, 2000000);
  const accept = att.seen().find((r) => r.path === '/storage/account/accept');
  assert.equal(JSON.parse(accept.raw).sponsorship, acc.cards().find((c) => c.status === 'offered').id);
  att.server.close(); acc.server.close();
});

test('an active card of this giver: the same amount does nothing, another amount PATCHes and that is all', async () => {
  const live = [{ id: 'live-1', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'active' }];
  const same = await pair({ state: 'active' }, { cards: live });
  const r1 = await same.ag.giveCard(SEAL, { accountService: same.accountService });
  assert.equal(r1.state, 'active');
  assert.equal(offerPosts(same.acc).length, 0, 'nothing offered');
  assert.ok(!same.att.seen().some((r) => r.path === '/storage/account/accept'), 'nothing accepted');
  same.att.server.close(); same.acc.server.close();

  const changed = await pair({ state: 'active', capAfterPatch: 2000000 }, { cards: live });
  const r2 = await changed.ag.giveCard(SEAL, { capMicros: 2000000, accountService: changed.accountService });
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
      const out = await p.ag.giveCard(SEAL, { accountService: p.accountService }).then((r) => ({ ok: true, r }), (e) => ({ ok: false, e }));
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

test('an empty 0G account is refused before anything is offered', async () => {
  const { StorageCardRefusedError } = await import('../dist/index.js');
  const p = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT },
    { balances: [{ product: 'storage', spendable_micros: 0, debt_micros: 0, live_micros: 0, recurring_micros: 0, runway_secs: 0, read_at: 1, linked: true }] });
  const err = await p.ag.giveCard(SEAL, { accountService: p.accountService }).then(() => null, (e) => e);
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
  const err = await member.ag.giveCard(SEAL, { from: ORG_ID, accountService: member.accountService }).then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.match(err.message, /owner/);
  assert.equal(offerPosts(member.acc).length, 0, 'nothing offered');
  member.att.server.close(); member.acc.server.close();

  const missing = await pair({}, { accounts });
  const miss = await missing.ag.giveCard(SEAL, { from: '01900000-0000-7000-8000-000000000000', accountService: missing.accountService }).then(() => null, (e) => e);
  assert.ok(miss instanceof Error);
  assert.match(miss.message, /01900000/);
  missing.att.server.close(); missing.acc.server.close();
});

test('a login has to name a giver; a browser signs nothing; a bad amount signs nothing', async () => {
  const holder = privateKeyToAccount(`0x${'43'.repeat(32)}`);
  const cfgOf = (url) => ({ chain_id: 16602, card_micros: 1000000, confirm_url: null, account_url: url });
  const base = await pair({}, {});
  const url = base.accountService.url;
  const loginAg = new (cached ?? {}).AgentStorage({
    attestorUrl: `http://127.0.0.1:${base.att.port}`,
    chain: { id: 16602 },
    attestorConfig: async () => ({ storage: cfgOf(url) }),
    delegation: {
      record: { owner: OWNER.address, holder: holder.address, id: `0x${'01'.repeat(32)}`, kind: 'session', permissions: ['settings'], agents: [], issued_at: 1, expires_at: 99 },
      signature: `0x${'02'.repeat(65)}`, account: holder,
    },
  });
  const err = await loginAg.giveCard(SEAL, { accountService: base.accountService }).then(() => null, (e) => e);
  assert.ok(err instanceof Error, 'a login without a giver refuses');
  assert.match(err.message, /giver/);
  assert.equal(storagePaths(base.att).length, 0, 'no attestor request');
  assert.equal(base.acc.seen().length, 0, 'no account request');

  const signerCtx = () => ({ account: OWNER, walletClient: { signMessage: async () => { throw new Error('signed'); } }, chain: { id: 16602 }, attestorConfig: async () => ({ storage: cfgOf(url) }), attestorUrl: `http://127.0.0.1:${base.att.port}` });
  globalThis.window = {};
  try {
    const browserAg = new (cached ?? {}).AgentStorage(signerCtx());
    const browserErr = await browserAg.giveCard(SEAL, { accountService: base.accountService }).then(() => null, (e) => e);
    assert.ok(browserErr instanceof Error);
    assert.match(browserErr.message, /browser/);
    assert.equal(storagePaths(base.att).length, 0, 'nothing asked of the attestor either');
    assert.equal(base.acc.seen().length, 0);
  } finally {
    delete globalThis.window;
  }
  for (const bad of [0, -1, 1.5]) {
    const amountErr = await new (cached ?? {}).AgentStorage(signerCtx()).giveCard(SEAL, { capMicros: bad, accountService: base.accountService }).then(() => null, (e) => e);
    assert.ok(amountErr instanceof Error, `capMicros ${bad} refuses`);
    assert.match(amountErr.message, /whole number/);
  }
  assert.equal(base.acc.seen().length, 0, 'the account service was never asked');
  base.att.server.close(); base.acc.server.close();
});

test('an application gives its own card under the owner\'s record: nothing there, the old card ending, nobody paying', async () => {
  const { AgentStorage } = await loadOnce();
  const holder = privateKeyToAccount(`0x${'43'.repeat(32)}`);
  const record = { owner: OWNER.address, holder: holder.address, id: `0x${'01'.repeat(32)}`, kind: 'operator', permissions: ['settings'], agents: [SEAL], issued_at: 1, expires_at: 0 };
  for (const stood of [{ account: null, state: 'none' }, { state: 'ending' }, { state: 'unpaid' }]) {
    const { att, acc, accountService } = await pair(stood);
    const app = new AgentStorage({
      attestorUrl: `http://127.0.0.1:${att.port}`,
      chain: { id: 16602 },
      attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null, account_url: accountService.url } }),
      delegation: { record, signature: `0x${'02'.repeat(65)}`, account: holder },
    });
    const signed = [];
    const after = await app.giveCard(SEAL, { giver: walletStub(signed), capMicros: 2000000, accountService });
    assert.equal(after.state, 'active', stood.state);
    assert.deepEqual(acc.cards().map((c) => [c.sponsorId, c.beneficiaryId, c.capMicros]), [[GIVER_ID, STORAGE_ACCOUNT, 2000000]]);
    assert.equal(signed.length, 1, 'the paying wallet signs in, and nothing else');
    const asked = att.seen().filter((r) => r.path.startsWith('/storage'));
    assert.ok(asked.length >= 2 && asked.every((r) => r.headers['x-delegation-record']), 'every request rides on the record');
    assert.equal(JSON.parse(asked.at(-1).raw).sponsorship, acc.cards()[0].id);
    att.server.close(); acc.server.close();
  }
});

test('an account service that /config names differently: nothing is signed, both names in the error', async () => {
  const p = await pair({}, {}, { configUrl: 'https://other-account.example' });
  const err = await p.ag.giveCard(SEAL, { accountService: p.accountService }).then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.match(err.message, /other-account\.example/);
  assert.match(err.message, /127\.0\.0\.1/, 'both names appear');
  assert.equal(p.acc.seen().length, 0, 'nothing asked of the account service');
  assert.equal(storagePaths(p.att).length, 0, 'nothing asked of the attestor');
  p.att.server.close(); p.acc.server.close();
});

test('an attestor without storage takes no card', async () => {
  const p = await pair({ config: false, account: null }, {}, { config: false });
  const err = await p.ag.giveCard(SEAL, { accountService: p.accountService }).then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.match(err.message, /does not take cards/);
  assert.equal(p.acc.seen().length, 0);
  p.att.server.close(); p.acc.server.close();
});

test('an attestor whose settings cannot be read is not one that takes no card', async () => {
  const p = await pair({}, {}, { extra: { attestorConfig: async () => null } });
  const err = await p.ag.giveCard(SEAL, { accountService: p.accountService }).then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.match(err.message, /the attestor could not be reached/);
  assert.equal(p.acc.seen().length, 0, 'nobody was asked to sign in');
  p.att.server.close(); p.acc.server.close();
});

test('a giver who signed in ahead of a deploy signs once, and the card takes that sign-in', async () => {
  const { att, acc, ag, accountService } = await pair({ account: null, state: 'none' });
  const signed = [];
  const giver = walletStub(signed);
  const ahead = await ag.signInGiver({ giver, accountService });
  assert.deepEqual([ahead.url, ahead.address, ahead.accountId], [accountService.url, GIVER_ADDR, GIVER_ID]);
  assert.equal(storagePaths(att).length, 0, 'a sign-in needs no agent');
  const before = acc.seen().length;
  const result = await ag.giveCard(SEAL, { giver, accountService, signedIn: Promise.resolve(ahead) });
  assert.equal(result.state, 'active');
  assert.equal(signed.length, 1, 'signed once');
  const after = acc.seen().slice(before);
  assert.deepEqual(after.map((r) => `${r.method} ${r.path}`).sort(),
    [`GET /v1/accounts/${GIVER_ID}/balance`, `GET /v1/accounts/${GIVER_ID}/sponsorships`, 'POST /v1/sponsorships']);
  assert.ok(after.every((r) => r.headers.authorization === `Bearer ${ahead.session}`));
  assert.deepEqual(acc.cards().map((c) => [c.sponsorId, c.beneficiaryId, c.capMicros]), [[GIVER_ID, STORAGE_ACCOUNT, 1000000]]);
  att.server.close(); acc.server.close();
});

test('a sign-in ahead that failed, or was for something else, is made again', async () => {
  const good = { address: GIVER_ADDR, session: 'old', accountId: GIVER_ID };
  for (const [what, signedIn, from] of [
    ['failed', () => Promise.reject(new Error('the line was down'))],
    ['another account service', () => ({ ...good, url: 'https://other-account.example' })],
    ['another wallet', (url) => ({ ...good, url, address: OWNER.address })],
    ['another 0G account', (url) => ({ ...good, url, accountId: ORG_ID }), GIVER_ID],
  ]) {
    const { att, acc, ag, accountService } = await pair({ state: 'none' });
    const signed = [];
    const result = await ag.giveCard(SEAL, { giver: walletStub(signed), accountService, signedIn: signedIn(accountService.url), ...(from ? { from } : {}) });
    assert.equal(result.state, 'active', what);
    assert.equal(signed.length, 1, `${what}: signed anew`);
    assert.ok(!acc.seen().some((r) => r.headers.authorization === 'Bearer old'), what);
    assert.deepEqual(acc.cards().map((c) => c.sponsorId), [GIVER_ID], what);
    att.server.close(); acc.server.close();
  }
  const spelled = await pair({ state: 'none' });
  const signed = [];
  await spelled.ag.giveCard(SEAL, { giver: walletStub(signed), accountService: spelled.accountService, signedIn: { ...good, url: spelled.accountService.url, address: GIVER_ADDR.toLowerCase() } });
  assert.equal(signed.length, 0, 'an address is the same in any spelling');
  spelled.att.server.close(); spelled.acc.server.close();
});

test('a sign-in ahead that fails says nothing before the card is given, and refuses what giveCard refuses', async () => {
  const p = await pair({ state: 'none' }, { kill: (method, path, n) => path === '/v1/auth/wallet/nonce' && n < 3 });
  const signedIn = p.ag.signInGiver({ giver: walletStub([]), accountService: p.accountService });
  for (let i = 0; i < 400 && p.acc.seen().length < 3; i += 1) await new Promise((r) => setTimeout(r, 10));
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await p.ag.giveCard(SEAL, { giver: walletStub([]), accountService: p.accountService, signedIn })).state, 'active');
  await assert.rejects(signedIn, 'whoever awaits it hears why');
  p.att.server.close(); p.acc.server.close();

  const signed = [];
  const elsewhere = await pair({}, {}, { configUrl: 'https://other-account.example' });
  await assert.rejects(elsewhere.ag.signInGiver({ giver: walletStub(signed), accountService: elsewhere.accountService }), /other-account\.example/);
  const without = await pair({}, {}, { config: false });
  await assert.rejects(without.ag.signInGiver({ giver: walletStub(signed), accountService: without.accountService }), /does not take cards/);
  globalThis.window = {};
  try {
    await assert.rejects(without.ag.signInGiver({ giver: walletStub(signed), accountService: without.accountService }), /browser/);
  } finally { delete globalThis.window; }
  assert.deepEqual([signed.length, elsewhere.acc.seen().length, without.acc.seen().length], [0, 0, 0], 'nothing signed, nothing sent');
  for (const q of [elsewhere, without]) { q.att.server.close(); q.acc.server.close(); }
});

test('storage_busy on accept is tried again on a clock, for at most 30 s', async () => {
  const p = await pair({ acceptBusy: 2 }, {}, { timing: { busyRetryMs: 5, busyLimitMs: 500 } });
  const result = await p.ag.giveCard(SEAL, { accountService: p.accountService });
  assert.equal(result.state, 'active');
  assert.equal(p.att.acceptHits(), 3, 'two busy answers, then the good one');
  p.att.server.close(); p.acc.server.close();

  const q = await pair({ acceptBusy: 1000 }, {}, { timing: { busyRetryMs: 5, busyLimitMs: 40 } });
  const err = await q.ag.giveCard(SEAL, { accountService: q.accountService }).then(() => null, (e) => e);
  assert.ok(err instanceof Error);
  assert.equal(err.code, 'storage_busy');
  assert.ok(q.att.acceptHits() >= 2, 'it tried again before giving up');
  q.att.server.close(); q.acc.server.close();
});

test('offer_pending: the cards are read again once, and the offer that waits is taken', async () => {
  const p = await pair({ state: 'waiting' }, { race409: true, raceCap: 1000000 });
  const result = await p.ag.giveCard(SEAL, { accountService: p.accountService });
  assert.equal(result.state, 'active');
  const accept = p.att.seen().find((r) => r.path === '/storage/account/accept');
  assert.equal(JSON.parse(accept.raw).sponsorship, 'off-race');
  assert.equal(p.acc.seen().filter((r) => r.method === 'GET' && r.path.endsWith('/sponsorships')).length, 2, 'the cards were read again exactly once');
  p.att.server.close(); p.acc.server.close();
});

test('killed after each request: the next call finds the account, the offer or the card — one card, one offer', async () => {
  const first = await pair({ account: null, state: 'none', afterOpen: STORAGE_ACCOUNT },
    { kill: (method, path) => method === 'POST' && path === '/v1/auth/wallet/verify' });
  const outcome = await first.ag.giveCard(SEAL, { accountService: first.accountService }).then(() => 'ok', (e) => `died: ${e.message}`);
  assert.match(outcome, /died/, 'the first run dies at the sign-in');
  assert.equal(first.att.seen().filter((r) => r.method === 'POST' && r.path === '/storage/account').length, 1, 'the account was opened once');
  assert.equal(offerPosts(first.acc).length, 0, 'nothing offered yet');
  first.acc.server.close();

  const second = await pair({ account: STORAGE_ACCOUNT, state: 'none' }, {});
  const r2 = await second.ag.giveCard(SEAL, { accountService: second.accountService }).then(() => 'ok', (e) => `died: ${e.message}`);
  assert.equal(r2, 'ok', 'a later run completes from the account that is there');
  assert.equal(second.acc.cards().filter((c) => c.status !== 'withdrawn').length, 1, 'one card at the end');
  assert.equal(second.att.seen().filter((r) => r.path === '/storage/account/accept').length, 1);
  second.att.server.close(); second.acc.server.close();

  const atOffer = await pair({ account: STORAGE_ACCOUNT, state: 'waiting' },
    { cards: [{ id: 'off-x', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'offered' }] });
  const r3 = await atOffer.ag.giveCard(SEAL, { accountService: atOffer.accountService }).then(() => 'ok', (e) => `died: ${e.message}`);
  assert.equal(r3, 'ok', 'a run that finds the offer waiting takes it');
  assert.equal(offerPosts(atOffer.acc).length, 0, 'no second offer');
  atOffer.att.server.close(); atOffer.acc.server.close();

  const atCard = await pair({ state: 'active' },
    { cards: [{ id: 'off-x', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'active' }] });
  const r4 = await atCard.ag.giveCard(SEAL, { accountService: atCard.accountService });
  assert.equal(r4.state, 'active');
  assert.ok(!atCard.att.seen().some((r) => r.path === '/storage/account/accept'), 'the live card needs nothing');
  assert.equal(offerPosts(atCard.acc).length, 0);
  atCard.att.server.close(); atCard.acc.server.close();
  first.att.server.close();
});

test('offerStorageCard: the offer alone, for whoever pays for somebody else\'s agent', async () => {
  const { offerStorageCard } = await loadOnce();
  const att = await attestorServer({});
  const acc = await accountServer({});
  const signed = [];
  const { offerId } = await offerStorageCard({
    account: STORAGE_ACCOUNT, capMicros: 1000000, giver: walletStub(signed), chainId: 16602,
    accountService: { url: `http://127.0.0.1:${acc.port}`, signinDomain: ACCOUNT_DOMAIN },
  });
  assert.equal(offerId, acc.cards()[0].id);
  assert.equal(acc.cards()[0].beneficiaryId, STORAGE_ACCOUNT);
  assert.equal(acc.cards()[0].sponsorId, GIVER_ID);
  assert.equal(att.seen().length, 0, 'the attestor is not asked');
  assert.equal(signed.length, 1, 'one wallet signature, the sign-in');
  assert.match(signed[0], /galileo-account\.0g\.ai/);
  att.server.close(); acc.server.close();

  globalThis.window = {};
  try {
    const err = await offerStorageCard({ account: STORAGE_ACCOUNT, capMicros: 1000000, giver: walletStub([]), chainId: 16602,
      accountService: { url: 'http://127.0.0.1:1', signinDomain: ACCOUNT_DOMAIN } }).then(() => null, (e) => e);
    assert.ok(err instanceof Error);
    assert.match(err.message, /browser/);
  } finally {
    delete globalThis.window;
  }

  const att2 = await attestorServer({});
  const acc2 = await accountServer({});
  signed.length = 0;
  const fromRun = await offerStorageCard({
    account: STORAGE_ACCOUNT, capMicros: 1500000, giver: walletStub(signed), from: GIVER_ID, chainId: 16602,
    accountService: { url: `http://127.0.0.1:${acc2.port}`, signinDomain: ACCOUNT_DOMAIN },
  });
  assert.match(fromRun.offerId, /^off-/);
  assert.equal(acc2.cards()[0].capMicros, 1500000);
  att2.server.close(); acc2.server.close();
});

test('a card counts only when it pays for storage', async () => {
  const cards = [
    { id: 'live-x', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 3000000, status: 'active', products: ['compute'] },
  ];
  const p = await pair({ state: 'active' }, { cards });
  const out = await p.ag.giveCard(SEAL, { accountService: p.accountService });
  assert.equal(out.state, 'active');
  assert.equal(p.acc.cards().filter((c) => c.status === 'offered').length, 1, 'a live card for another product does not count; a new offer is made');
  p.att.server.close(); p.acc.server.close();

  const offered = await pair({ state: 'waiting' }, { cards: [
    { id: 'off-nope', sponsorId: GIVER_ID, beneficiaryId: STORAGE_ACCOUNT, capMicros: 1000000, status: 'offered', products: ['sandbox'] },
  ] });
  await offered.ag.giveCard(SEAL, { accountService: offered.accountService });
  assert.equal(offerPosts(offered.acc).length, 1, 'an open offer for another product is not taken');
  assert.equal(offered.acc.cards().filter((c) => c.status === 'offered' && c.id !== 'off-nope').length, 1);
  offered.att.server.close(); offered.acc.server.close();
});

test('one deadline for the whole giveCard: no request waits past it', async () => {
  const p = await pair({ state: 'active' }, {}, { timing: { wholeLimitMs: 10 } });
  const slowPatchedAtt = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url, 'http://x');
      if (url.pathname === '/config') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } })); return; }
      setTimeout(() => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ account: STORAGE_ACCOUNT, state: 'waiting', offers: [] })); }, 500);
    });
    server.unref();
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
  const { AgentStorage } = await loadOnce();
  const slowAg = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${slowPatchedAtt.port}`,
    account: OWNER, walletClient: { signMessage: ({ message }) => OWNER.signMessage({ message }) }, chain: { id: 16602 },
    attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } }),
  }, { wholeLimitMs: 10 });
  const started = Date.now();
  const err = await slowAg.giveCard(SEAL, { accountService: p.accountService }).then(() => null, (e) => e);
  const took = Date.now() - started;
  assert.ok(err instanceof Error, 'a slow attestor does not outlive the deadline');
  assert.ok(took < 400, `the deadline governs (${took}ms)`);
  slowPatchedAtt.server.close(); p.att.server.close(); p.acc.server.close();
});

test('the account service side of the same deadline says no_answer', async () => {
  const acc = createServer((req, res) => {
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      if (url.pathname === '/v1/auth/wallet/nonce') { setTimeout(() => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ nonce: 'n1' })); }, 500); return; }
      res.writeHead(200, { 'content-type': 'application/json' }); res.end('{}');
    });
    req.resume();
  });
  acc.unref();
  await new Promise((r) => acc.listen(0, '127.0.0.1', r));
  const { AgentStorage, AccountServiceError } = await loadOnce();
  const { AccountServiceError: ASE2 } = { AccountServiceError };
  const att = await attestorServer({ state: 'none', account: STORAGE_ACCOUNT });
  const ag = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${att.port}`,
    account: OWNER, walletClient: { signMessage: ({ message }) => OWNER.signMessage({ message }) }, chain: { id: 16602 },
    attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, account_url: `http://127.0.0.1:${acc.address().port}`, confirm_url: null } }),
  }, { wholeLimitMs: 300 });
  const err = await ag.giveCard(SEAL, { accountService: { url: `http://127.0.0.1:${acc.address().port}`, signinDomain: 'galileo-account.0g.ai' } })
    .then(() => null, (e) => e);
  assert.ok(err, 'a giveCard whose sign-in never answers ends');
  assert.equal(err.code, 'no_answer', `the account service side ends as no_answer (${String(err)})`);
  void ASE2;
  acc.close(); att.server.close();
});

test('the wallet\'s own time is not counted against the whole giveCard', async () => {
  const acc = createServer((req, res) => {
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (url.pathname === '/v1/auth/wallet/nonce') return json(200, { nonce: 'n' });
      if (url.pathname === '/v1/auth/wallet/verify') return json(200, { session: 's', expires_at: 9 });
      if (url.pathname === '/v1/accounts') return json(200, { accounts: [{ id: GIVER_ID, kind: 'personal', name: '', status: 'active', role: 'owner', principal_id: 'p' }] });
      if (url.pathname === `/v1/accounts/${GIVER_ID}/balance`) return json(200, { balances: [{ product: 'storage', spendable_micros: 5000000 }] });
      if (url.pathname === `/v1/accounts/${GIVER_ID}/sponsorships`) return json(200, { sponsorships: [] });
      if (url.pathname === '/v1/sponsorships') return json(201, { sponsorship: { id: 'off-1', sponsor_id: GIVER_ID, beneficiary_id: 'dst', products: ['storage'], cap_micros: 1000000, status: 'offered', cause: '', created_at: 1, accepted_at: 0, ends_at: 0, expires_at: 9 } });
      res.writeHead(404).end();
    });
    req.resume();
  });
  acc.unref();
  await new Promise((r) => acc.listen(0, '127.0.0.1', r));
  const att = await attestorServer({ state: 'none', account: STORAGE_ACCOUNT });
  const { AgentStorage } = await loadOnce();
  const slowWallet = {
    account: OWNER,
    walletClient: {
      signMessage: async ({ message }) => { await new Promise((r) => setTimeout(r, 200)); return OWNER.signMessage({ message }); },
    },
  };
  const ag = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${att.port}`,
    account: OWNER,
    walletClient: slowWallet.walletClient,
    chain: { id: 16602 },
    attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } }),
  }, { wholeLimitMs: 150 });
  const result = await ag.giveCard(SEAL, { accountService: { url: `http://127.0.0.1:${acc.address().port}`, signinDomain: 'galileo-account.0g.ai' } })
    .then((r) => ({ ok: true, r }), (e) => ({ ok: false, e }));
  assert.ok(result.ok, `a wallet that takes 200 ms a signature does not eat the limit (${result.ok ? '' : result.e.message})`);
  assert.equal(result.r.state, 'active');
  acc.close(); att.server.close();
});

test('a deadline that is over before the first request ends in words, not undefined', async () => {
  const att = await attestorServer({ state: 'none', account: STORAGE_ACCOUNT });
  const { AgentStorage } = await loadOnce();
  const ag = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${att.port}`,
    account: OWNER, walletClient: { signMessage: ({ message }) => OWNER.signMessage({ message }) }, chain: { id: 16602 },
    attestorConfig: async () => { await new Promise((r) => setTimeout(r, 60)); return { storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } }; },
  }, { wholeLimitMs: 5 });
  const err = await ag.giveCard(SEAL, { accountService: { url: 'http://127.0.0.1:1', signinDomain: 'x' } }).then(() => null, (e) => e);
  assert.ok(err instanceof Error, `an Error, not ${String(err)}`);
  assert.match(err.message, /the attestor did not answer in time/);
  assert.match(err.message, /storage status/);
  att.server.close();
});

test('a busy accept is signed once and sent again: the same message, up to four requests', async () => {
  const signatures = [];
  const att = await attestorServer({ acceptBusy: 3, state: 'waiting' });
  const acc = await accountServer({});
  const { AgentStorage } = await loadOnce();
  const ag = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${att.port}`,
    account: OWNER,
    walletClient: { signMessage: async ({ message }) => { signatures.push(message); return OWNER.signMessage({ message }); } },
    chain: { id: 16602 },
    attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } }),
  }, { busyRetryMs: 5, busyLimitMs: 60_000 });
  const result = await ag.giveCard(SEAL, { accountService: { url: `http://127.0.0.1:${acc.port}`, signinDomain: 'galileo-account.0g.ai' } });
  assert.equal(result.state, 'active');
  assert.equal(att.acceptHits(), 4, 'three busy answers, then the good one');
  const acceptSignatures = signatures.filter((m) => m.includes(':accept-'));
  assert.equal(acceptSignatures.length, 1, `the wallet signed accept once (${JSON.stringify(signatures)})`);
  const acceptRequests = att.seen().filter((r) => r.method === 'POST' && r.path === '/storage/account/accept');
  assert.equal(acceptRequests.length, 4);
  const messages = acceptRequests.map((r) => r.headers['x-auth-message']);
  assert.ok(messages.every((m) => m === messages[0]), `the same message went out again (${JSON.stringify(messages)})`);
  att.server.close(); acc.server.close();
});

test('a signature that has grown old at the wallet is not sent a second time: the accept is signed anew', async (t) => {
  const signatures = [];
  const att = await attestorServer({ acceptBusy: 1, state: 'waiting' });
  const acc = await accountServer({});
  const { AgentStorage } = await loadOnce();
  const real = Date.now;
  let ahead = 0;
  Date.now = () => real() + ahead;
  t.after(() => { Date.now = real; });
  const ag = new AgentStorage({
    attestorUrl: `http://127.0.0.1:${att.port}`,
    account: OWNER,
    walletClient: { signMessage: async ({ message }) => {
      if (message.includes(':accept-') && !signatures.length) ahead += 250_000;
      if (message.includes(':accept-')) signatures.push(message);
      return OWNER.signMessage({ message });
    } },
    chain: { id: 16602 },
    attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } }),
  }, { busyRetryMs: 5, busyLimitMs: 60_000 });
  const result = await ag.giveCard(SEAL, { accountService: { url: `http://127.0.0.1:${acc.port}`, signinDomain: 'galileo-account.0g.ai' } });
  assert.equal(result.state, 'active');
  assert.equal(signatures.length, 2, JSON.stringify(signatures));
  const age = (m) => Math.floor(Date.now() / 1000) - Number(m.split(':')[2]);
  const sent = att.seen().filter((r) => r.path === '/storage/account/accept').map((r) => r.headers['x-auth-message']);
  assert.deepEqual(sent, signatures);
  assert.ok(age(sent[1]) < 60, `the second one is ${age(sent[1])} s old`);
  att.server.close(); acc.server.close();
});
