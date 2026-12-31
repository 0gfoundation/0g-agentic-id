/** The 0G account service as far as the command line uses it. It answers with the codes and the fields that its own
 *  program answers with (measured on 2026-12-29), and it refuses what that refuses.
 *
 *  logins       who signs in with what: { 'email:dao@jie.example': 'u-dao', 'wallet:0x…': 'u-else' }
 *  code         the code it sends (123457)
 *  refuse       (method, path, n) => { status, code } | 'dead' | undefined, for its nth request to that path
 *  noCards      it takes no cards
 *  paidAfter    how many looks a payment needs to be there (1)
 *  checkoutUrl  where a card is paid */
import { createServer } from 'node:http';

const GIVER_ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const ACCOUNT_DOMAIN = 'galileo-account.0g.ai';
const STRIPE_URL = 'https://checkout.stripe.com/c/pay/cs_test_stand_in';

export function accountStandIn(p = {}) {
  const world = {
    accounts: p.accounts ?? [{ id: GIVER_ID, kind: 'personal', name: '', status: 'active', role: 'owner' }],
    balances: p.balances ?? [{ product: 'storage', spendable_micros: 5000000, debt_micros: 0, live_micros: 5000000, recurring_micros: 0, read_at: 1, linked: true }],
    cards: (p.cards ?? []).map((c) => ({ ...c })),
    logins: new Map(Object.entries(p.logins ?? {}).map(([login, user]) => [login.toLowerCase(), user])),
    sessions: new Map(),
    topups: [],
  };
  const seen = [];
  let offerSeq = 0;
  let raceInjected = false;
  const wireOf = (c) => ({ id: c.id, sponsor_id: c.sponsorId, beneficiary_id: c.beneficiaryId, products: c.products ?? ['storage'],
    cap_micros: c.capMicros, status: c.status, cause: '', created_at: 1, accepted_at: c.status === 'offered' ? 0 : 1, ends_at: c.endsAt ?? 0, expires_at: 9 });
  const signIn = (login) => {
    const created = !world.logins.has(login);
    if (created) world.logins.set(login, `u-${world.logins.size + 1}`);
    const session = `session-${seen.length}`;
    world.sessions.set(session, world.logins.get(login));
    return { session, expires_at: 9, user_id: world.logins.get(login), created, email_bound: false };
  };
  const walletOf = (message) => `wallet:${/^.*\n(0x[0-9a-fA-F]{40})\n/s.exec(message ?? '')?.[1]?.toLowerCase() ?? ''}`;
  const emailOf = (address) => (typeof address === 'string' && address.includes('@') ? `email:${address.toLowerCase()}` : null);
  const json = (res, code, o, headers = {}) => {
    res.writeHead(code, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify(o));
  };
  const no = (res, code, name, message) => json(res, code, { error: { code: name, message } });
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const raw = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, path: url.pathname, raw, headers: req.headers });
      let body = null;
      try { body = JSON.parse(raw); } catch { body = null; }

      const refused = p.refuse?.(req.method, url.pathname, seen.filter((r) => r.method === req.method && r.path === url.pathname).length);
      if (refused === 'dead') { res.destroy(); return; }
      if (refused) return no(res, refused.status, refused.code, refused.message ?? 'refused');

      const user = world.sessions.get(/^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1]) ?? null;
      if (!url.pathname.startsWith('/v1/auth/') && !user) return no(res, 401, 'invalid_credential', 'the session, key or signature is invalid or has expired');

      const at = `${req.method} ${url.pathname}`;
      if (at === 'POST /v1/auth/wallet/nonce') return json(res, 200, { nonce: 'n' + seen.length });
      if (at === 'POST /v1/auth/wallet/verify') return json(res, 200, signIn(walletOf(body?.message)));
      if (at === 'POST /v1/auth/email/start' || at === 'POST /v1/me/logins/email/start') {
        if (!emailOf(body?.address)) return no(res, 400, 'bad_login', 'that is not a well-formed login');
        res.writeHead(202).end();
        return;
      }
      const code = p.code ?? '123457';
      if (at === 'POST /v1/auth/email/verify') {
        if (body?.code !== code) return no(res, 401, 'bad_code', 'the code is wrong or has expired');
        return json(res, 200, signIn(emailOf(body.address)));
      }
      if (at === 'POST /v1/me/logins') {
        if (body?.kind === 'email' && body.code !== code) return no(res, 401, 'bad_code', 'the code is wrong or has expired');
        const login = body?.kind === 'wallet' ? walletOf(body.message) : body?.kind === 'email' ? emailOf(body.address) : null;
        if (!login) return no(res, 400, 'bad_login', 'no such kind of login');
        if (world.logins.has(login) && world.logins.get(login) !== user) return no(res, 409, 'login_taken', 'another user holds that login');
        world.logins.set(login, user);
        res.writeHead(204).end();
        return;
      }

      if (at === 'GET /v1/accounts') return json(res, 200, { accounts: world.accounts.map((a) => ({ ...a, principal_id: 'p' + a.id })) });
      const accPath = /^\/v1\/accounts\/([^/]+)(\/.*)?$/.exec(url.pathname);
      if (accPath && world.accounts.some((a) => a.id === accPath[1])) {
        if (req.method === 'GET' && accPath[2] === '/balance') return json(res, 200, { balances: world.balances });
        if (req.method === 'GET' && accPath[2] === '/sponsorships') {
          if (p.injectAfterFirstRead) {
            const reads = seen.filter((r) => r.method === 'GET' && r.path.endsWith('/sponsorships')).length;
            if (reads >= 2 && !raceInjected) {
              raceInjected = true;
              world.cards.unshift({ id: 'off-race', sponsorId: GIVER_ID, beneficiaryId: '01a2ad12-bbd6-75f7-bba9-ed32da3b4745', capMicros: p.raceCap ?? 1000000, status: 'offered' });
            }
          }
          return json(res, 200, { sponsorships: world.cards.map(wireOf) });
        }
        if (req.method === 'POST' && accPath[2] === '/topups') {
          if (p.noCards) return no(res, 404, 'not_found', 'no such thing');
          const amount = body?.amount_micros;
          if (!Number.isSafeInteger(amount) || amount % 10_000 !== 0) return no(res, 400, 'bad_amount', 'whole cents');
          if (amount < 500_000) return no(res, 400, 'topup_below_minimum', 'too little');
          if (amount > 10_000_000_000) return no(res, 400, 'topup_above_maximum', 'too much');
          const key = req.headers['idempotency-key'];
          let made = world.topups.find((t) => key !== undefined && t.key === key);
          if (!made) world.topups.push(made = { id: `topup-${world.topups.length + 1}`, key, amount, looks: 0 });
          return json(res, 201, { id: made.id, url: p.checkoutUrl ?? STRIPE_URL });
        }
        const topup = req.method === 'GET' && world.topups.find((t) => accPath[2] === `/topups/${t.id}`);
        if (topup) {
          const paid = ++topup.looks >= (p.paidAfter ?? 1);
          return json(res, 200, { paid, credited_micros: paid ? topup.amount : 0 });
        }
      }

      if (req.method === 'POST' && url.pathname === '/v1/sponsorships') {
        const bp = JSON.parse(raw);
        if (p.race409 && !raceInjected) {
          raceInjected = true;
          world.cards.unshift({ id: 'off-race', sponsorId: bp.sponsor_id, beneficiaryId: bp.beneficiary_id, capMicros: p.raceCap ?? 1000000, status: 'offered' });
          return json(res, 409, { error: { code: 'offer_pending', message: 'the sponsor has an offer pending to this account' } });
        }
        const open = world.cards.find((c) => c.status === 'offered' && c.beneficiaryId === bp.beneficiary_id && (c.products === undefined || c.products.includes('storage')));
        if (open) {
          if (open.capMicros === bp.cap_micros) return json(res, 201, { sponsorship: wireOf(open) });
          return json(res, 409, { error: { code: 'offer_pending', message: 'the sponsor has an offer pending to this account' } });
        }
        const created = { id: `off-${++offerSeq}`, sponsorId: bp.sponsor_id, beneficiaryId: bp.beneficiary_id, capMicros: bp.cap_micros, status: 'offered', products: bp.products ?? ['storage'] };
        world.cards.unshift(created);
        return json(res, 201, { sponsorship: wireOf(created) });
      }
      const withdraw = /^\/v1\/sponsorships\/([^/]+)\/withdraw$/.exec(url.pathname);
      if (req.method === 'POST' && withdraw) {
        const card = world.cards.find((c) => c.id === withdraw[1] && c.status === 'offered');
        if (!card) return json(res, 409, { error: { code: 'sponsorship_state', message: "the sponsorship's state does not allow this" } });
        card.status = 'withdrawn';
        return json(res, 200, {});
      }
      const patch = /^\/v1\/sponsorships\/([^/]+)$/.exec(url.pathname);
      if (req.method === 'PATCH' && patch) {
        const card = world.cards.find((c) => c.id === patch[1]);
        if (!card) return json(res, 404, { error: { code: 'not_found', message: 'no such sponsorship' } });
        card.capMicros = JSON.parse(raw).cap_micros;
        return json(res, 200, {});
      }
      res.writeHead(404).end('{}');
    });
  });
  server.unref();
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, port: server.address().port,
    at: `http://127.0.0.1:${server.address().port}`,
    signinDomain: p.signinDomain ?? ACCOUNT_DOMAIN,
    seen: () => seen,
    cards: () => world.cards,
    world,
    /** Whom a login belongs to. */
    userOf: (login) => world.logins.get(login.toLowerCase()) ?? null,
    requests: () => seen.map((r) => `${r.method} ${r.path}`),
  })));
}

