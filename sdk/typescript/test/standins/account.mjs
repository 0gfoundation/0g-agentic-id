import { createServer } from 'node:http';

const GIVER_ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const ACCOUNT_DOMAIN = 'galileo-account.0g.ai';
const STRIPE_URL = 'https://checkout.stripe.com/c/pay/cs_test_stand_in';

export function accountStandIn(p = {}) {
  const world = {
    accounts: p.accounts ?? [{ id: GIVER_ID, kind: 'personal', name: '', status: 'active', role: 'owner' }],
    balances: p.balances ?? [{ product: 'storage', spendable_micros: 5000000, debt_micros: 0, live_micros: 5000000, recurring_micros: 0, read_at: 1, linked: true }],
    cards: (p.cards ?? []).map((c) => ({ ...c })),
    emails: p.emails ?? {},
    codes: {},
    sessions: {},
    wallets: p.wallets ?? {},
    topups: {},
    topupSeq: 0,
  };
  const seen = [];
  let offerSeq = 0;
  let raceInjected = false;
  const wireOf = (c) => ({ id: c.id, sponsor_id: c.sponsorId, beneficiary_id: c.beneficiaryId, products: c.products ?? ['storage'],
    cap_micros: c.capMicros, status: c.status, cause: '', created_at: 1, accepted_at: c.status === 'offered' ? 0 : 1, ends_at: c.endsAt ?? 0, expires_at: 9 });
  const codeOf = (address) => world.codes[address] ?? p.code ?? '123457';
  const sessionUser = (req) => {
    const auth = req.headers.authorization ?? '';
    const token = /^Bearer (.+)$/.exec(auth)?.[1] ?? '';
    if (!token || token === 'none' || token === 'bad-session') return null;
    if (!world.sessions[token]) world.sessions[token] = token;
    return token;
  };
  const json = (res, code, o, headers = {}) => {
    res.writeHead(code, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify(o));
  };
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const raw = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, path: url.pathname, raw, headers: req.headers });
      let body = null;
      try { body = JSON.parse(raw); } catch { body = null; }

      if (p.kill && p.kill(req.method, url.pathname, seen.length - 1)) { res.destroy(); return; }

      if (req.method === 'POST' && url.pathname === '/v1/auth/wallet/nonce') return json(res, 200, { nonce: 'n' + seen.length });
      if (req.method === 'POST' && url.pathname === '/v1/auth/wallet/verify') {
        const address = /^.*\n(0x[0-9a-fA-F]{40})\n/s.exec(body?.message ?? '')?.[1]?.toLowerCase() ?? '';
        const session = 's' + seen.length;
        if (!world.wallets[address]) world.wallets[address] = { userId: session, created: true };
        world.sessions[session] = session;
        return json(res, 200, { session, expires_at: 9, user_id: world.wallets[address].userId, created: world.wallets[address].created, email_bound: false });
      }

      if (req.method === 'POST' && url.pathname === '/v1/auth/email/start') {
        if (p.emailStartRefuses) return json(res, p.emailStartRefuses.status, { error: { code: p.emailStartRefuses.code, message: 'refused' } });
        if (typeof body?.address !== 'string' || !body.address.includes('@')) return json(res, 400, { error: { code: 'bad_address', message: 'not an e-mail address' } });
        if (p.emailStartHolds) return;
        return json(res, 202, {});
      }
      if (req.method === 'POST' && url.pathname === '/v1/auth/email/verify') {
        if (p.emailVerifyRefuses) return json(res, p.emailVerifyRefuses.status, { error: { code: p.emailVerifyRefuses.code, message: 'refused' } });
        if (body?.code !== codeOf(body?.address)) return json(res, 401, { error: { code: 'bad_code', message: 'that code is not right' } });
        const session = 'e' + seen.length;
        const known = world.emails[body.address];
        world.sessions[session] = known?.userId ?? session;
        return json(res, 200, { session, created: known ? known.created : (p.emailCreated ?? true), user_id: world.sessions[session] });
      }

      if (req.method === 'POST' && (url.pathname === '/v1/me/logins/email/start' || url.pathname === '/v1/auth/email/start')) {
        return json(res, 202, {});
      }

      if (req.method === 'POST' && url.pathname === '/v1/me/logins') {
        const session = sessionUser(req);
        if (!session) return json(res, 401, { error: { code: 'bad_session', message: 'no such session' } });
        if (body?.kind === 'wallet') {
          const address = /^.*\n(0x[0-9a-fA-F]{40})\n/s.exec(body.message ?? '')?.[1]?.toLowerCase() ?? '';
          if (p.bindRefuses) return json(res, p.bindRefuses.status, { error: { code: p.bindRefuses.code, message: 'refused' } });
          const holder = world.emails[Object.keys(world.emails).find((k) => world.sessions[session] === world.emails[k].userId) ?? ''];
          const other = Object.keys(world.emails).find((k) => world.emails[k].wallet === address);
          if (other) return json(res, 409, { error: { code: 'login_taken', message: 'this wallet signs in to another 0G account already' } });
          if (body.proofWrong) return json(res, 401, { error: { code: 'bad_code', message: 'the code is not right' } });
          return json(res, 204, {});
        }
        if (body?.kind === 'email') {
          if (p.emailBindRefuses) return json(res, p.emailBindRefuses.status, { error: { code: p.emailBindRefuses.code, message: 'refused' } });
          if (body.code !== codeOf(body.address)) return json(res, 401, { error: { code: 'bad_code', message: 'that code is not right' } });
          const other = Object.keys(world.emails).find((k) => k !== body.address && world.emails[k].userId === world.emails[body.address]?.userId);
          return json(res, 204, {});
        }
        return json(res, 400, { error: { code: 'bad_kind', message: 'no such kind of login' } });
      }

      if (req.method === 'GET' && url.pathname === '/v1/accounts') {
        const session = sessionUser(req);
        if (!session) return json(res, 401, { error: { code: 'bad_session', message: 'no such session' } });
        return json(res, 200, { accounts: world.accounts.map((a) => ({ ...a, principal_id: 'p' + a.id })) });
      }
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
          const session = sessionUser(req);
          if (!session) return json(res, 401, { error: { code: 'bad_session', message: 'no such session' } });
          if (p.noCards) return json(res, 404, { error: { code: 'not_found', message: 'no cards here' } });
          if (p.topupRefuses) return json(res, p.topupRefuses.status, { error: { code: p.topupRefuses.code, message: 'refused' } });
          const amount = body?.amount_micros;
          if (!Number.isSafeInteger(amount) || amount < 500000 || amount > 10_000_000_000 || amount % 10000 !== 0) {
            return json(res, 422, { error: { code: 'bad_amount', message: '0.50–10,000 dollars, whole cents' } });
          }
          const idem = req.headers['idempotency-key'];
          const again = Object.values(world.topups).find((t) => t.idem === idem);
          if (again) return json(res, 200, { id: again.id, url: again.url });
          const id = `tu-${++world.topupSeq}`;
          world.topups[id] = { id, idem, url: p.checkoutUrl ?? STRIPE_URL, paid: false, asked: 0 };
          return json(res, 201, { id, url: world.topups[id].url });
        }
        const topupPath = /^\/topups\/([^/]+)$/.exec(accPath[2] ?? '');
        if (req.method === 'GET' && topupPath) {
          const t = world.topups[topupPath[1]];
          if (!t) return json(res, 404, { error: { code: 'not_found', message: 'no such top-up' } });
          t.asked++;
          if (p.paidAfter !== undefined) t.paid = t.asked >= p.paidAfter;
          return json(res, 200, { ...t, status: t.paid ? 'paid' : 'pending', paid_at: t.paid ? 2 : null });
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
    give: (micros) => p.giverOf?.(micros),
    requests: () => seen.map((r) => `${r.method} ${r.path}`),
    addCode: (address, code) => { world.codes[address] = code; return code; },
    payTopup: (id) => { if (world.topups[id]) world.topups[id].paid = true; },
  })));
}

export const ACCOUNT_KNOWN = { url: 'x', signinDomain: ACCOUNT_DOMAIN };
export { GIVER_ID as STANDIN_GIVER_ID };
