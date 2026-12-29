import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { toFunctionSelector } from 'viem';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const MODEL_LIST = new URL('./model-list.mjs', import.meta.url).href;
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'99'.repeat(32)}`;
const TOPUP_ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const word = (hex) => `0x${hex.replace(/^0x/, '').toLowerCase().padStart(64, '0')}`;

const behind = (o = {}) => ({
  account_id: TOPUP_ID, serve: false, reason: 'no_funds', sponsored: false,
  balance_micros: 0, left_micros: 0, resets_at: null, running_hourly_micros: 83333,
  spent: { today_micros: 0, month_micros: 0 }, sandboxes: [], ...o,
});

async function world(p = {}) {
  const asked = [];
  let card = 'none';
  let started = false;
  let topupReads = 0;
  const state = { verified: false };
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      let body = null;
      try { body = JSON.parse(Buffer.concat(chunks).toString()); } catch { body = null; }
      const base = `http://127.0.0.1:${server.address().port}`;
      const json = (status, o) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      const at = `${req.method} ${url.pathname}`;
      if (url.pathname !== '/rpc') asked.push({ at, body });

      if (url.pathname === '/v1/auth/wallet/verify') {
        if (p.verifyRefuses) return json(p.verifyRefuses[0], { error: { code: p.verifyRefuses[1], message: 'refused' } });
        state.verified = true;
        return json(200, { session: 's1', user_id: 'u', created: true });
      }
      const accountNow = () => {
        if (p.behind === 'funded') return behind({ serve: true, reason: '', balance_micros: 20000000, left_micros: 20000000 });
        if (p.behind === 'closed' || p.behind === 'cap') return behind(p.behind === 'closed' ? { serve: false, reason: 'closed' } : { serve: false, reason: 'sponsor_cap', resets_at: 1893456000 });
        if (p.behind === 'inbox-empty') return state.verified ? behind() : null;
        return null;
      };
      if (req.method === 'POST' && url.pathname === '/sandbox-account') {
        const a = accountNow();
        if (a === null) return json(403, { error: 'unknown_key' });
        if (state.verified && p.behind === 'inbox-empty' && asked.filter((x) => x.at === 'POST /sandbox-account').length <= 2) return json(200, behind());
        if (topupReads > 0) return json(200, behind({ serve: true, reason: '', balance_micros: 19900000, left_micros: 19900000, running_hourly_micros: 83333 }));
        return json(200, a);
      }

      if (url.pathname === '/rpc') {
        const one = (r) => {
          const result = () => {
            if (r.method === 'eth_chainId') return '0x7a69';
            if (r.method === 'eth_getBalance') return p.native !== undefined ? p.native : '0x8ac7230489e80000';
            if (r.method === 'eth_getCode') return '0x';
            if (r.method !== 'eth_call') return word('0');
            const to = (sig) => (r.params?.[0]?.data ?? '').startsWith(toFunctionSelector(sig));
            if (to('isAcknowledged(address,string)')) return word('1');
            if (to('getAgentIdBySealId(bytes32)')) return word(asked.some((x) => x.at === 'POST /deploy') && started ? '2b' : '0');
            if (to('ownerOf(uint256)')) return word(ME);
            if (to('getSealId(uint256)')) return SEAL;
            return word('0');
          };
          return { jsonrpc: '2.0', id: r.id, result: result() };
        };
        return json(200, Array.isArray(body) ? body.map(one) : one(body));
      }

      const answers = {
        'GET /config': () => ({
          chain_id: 31337, chain_rpc: `${base}/rpc`, frameworks: [{ name: '0g-harness' }],
          sandbox_provider_addr: `0x${'77'.repeat(20)}`, sandbox_grantee: `0x${'88'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox', sandbox_endpoint: base,
          ...(p.noBroker ? {} : { sandbox_broker: { app_id: 'broker', url: base, signer: `0x${'55'.repeat(20)}` } }),
          storage: { chain_id: 31337, card_micros: 1_000_000, confirm_url: null, account_url: base },
        }),
        'GET /sandbox-offer': () => ({ snapshot: 'img-1', hourly_micros: 83000, stopped_hourly_micros: 3000, providers: 2 }),
        'GET /api/balance': () => ({ balance: '0x8ac7230489e80000', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e80000' }),
        'GET /sandbox-grant': () => ({ grantee: 'g', grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: 1893456000 } }),
        'GET /deployments': () => (started ? [row()] : []),
        [`GET /deployment/${SEAL}`]: () => row(),
        'POST /deploy': () => { started = !!body.sandbox_envelope; return { seal_id: SEAL, agent_seal_addr: `0x${'33'.repeat(20)}` }; },
        'GET /storage/account': () => storage(),
        'POST /storage/account': () => { card = 'active'; return storage(); },
        'POST /v1/auth/wallet/nonce': () => ({ nonce: 'n1' }),
        'POST /v1/me/logins': () => { res.writeHead(204); res.end(); return undefined; },
        'POST /v1/auth/email/start': () => { res.writeHead(202); res.end(); return undefined; },
        'POST /v1/accounts/01a2ad12-bb94-7d0f-ada6-ff350a67d8e4/topups': () => ({ id: 'tu-1', url: 'https://checkout.stripe.com/c/pay/cs_1' }),
        'GET /v1/accounts/01a2ad12-bb94-7d0f-ada6-ff350a67d8e4/topups/tu-1': () => { topupReads++; return { status: topupReads >= (p.paidAt ?? 1) ? 'paid' : 'pending' }; },
      };
      const row = () => {
        const up = started;
        return {
          seal_id: SEAL, agent_id: up ? 43 : null, owner: ME, framework: '0g-harness', phase: up ? 'running' : 'offline',
          agent_card: { name: 'st', url: `${base}/agent` }, created_at: '2026-12-29T00:00:00Z',
          ...(up ? { sandbox_id: 'sb-1', container_stage: { state: 'running', at: new Date().toISOString() } } : {}),
          storage: { state: card, cap_micros: card === 'active' ? 1_000_000 : null, ends_at: null },
        };
      };
      const storage = () => ({ account: '01a2ad12-bbd6-75f7-bba9-ed32da3b4745', state: card, cap_micros: 1_000_000, used_micros: 0, held_bytes: 0, max_bytes: 21474836480, paid_until: null, kept_until: null, offers: [], needed: false });
      const hit = answers[at];
      if (at === 'POST /deploy' || at.startsWith('GET /deployment') || at === 'GET /deployments') { if (!hit) return json(404, { error: 'not found' }); return json(200, hit()); }
      if (hit) return json(200, hit());
      if (answers[at.slice(0, at.length)] === undefined) return json(404, { error: 'not found' });
      res.writeHead(404).end();
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    asked: () => asked.map((x) => x.at),
    raw: () => asked,
    close: () => { server.closeAllConnections?.(); server.close(); },
  };
}

const shell = (w, input, env = {}) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'deploy-whopays-'));
  const child = spawn(process.execPath, ['--import', MODEL_LIST, MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: w.url, AGENTIC_PRIVATE_KEY: KEY,
      AGENTDNA_ACCOUNT_URL: w.url, AGENTDNA_ACCOUNT_DOMAIN: 'account.example', ...env },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let out = ''; let err = '';
  child.stderr.on('data', (d) => (err += d));
  child.stdout.on('data', (d) => (out += d));
  child.on('error', reject);
  const t = setTimeout(() => child.kill('SIGKILL'), 60_000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, out, err }); });
});

test('a wallet with no 0G account that wants dollars: one is opened, money is added by card, the agent runs', async () => {
  const w = await world({ behind: 'inbox-empty', paidAt: 1 });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n1\n3\n\n20\n\n\nquit\nquit\n');
    const said = r.out;
    const at = w.asked();
    assert.ok(said.includes('who pays for its sandbox?'), said);
    assert.ok(/yours: none yet, opened in a minute/.test(said), said);
    assert.ok(said.includes('opening a 0G account for 0x'), said);
    assert.ok(said.includes('this 0G account is empty'), said);
    assert.ok(said.includes("pay on Stripe's page: https://checkout.stripe.com/c/pay/cs_1"), said);
    assert.ok(/\$20\.00 added; the account has \$19\.90, about 10 days for this agent/.test(said), said);
    assert.ok(said.includes('minted agentId 43'), `${said}\n${r.err}\n${at.join('\n')}`);
    assert.ok(at.includes('POST /deploy'), at.join('\n'));
    assert.ok(/running/.test(said), said);
  } finally { w.close(); }
});

test('an account with money: one Enter, both prices on the screen, the mint goes on', async () => {
  const w = await world({ behind: 'funded' });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n\n\n\nquit\nquit\n');
    const said = r.out;
    assert.ok(said.includes('who pays for its sandbox?'), said);
    assert.ok(/\$0\.083 an hour/.test(said), said);
    assert.ok(/yours: \$20\.00/.test(said), said);
    assert.ok(said.includes('[Enter = 0G account]'), said);
    assert.ok(!said.includes('0G account? A wallet'), said);
    assert.ok(said.includes('minted agentId 43'), `${said}\n${r.err}`);
    assert.ok(w.asked().includes('POST /deploy'));
  } finally { w.close(); }
});

test('a closed 0G account: the name of it, and nothing minted', async () => {
  const w = await world({ behind: 'closed' });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n1\nquit\nquit\n');
    const at = w.asked();
    assert.match(r.out, /this 0G account is closed/);
    assert.ok(r.out.includes('deploy cancelled — nothing was created'), r.out);
    assert.ok(!at.includes('POST /deploy'), at.join('\n'));
  } finally { w.close(); }
});

test('a spent monthly cap names when it is free again, and nothing is minted', async () => {
  const w = await world({ behind: 'cap' });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n1\nquit\nquit\n');
    const at = w.asked();
    assert.match(r.out, /whoever pays for this account has set a monthly limit, and it is used up, free again on/);
    assert.ok(!at.includes('POST /deploy'), at.join('\n'));
  } finally { w.close(); }
});

test('an attestor without a broker asks not one question more than today: the deposit, straight', async () => {
  const w = await world({ noBroker: true });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n1\n\n\n\nquit\nquit\n');
    const said = r.out;
    assert.ok(!said.includes('who pays for its sandbox?'), said);
    assert.ok(said.includes('pay for the sandbox from: 1) 0G account  2) sandbox deposit') || said.includes('paid from the sandbox deposit'), `the old wording stays:\n${said}`);
    assert.ok(said.includes('minted agentId 43'), `${said}\n${r.err}`);
  } finally { w.close(); }
});

test('a deposit way chosen with an empty wallet says so and mints nothing', async () => {
  const w = await world({ native: '0x0' });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n2\nquit\nquit\n');
    const said = r.out;
    assert.match(said, /your wallet 0x\w{4}…\w{4} holds 0 OG: send it some for fees and the deposit, then deploy again/);
    assert.ok(said.includes('deploy cancelled — nothing was created'), said);
    assert.ok(!w.asked().includes('POST /deploy'));
  } finally { w.close(); }
});

test('Enter at the account questions opens nothing and signs nothing', async () => {
  const w = await world({ behind: 'inbox-empty' });
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n1\n\nquit\nquit\n');
    const asked = w.asked();
    const said = r.out;
    assert.ok(!asked.includes('POST /deploy'), asked.join('\n'));
    assert.ok(!asked.some((x) => x.startsWith('POST /v1/me/logins')), asked.join('\n'));
    assert.ok(!asked.some((x) => x.startsWith('POST /v1/auth/wallet')), asked.join('\n'));
    assert.ok(said.includes('[Enter cancels]'), said);
  } finally { w.close(); }
});
