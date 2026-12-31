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
const GIVER = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const STORAGE = '01a2ad12-bbd6-75f7-bba9-ed32da3b4745';
const word = (hex) => `0x${hex.replace(/^0x/, '').toLowerCase().padStart(64, '0')}`;

/** An attestor, its chain and the 0G account service in one, and the order in
 *  which they were asked. The mint is through once `minted(asked)` says so. A
 *  start is refused at once ('route'), or taken and refused after ('worker'). */
async function world({ balance = 5_000_000, minted = () => true, refused = null, holds = false, listAfter = 0, startsAfter = 0 } = {}) {
  const asked = []; const sealReads = [];
  let card = 'none'; let started = false; let account = null; let held = false; let deployedAt = 0;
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
      const entry = { at, body, when: Date.now() };
      if (url.pathname !== '/rpc') asked.push(entry);
      const mint = asked.some((r) => r.at === 'POST /deploy') && minted(asked.map((r) => r.at));
      if (url.pathname === '/rpc') {
        const one = (r) => {
          const result = () => {
            if (r.method === 'eth_chainId') return '0x7a69';
            if (r.method === 'eth_getBalance') return '0x8ac7230489e80000';
            if (r.method === 'eth_getCode') return '0x';
            if (r.method !== 'eth_call') return word('0');
            const to = (sig) => (r.params?.[0]?.data ?? '').startsWith(toFunctionSelector(sig));
            if (to('getAgentSeal(uint256)')) sealReads.push(entry.when);
            if (to('isAcknowledged(address,string)')) return word('1');
            if (to('getAgentIdBySealId(bytes32)')) return word(mint ? '2b' : '0');
            if (to('ownerOf(uint256)')) return word(ME);
            if (to('getSealId(uint256)')) return SEAL;
            return word('0');
          };
          return { jsonrpc: '2.0', id: r.id, result: result() };
        };
        return json(200, Array.isArray(body) ? body.map(one) : one(body));
      }
      const up = () => ((started && Date.now() - deployedAt >= startsAfter) || (held && Date.now() - deployedAt > 1_500)) && !refused;
      const row = () => ({
        seal_id: SEAL, agent_id: mint ? 43 : null, owner: ME, framework: '0g-harness', phase: up() ? 'running' : mint ? 'offline' : 'deploying',
        agent_card: { name: 'st', url: `${base}/agent` }, created_at: '2026-12-29T00:00:00Z',
        ...(up() ? { sandbox_id: 'sb-1', container_stage: { state: 'running', at: new Date().toISOString() } } : {}),
        ...(started && refused ? { last_provision_error: 'start refused: the provider is full', last_provision_error_at: '2026-12-29T00:01:00Z' } : {}),
        storage: { state: card, cap_micros: card === 'active' ? 1_000_000 : null, ends_at: null },
      });
      const storage = () => ({ account, state: card, cap_micros: 1_000_000, used_micros: 0, held_bytes: 0, max_bytes: 21474836480, paid_until: null, kept_until: null, offers: [], needed: false });
      const cardOf = (status) => ({ id: 'off-1', sponsor_id: GIVER, beneficiary_id: STORAGE, products: ['storage'], cap_micros: 1_000_000, status });
      const answers = {
        'GET /config': () => ({
          chain_id: 31337, chain_rpc: `${base}/rpc`, frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          sandbox_broker: { app_id: 'broker', url: base, signer: `0x${'55'.repeat(20)}` }, sandbox_grantee: `0x${'88'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox', sandbox_endpoint: base,
          storage: { chain_id: 31337, card_micros: 1_000_000, confirm_url: null, account_url: base, ...(holds ? { deploy_awaits_card: true } : {}) },
        }),
        'GET /api/balance': () => ({ balance: '0x8ac7230489e80000', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e80000' }),
        'GET /deployments': () => (mint ? [row()] : []),
        [`GET /deployment/${SEAL}`]: () => { entry.up = up(); return row(); },
        'POST /deploy': () => { deployedAt = Date.now(); held = !!body.sandbox_envelope && !!body.await_storage_card; started = !!body.sandbox_envelope && !held; return { seal_id: SEAL, agent_seal_addr: `0x${'33'.repeat(20)}` }; },
        'GET /storage/account': storage,
        'POST /storage/account': () => { account = STORAGE; return storage(); },
        'POST /storage/account/accept': () => { card = 'active'; if (held) started = true; return storage(); },
        'POST /settings': () => ({ version: 1 }),
        'POST /start': () => { started = true; return { ok: true, seal_id: SEAL }; },
        'POST /sandbox-account': () => ({ account_id: GIVER, serve: true, reason: '', sponsored: false, balance_micros: 5000000, left_micros: 5000000, resets_at: null, running_hourly_micros: 0, spent: { today_micros: 0, month_micros: 0 } }),
        'POST /v1/auth/wallet/nonce': () => ({ nonce: 'n1' }),
        'POST /v1/auth/wallet/verify': () => ({ session: 's1' }),
        'GET /v1/accounts': () => ({ accounts: [{ id: GIVER, kind: 'personal', name: '', status: 'active', role: 'owner' }] }),
        [`GET /v1/accounts/${GIVER}/sponsorships`]: () => ({ sponsorships: [] }),
        [`GET /v1/accounts/${GIVER}/balance`]: () => ({ balances: [{ product: 'storage', spendable_micros: balance, live_micros: balance, linked: true }] }),
        'POST /v1/sponsorships': () => ({ sponsorship: cardOf('offered') }),
      };
      if (!answers[at]) return json(404, { error: 'not found' });
      if (refused === 'route' && at === 'POST /start') return json(503, { error: { code: 'busy', message: 'the provider is full' } });
      if (listAfter && at === 'GET /deployments' && up()) return setTimeout(() => json(200, answers[at]()), listAfter);
      json(200, answers[at]());
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, asked, sealReads, close: () => { server.closeAllConnections?.(); server.close(); } };
}

const shell = (w, input, env = {}) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'deploy-card-'));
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
  const t = setTimeout(() => child.kill('SIGKILL'), 40_000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, out, err }); });
});

const LINES = 'deploy\n\n\n\n\n2\n1\n\nquit\nquit\n';

test('a deploy with a card: signed in first, the card in force, then the container', async () => {
  const w = await world({ minted: (at) => at.includes('POST /storage/account/accept') });
  try {
    const r = await shell(w, LINES);
    const at = w.asked.map((x) => x.at);
    const first = (x) => { const i = at.indexOf(x); assert.ok(i >= 0, `${x} was never asked\n${r.out}\n${r.err}\n${at.join('\n')}`); return i; };
    assert.ok(first('POST /v1/auth/wallet/nonce') < first('POST /deploy'), 'the sign-in does not wait for the agent');
    assert.equal(at.filter((x) => x === 'POST /v1/auth/wallet/verify').length, 1, 'signed in once');
    assert.equal(w.asked[first('POST /deploy')].body.sandbox_envelope, undefined, 'the deploy asks for no container');
    assert.ok(first('POST /storage/account/accept') < first('POST /start'), 'the card first');
    assert.ok(first('POST /settings') < first('POST /start'));
    const said = r.out;
    for (const line of [/minted agentId 43\n/, /storage allowance given — its data is on 0G Storage from its first run \(agent 43\)/, /\nwaiting for the container/]) assert.match(said, line);
    assert.ok(said.indexOf('storage allowance given') < said.indexOf('waiting for the container'));
    assert.match(said, /… running/);
    assert.doesNotMatch(said, /wallet low/);
  } finally { w.close(); }
});

test('a deploy with a card, at an attestor that holds the boot for it: the container comes with the deploy', async () => {
  const w = await world({ holds: true });
  try {
    const r = await shell(w, LINES);
    const at = w.asked.map((x) => x.at);
    const deploy = w.asked.find((x) => x.at === 'POST /deploy').body;
    assert.ok(deploy.sandbox_envelope && deploy.await_storage_card, `${r.out}\n${r.err}`);
    const signed = JSON.parse(Buffer.from(deploy.owner_signed_message_b64, 'base64').toString());
    assert.equal(signed.await_storage_card, true, 'in what the owner signs');
    assert.ok(!at.includes('POST /start'), 'nothing is started a second time');
    assert.match(r.out, /storage allowance given — its data is on 0G Storage from its first run \(agent 43\)/);
    assert.match(r.out, /minted agentId 43 — waiting for the container/);
    assert.match(r.out, /… running/);
  } finally { w.close(); }
  const poor = await world({ holds: true, balance: 0 });
  try {
    const r = await shell(poor, LINES);
    assert.match(r.out, /no storage allowance/, `${r.out}\n${r.err}`);
    assert.ok(!poor.asked.some((x) => x.at === 'POST /start'));
  } finally { poor.close(); }
});

test('the chat of a new agent opens while its row is still read; what needs no container is read while it starts', async () => {
  const w = await world({ holds: true, listAfter: 700, startsAfter: 1_200 });
  try {
    const r = await shell(w, LINES);
    assert.match(r.out, /… running/, `${r.out}\n${r.err}`);
    const up = w.asked.findIndex((x) => x.up);
    const before = w.asked.slice(0, up).map((x) => x.at), after = w.asked.slice(up + 1);
    const told = w.asked.map((x) => `${x.when - w.asked[up].when} ${x.at}`).join('\n');
    const list = after.find((x) => x.at === 'GET /deployments'), hello = after.find((x) => x.at === 'GET /agent/hello');
    assert.ok(list && hello && hello.when - list.when < 400, told);
    assert.equal(before.filter((x) => x === 'GET /agent/hello').length, 1, told);
    const deployed = w.asked.find((x) => x.at === 'POST /deploy').when;
    assert.ok(w.sealReads.some((when) => when > deployed && when < w.asked[up].when), told);
    assert.ok(!before.slice(before.indexOf('POST /deploy')).includes('GET /api/balance'), `the sandbox is not charged yet\n${told}`);
    assert.ok(after.some((x) => x.at === 'GET /api/balance'), told);
  } finally { w.close(); }
});

test('a deploy whose container is refused after the mint names the agent and the way on', async () => {
  const w = await world({ refused: 'route' });
  try {
    const r = await shell(w, LINES);
    assert.match(r.out, /agent 43 is minted but its container was not started — try again with: start 43/, `${r.out}\n${r.err}`);
    assert.doesNotMatch(r.out, /waiting for the container/);
  } finally { w.close(); }
  const later = await world({ refused: 'worker' });
  try {
    const r = await shell(later, LINES);
    assert.match(r.out, /waiting for the container/);
    assert.match(r.out, /agent 43 was not started: the provider is full/, `${r.out}\n${r.err}`);
  } finally { later.close(); }
});

test('a deploy whose card is refused: the container comes all the same, and the owner hears what that run needs', async () => {
  const w = await world({ balance: 0 });
  try {
    const r = await shell(w, LINES);
    const at = w.asked.map((x) => x.at);
    assert.ok(at.includes('POST /start'), `${r.out}\n${r.err}\n${at.join('\n')}`);
    assert.ok(!at.includes('POST /storage/account/accept'));
    assert.match(r.out, /no storage allowance/);
    assert.match(r.out, /without an allowance its saves need OG in its own wallet: \/topup/);
    assert.ok(r.out.indexOf('no storage allowance') < r.out.indexOf('waiting for the container'));
  } finally { w.close(); }
});

test('a deploy without a card asks for the container at once and signs in nowhere', async () => {
  const w = await world();
  try {
    const r = await shell(w, 'deploy\n\n\n\n\n2\n\nquit\nquit\n');
    const at = w.asked.map((x) => x.at);
    const deploy = w.asked.find((x) => x.at === 'POST /deploy');
    assert.ok(deploy, `${r.out}\n${r.err}\n${at.join('\n')}`);
    assert.ok(deploy.body.sandbox_envelope, 'the container comes with the deploy');
    assert.ok(!at.some((x) => x.includes('/v1/') || /^POST .*\/storage\//.test(x)), at.join('\n'));
  } finally { w.close(); }
});
