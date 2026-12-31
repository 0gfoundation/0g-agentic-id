import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { encodeAbiParameters, toFunctionSelector } from 'viem';
import { accountStandIn } from './standins/account.mjs';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const MODEL_LIST = new URL('./model-list.mjs', import.meta.url).href;
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const MY_WALLET = `wallet:${ME}`;
const SEAL = `0x${'99'.repeat(32)}`;
const ID = '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4';
const EMAIL = 'dao@jie.example';
const TEN_OG = '0x8ac7230489e80000';
const STORAGE = { account: null, state: 'none', cap_micros: null, used_micros: 0, held_bytes: 0, max_bytes: null, paid_until: null, kept_until: null, offers: [], needed: true };
const RICH = { serve: true, reason: '', balance_micros: 20_000_000, left_micros: 20_000_000 };
const word = (hex) => `0x${hex.replace(/^0x/, '').toLowerCase().padStart(64, '0')}`;

/** An attestor, its chain and an account service. The broker's word about the wallet is what the account service knows:
 *  no login, no account; the money is what was paid in, or `p.account` whatever happens there.
 *  p: account ('down': the broker does not say; 'slow': it takes six seconds), standin, noBroker, native and deposit in wei,
 *  grant (false: none yet, 'down': nobody says), agent (one that is offline), noCard (its start lacks a storage card),
 *  old (it runs, its data on the old storage; 'stays': it does not stop). */
async function world(t, p = {}) {
  const acc = await accountStandIn({ logins: { [`email:${EMAIL}`]: 'u-dao' }, ...p.standin });
  const asked = [];
  let minted = false;
  let started = !!p.old;
  const row = (o) => ({ account_id: ID, key_id: '', serve: false, reason: 'no_funds', sponsored: false, balance_micros: 0, left_micros: 0, resets_at: null, running_hourly_micros: 0,
    spent: { today_micros: 0, month_micros: 0 }, sandboxes: [], ...o });
  const accountNow = () => {
    if (p.account) return row(p.account);
    if (!acc.userOf(MY_WALLET)) return null;
    const micros = acc.world.topups.reduce((sum, x) => sum + (x.looks ? x.amount : 0), 0);
    return row(micros ? { serve: true, reason: '', balance_micros: micros, left_micros: micros } : {});
  };
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const base = `http://127.0.0.1:${server.address().port}`;
      // A sandbox's address names it, and its session reads it there.
      const agentAt = p.old ? base.replace('127.0.0.1', '8080-sb-1.localhost') : `${base}/agent`;
      const at = `${req.method} ${new URL(req.url, base).pathname}`;
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : null;
      const json = (status, o) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (at === 'POST /rpc') {
        const one = ({ id, method, params }) => {
          const to = (sig) => (params?.[0]?.data ?? '').startsWith(toFunctionSelector(sig));
          const result = method === 'eth_chainId' ? '0x7a69' : method === 'eth_getBalance' ? p.native ?? TEN_OG : method === 'eth_getCode' ? '0x'
            : method !== 'eth_call' ? word('0')
              : to('isAcknowledged(address,string)') ? word('1') : to('getAgentIdBySealId(bytes32)') ? word(minted ? '2b' : '0')
                : to('ownerOf(uint256)') ? word(ME) : to('getSealId(uint256)') ? SEAL : to('tokenURI(uint256)') ? encodeAbiParameters([{ type: 'string' }], [`data:application/json;base64,${btoa(JSON.stringify({ name: 'st', url: agentAt, services: [{ name: 'web', endpoint: agentAt }] }))}`]) : word('0');
          return { jsonrpc: '2.0', id, result };
        };
        return json(200, Array.isArray(body) ? body.map(one) : one(body));
      }
      asked.push(at);
      const agent = () => ({
        seal_id: SEAL, agent_id: minted || p.agent ? 43 : null, owner: ME, framework: '0g-harness', phase: started ? 'running' : p.old ? 'stopped' : 'offline',
        agent_card: { name: 'st', url: agentAt }, created_at: '2026-12-29T00:00:00Z', settings_version: 1,
        ...(started || p.old ? { sandbox_id: 'sb-1', container_stage: { state: 'running', at: new Date().toISOString() } } : {}),
        storage: { state: 'none', cap_micros: null, ends_at: null },
      });
      if (at === 'POST /sandbox-account' && p.account === 'down') return json(503, { error: 'account_unavailable' });
      if (at === 'POST /sandbox-account' && p.account === 'slow') { setTimeout(() => json(200, row(RICH)), 6_000); return; }
      if (at === 'GET /sandbox-grant' && p.grant === 'down') return json(503, { error: 'unavailable' });
      if (at === 'POST /start' && p.noCard) return json(402, { error: { code: 'storage_card_missing', message: 'this agent needs a card' }, state: 'none' });
      if (at === 'POST /sandbox-account') { const a = accountNow(); return a ? json(200, a) : json(403, { error: 'unknown_key' }); }
      if (at.startsWith('GET /settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (at === 'POST /settings') return json(200, { version: 1 });
      if (at === 'POST /deploy') { minted = true; started = !!body.sandbox_envelope; return json(200, { seal_id: SEAL, agent_seal_addr: `0x${'33'.repeat(20)}` }); }
      if (at === 'POST /start') { started = true; return json(200, {}); }
      if (at === 'POST /stop') { if (p.old === 'stays') return json(409, { error: { code: 'busy', message: 'not now' } }); started = false; return json(200, {}); }
      const answers = {
        'GET /config': () => ({
          chain_id: 31337, chain_rpc: `${base}/rpc`, frameworks: [{ name: '0g-harness' }],
          sandbox_provider_addr: `0x${'77'.repeat(20)}`, sandbox_grantee: `0x${'88'.repeat(20)}`,
          attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox', sandbox_endpoint: base,
          ...(p.noBroker ? {} : { sandbox_broker: { app_id: 'broker', url: base, signer: `0x${'55'.repeat(20)}` } }),
          storage: { chain_id: 31337, card_micros: 1_000_000, confirm_url: null, account_url: acc.at },
        }),
        'GET /sandbox-offer': () => ({ snapshot: 'img-1', hourly_micros: 83_000, stopped_hourly_micros: 3_000, providers: 2 }),
        'GET /api/balance': () => ({ balance: p.deposit ?? TEN_OG, reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: p.deposit ?? TEN_OG }),
        'GET /sandbox-grant': () => ({ grantee: 'g', grant: p.grant === false ? null : { actions: ['create', 'start', 'stop', 'delete'], valid_until: 1893456000 } }),
        'GET /deployments': () => (minted || p.agent ? [agent()] : []),
        [`GET /deployment/${SEAL}`]: agent,
        'GET /storage/account': () => ({ ...STORAGE, needed: !p.old }),
        'POST /storage/account': () => ({ ...STORAGE, needed: !p.old, account: 'sa-1' }),
        'POST /storage/account/accept': () => ({ ...STORAGE, needed: !p.old, account: 'sa-1', state: 'active', cap_micros: 1_000_000 }),
      };
      return answers[at] ? json(200, answers[at]()) : json(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const s of [server, acc.server]) { s.closeAllConnections(); s.close(); } });
  return { url: `http://127.0.0.1:${server.address().port}`, acc, asked, minted: () => asked.includes('POST /deploy') };
}

/** Types `lines` into the shell, and answers what stood on the screen. */
const shell = (w, lines, home = mkdtempSync(join(tmpdir(), 'deploy-whopays-')), imports = []) => new Promise((resolve, reject) => {
  const child = spawn(process.execPath, ['--import', MODEL_LIST, ...imports.flatMap((m) => ['--import', m]), MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: w.url, AGENTIC_PRIVATE_KEY: KEY,
      AGENTDNA_ACCOUNT_URL: w.acc.at, AGENTDNA_ACCOUNT_DOMAIN: 'account.example' },
  });
  child.stdin.on('error', () => {});
  child.stdin.end([...lines, 'quit', 'quit', ''].join('\n'));
  let out = '';
  child.stderr.on('data', (d) => (out += d));
  child.stdout.on('data', (d) => (out += d));
  child.on('error', reject);
  const limit = setTimeout(() => child.kill('SIGKILL'), 20_000);
  child.on('close', () => { clearTimeout(limit); resolve(out); });
});

/** `deploy`, and Enter at its first four questions: provider, model, name, online. Then who pays, and so on. */
const deploy = (...answers) => ['deploy', '', '', '', '', ...answers];
const [NO_CARD, NO_KEY] = ['', ''];
const signIns = (w) => w.acc.requests().filter((r) => r === 'POST /v1/auth/wallet/verify').length;

test('a new user with nothing but a wallet: an account, money by card, a running agent, one sign-in', async (t) => {
  const w = await world(t);
  const said = await shell(w, deploy('1', '3', '', '20', NO_CARD, NO_KEY));
  assert.match(said, /1\) 0G account .* yours: none yet, opened in a minute/);
  assert.match(said, /opening a 0G account for 0x/);
  assert.match(said, /this 0G account is empty/);
  assert.match(said, /pay on Stripe's page: https:\/\/checkout\.stripe\.com\/c\/pay\/cs_test_stand_in/);
  assert.match(said, /\$20\.00 added; the account has \$20\.00, about 10 days for this agent/);
  assert.match(said, /minted agentId 43/);
  assert.match(said, /— paid from the 0G account/);
  assert.equal(signIns(w), 1);
});

test('somebody with an e-mail account: the wallet is added to it, and it pays', async (t) => {
  const w = await world(t);
  const said = await shell(w, deploy('1', '1', EMAIL, '123457', '20', NO_CARD, NO_KEY));
  assert.match(said, /minted agentId 43/);
  assert.equal(w.acc.userOf(MY_WALLET), 'u-dao');
  assert.equal(signIns(w), 0, 'the wallet opened no account of its own');
});

test('an account with money: both prices, one Enter', async (t) => {
  const w = await world(t, { account: { serve: true, reason: '', balance_micros: 20_000_000, left_micros: 20_000_000 } });
  const said = await shell(w, deploy('', NO_CARD, NO_KEY));
  assert.match(said, /1\) 0G account .* \$0\.083 an hour, \$0\.003 while stopped +yours: \$20\.00\n/);
  assert.match(said, /2\) deposit .* yours: 10\.0 OG, wallet 10\.0 OG\n1 or 2\? \[Enter = 0G account\]: /);
  assert.match(said, /minted agentId 43/);
  assert.deepEqual(w.acc.requests(), []);
});

test('an account that may not pay: why, and nothing is minted', async (t) => {
  for (const [account, says] of [
    [{ reason: 'closed' }, /this 0G account is closed/],
    [{ reason: 'sponsor_cap', resets_at: 1893456000 }, /whoever pays for this account has set a monthly limit, and it is used up, free again on 20/],
  ]) {
    const w = await world(t, { account });
    const said = await shell(w, deploy('1'));
    assert.match(said, says);
    assert.match(said, /deploy cancelled — nothing was created/);
    assert.equal(w.minted(), false);
  }
});

test('no account and none wanted: who pays is asked once more, then the deploy ends; nothing is signed', async (t) => {
  const w = await world(t);
  const said = await shell(w, deploy('1', '', '1', ''));
  assert.equal(said.split('who pays for its sandbox?').length - 1, 2);
  assert.match(said, /deploy cancelled — nothing was created/);
  assert.deepEqual([w.minted(), w.acc.requests()], [false, []]);
  const other = await world(t);
  assert.match(await shell(other, deploy('1', '', '2', NO_KEY)), /— paid from the sandbox deposit/, 'the other way is still there');
});

test('an empty wallet with a deposit that can pay deploys, with a broker and without', async (t) => {
  for (const noBroker of [false, true]) {
    const w = await world(t, { native: '0x0', noBroker });
    const said = await shell(w, deploy(...(noBroker ? [NO_CARD] : ['2']), NO_KEY));
    assert.match(said, /— paid from the sandbox deposit/, said);
    assert.equal(w.minted(), true);
    if (!noBroker) assert.doesNotMatch(said, /pay for this agent's storage/, 'no account, no card: nobody is asked about one');
  }
});

test('Enter takes the way of the last deploy', async (t) => {
  const home = mkdtempSync(join(tmpdir(), 'deploy-whopays-'));
  const enter = async (way) => {
    const said = await shell(await world(t, { account: RICH }), deploy(way, NO_CARD, NO_KEY), home);
    return /1 or 2\? \[Enter = (.+?)\]/.exec(said)?.[1] ?? said;
  };
  assert.deepEqual([await enter('2'), await enter('1'), await enter('')], ['0G account', 'sandbox deposit', '0G account']);
});

test('an account with too little to start: said before anything is minted, and Enter ends the deploy', async (t) => {
  const w = await world(t, { account: { ...RICH, balance_micros: 50_000, left_micros: 12_500 } });
  const said = await shell(w, deploy('1', ''));
  assert.match(said, /sandboxes may use \$0\.01 of the account's \$0\.05 now: too little to start this agent\nadd how many dollars\? \(0\.50–10,000\) \[Enter cancels\]: \n?deploy cancelled — nothing was created/);
  assert.equal(w.minted(), false);
});

test('a storage card of somebody without a 0G account: the choices come first, and Enter signs nothing', async (t) => {
  const w = await world(t, { agent: true });
  for (const [command, declined] of [['allowance 43 1', 'no allowance given'], [`storage offer ${ID}`, 'no offer made']]) {
    const said = await shell(w, [command, '']);
    assert.match(said, new RegExp(`this wallet has no 0G account yet\\..*1, 2 or 3\\? \\[Enter cancels\\]: \\n?${declined}\n`, 's'), said);
    assert.doesNotMatch(said, /sign in and/);
  }
  assert.deepEqual(w.acc.requests(), []);
});

test('where nobody can say whether the wallet has an account, the question about a card says that signing in may open one', async (t) => {
  const MAY_OPEN = 'if this wallet has no 0G account yet, signing in opens one';
  const none = await world(t, { noBroker: true, agent: true });
  assert.match(await shell(none, ['allowance 43 1', '']), new RegExp(`\\(${MAY_OPEN}\\) — sign in and give it this allowance\\?`));
  for (const [p, way, says] of [
    [{ noBroker: true }, [], true],
    [{ account: { ...RICH, key_id: 'key-7' } }, ['1'], true],
    [{ account: { ...RICH, key_id: 'key-7' } }, ['2'], true],
    [{ account: RICH }, ['1'], false],
    [{ account: RICH }, ['2'], false],
  ]) {
    const said = await shell(await world(t, p), deploy(...way, NO_CARD, NO_KEY));
    assert.match(said, /pay for this agent's storage/);
    assert.equal(said.includes(`I${MAY_OPEN.slice(1)}.`), says, JSON.stringify([p, way]));
  }
});

test('a card that opens an account says so, and none is opened for a deploy that ends before the mint', async (t) => {
  const w = await world(t, { noBroker: true });
  const said = await shell(w, deploy('1.00', NO_KEY));
  assert.match(said, /this wallet had no 0G account: one is open now\nstorage allowance given/);
  assert.equal(signIns(w), 1);
  const ended = await world(t, { noBroker: true, deposit: '0x0' });
  assert.match(await shell(ended, deploy('1.00', NO_KEY, '')), /deposit how much OG now\? \[Enter cancels\]: /);
  assert.deepEqual([ended.minted(), ended.acc.requests()], [false, []]);
  const known = await world(t, { account: RICH });
  await shell(known, deploy('1', '1.00', NO_KEY));
  assert.equal(known.minted(), true);
  assert.equal(signIns(known), 1);
  const ahead = await world(t, { account: RICH, deposit: '0x0' });
  await shell(ahead, deploy('2', '1.00', NO_KEY, ''));
  assert.deepEqual([ahead.minted(), signIns(ahead)], [false, 1], 'an account that is there is signed in to while the questions go on');
});

test('the deposit with an empty wallet: said before anything else is asked, with a broker and without', async (t) => {
  for (const noBroker of [false, true]) {
    const w = await world(t, { native: '0x0', deposit: '0x0', noBroker });
    const said = await shell(w, deploy(...(noBroker ? [] : ['2'])));
    assert.match(said, new RegExp(`your wallet ${ME.slice(0, 6)}…${ME.slice(-4)} holds 0 OG: send it some for fees and the deposit, then deploy again\ndeploy cancelled — nothing was created`));
    assert.equal(w.minted(), false);
  }
});

test('an attestor without a broker: the questions and the requests of before, and none about an account', async (t) => {
  const w = await world(t, { noBroker: true });
  const said = await shell(w, deploy(NO_CARD, NO_KEY));
  assert.doesNotMatch(said, /who pays|0G account  /);
  assert.match(said, /pay for this agent's storage from your 0G account\?/);
  assert.match(said, /— paid from the sandbox deposit/);
  assert.match(said, /minted agentId 43/);
  assert.ok(!w.asked.some((r) => /sandbox-(account|offer|grant)/.test(r)), w.asked.join('\n'));
  assert.deepEqual(w.acc.requests(), []);
});

test('start and reset without an account end there: no permission is asked for, nothing is signed', async (t) => {
  const w = await world(t, { agent: true, grant: false });
  for (const [command, ...answers] of [['start 43', '1', ''], ['reset 43', '1', NO_KEY, '']]) {
    const said = await shell(w, [command, ...answers]);
    assert.match(said, new RegExp(`\\[Enter cancels\\]: \\n?${command.split(' ')[0]} cancelled — the agent stays as it is`), said);
    assert.doesNotMatch(said, /for how many days/);
  }
  assert.deepEqual(w.asked.filter((r) => r.startsWith('POST') && r !== 'POST /sandbox-account'), []);
  assert.deepEqual(w.acc.requests(), []);
});

test('a start whose account cannot be asked for goes on: the broker has the last word', async (t) => {
  const w = await world(t, { agent: true, account: 'down' });
  const said = await shell(w, ['start 43', '1']);
  assert.ok(w.asked.includes('POST /start'), said);
});

test('a start that lacks a storage card names the command that gives one', async (t) => {
  const w = await world(t, { agent: true, noCard: true, account: RICH });
  const said = await shell(w, ['start 43', '1']);
  assert.match(said, /it needs an allowance from your 0G account to start\n.*allowance 43 <dollars>/, said);
});

test('a permission that could not be read is not told as none', async (t) => {
  const read = async (grant) => {
    const said = await shell(await world(t, { account: RICH, grant }), ['account']);
    return /permission +(.*)\n/.exec(said)?.[1] ?? said;
  };
  assert.equal(await read('down'), 'could not be read');
  assert.equal(await read(false), 'nothing — `account allow <days>` grants it');
});

test('a broker that takes too long does not hold the other balances up', async (t) => {
  const w = await world(t, { account: 'slow' });
  const said = await shell(w, ['login', '', '', '', '', '']);
  assert.match(said, /  wallet      0x\w{40} holds 10\.000000 OG\n/);
  assert.doesNotMatch(said, /  0G account  (none yet|\$)/, 'its answer came after the others were told');
});

test('start with money that does not last an hour: how long it lasts, and Enter goes on with it', async (t) => {
  const w = await world(t, { agent: true, grant: false, account: { serve: true, reason: '', balance_micros: 50_000, left_micros: 50_000 } });
  const said = await shell(w, ['start 43', '1', '', '']);
  assert.match(said, /\$0\.05 is little: about 36 minutes for this agent\nadd how many dollars\? \(0\.50–10,000\) \[Enter goes on with \$0\.05\]: /);
  assert.match(said, /for how many days\?/, 'the start goes on to the permission');
});

test('login tells the account\'s money where a broker knows it, and asks nobody where there is none', async (t) => {
  const configReads = [];
  for (const [p, line] of [
    [{ account: { serve: true, reason: '', balance_micros: 20_000_000, left_micros: 5_000_000 } }, '  0G account  $20.00\n'],
    [{}, '  0G account  none yet\n'],
    [{ account: 'down' }, null],
    [{ noBroker: true }, null],
  ]) {
    const w = await world(t, p);
    const said = await shell(w, ['login', '', '', '', '', '']);
    assert.match(said, /  wallet      0x\w{40} holds 10\.000000 OG\n/);
    if (line) assert.ok(said.includes(line), said);
    else assert.doesNotMatch(said, /  0G account  (none yet|\$)/);
    assert.equal(w.asked.includes('POST /sandbox-account'), !p.noBroker);
    configReads.push(w.asked.filter((r) => r === 'GET /config').length);
    assert.deepEqual(w.acc.requests(), [], 'it only looks');
  }
  assert.equal(new Set(configReads).size, 1, `without a broker the settings are not read again in search of one: ${configReads}`);
});

test('an allowance for a running agent on the old storage: Enter stops it and starts it again, and one that does not stop is not started', async (t) => {
  const lifecycle = (w) => w.asked.filter((at) => at === 'POST /stop' || at === 'POST /start');
  const moves = await world(t, { agent: true, old: true, account: RICH });
  const said = await shell(moves, ['allowance 43 1', 'y', '']);
  assert.match(said, /allowance given — agent 43 moves its data[^]*move its data now\? Recommended[^]*stopping agent 43[^]*agent 43 stopped[^]*starting agent 43/, said);
  assert.deepEqual(lifecycle(moves), ['POST /stop', 'POST /start']);
  const later = await world(t, { agent: true, old: true, account: RICH });
  assert.match(await shell(later, ['allowance 43 1', 'y', 'n']), /not now — it moves at its next start: stop 43, then start 43/);
  assert.deepEqual(lifecycle(later), []);
  const stays = await world(t, { agent: true, old: 'stays', account: RICH });
  assert.doesNotMatch(await shell(stays, ['allowance 43 1', 'y', '']), /starting agent 43/);
  assert.deepEqual(lifecycle(stays), ['POST /stop']);
});

test('/allowance in an agent\'s session: the same questions, then it stops and starts without asking again', async (t) => {
  const lifecycle = (w) => w.asked.filter((at) => at === 'POST /stop' || at === 'POST /start');
  const moves = await world(t, { agent: true, old: true, account: RICH });
  const said = await shell(moves, ['use 43', '/allowance', '/allowance 1', 'y', '', '/quit']);
  assert.match(said, /give it one with: \/allowance <dollars>/, said);
  assert.match(said, /allowance given — agent 43 moves its data[^]*move its data now\? Recommended[^]*\/storage in its session shows how much[^]*stopping agent 43[^]*agent 43 stopped\.\n[^]*starting…/, said);
  assert.doesNotMatch(said, /not stopped|allowance 43 /);
  assert.deepEqual(lifecycle(moves), ['POST /stop', 'POST /start']);
  const later = await world(t, { agent: true, old: true, account: RICH });
  assert.match(await shell(later, ['use 43', '/allowance 1', 'y', 'n', '/quit']), /not now — it moves at its next start: \/stop, then \/start/);
  assert.deepEqual(lifecycle(later), []);
  const stays = await world(t, { agent: true, old: 'stays', account: RICH });
  await shell(stays, ['use 43', '/allowance 1', 'y', '', '/quit']);
  assert.deepEqual(lifecycle(stays), ['POST /stop']);
});

/** From the first "starting" or "resetting" on, the input counts as a terminal. */
const TERMINAL = `data:text/javascript,${encodeURIComponent(`for (const o of [process.stdout, process.stderr]) {
  const write = o.write.bind(o);
  o.write = (t, ...more) => { if (/^(start|resett)ing agent/m.test(String(t))) process.stdin.isTTY = true; return write(t, ...more); };
}`)}`;

test('start opens the session of the agent that it brought up, as deploy does; lines from a pipe stay in the manager', async (t) => {
  const stopped = async () => { const w = await world(t, { agent: true, old: true, account: RICH }); await shell(w, ['stop 43']); return w; };
  const HOME = undefined;
  const entered = await shell(await stopped(), ['start 43', '/quit'], HOME, [TERMINAL]);
  assert.match(entered, /starting agent 43…[^]*running\n[^]*agent 43 session — running/, entered);
  const piped = await shell(await stopped(), ['start 43', 'whoami']);
  assert.match(piped, /running — enter with: use 43/);
  assert.doesNotMatch(piped, /agent 43 session/);
});
