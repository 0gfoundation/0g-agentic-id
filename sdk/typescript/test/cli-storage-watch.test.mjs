import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { toFunctionSelector } from 'viem';

process.env.TZ = 'Asia/Shanghai';
process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-watch-xdg'));

const ID = '893';
const NAME = 'Li bot';
const END = Date.UTC(2026, 11, 29, 12, 1, 50) / 1000;
const NOW = (END - 9 * 3600) * 1000;
const HOUR_BEHIND_THE_CLOCK = 6 * 3600 * 1000;

const wordsOf = async (state, endsAt = END, now = NOW, id = ID, needed = undefined) => {
  const { storageWatchWords } = await import('../dist/cli/storageWords.js');
  return storageWatchWords({ id, state, endsAt, now, needed });
};

test('storageWatchWords: nobody pays says it — the date, the time of day, how long that is, the card command', async () => {
  assert.equal(
    await wordsOf('unpaid'),
    'nobody pays for its storage: its data is kept until 2026-12-29 20:01 (in 9 hours), then deleted — allowance 893 <dollars>',
  );
});

test('storageWatchWords: a card that ends is said as what happens when it does', async () => {
  assert.equal(
    await wordsOf('ending'),
    'its allowance ends 2026-12-29 20:01 (in 9 hours): after that its data is deleted — allowance 893 <dollars>',
  );
});

test('storageWatchWords: thirty hours left name the time of day and the hours, five days the date alone — one function for every such date', async () => {
  const in30h = NOW / 1000 + 30 * 3600;
  assert.equal(
    await wordsOf('unpaid', in30h, NOW),
    'nobody pays for its storage: its data is kept until 2026-12-30 17:01 (in 30 hours), then deleted — allowance 893 <dollars>',
  );
  const in5d = END + 5 * 86400;
  assert.equal(
    await wordsOf('unpaid', in5d, NOW),
    'nobody pays for its storage: its data is kept until 2027-01-03, then deleted — allowance 893 <dollars>',
  );
});

test('storageWatchWords: a former owner pays, and no card at all, each said in its own words with the command', async () => {
  assert.equal(
    await wordsOf('other'),
    "a former owner's allowance pays for its storage: it needs one from your 0G account to start — allowance 893 <dollars>",
  );
  for (const state of ['none', 'waiting']) {
    assert.equal(
      await wordsOf(state, null, NOW, ID, true),
      'its data is on 0G Storage and no allowance pays for it: give it one from your 0G account — allowance 893 <dollars>',
      state,
    );
    assert.equal(await wordsOf(state, null, NOW, ID, false), null, `${state}: its data has not moved, its own wallet pays`);
    assert.equal(await wordsOf(state, null, NOW, ID, null), null, `${state}: whether it has moved could not be read`);
    assert.equal(await wordsOf(state), null, `${state}: nobody asked whether it has moved`);
  }
});

test('storageWatchWords: no date, nobody pays without one; no warning where a card pays or the state is unknown', async () => {
  assert.equal(
    await wordsOf('unpaid', null),
    'nobody pays for its storage: its data does not stay — allowance 893 <dollars>',
  );
  assert.equal(
    await wordsOf('ending', 0),
    'its allowance ends, its data does not stay after — allowance 893 <dollars>',
  );
  assert.equal(await wordsOf('active'), null, 'a card that pays warns nobody');
  assert.equal(await wordsOf('pausing'), null, 'a state this version does not know gives no warning');
  assert.equal(await wordsOf('unpaid', END, NOW, ''), null, 'no id: no command to type');
});

const ioOf = (rows, said, storage = { status: async () => ({ needed: true }) }) => ({
  ag: {
    attestorConfig: async () => ({ storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } }),
    agent: { listMyDeployments: async () => rows },
    storage,
  },
  ask: async () => { throw new Error('asked'); },
  say: (t) => said.push(t),
  findRow: async () => null,
  accountServiceFromEnv: () => null,
  now: () => NOW,
});

test('the storage list: the state column of a row nobody pays for carries the same words', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const said = [];
  const rows = [
    { agentId: 893n, sealId: `0x${'7d'.repeat(32)}`, name: NAME, phase: 'running', storage: { state: 'unpaid', capMicros: null, endsAt: END } },
    { agentId: 894n, sealId: `0x${'7e'.repeat(32)}`, name: 'other', phase: 'running', storage: { state: 'active', capMicros: 1_000_000, endsAt: END + 5 * 86400 } },
    { agentId: 895n, sealId: `0x${'7f'.repeat(32)}`, name: 'old storage', phase: 'running', storage: null },
  ];
  await storageOp(ioOf(rows, said), []);
  const lines = said.join('\n').split('\n');
  const unpaidLine = lines.find((l) => /^893 /.test(l));
  const activeLine = lines.find((l) => /^894 /.test(l));
  const silentAgents = lines.filter((l) => /^895 |^old storage/.test(l));
  assert.ok(unpaidLine, 'the row of the agent nobody pays for is there');
  assert.match(unpaidLine, /unpaid — nobody pays for its storage: its data is kept until 2026-12-29 20:01 \(in 9 hours\), then deleted — allowance 893 <dollars>/);
  assert.ok(activeLine && activeLine.includes('allowance active'), 'a row whose card pays reads as today');
  assert.ok(!activeLine.includes('nobody pays'), 'a card that pays gives no warning');
});

test('the storage list: every state that wants a card carries its words, the money and the ends date as before', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  for (const state of ['unpaid', 'ending', 'other', 'none', 'waiting']) {
    const said = [];
    const rows = [{ agentId: 893n, sealId: `0x${'7d'.repeat(32)}`, name: NAME, phase: 'running', storage: { state, capMicros: 200000, endsAt: state === 'unpaid' || state === 'ending' ? END : null } }];
    await storageOp(ioOf(rows, said), []);
    assert.ok(said.join('\n').includes('allowance 893 <dollars>'), state);
  }
});

test('the storage list: an agent without a card is warned about once its data has moved, and asked about only then', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const sealOf = (n) => `0x${n.toString(16).padStart(64, '0')}`;
  const row = (n, state) => ({ agentId: BigInt(n), sealId: sealOf(n), name: `bot ${n}`, phase: 'running', storage: { state, capMicros: null, endsAt: null } });
  const moved = new Map([[sealOf(1), true], [sealOf(2), false], [sealOf(3), null], [sealOf(4), new Error('away')], [sealOf(5), true]]);
  const asked = [];
  let open = 0, most = 0;
  const storage = { status: async (sealId) => {
    asked.push(sealId); open += 1; most = Math.max(most, open);
    await new Promise((r) => setTimeout(r, 5)); open -= 1;
    const needed = moved.has(sealId) ? moved.get(sealId) : true;
    if (needed instanceof Error) throw needed;
    return { needed };
  } };
  const said = [];
  const many = Array.from({ length: 20 }, (_, i) => row(100 + i, 'none'));
  await storageOp(ioOf([row(1, 'none'), row(2, 'none'), row(3, 'waiting'), row(4, 'waiting'), row(5, 'waiting'), row(6, 'active'), row(7, 'other'), ...many], said, storage), []);
  const lines = said.join('').split('\n');
  const warned = (n) => lines.find((l) => l.startsWith(`${n} `))?.includes('no allowance pays for it');
  assert.deepEqual([1, 2, 3, 4, 5].map(warned), [true, false, false, false, true], 'moved; not moved; not known; not read; moved');
  assert.ok(!asked.includes(sealOf(6)) && !asked.includes(sealOf(7)), 'the row says enough about every other state');
  assert.equal(asked.length, 25, 'each is asked about once');
  assert.ok(most <= 4, `at most four at a time, not ${most}`);
});

test('whether an agent\'s data has moved: an answer that does not come in time is none', async () => {
  const { dataMovedOf } = await import('../dist/cli/storage.js');
  const never = { storage: { status: () => new Promise(() => {}) } };
  const alive = setTimeout(() => {}, 10_000);
  const began = Date.now();
  assert.equal(await dataMovedOf(never, `0x${'7d'.repeat(32)}`, 50), null);
  assert.ok(Date.now() - began < 2000);
  clearTimeout(alive);
  assert.equal(await dataMovedOf({ storage: { status: async () => { throw new Error('away'); } } }, `0x${'7d'.repeat(32)}`), null);
  assert.equal(await dataMovedOf({ storage: { status: async () => ({ needed: false }) } }, `0x${'7d'.repeat(32)}`), false);
});

test('the entry card: the warning of the storage is the first line that warns', async () => {
  const { sessionCardFields } = await import('../dist/cli/commands/interactive.js');
  const fields = sessionCardFields({
    agentId: ID, name: NAME, phase: 'running', sealId: `0x${'7d'.repeat(32)}`, gasWei: 1n, walletPaysSaves: false,
    warning: 'disk almost full', connected: true,
    storage: { state: 'unpaid', endsAt: END }, now: NOW,
  });
  const storageAt = fields.findIndex((l) => l.startsWith('warning  ⚠ nobody pays'));
  const diskAt = fields.findIndex((l) => l.startsWith('warning  disk'));
  assert.ok(storageAt !== -1, 'the storage warning is one of the card\'s lines');
  assert.ok(diskAt !== -1, 'the container\'s warning stays');
  assert.ok(storageAt < diskAt, 'the storage warning comes first of all warnings');
  assert.equal(fields[storageAt], 'warning  ⚠ nobody pays for its storage: its data is kept until 2026-12-29 20:01 (in 9 hours), then deleted — allowance 893 <dollars>');
});

test('the entry card learns from the listing how its card stands, and asks where the data is', async () => {
  const { readCard } = await import('../dist/cli/commands/interactive.js');
  const sealId = `0x${'7d'.repeat(32)}`;
  for (const needed of [true, false]) {
    const storage = { state: 'none', endsAt: null };
    const s = {
      agentId: ID, sealId, phase: 'running',
      ag: {
        agent: {
          runtimeCosts: async () => { throw new Error('no answer'); },
          listMyDeployments: async () => [{ sealId, storage, containerStatus: null, placement: null, lastRefused: null }],
          getOperator: async () => ({ owner: '0x01', operator: null }),
        },
        storage: { status: async () => ({ needed }) },
      },
    };
    await readCard(s);
    assert.equal(s.card.storage, storage);
    assert.equal(s.card.walletPaysSaves, !needed, `needed ${needed}`);
  }
});
test('the entry card: every state that wants a card is said; a card that pays keeps the card of today', async () => {
  const { sessionCardFields } = await import('../dist/cli/commands/interactive.js');
  const base = { agentId: ID, name: NAME, phase: 'running', sealId: `0x${'7d'.repeat(32)}`, gasWei: 1n, walletPaysSaves: false, warning: null, connected: true, now: NOW };
  const today = sessionCardFields(base);
  for (const state of ['unpaid', 'ending', 'other', 'none', 'waiting']) {
    const fields = sessionCardFields({ ...base, storage: { state, endsAt: state === 'unpaid' || state === 'ending' ? END : null } });
    assert.ok(fields.some((l, i) => l.startsWith('warning  ⚠') && i < fields.findIndex((f) => f.startsWith('type to chat'))), `the warning comes before the going-on line (${state})`);
  }
  for (const state of ['none', 'waiting']) {
    const own = { ...base, walletPaysSaves: true };
    assert.deepEqual(sessionCardFields({ ...own, storage: { state, endsAt: null } }), sessionCardFields(own), `${state}: its data has not moved, its own wallet pays`);
  }
  const active = sessionCardFields({ ...base, storage: { state: 'active', endsAt: END } });
  assert.deepEqual(active, today, 'a card that pays changes nothing on the card');
  const unread = sessionCardFields({ ...base, storage: { state: 'unpaid', endsAt: END + 5 * 86400 } });
  assert.match(unread.find((l) => l.includes('nobody pays')) ?? '', /2027-01-03/, 'five days left: the date alone');
  const nullRow = sessionCardFields({ ...base, storage: null });
  assert.deepEqual(nullRow, today, 'a row without storage changes nothing on the card');
});

test('the home card: the alerts name the agents nobody pays for, the most urgent first, at most three', async () => {
  const { walletCardView } = await import('../dist/cli/commands/interactive.js');
  const OG = 10n ** 18n;
  const agent = (agentId, state, endsAt, name = `bot ${agentId}`) => ({
    agentId: BigInt(agentId), sealId: `0x${(agentId + 0x10).toString(16).padStart(64, '0')}`, phase: 'running', framework: '0g-harness', name,
    containerStatus: null, storage: state === null ? null : { state, capMicros: null, endsAt },
  });
  const view = (agents) => walletCardView({
    host: 'dev.example', wallet: '0x2AB7F05bA6560ef2B21Aa1b52FCc96DB51Cfa0B3', ack: 'ok', modelKey: true, notices: [],
    data: { nativeWei: 686n * OG / 10n, total: agents.length }, agents, now: NOW,
  }).alerts;
  const one = view([agent(636, 'unpaid', END)]);
  assert.equal(one.length, 1);
  assert.match(one[0], /^agent 636 · bot 636: /, 'the home card names the agent');
  assert.match(one[0], /nobody pays for its storage: its data is kept until 2026-12-29 20:01 \(in 9 hours\), then deleted — allowance 636 <dollars>/);

  const five = view([
    agent(640, 'unpaid', END + 5 * 86400),
    agent(637, 'ending', END + 2 * 3600),
    agent(641, 'other', null),
    agent(639, 'unpaid', END + 40 * 3600),
    agent(638, 'unpaid', END + 30 * 3600),
  ]);
  assert.deepEqual(five.slice(0, 3).map((l) => /^agent (\d+)/.exec(l)?.[1]), ['637', '638', '639']);
  assert.equal(five[3], 'and 2 more: storage');

  const three = view([
    agent(641, 'unpaid', END + 50 * 3600),
    agent(639, 'unpaid', END + 40 * 3600),
    agent(638, 'unpaid', END + 30 * 3600),
  ]);
  assert.equal(three.length, 3, 'exactly at the limit: named, and no count line');

  assert.deepEqual(view([agent(642, 'none', null), agent(643, 'waiting', null)]), [], 'the listing does not say whether their data has moved: `storage` and the agent\'s own card do');

  const paid = view([agent(636, 'active', END), agent(637, null, null)]);
  assert.deepEqual(paid, [], 'a card that pays, and a row that could not be read, warn nobody');

  const unminted = view([{ agentId: null, sealId: `0x${'5e'.repeat(32)}`, phase: 'deploying', framework: '0g-harness', name: 'fresh', containerStatus: null, storage: { state: 'unpaid', capMicros: null, endsAt: END } }]);
  assert.equal(unminted.length, 1, 'an agent without an agentId yet is named by its seal');
  assert.match(unminted[0], /agent 0x5e5e5e5e5e · fresh: /);
  assert.match(unminted[0], /allowance 0x5e5e5e5e5e <dollars>/);
});

test('the refusals name the agent at hand instead of <id>; without one the sentence ends before the command', async () => {
  const { explainError } = await import('../dist/cli/plain.js');
  const { setAgentAtHand } = await import('../dist/cli/errors.js');
  const { StorageCardMissingError, StorageRefusedError, StorageCardRefusedError } = await import('../dist/index.js');
  const noon = (Math.floor(Date.now() / 86400_000) + 60) * 86400 + 43200;
  const day = new Date(noon * 1000).toISOString().slice(0, 10);
  try {
    setAgentAtHand(ID);
    const missing = explainError(new StorageCardMissingError('other', 'this agent needs a card'));
    assert.equal(missing.remedy, 'allowance 893 <dollars>');
    const cap = explainError(new StorageRefusedError('sponsor_cap', noon, 'own', 'used up'));
    assert.equal(cap.remedy, `allowance 893 <a higher amount> · or wait until ${day}`);
    const full = explainError(new StorageCardRefusedError('full', null, 'no room'));
    assert.equal(full.remedy, 'allowance 893 <a higher amount>');

    setAgentAtHand(null);
    const alone = explainError(new StorageCardMissingError('other', 'this agent needs a card'));
    assert.equal(alone.remedy, undefined, 'without an agent the sentence ends before the command');
    assert.ok(!JSON.stringify(alone).includes('<id>'), 'no <id> placeholder anywhere');
    const wait = explainError(new StorageRefusedError('sponsor_cap', noon, 'own', 'used up'));
    assert.equal(wait.remedy, `or wait until ${day}`);
    const none = explainError(new StorageCardRefusedError('full', null, 'no room'));
    assert.equal(none.remedy, undefined);
  } finally {
    setAgentAtHand(null);
  }
});

const OWNER = '0x2AB7F05bA6560ef2B21Aa1b52FCc96DB51Cfa0B3';
const SEAL = `0x${'7d'.repeat(32)}`;
const AGENT_SEAL = `0x${'33'.repeat(20)}`;

const SEL = {
  ownerOf: toFunctionSelector('function ownerOf(uint256) view returns (address)'),
  getSealId: toFunctionSelector('function getSealId(uint256) view returns (bytes32)'),
  getAgentIdBySealId: toFunctionSelector('function getAgentIdBySealId(bytes32) view returns (uint256)'),
  getAgentSeal: toFunctionSelector('function getAgentSeal(uint256) view returns (address)'),
};

const attestorAndChainOf = async (rows) => {
  const log = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const send = (code, body) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(body));
      };
      log.push(url.pathname);
      if (req.method === 'GET' && url.pathname === '/config') return send(200, { chain_id: 16602 });
      if (req.method === 'GET' && url.pathname === '/deployments') return send(200, rows.raw);
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return send(200, { seal_id: SEAL, sandbox_id: null, sandbox_way: null });
      if (req.method === 'GET' && url.pathname === '/storage/account' && rows.needed !== undefined) {
        const [row] = rows.raw;
        return send(200, { account: '01a2c05e-8b18-75db-84c9-b69962d577aa', state: row.storage.state, cap_micros: null, used_micros: 0, held_bytes: 0, max_bytes: null, paid_until: null, kept_until: null, offers: [], needed: rows.needed });
      }
      if (url.pathname === '/rpc') {
        const call = (r) => {
          const data = r.params?.[0]?.data ?? '';
          const head = (n) => `0x${(n ?? 0n).toString(16).padStart(64, '0')}`;
          let result;
          if (data.startsWith(SEL.ownerOf)) result = head(BigInt(OWNER));
          else if (data.startsWith(SEL.getSealId)) result = SEAL;
          else if (data.startsWith(SEL.getAgentIdBySealId)) result = head(893n);
          else if (data.startsWith(SEL.getAgentSeal)) result = head(BigInt(AGENT_SEAL));
          else result = `0x${'0'.repeat(64)}`;
          return { jsonrpc: '2.0', id: r.id, result };
        };
        const parsed = JSON.parse(Buffer.concat(chunks).toString());
        return send(200, Array.isArray(parsed) ? parsed.map(call) : call(parsed));
      }
      send(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    log,
    close: () => { server.closeAllConnections?.(); server.close(); },
    env: { attestorUrl: `http://127.0.0.1:${port}`, rpcUrl: `http://127.0.0.1:${port}/rpc` },
  };
};

const statusOf = async (rows) => {
  const { setHumanSink } = await import('../dist/cli/envelope.js');
  const status = (await import('../dist/cli/commands/status.js')).run;
  const att = await attestorAndChainOf(rows);
  const got = [];
  setHumanSink((t) => got.push(t));
  try {
    await status({ env: { ...att.env, privateKey: `0x${'11'.repeat(32)}` }, json: false, positionals: ['893'], flags: { mine: false } });
  } finally {
    setHumanSink(null);
    att.close();
  }
  rows.asked = att.log.filter((p) => p === '/storage/account').length;
  return got.join('');
};

const rawRowOf = (storage) => ({
  seal_id: SEAL, agent_id: 893, phase: 'failed', framework: '0g-harness',
  agent_card: { name: NAME, url: 'https://8080-sb-1.proxy.example/hello' }, owner: OWNER,
  created_at: '2026-11-18T00:00:00Z', last_provision_error: 'the provider had no room', ...(storage ? { storage } : {}),
});

test('status <id>: the warning of the storage is said, first of all warnings, and it names the card command', async () => {
  const endsAt = Math.floor((Date.now() + 5 * 86400_000 + HOUR_BEHIND_THE_CLOCK) / 1000);
  const at = new Date(endsAt * 1000);
  const day = `${at.getFullYear()}-${String(at.getMonth() + 1).padStart(2, '0')}-${String(at.getDate()).padStart(2, '0')}`;
  const text = await statusOf({ raw: [rawRowOf({ state: 'unpaid', cap_micros: null, ends_at: endsAt })] });
  const warning = text.split('\n').findIndex((l) => l.includes('nobody pays for its storage'));
  const failure = text.split('\n').findIndex((l) => l.startsWith('failure:'));
  assert.ok(warning !== -1, 'the warning is there');
  assert.ok(failure !== -1, 'the failure line stays');
  assert.ok(warning < failure, 'first of all warnings');
  assert.match(text.split('\n')[warning], new RegExp(`nobody pays for its storage: its data is kept until ${day}, then deleted — allowance 893 <dollars>`));
});

test('status <id>: every state that wants a card is warned of; a card that pays warns of nothing, nor a row without storage', async () => {
  for (const state of ['unpaid', 'ending', 'other']) {
    const rows = { raw: [rawRowOf({ state, cap_micros: null, ends_at: state === 'other' ? null : Math.floor((Date.now() + 5 * 86400_000) / 1000) })], needed: true };
    assert.ok((await statusOf(rows)).includes('allowance 893 <dollars>'), `${state} says the card command`);
    assert.equal(rows.asked, 0, `${state}: the row says enough`);
  }
  for (const state of ['none', 'waiting']) {
    const raw = [rawRowOf({ state, cap_micros: null, ends_at: null })];
    assert.match(await statusOf({ raw, needed: true }), /no allowance pays for it: .* — allowance 893 <dollars>/, `${state}: its data has moved`);
    assert.ok(!(await statusOf({ raw, needed: false })).includes('allowance 893 <dollars>'), `${state}: its data has not moved, its own wallet pays`);
    assert.ok(!(await statusOf({ raw })).includes('allowance 893 <dollars>'), `${state}: not read`);
  }
  const paid = await statusOf({ raw: [rawRowOf({ state: 'active', cap_micros: 1000000, ends_at: Math.floor(Date.now() / 1000) })] });
  assert.ok(!/nobody pays|allowance 893 <dollars>/.test(paid), 'a card that pays says nothing of it');
  const unread = await statusOf({ raw: [rawRowOf()] });
  assert.ok(!/nobody pays|allowance 893 <dollars>/.test(unread), 'a row that could not be read says nothing of it');
});
