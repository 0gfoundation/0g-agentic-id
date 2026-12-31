import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.TZ = 'Asia/Shanghai';
process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'cli-storage-xdg'));

const NOW = Date.UTC(2026, 11, 23, 3, 1, 50);

const mod = () => import('../dist/cli/storage.js').catch((e) => {
  throw new Error(`dist/cli/storage.js is missing — red until S5 lands (${e.message})`);
});

const SEAL = `0x${'7d'.repeat(32)}`;
const STORAGE_ACCOUNT = '01a2ad12-bbd6-75f7-bba9-ed32da3b4745';
const CFG = { storage: { chain_id: 16602, account_url: 'https://galileo-account-server.0g.ai', signin_domain: 'galileo-account.0g.ai', card_micros: 1000000, relayer: 'https://relayer.example', confirm_url: null } };

const askOf = (replies) => {
  const asked = [];
  return { asked, ask: async (q) => { asked.push(q); return replies.length ? replies.shift() : ''; } };
};

const WALLET = { account: { address: '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad' }, signMessage: async () => { throw new Error('signed'); } };
const ACCOUNT_SERVICE = { url: 'http://account.test', signinDomain: 'galileo-account.0g.ai' };

function ioOf({ replies = [], said = [], cfg = CFG, status = null, rows = [], wallet = WALLET, now = () => NOW, signsIn = 'yes' } = {}) {
  const { ask, asked } = askOf(replies);
  const calls = { giveCard: [], accept: [], offers: [] };
  const ag = {
    attestorConfig: async () => cfg,
    agent: { listMyDeployments: async () => rows },
    storage: {
      status: async () => status,
      open: async () => status,
      accept: async (sealId, offerId) => { calls.accept.push({ sealId, offerId }); return status; },
    },
  };
  return {
    io: {
      ag, ask, say: (t) => said.push(t),
      findRow: async (ref) => (ref === '812' ? { sealId: SEAL, agentId: 812n, name: 'Li bot', phase: 'running' } : null),
      wallet, now, signsIn: async () => signsIn,
      giveCard: async (client, sealId, giver, opts) => { assert.equal(client, ag); calls.giveCard.push({ sealId, giver, opts }); return status; },
      accountServiceFromEnv: () => ACCOUNT_SERVICE,
    },
    asked, said, calls,
  };
}

test('dollars in, millionths out: the CLI takes what a person types, refuses the rest', async () => {
  const { parseCardDollars, dollarsOf } = await mod();
  assert.equal(parseCardDollars('1'), 1_000_000);
  assert.equal(parseCardDollars('2.5'), 2_500_000);
  assert.equal(parseCardDollars('2.50'), 2_500_000);
  assert.equal(dollarsOf(1_000_000), '1.00');
  assert.equal(dollarsOf(120000), '0.12');
  for (const bad of ['0', '-1', '1.005', 'abc', '', '1,00', '$1']) {
    assert.throws(() => parseCardDollars(bad), undefined, `${JSON.stringify(bad)} is refused`);
  }
});

test('storage, bare: your agents that have a storage account, one line each, from the list alone', async () => {
  const { storageOp, stateInWords } = await mod();
  const rows = [
    { agentId: 812n, sealId: SEAL, name: 'Li bot', phase: 'running', storage: { state: 'active', capMicros: 1_000_000, endsAt: 1798761600 } },
    { agentId: 813n, sealId: `0x${'7e'.repeat(32)}`, name: 'other', phase: 'running', storage: null },
  ];
  const { io, said, calls } = ioOf({ rows });
  await storageOp(io, []);
  const line = said.join('\n');
  assert.match(line, /812/);
  assert.match(line, /Li bot/);
  assert.match(line, /allowance active/);
  assert.match(line, /\$1\.00 a month/);
  assert.match(line, /2027-01-01/);
  assert.ok(!/813/.test(line), 'an agent without a storage account is not listed');
  assert.equal(calls.giveCard.length, 0);
  assert.equal(stateInWords('other'), "a former owner's allowance");
  assert.equal(stateInWords('pausing'), 'pausing');
});

test('storage <id>: what status says, in at most seven lines; without a card the hint', async () => {
  const { allowanceOp, storageOp } = await mod();
  const full = {
    account: STORAGE_ACCOUNT, state: 'active', capMicros: 1_000_000, usedMicros: 120_000,
    heldBytes: 5_000_000, maxBytes: 21_474_836_480, paidUntil: 1798761600, keptUntil: null,
    offers: [{ id: 'off-1', sponsorId: 'sp', capMicros: 1_000_000, expiresAt: 1798797513 }], needed: true,
  };
  const { io, said } = ioOf({ status: full });
  await storageOp(io, ['812']);
  const lines = said;
  assert.ok(lines.length <= 7, `${lines.length} lines`);
  const text = lines.join('\n');
  assert.match(text, new RegExp(STORAGE_ACCOUNT));
  assert.match(text, /at most \$1\.00 a month; \$0\.12 used this month/);
  assert.match(text, /4.8 MB of 20.0 GB/);
  assert.match(text, /until\s+2027-01-01/);
  assert.match(text, /off-1/);

  const none = ioOf({ status: { ...full, account: null, state: 'none' } });
  await storageOp(none.io, ['812']);
  assert.match(none.said.join('\n'), /this agent keeps its data without an allowance — give it one with: allowance 812 <dollars>/);
});

test('allowance <id> <dollars>: says what it will do, asks once, Enter means no, then gives the card', async () => {
  const { allowanceOp, storageOp } = await mod();
  const active = { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true, capMicros: null, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null };
  const give = ioOf({ replies: [''], status: active, rows: [] });
  await allowanceOp(give.io, ['812', '1']);
  assert.equal(give.asked.length, 1, 'asked once');
  assert.equal(give.asked[0], 'your 0G account pays at most $1.00 a month for the storage of agent 812 — sign in and give it this allowance? [y/N]: ');
  assert.equal(give.calls.giveCard.length, 0, 'Enter means no: nothing given');

  const yes = ioOf({ replies: ['y'], status: active });
  await allowanceOp(yes.io, ['812', '1']);
  assert.equal(yes.calls.giveCard.length, 1);
  assert.equal(yes.calls.giveCard[0].sealId, SEAL);
  assert.equal(yes.calls.giveCard[0].opts.capMicros, 1_000_000, 'the amount typed');
  assert.deepEqual(yes.calls.giveCard[0].giver, { wallet: WALLET, service: ACCOUNT_SERVICE });

  const amount = ioOf({ replies: ['y'], status: active });
  await allowanceOp(amount.io, ['812', '2.00']);
  assert.equal(amount.calls.giveCard[0].opts.capMicros, 2_000_000);
  const from = ioOf({ replies: ['y'], status: active });
  await allowanceOp(from.io, ['812', '2.00', 'from=01a2ad12-bb94-7d0f-ada6-ff350a67d8e4']);
  assert.equal(from.calls.giveCard[0].giver.from, '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4');
  void amount;

  for (const bad of ['0', '-1', '1.005', 'abc']) {
    const wrong = ioOf({ replies: ['y'], status: active });
    await allowanceOp(wrong.io, ['812', bad]);
    assert.equal(wrong.calls.giveCard.length, 0, `${bad} gives nothing`);
    assert.ok(wrong.asked.length === 0, 'a wrong amount is refused before the question');
  }
});

test('a card comes from an account that is there, or the question says that signing in may open one', async () => {
  const { allowanceOp, storageOp } = await mod();
  const status = { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true, capMicros: null };
  const ways = [
    [['812', '1'], 'no allowance given\n', (note) => `your 0G account pays at most $1.00 a month for the storage of agent 812${note} — sign in and give it this allowance? [y/N]: `],
    [['offer', STORAGE_ACCOUNT], 'no offer made\n', (note) => `your 0G account offers the storage account ${STORAGE_ACCOUNT} an allowance of at most $1.00 a month${note} — sign in and offer it? [y/N]: `],
  ];
  for (const [args, declined, question] of ways) {
    const op = args[0] === 'offer' ? storageOp : allowanceOp;
    const none = ioOf({ replies: ['y'], status, signsIn: null });
    none.io.offerStorageCard = async () => assert.fail('offered');
    await op(none.io, args);
    assert.deepEqual([none.asked, none.calls.giveCard, none.said], [[], [], [declined]]);

    const unsure = ioOf({ replies: ['n'], status, signsIn: 'unsure' });
    await op(unsure.io, args);
    assert.deepEqual([unsure.asked, unsure.said], [[question(' (if this wallet has no 0G account yet, signing in opens one)')], [declined]]);

    const opened = ioOf({ replies: ['y'], status, signsIn: 'unsure' });
    opened.io.giveCard = async (ag, sealId, giver, opts) => { opts.onStep('opened'); return status; };
    opened.io.offerStorageCard = async (ag, p) => { p.onStep('opened'); return { offerId: 'off-9' }; };
    await op(opened.io, args);
    assert.equal(opened.said[0], 'this wallet had no 0G account: one is open now\n');
  }
});

test('an account without money gives no card: what helps is money', async () => {
  const { allowanceOp, storageOp } = await mod();
  const { StorageCardRefusedError } = await import('../dist/index.js');
  const t = ioOf({ replies: ['y'], status: { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true } });
  t.io.giveCard = async () => { throw new StorageCardRefusedError('sponsor_unfunded', null, 'nothing spendable'); };
  await allowanceOp(t.io, ['812', '1']);
  assert.deepEqual(t.said, ['the 0G account that gives this allowance has no money in it — account topup\n']);
});

test('allowance <id> <dollars>: the amount on a live card that changes is said', async () => {
  const { allowanceOp, storageOp } = await mod();
  const live = { account: STORAGE_ACCOUNT, state: 'active', capMicros: 1_000_000, offers: null, needed: true, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null };
  const change = ioOf({ replies: ['y'], status: live });
  change.io.giveCard = async (ag, sealId, giver, opts) => {
    opts.onStep?.('change', { fromMicros: 1_000_000, toMicros: 2_000_000 });
    return live;
  };
  await allowanceOp(change.io, ['812', '2.00']);
  assert.ok(change.said.some((l) => l.includes('changes the amount from $1.00 to $2.00')), change.said.join('\n'));
});

test('allowance <id> <dollars>: while it waits it says which of the four steps it is at', async () => {
  const { allowanceOp, storageOp } = await mod();
  const none = { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true, capMicros: null, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null };
  const run = ioOf({ replies: ['y'], status: none });
  const steps = [];
  run.io.giveCard = async (ag, sealId, giver, opts) => {
    for (const s of steps) opts.onStep?.(s);
    return none;
  };
  for (const s of ['read', 'signin', 'offer', 'accept']) steps.push(s);
  await allowanceOp(run.io, ['812', '1']);
  const text = run.said.join('\n');
  assert.match(text, /storage account/);
  assert.match(text, /signing in/);
  assert.match(text, /offer/);
  assert.match(text, /taking/);
});

test('storage offer <account> and storage <id> accept: both ask once', async () => {
  const { allowanceOp, storageOp } = await mod();
  const signed = [];
  const wallet = { account: { address: '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad' }, signMessage: async ({ message }) => { signed.push(message); return '0x'; } };
  const offer = ioOf({ replies: ['y'], wallet });
  offer.io.offerStorageCard = async (ag, p) => { offer.calls.offers.push(p); return { offerId: 'off-9' }; };
  await storageOp(offer.io, ['offer', STORAGE_ACCOUNT]);
  assert.equal(offer.asked.length, 1);
  assert.equal(offer.asked[0], `your 0G account offers the storage account ${STORAGE_ACCOUNT} an allowance of at most $1.00 a month — sign in and offer it? [y/N]: `);
  assert.equal(offer.calls.offers.length, 1);
  assert.equal(offer.calls.offers[0].capMicros, 1_000_000);
  assert.match(offer.said.join('\n'), /off-9/);
  assert.equal(offer.asked.length, 1, 'asked once');

  const accepted = ioOf({ replies: ['y'], status: { account: STORAGE_ACCOUNT, state: 'waiting', needed: true, capMicros: null, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null, offers: [] } });
  await storageOp(accepted.io, ['812', 'accept', 'off-9']);
  assert.equal(accepted.calls.accept.length, 1);
  assert.equal(accepted.calls.accept[0].offerId, 'off-9');
  assert.equal(accepted.asked.length, 1);
});

test('an attestor without storage: this attestor does not take storage allowances', async () => {
  const { allowanceOp, storageOp } = await mod();
  const list = ioOf({ cfg: {}, rows: [{ agentId: 812n, sealId: SEAL, name: 'Li bot', phase: 'running', storage: null }] });
  await storageOp(list.io, []);
  const said = list.said.join('\n');
  assert.match(said, /this attestor does not take storage allowances/);
  const card = ioOf({ cfg: {} });
  await allowanceOp(card.io, ['812', '1']);
  assert.match(card.said.join('\n'), /this attestor does not take storage allowances/);
  assert.equal(card.calls.giveCard.length, 0);
  assert.equal(card.asked.length, 0);
});

test('--json where the other commands have it', async () => {
  const { allowanceOp, storageOp } = await mod();
  const rows = [{ agentId: 812n, sealId: SEAL, name: 'Li bot', phase: 'running', storage: { state: 'active', capMicros: 1_000_000, endsAt: 1798761600 } }];
  const list = ioOf({ rows });
  await storageOp(list.io, ['--json']);
  const out = JSON.parse(list.said.filter((l) => l.startsWith('[')).join('') || list.said.join(''));
  assert.equal(out[0].agentId, '812');
  assert.equal(out[0].storage.state, 'active');

  const full = { account: STORAGE_ACCOUNT, state: 'active', capMicros: 1_000_000, usedMicros: 120_000, heldBytes: null, maxBytes: null, paidUntil: null, keptUntil: null, offers: null, needed: true };
  const one = ioOf({ status: full });
  await storageOp(one.io, ['812', '--json']);
  const parsed = JSON.parse(one.said.join(''));
  assert.equal(parsed.account, STORAGE_ACCOUNT);
  assert.equal(parsed.state, 'active');
});

test('the deploy wizard: the question after pay-from, Enter for no, and the one-line end', async () => {
  const { askStorageCardAtDeploy } = await mod();
  const cfgOf = (has) => ({ ...(has ? CFG : {}) });
  const io = (replies, hasStorage = true) => {
    const { ask, asked } = askOf(replies);
    const said = [];
    return { io: { ask, say: (t) => said.push(t), attestorConfig: async () => cfgOf(hasStorage) }, asked, said };
  };
  const no = io(['']);
  const cap = await askStorageCardAtDeploy(no.io);
  assert.equal(cap, null, 'Enter for no');
  assert.equal(no.asked.length, 1, 'asked once');
  assert.equal(no.asked[0], 'pay for this agent\'s storage from your 0G account? Type a monthly allowance in dollars, e.g. 1. It cannot go back to paying in OG later, and data that nobody pays for is deleted after a while. Enter: no, its own wallet pays its uploads in OG: ');

  const one = io(['1.00']);
  assert.equal(await askStorageCardAtDeploy(one.io), 1_000_000);
  const bad = io(['abc', '2.00']);
  assert.equal(await askStorageCardAtDeploy(bad.io), 2_000_000, 'a wrong amount is asked again, not taken');

  const mayOpen = io(['']);
  await askStorageCardAtDeploy({ ...mayOpen.io, mayOpen: true });
  assert.equal(mayOpen.asked[0], 'pay for this agent\'s storage from your 0G account? If this wallet has no 0G account yet, signing in opens one. Type a monthly allowance in dollars, e.g. 1. It cannot go back to paying in OG later, and data that nobody pays for is deleted after a while. Enter: no, its own wallet pays its uploads in OG: ');

  const none = io([], false);
  assert.equal(await askStorageCardAtDeploy(none.io), null, 'no question when /config has no storage');
  assert.equal(none.asked.length, 0);
});

test('the deploy end line: given (and the data moves at the next start), or why not and the command', async () => {
  const { deployCardEnd } = await mod();
  const { StorageCardRefusedError, StorageCardMissingError } = await import('../dist/index.js');
  const made = () => {
    const { ask, asked } = askOf([]);
    const said = [];
    return { io: { ask, say: (t) => said.push(t), attestorConfig: async () => CFG }, asked, said };
  };
  const given = made();
  await deployCardEnd(given.io, Promise.resolve({ account: STORAGE_ACCOUNT, state: 'active', needed: false, capMicros: 1_000_000, usedMicros: 0, heldBytes: null, maxBytes: null, paidUntil: null, keptUntil: null, offers: null }), { agentId: '812', capMicros: 1_000_000, sealId: SEAL });
  const text = given.said.join('\n');
  assert.match(text, /allowance given/);
  assert.match(text, /data moves there at the agent's next start/);

  const refused = made();
  await deployCardEnd(refused.io, Promise.reject(new StorageCardRefusedError('runway', null, 'no money for seven days')), { agentId: '812', capMicros: null, sealId: SEAL });
  assert.match(refused.said.join('\n'), RegExp(/allowance 812 <dollars>/));

  const missing = made();
  await deployCardEnd(missing.io, Promise.reject(new StorageCardMissingError('other', 'this agent needs a card')), { agentId: '812', capMicros: null, sealId: SEAL });
  assert.match(missing.said.join('\n'), /a former owner's allowance pays/);
  assert.match(missing.said.join('\n'), /allowance 812 <dollars>/);
});

const deployOf = async (over = {}) => {
  const { deployWithInference } = await import('../dist/cli/inference.js');
  const { listInferenceProviders } = await import('../dist/Providers.js');
  const provider = structuredClone(listInferenceProviders()[0]);
  const calls = [];
  const ag = {
    attestorConfig: async () => { if (over.noConfig) throw over.noConfig; return { storage: over.holds ? { deploy_awaits_card: true } : {} }; },
    agent: {
      refreshProviders: async () => [provider],
      assertProviderSupported: async () => {},
      deploy: async (p) => { calls.push(p.sandbox ? `deploy with a container${p.awaitStorageCard ? ' that awaits the card' : ''}` : 'deploy'); return { sealId: SEAL }; },
      waitForMint: async () => { await over.mint; calls.push('minted'); return 812n; },
      setSettings: async (seal, doc) => { calls.push(`settings ${doc.model}`); if (over.noSettings) throw over.noSettings; },
      start: async (seal, o) => { calls.push('start'); calls.started = o; if (over.noStart) throw over.noStart; },
    },
    credentials: { setModelKey: async () => { calls.push('key'); return { version: 1 }; } },
  };
  const run = (params) => deployWithInference(ag, {
    name: 't', provider: provider.id, model: 'm', provision: true, apiKey: 'sk-1',
    onMinted: (id) => { calls.push(`agent ${id}`); },
    beforeStart: (at) => { calls.push(`before the start: ${at.agentId} ${at.sealId === SEAL} ${at.card}`); },
    ...params,
  });
  return { calls, run };
};
const settled = async () => { for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve)); };

test('a new agent with a card: its container is asked for once it is minted and the card is in force', async () => {
  let given; const slowCard = new Promise((resolve) => { given = resolve; });
  const one = await deployOf();
  const run = one.run({ giveCard: (seal) => { one.calls.push(`card for ${seal === SEAL}`); return slowCard; } });
  await settled();
  assert.deepEqual(one.calls, ['deploy', 'card for true', 'minted', 'agent 812', 'settings m'], 'the card is on its way: nothing starts');
  given({});
  assert.equal((await run).agentId, '812');
  assert.deepEqual(one.calls.slice(5), ['before the start: 812 true given', 'start']);

  let minted; const slowMint = new Promise((resolve) => { minted = resolve; });
  const two = await deployOf({ mint: slowMint });
  const second = two.run({ giveCard: async () => { two.calls.push('card'); } });
  await settled();
  assert.deepEqual(two.calls, ['deploy', 'card'], 'the card does not wait for the mint, the container does');
  minted();
  await second;
  assert.deepEqual(two.calls.slice(2), ['minted', 'agent 812', 'settings m', 'before the start: 812 true given', 'start']);
});

test('a card that is refused or takes too long holds no new agent up', async () => {
  const refused = await deployOf();
  await refused.run({ giveCard: async () => { throw new Error('no money'); } });
  assert.deepEqual(refused.calls.slice(-2), ['before the start: 812 true refused', 'start']);

  const late = await deployOf();
  await late.run({ giveCard: () => new Promise(() => {}), cardWaitMs: 30 });
  assert.deepEqual(late.calls.slice(-2), ['before the start: 812 true late', 'start']);
});

test('an attestor that holds the boot for the card gets the container with the deploy', async () => {
  const one = await deployOf({ holds: true });
  await one.run({ giveCard: async () => { one.calls.push('card'); } });
  assert.deepEqual(one.calls, ['deploy with a container that awaits the card', 'card', 'minted', 'key', 'before the start: 812 true given']);
  const late = await deployOf({ holds: true });
  await late.run({ giveCard: () => new Promise(() => {}), cardWaitMs: 30 });
  assert.deepEqual(late.calls.slice(-1), ['before the start: 812 true late'], 'nothing is started a second time');
  const plain = await deployOf({ holds: true });
  await plain.run({});
  assert.equal(plain.calls[0], 'deploy with a container');
  const unread = await deployOf({ noConfig: new Error('away') });
  await unread.run({ giveCard: async () => {} });
  assert.equal(unread.calls[0], 'deploy', 'who does not say so is asked for the container after the card');
});

test('the minute that a card has counts from the accepted deploy, not from the mint', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  let minted; const slowMint = new Promise((resolve) => { minted = resolve; });
  const one = await deployOf({ mint: slowMint });
  const run = one.run({ giveCard: () => new Promise(() => {}) });
  await settled();
  t.mock.timers.tick(45_000);
  minted();
  await settled();
  t.mock.timers.tick(14_900);
  await settled();
  assert.ok(!one.calls.includes('start'), 'the card still has its time');
  t.mock.timers.tick(200);
  await run;
  assert.deepEqual(one.calls.slice(-2), ['before the start: 812 true late', 'start']);
});

test('the start of a new agent with a card is the one that was agreed to', async () => {
  const one = await deployOf();
  await one.run({ giveCard: async () => {}, payFrom: '0g-account', maxHourlyMicros: 90, sealedImage: 'runtime@sha256:1' });
  assert.deepEqual({ ...one.calls.started, provider: undefined }, {
    provider: undefined, apiKey: 'sk-1', secretEnv: 'sealed', payFrom: '0g-account', maxHourlyMicros: 90, sealedImage: 'runtime@sha256:1',
  });
  const failing = await deployOf({ noStart: new Error('no provider has room') });
  await assert.rejects(failing.run({ giveCard: async () => {} }), /no provider has room/);
  assert.ok(failing.calls.includes('agent 812'), 'the owner has heard the agent id by then');
  const unsaid = await deployOf({ noSettings: new Error('the attestor is away') });
  await assert.rejects(unsaid.run({ giveCard: async () => {} }), /the attestor is away/);
  assert.ok(unsaid.calls.includes('agent 812'), 'also when its settings are not taken');
});

test('without a card the container comes with the deploy, and a mint-only deploy gives none', async () => {
  const plain = await deployOf();
  await plain.run({});
  assert.deepEqual(plain.calls, ['deploy with a container', 'minted', 'key']);
  const only = await deployOf();
  await only.run({ provision: false, giveCard: async () => { only.calls.push('card'); } });
  assert.deepEqual(only.calls, ['deploy', 'minted', 'settings m']);
});

test('before the first start: how the card stands, and what a run without it costs', async () => {
  const { cardBeforeStart } = await mod();
  const { StorageCardRefusedError } = await import('../dist/index.js');
  const active = { account: STORAGE_ACCOUNT, state: 'active', needed: false, capMicros: 1_000_000 };
  const told = async (outcome, card) => {
    const said = [];
    await cardBeforeStart({ say: (t) => said.push(t) }, outcome, { agentId: '812', sealId: SEAL, capMicros: 1_000_000, card });
    return said;
  };
  assert.deepEqual(await told(Promise.resolve(active), 'given'), ['storage allowance given — its data is on 0G Storage from its first run (agent 812)\n']);
  const refused = await told(Promise.reject(new StorageCardRefusedError('sponsor_unfunded', null, 'nothing spendable')), 'refused');
  assert.equal(refused[0], 'no storage allowance — the 0G account that gives this allowance has no money in it (account topup) — give one later with: allowance 812 <dollars>\n');
  assert.deepEqual(refused.slice(1), ['without an allowance its saves need OG in its own wallet: /topup\n']);

  let comes; const late = await told(new Promise((resolve) => { comes = resolve; }), 'late');
  assert.deepEqual(late, ['the storage allowance is not through yet — the agent starts without it; without an allowance its saves need OG in its own wallet: /topup\n']);
  comes(active);
  await settled();
  assert.deepEqual(late.slice(1), ["storage allowance given — the data moves there at the agent's next start (agent 812)\n"]);
});

test("the agent's own wallet pays its saves until a card does", async () => {
  const { walletPaysSaves } = await mod();
  assert.equal(walletPaysSaves(null, null), true, 'no storage account');
  for (const needed of [true, false, null]) assert.equal(walletPaysSaves({ state: 'active' }, needed), false, 'a card is in force');
  for (const state of ['none', 'waiting', 'other', 'ending', 'unpaid']) {
    assert.equal(walletPaysSaves({ state }, true), false, `${state}: the data has moved, and it does not go back`);
    assert.equal(walletPaysSaves({ state }, false), true, `${state}: it never moved`);
  }
  assert.deepEqual(['none', 'waiting', 'other', 'ending', 'unpaid'].map((state) => walletPaysSaves({ state }, null)), [true, true, false, false, false]);
});

test('whether the data has moved is asked only where it matters, and once', async () => {
  const { noteWhoPaysSaves } = await import('../dist/cli/commands/interactive.js');
  const OG = 10n ** 18n;
  const session = (gasWei, answers) => {
    const s = { sealId: SEAL, phase: 'running', card: { gasWei }, reads: 0 };
    s.ag = { storage: { status: async () => { s.reads += 1; const needed = answers.shift(); if (needed === undefined) throw new Error('away'); return { needed }; } } };
    return s;
  };
  const active = session(0n, []);
  await noteWhoPaysSaves(active, { state: 'active' }, true);
  assert.deepEqual([active.reads, active.card.walletPaysSaves], [0, false], 'a card in force says enough');
  const none = session(0n, []);
  await noteWhoPaysSaves(none, null, true);
  assert.deepEqual([none.reads, none.card.walletPaysSaves], [0, true], 'nor is an agent without a storage account asked about');
  const rich = session(OG, [true]);
  await noteWhoPaysSaves(rich, { state: 'ending' });
  assert.deepEqual([rich.reads, rich.card.walletPaysSaves], [0, false], 'a full wallet warns of nothing');
  await noteWhoPaysSaves(rich, { state: 'ending' }, true);
  assert.deepEqual([rich.reads, rich.card.walletPaysSaves], [1, false], '/balance wants to know');
  for (const state of ['none', 'waiting']) {
    const bare = session(OG, [true]);
    await noteWhoPaysSaves(bare, { state });
    assert.deepEqual([bare.reads, bare.card.walletPaysSaves], [1, false], `${state}: nobody pays for data that has moved, and only this answer tells`);
  }

  const poor = session(0n, [false, true]);
  await noteWhoPaysSaves(poor, { state: 'none' });
  await noteWhoPaysSaves(poor, { state: 'none' });
  assert.deepEqual([poor.reads, poor.card.walletPaysSaves], [1, true], 'the same state and phase: not asked again');
  poor.phase = 'stopped';
  await noteWhoPaysSaves(poor, { state: 'none' });
  assert.deepEqual([poor.reads, poor.card.walletPaysSaves], [2, false]);
  poor.phase = 'running';
  await noteWhoPaysSaves(poor, { state: 'ending' });
  assert.deepEqual([poor.reads, poor.card.walletPaysSaves], [2, false], 'once moved, never asked again');

  const away = session(0n, []);
  await noteWhoPaysSaves(away, { state: 'unpaid' });
  assert.deepEqual([away.reads, away.card.walletPaysSaves], [1, false], 'no answer: by how the card stands');
  const before = session(0n, [false]);
  await noteWhoPaysSaves(before, { state: 'ending' });
  assert.equal(before.card.walletPaysSaves, true);
  before.phase = 'stopped';
  await noteWhoPaysSaves(before, { state: 'ending' });
  assert.deepEqual([before.reads, before.card.walletPaysSaves], [2, false], 'an answer for another phase does not count');
});

test('an agent whose card pays is not sent to its own wallet', async () => {
  const { agentCardView, commitAlert, sessionCardFields } = await import('../dist/cli/commands/interactive.js');
  const alerts = (card) => agentCardView({ agentId: '812', phase: 'running', card: { gasWei: 0n, ...card } }).alerts;
  assert.deepEqual(alerts({}), ['agent wallet low — its uploads to 0G Storage may fail; /topup']);
  assert.deepEqual(alerts({ walletPaysSaves: false }), []);
  assert.deepEqual(alerts({ walletPaysSaves: false, warning: 'disk almost full' }), ['disk almost full']);
  const warn = "agent data not committed to chain: the agent's wallet 0x19d1 has 0 OG, about 0.76 OG is needed for its next transaction";
  assert.equal(commitAlert(warn, false, true), 'changes not saved on chain: the agent wallet has 0 OG, its next commit needs about 0.76 OG — /stop, then /start: from then on its allowance pays');
  assert.deepEqual(alerts({ walletPaysSaves: false, warning: warn }), [commitAlert(warn, false, true)], 'a run that began before the card');
  const gas = (walletPaysSaves) => sessionCardFields({ agentId: '812', sealId: SEAL, phase: 'running', connected: true, gasWei: 0n, warning: null, walletPaysSaves }).find((l) => l.startsWith('gas'));
  assert.equal(gas(false), 'gas      0.000000 OG (agentSeal — its allowance pays its saves)');
  assert.equal(gas(undefined), 'gas      0.000000 OG (agentSeal — fund with /topup)');
});

test('a refused start reads the words table: the agent at hand fills the commands (once it existed as <id>)', async () => {
  const { explainError } = await import('../dist/cli/plain.js');
  const { setAgentAtHand } = await import('../dist/cli/errors.js');
  const { StorageCardMissingError, StorageRefusedError } = await import('../dist/index.js');
  try {
    setAgentAtHand('812');
    const missing = explainError(new StorageCardMissingError('other', 'this agent needs a card from your 0G account'));
    assert.match(missing.message, /a former owner's allowance pays for this agent; it needs one of yours to start/);
    assert.match(missing.remedy ?? '', /allowance 812 <dollars>/);
    const refused = explainError(new StorageRefusedError('sponsor_cap', 1798761600, 'own', 'used up'), { now: NOW });
    assert.match(refused.message, /used up its storage allowance/);
    assert.match(refused.remedy ?? '', /allowance 812 <a higher amount>/);
    assert.match(refused.remedy ?? '', /2027-01-01/);
  } finally {
    setAgentAtHand(null);
  }
  const noAgent = explainError(new StorageRefusedError('sponsor_cap', 1798761600, 'own', 'used up'), { now: NOW });
  assert.equal(noAgent.remedy, 'or wait until 2027-01-01', 'no agent at hand: the remedy ends before the command');
});

test('the container warning reads the words table', async () => {
  const { warningOf } = await import('../dist/cli/commands/interactive.js');
  assert.equal(warningOf({ level: 'warning', reason: 'storage refused: sponsor_cap' }), 'this agent has used up its storage allowance for this month');
  assert.equal(warningOf({ level: 'warning', reason: 'storage refused: no_funds' }), "the 0G account that pays for this agent's storage is empty");
  assert.equal(warningOf({ level: 'warning', reason: 'storage refused: something_new' }), 'the storage service refuses this agent (something_new)');
  assert.equal(warningOf({ level: 'warning', reason: 'gas too low' }), 'gas too low', 'other warnings stay as they are');
  assert.equal(warningOf({ level: 'error', reason: 'storage refused: full' }), null);
  assert.equal(warningOf(null), null);
});

test('the manager help knows storage, and completion offers it', async () => {
  const { managerHelpFor, L1_WORDS } = await import('../dist/cli/commands/interactive.js');
  const help = managerHelpFor('storage', 200);
  assert.ok(help, 'help storage');
  assert.match(help, /storage \[id\]/);
  assert.match(managerHelpFor('allowance', 200) ?? '', /allowance \[id\] \[dollars\]/);
  assert.ok(L1_WORDS.some((w) => w.startsWith('allowance')));
  assert.ok(L1_WORDS.some((w) => w.startsWith('storage')));
});

test('AGENTDNA_ACCOUNT_URL and AGENTDNA_ACCOUNT_DOMAIN: both or neither', async () => {
  const { accountServiceFromEnv } = await mod();
  const base = { ...process.env };
  try {
    delete process.env.AGENTDNA_ACCOUNT_URL;
    delete process.env.AGENTDNA_ACCOUNT_DOMAIN;
    assert.equal(accountServiceFromEnv(), null);
    process.env.AGENTDNA_ACCOUNT_URL = 'https://account.example';
    assert.throws(() => accountServiceFromEnv(), /AGENTDNA_ACCOUNT_DOMAIN/);
    process.env.AGENTDNA_ACCOUNT_DOMAIN = 'account.example';
    assert.deepEqual(accountServiceFromEnv(), { url: 'https://account.example', signinDomain: 'account.example' });
    delete process.env.AGENTDNA_ACCOUNT_URL;
    assert.throws(() => accountServiceFromEnv(), /AGENTDNA_ACCOUNT_URL/);
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in base)) delete process.env[k];
  }
});

test('storage offer goes to the account service the user set; a network without one signs nothing', async () => {
  const { allowanceOp, storageOp } = await mod();
  const wallet = { account: { address: '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad' }, signMessage: async () => assert.fail('signed') };
  const offer = async (chain, more) => {
    const said = [];
    const ag = { attestorConfig: async () => ({ ...chain, storage: { card_micros: 1000000, confirm_url: null } }) };
    await storageOp({ ag, wallet, ask: async () => 'y', say: (t) => said.push(t), findRow: async () => null, accountServiceFromEnv: () => null, signsIn: async () => 'yes', ...more(ag) }, ['offer', STORAGE_ACCOUNT, '2.00']);
    return said.join('');
  };
  assert.equal(await offer({ chain_id: 16661 }, () => ({})), 'no 0G account service is known for this network\n');
  assert.equal(await offer({}, () => ({})), 'the attestor does not name its network; nothing was signed\n');
  const service = { url: 'https://account.example', signinDomain: 'account.example' };
  const made = [];
  const said = await offer({ chain_id: 16661 }, (ag) => ({
    accountServiceFromEnv: () => service,
    offerStorageCard: async (client, { onStep, ...p }) => { assert.equal(client, ag); made.push(p); return { offerId: 'off-1' }; },
  }));
  assert.deepEqual(made, [{ account: STORAGE_ACCOUNT, capMicros: 2_000_000, giver: { wallet, service } }]);
  assert.match(said, /^offer off-1 — /);
});

test('an attestor that cannot be read is not an attestor without cards', async () => {
  const { allowanceOp, storageOp } = await mod();
  const sayingOf = async (attestorConfig, args = ['812']) => {
    const said = [];
    await (args[0] === 'allowance' ? allowanceOp : storageOp)({ ag: { attestorConfig }, say: (t) => said.push(t), ask: async () => { throw new Error('asked'); }, findRow: async () => null, accountServiceFromEnv: () => null }, args[0] === 'allowance' ? args.slice(1) : args);
    return said.join('\n');
  };
  const down = async () => { throw new Error('GET /config could not be read'); };
  for (const args of [[], ['812'], ['allowance', '812', '1'], ['812', 'accept', 'offer-1'], ['offer', STORAGE_ACCOUNT]]) {
    assert.match(await sayingOf(down, args), /the attestor could not be reached/, JSON.stringify(args));
    assert.match(await sayingOf(async () => ({}), args), /this attestor does not take storage allowances/, JSON.stringify(args));
  }
});

test('the card line begins with the state in words, the amounts only when known', async () => {
  const { allowanceOp, storageOp } = await mod();
  const run = (state, cap, used) => {
    const said = [];
    const status = { account: STORAGE_ACCOUNT, state, capMicros: cap, usedMicros: used, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null, offers: [], needed: true };
    const io = {
      ag: { attestorConfig: async () => CFG, agent: { listMyDeployments: async () => [] }, storage: { status: async () => status, open: async () => status, accept: async () => status } },
      say: (t) => said.push(t), ask: async () => { throw new Error('asked'); },
      findRow: async () => ({ sealId: SEAL, agentId: 812n, name: 'x' }),
      accountServiceFromEnv: () => null,
    };
    return storageOp(io, ['812']).then(() => said.join('\n'));
  };
  const cardLine = async (state, cap, used) => (await run(state, cap, used)).split('\n').find((l) => l.startsWith('allowance '));
  assert.equal(await cardLine('none', null, null), 'allowance none');
  assert.equal(await cardLine('waiting', null, null), 'allowance offer waiting');
  assert.equal(await cardLine('ending', 1000000, 120000), 'allowance ending, at most $1.00 a month; $0.12 used this month');
  assert.equal(await cardLine('unpaid', null, null), 'allowance unpaid');
  assert.equal(await cardLine('other', null, null), "allowance a former owner's");
  assert.equal(await cardLine('active', 1000000, 120000), 'allowance active, at most $1.00 a month; $0.12 used this month');
});

const agent812 = async (args, status, phase) => {
  const { allowanceOp, storageOp } = await mod();
  const said = [];
  const whole = { account: STORAGE_ACCOUNT, state: 'active', capMicros: 1000000, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: 0, maxBytes: 0, offers: [], needed: true, ...status };
  const isAllowance = args[0] === 'allowance';
  await (isAllowance ? allowanceOp : storageOp)({
    ag: { attestorConfig: async () => CFG, agent: { listMyDeployments: async () => [] }, storage: { status: async () => whole, open: async () => whole, accept: async () => whole } },
    say: (t) => said.push(t), ask: async () => 'y',
    findRow: async () => ({ sealId: SEAL, agentId: 812n, name: 'x', phase }),
    wallet: WALLET, signsIn: async () => 'yes', giveCard: async () => whole, run: (lines) => said.push(`runs ${lines.join(', ')}`),
    accountServiceFromEnv: () => null,
  }, ['812', ...(isAllowance ? args.slice(1) : args)]);
  return said.join('');
};

test("an agent's page names the next step as long as no card of its owner's pays", async () => {
  const next = async (status) => (await agent812([], status)).split('\n').filter((l) => l.startsWith('next '));
  const offers = [{ id: 'offer-1', sponsorId: 'acc-2', capMicros: 1000000, expiresAt: 0 }];
  for (const state of ['none', 'other', 'ending', 'unpaid']) {
    assert.deepEqual(await next({ state }), ['next      give it an allowance from your 0G account: allowance 812 <dollars>'], state);
  }
  assert.deepEqual(await next({ state: 'unpaid', offers }), ['next      give it an allowance from your 0G account: allowance 812 <dollars>; or take an offer: storage 812 accept <offer id>']);
  assert.deepEqual(await next({ state: 'waiting', offers }), ['next      take an offer: storage 812 accept <offer id>']);
  assert.deepEqual(await next({ state: 'waiting', offers: null }), []);
  assert.deepEqual(await next({ state: 'active', offers }), []);
});

test('a card for an agent on the old storage says when its data moves', async () => {
  assert.match(await agent812(['allowance', '1'], { needed: false }), /allowance given — agent 812 moves its data to 0G Storage at its next start, paid by your 0G account \(at most \$1\.00 a month\)/);
  assert.match(await agent812(['accept', 'offer-1'], { needed: false }), /allowance taken — agent 812 has an allowance of at most \$1\.00 a month; its data moves to 0G Storage at its next start/);
  for (const needed of [true, null]) {
    assert.match(await agent812(['allowance', '1'], { needed }), /allowance given — agent 812 stores its data on 0G Storage, paid by your 0G account \(at most \$1\.00 a month\)/);
    assert.match(await agent812(['accept', 'offer-1'], { needed }), /allowance taken — agent 812 has an allowance of at most \$1\.00 a month\n/);
  }
});

test('data on the old storage: an allowance and an offer taken both lead to the move', async () => {
  for (const words of [['allowance', '1'], ['accept', 'offer-1']]) {
    assert.match(await agent812(words, { needed: false }, 'running'), /runs stop 812, start 812$/);
    assert.match(await agent812(words, { needed: false }, 'stopped'), /runs start 812$/);
    assert.doesNotMatch(await agent812(words, { needed: true }, 'running'), /runs /);
  }
});

test('one amount and one from=, in either order; anything else is the usage line and sends nothing', async () => {
  const { allowanceOp, storageOp } = await mod();
  const gives = [];
  const active = { account: STORAGE_ACCOUNT, state: 'none', capMicros: null, usedMicros: 0, offers: null, needed: true, heldBytes: null, maxBytes: null, paidUntil: null, keptUntil: null };
  const ioOf = () => ({
    ag: { attestorConfig: async () => CFG, agent: { listMyDeployments: async () => [] }, storage: { status: async () => active, open: async () => active, accept: async () => active } },
    ask: async () => 'y', say: () => {}, wallet: WALLET, signsIn: async () => 'yes',
    giveCard: async (ag, sealId, giver, opts) => { gives.push({ ...giver, ...opts }); return active; },
    findRow: async () => ({ sealId: SEAL, agentId: 812n, name: 'x' }),
    accountServiceFromEnv: () => null,
  });
  const order1 = ioOf();
  await allowanceOp(order1, ['812', 'from=acc-1', '2.00']);
  assert.equal(gives.length, 1, 'from before the amount works');
  assert.equal(gives[0].capMicros, 2000000);
  assert.equal(gives[0].from, 'acc-1');
  const order2 = ioOf();
  await allowanceOp(order2, ['812', '2.00', 'from=acc-1']);
  assert.equal(gives.length, 2, 'amount before from works');
  const said2 = [];
  const misuse = {
    ag: { attestorConfig: async () => CFG, agent: { listMyDeployments: async () => [] }, storage: { status: async () => active, open: async () => active, accept: async () => active } },
    ask: async () => 'y', say: (t) => said2.push((t)), wallet: WALLET,
    giveCard: async () => { throw new Error('gave'); },
    findRow: async () => ({ sealId: SEAL, agentId: 812n, name: 'x' }),
    accountServiceFromEnv: () => null,
  };
  for (const args of [['2.00', '3.00'], ['from=a', 'from=b'], ['2.00', 'what'], ['what']]) {
    said2.length = 0;
    await allowanceOp(misuse, ['812', ...args]);
    assert.ok(said2.join('\n').startsWith('usage:'), `${JSON.stringify(args)} is the usage line`);
  }
});

test('a card looks for the wallet that pays before asking anything', async () => {
  const { allowanceOp, storageOp } = await mod();
  const status = { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true };
  const none = ioOf({ replies: ['y'], status });
  none.io.wallet = undefined;
  await allowanceOp(none.io, ['812', '1']);
  assert.deepEqual([none.asked.length, none.calls.giveCard.length], [0, 0]);
  assert.match(none.said.join('\n'), /a wallet is needed to give an allowance/);
});

test('storage offer looks for the wallet before asking anything', async () => {
  const { allowanceOp, storageOp } = await mod();
  const askedQ = [];
  const saidQ = [];
  const io = {
    ag: { attestorConfig: async () => CFG, agent: { listMyDeployments: async () => [] }, storage: { status: async () => null, open: async () => null, accept: async () => null } },
    ask: async (q) => { askedQ.push(q); throw new Error('asked'); },
    say: (t) => saidQ.push(t),
    findRow: async () => null,
    wallet: undefined,
    accountServiceFromEnv: () => null,
    offerStorageCard: async () => { throw new Error('offered'); },
  };
  await storageOp(io, ['offer', STORAGE_ACCOUNT, '2.00']);
  assert.equal(askedQ.length, 0, 'the wallet is looked for before the question');
  assert.match(saidQ.join('\n'), /wallet/);
});
