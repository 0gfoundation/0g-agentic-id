import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'cli-storage-xdg'));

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

function ioOf({ replies = [], said = [], cfg = CFG, status = null, rows = [], wallet } = {}) {
  const { ask, asked } = askOf(replies);
  const calls = { giveCard: [], accept: [], offers: [] };
  const ag = {
    attestorConfig: async () => cfg,
    agent: { listMyDeployments: async () => rows },
    storage: {
      status: async () => status,
      giveCard: async (sealId, opts) => { calls.giveCard.push({ sealId, opts }); return status; },
      accept: async (sealId, offerId) => { calls.accept.push({ sealId, offerId }); return status; },
    },
  };
  return {
    io: {
      ag, ask, say: (t) => said.push(t),
      findRow: async (ref) => (ref === '812' ? { sealId: SEAL, agentId: 812n, name: 'Li bot', phase: 'running' } : null),
      wallet,
      accountServiceFromEnv: () => ({ url: 'http://account.test', signinDomain: 'galileo-account.0g.ai' }),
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
  assert.match(line, /card active/);
  assert.match(line, /\$1\.00 a month/);
  assert.match(line, /2027-01-01/);
  assert.ok(!/813/.test(line), 'an agent without a storage account is not listed');
  assert.equal(calls.giveCard.length, 0);
  assert.equal(stateInWords('other'), "a former owner's card");
  assert.equal(stateInWords('pausing'), 'pausing');
});

test('storage <id>: what status says, in at most seven lines; without a card the hint', async () => {
  const { storageOp } = await mod();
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
  assert.match(none.said.join('\n'), /this agent keeps its data without a card — give it one with: storage 812 card/);
});

test('storage <id> card: says what it will do, asks once, Enter means no, then gives the card', async () => {
  const { storageOp } = await mod();
  const active = { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true, capMicros: null, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null };
  const give = ioOf({ replies: [''], status: active, rows: [] });
  await storageOp(give.io, ['812', 'card']);
  assert.equal(give.asked.length, 1, 'asked once');
  assert.equal(give.asked[0], 'your 0G account pays at most $1.00 a month for the storage of agent 812 — sign in and give it the card? [y/N]: ');
  assert.equal(give.calls.giveCard.length, 0, 'Enter means no: nothing given');

  const yes = ioOf({ replies: ['y'], status: active });
  await storageOp(yes.io, ['812', 'card']);
  assert.equal(yes.calls.giveCard.length, 1);
  assert.equal(yes.calls.giveCard[0].sealId, SEAL);
  assert.equal(yes.calls.giveCard[0].opts.capMicros, 1_000_000, 'the amount comes from /config card_micros');

  const amount = ioOf({ replies: ['y'], status: active });
  await storageOp(amount.io, ['812', 'card', '2.00']);
  assert.equal(amount.calls.giveCard[0].opts.capMicros, 2_000_000);
  const from = ioOf({ replies: ['y'], status: active });
  await storageOp(from.io, ['812', 'card', '2.00', 'from=01a2ad12-bb94-7d0f-ada6-ff350a67d8e4']);
  assert.equal(from.calls.giveCard[0].opts.from, '01a2ad12-bb94-7d0f-ada6-ff350a67d8e4');
  void amount;

  for (const bad of ['0', '-1', '1.005', 'abc']) {
    const wrong = ioOf({ replies: ['y'], status: active });
    await storageOp(wrong.io, ['812', 'card', bad]);
    assert.equal(wrong.calls.giveCard.length, 0, `${bad} gives nothing`);
    assert.ok(wrong.asked.length === 0, 'a wrong amount is refused before the question');
  }
});

test('storage <id> card: the amount on a live card that changes is said', async () => {
  const { storageOp } = await mod();
  const live = { account: STORAGE_ACCOUNT, state: 'active', capMicros: 1_000_000, offers: null, needed: true, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null };
  const change = ioOf({ replies: ['y'], status: live });
  change.io.ag.storage.giveCard = async (sealId, opts) => {
    calls: void 0;
    opts.onStep?.('change', { fromMicros: 1_000_000, toMicros: 2_000_000 });
    return live;
  };
  const change2 = ioOf({ replies: ['y'], status: live });
  change2.io.ag.storage.giveCard = async (sealId, opts) => {
    opts.onStep?.('change', { fromMicros: 1_000_000, toMicros: 2_000_000 });
    return live;
  };
  await storageOp(change2.io, ['812', 'card', '2.00']);
  assert.ok(change2.said.some((l) => l.includes('changes the amount from $1.00 to $2.00')), change2.said.join('\n'));
  void change;
});

test('storage <id> card: while it waits it says which of the four steps it is at', async () => {
  const { storageOp } = await mod();
  const none = { account: STORAGE_ACCOUNT, state: 'none', offers: null, needed: true, capMicros: null, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null };
  const run = ioOf({ replies: ['y'], status: none });
  const steps = [];
  run.io.ag.storage.giveCard = async (sealId, opts) => {
    for (const s of steps) opts.onStep?.(s);
    return none;
  };
  for (const s of ['read', 'signin', 'offer', 'accept']) steps.push(s);
  await storageOp(run.io, ['812', 'card']);
  const text = run.said.join('\n');
  assert.match(text, /storage account/);
  assert.match(text, /signing in/);
  assert.match(text, /offer/);
  assert.match(text, /taking/);
});

test('storage offer <account> and storage <id> accept: both ask once', async () => {
  const { storageOp } = await mod();
  const signed = [];
  const wallet = { account: { address: '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad' }, signMessage: async ({ message }) => { signed.push(message); return '0x'; } };
  const offer = ioOf({ replies: ['y'], wallet });
  offer.io.offerStorageCard = async (p) => { offer.calls.offers.push(p); return { offerId: 'off-9' }; };
  await storageOp(offer.io, ['offer', STORAGE_ACCOUNT]);
  assert.equal(offer.asked.length, 1);
  assert.equal(offer.asked[0], `your 0G account offers the storage account ${STORAGE_ACCOUNT} a card of at most $1.00 a month — sign in and offer it? [y/N]: `);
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

test('an attestor without storage: this attestor does not take cards for storage', async () => {
  const { storageOp } = await mod();
  const list = ioOf({ cfg: {}, rows: [{ agentId: 812n, sealId: SEAL, name: 'Li bot', phase: 'running', storage: null }] });
  await storageOp(list.io, []);
  const said = list.said.join('\n');
  assert.match(said, /this attestor does not take cards for storage/);
  const card = ioOf({ cfg: {} });
  await storageOp(card.io, ['812', 'card']);
  assert.match(card.said.join('\n'), /this attestor does not take cards for storage/);
  assert.equal(card.calls.giveCard.length, 0);
  assert.equal(card.asked.length, 0);
});

test('--json where the other commands have it', async () => {
  const { storageOp } = await mod();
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
  assert.equal(no.asked[0], 'keep its data on 0G Storage, paid by a card from your 0G account? It then needs no OG of its own to save. A monthly limit in dollars, or Enter for no: ');

  const one = io(['1.00']);
  assert.equal(await askStorageCardAtDeploy(one.io), 1_000_000);
  const bad = io(['abc', '2.00']);
  assert.equal(await askStorageCardAtDeploy(bad.io), 2_000_000, 'a wrong amount is asked again, not taken');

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
  assert.match(text, /card given/);
  assert.match(text, /data moves there at the agent's next start/);

  const refused = made();
  await deployCardEnd(refused.io, Promise.reject(new StorageCardRefusedError('runway', null, 'no money for seven days')), { agentId: '812', capMicros: null, sealId: SEAL });
  assert.match(refused.said.join('\n'), RegExp(/storage 812 card/));

  const missing = made();
  await deployCardEnd(missing.io, Promise.reject(new StorageCardMissingError('other', 'this agent needs a card')), { agentId: '812', capMicros: null, sealId: SEAL });
  assert.match(missing.said.join('\n'), /a former owner's card pays/);
  assert.match(missing.said.join('\n'), /storage 812 card/);
});

test('a refused start reads the words table: explainError of the storage refusals', async () => {
  const { explainError } = await import('../dist/cli/plain.js');
  const { StorageCardMissingError, StorageRefusedError } = await import('../dist/index.js');
  const missing = explainError(new StorageCardMissingError('other', 'this agent needs a card from your 0G account'));
  assert.match(missing.message, /a former owner's card pays for this agent; it needs one of yours to start/);
  assert.match(missing.remedy ?? '', /storage <id> card/);
  const refused = explainError(new StorageRefusedError('sponsor_cap', 1798761600, 'own', 'used up'));
  assert.match(refused.message, /used up what its card allows/);
  assert.match(refused.remedy ?? '', /storage <id> card <a higher amount>/);
  assert.match(refused.remedy ?? '', /2027-01-01/);
});

test('the container warning reads the words table', async () => {
  const { warningOf } = await import('../dist/cli/commands/interactive.js');
  assert.equal(warningOf({ level: 'warning', reason: 'storage refused: sponsor_cap' }), 'this agent has used up what its card allows for this month');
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
  assert.match(help, /card \[dollars\]/);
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
