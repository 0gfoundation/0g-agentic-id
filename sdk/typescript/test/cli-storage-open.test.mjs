import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.TZ = 'Asia/Shanghai';
process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-open-xdg'));

const SEAL = `0x${'7d'.repeat(32)}`;
const ACCOUNT = '01a2ad12-bbd6-75f7-bba9-ed32da3b4745';
const OTHER = '01b3ff00-9c31-42aa-b0a5-6c7c0f9f1234';
const CFG = { storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } };

const ioOf = ({ status, opened, sealOpen, said = [] } = {}) => {
  const calls = { open: [], status: [] };
  return {
    calls,
    said,
    io: {
      ag: {
        attestorConfig: async () => CFG,
        agent: { listMyDeployments: async () => [] },
        storage: {
          status: async () => { calls.status.push(1); return status; },
          open: async (sealId) => { calls.open.push(sealId); return typeof sealOpen === 'function' ? sealOpen() : opened; },
          accept: async () => status,
        },
      },
      ask: async () => { throw new Error('asked'); },
      say: (t) => said.push(t),
      findRow: async () => ({ sealId: SEAL, agentId: 893n, name: 'Li bot', phase: 'running' }),
      wallet: { account: { address: '0x094b970A09912f2988C3085cb5c3EDcBE7E42Fad' }, signMessage: async () => '0x' },
      accountServiceFromEnv: () => null,
    },
  };
};

test('storage <id> with no card attached still prints the storage account id', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const noCard = ioOf({ status: { account: ACCOUNT, state: 'unpaid', capMicros: null, usedMicros: 0, paidUntil: null, keptUntil: null, heldBytes: null, maxBytes: null, offers: [], needed: true } });
  await storageOp(noCard.io, ['893']);
  const text = noCard.said.join('\n');
  assert.ok(text.includes(`storage   ${ACCOUNT}`), text);
  assert.match(text, /unpaid/);
});

test('storage <id> open: it opens one and prints the id and the line to send to whoever pays', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const made = ioOf({ opened: { account: ACCOUNT, state: 'none' } });
  await storageOp(made.io, ['893', 'open']);
  assert.deepEqual(made.calls.open, [SEAL], 'the storage account is opened for the right agent');
  assert.equal(made.calls.status.length, 0, 'opening reads no status first');
  const text = made.said.join('\n');
  assert.ok(text.includes(`storage   ${ACCOUNT}`), text);
  assert.ok(text.includes(`storage offer ${ACCOUNT} <dollars>`), 'the line to send to whoever pays');
  assert.match(text, /send whoever pays/i);
});

test('storage <id> open: with an account there it prints that account and the offer line', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const there = ioOf({ status: { account: OTHER, state: 'none' }, opened: { account: OTHER, state: 'none' } });
  await storageOp(there.io, ['893', 'open']);
  const text = there.said.join('\n');
  assert.ok(text.includes(`storage   ${OTHER}`), text);
  assert.ok(text.includes(`storage offer ${OTHER} <dollars>`), text);
  assert.deepEqual(there.calls.open, [SEAL]);
});

test('storage <id> open: a refusal is said in the table\'s words, not a stack', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const { StorageCardMissingError } = await import('../dist/index.js');
  const refused = ioOf({ sealOpen: () => { throw new StorageCardMissingError('other', 'this agent needs a card'); } });
  await storageOp(refused.io, ['893', 'open']);
  const text = refused.said.join('\n');
  assert.match(text, /a former owner's allowance pays for this agent; it needs one of yours to start/);
  assert.match(text, /allowance 893 <dollars>/);
});

test('the usage and the manager help know storage open', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const { managerHelpFor } = await import('../dist/cli/commands/interactive.js');
  const misuse = ioOf({ opened: { account: ACCOUNT } });
  await storageOp(misuse.io, ['893', 'opens']);
  assert.ok(misuse.said.join('\n').includes('usage:'), 'an unknown subcommand is the usage line');
  const help = managerHelpFor('storage', 200);
  assert.ok(help, 'help storage');
  assert.match(help, /open/);
});

/** An allowance of 1.50 for agent 893, whose data has moved or not (`needed`); `answers` to the questions in turn. */
async function allow({ needed, phase = 'running', answers }) {
  const { allowanceOp } = await import('../dist/cli/storage.js');
  const given = [], asked = [], ran = [];
  const { io, said } = ioOf({ status: { account: ACCOUNT, state: 'none', needed } });
  Object.assign(io, {
    signsIn: async () => 'yes', run: (lines) => ran.push(...lines),
    ask: async (q) => { asked.push(q); return answers[asked.length - 1]; },
    findRow: async () => ({ sealId: SEAL, agentId: 893n, name: 'Li bot', phase }),
    giveCard: async (_ag, seal, _giver, o) => { given.push([seal, o.capMicros]); return { needed, capMicros: o.capMicros }; },
  });
  await allowanceOp(io, ['893', '1.50']);
  return { given, asked, ran, said: said.join('') };
}

test('allowance <id> <dollars>: data on the old storage is told that there is no way back; elsewhere nobody is asked to move it', async () => {
  for (const needed of [false, true, null]) {
    const r = await allow({ needed, answers: ['y', 'n'] });
    assert.deepEqual(r.given, [[SEAL, 1_500_000]], String(needed));
    assert.match(r.asked[0], /at most \$1\.50 a month for the storage of agent 893/);
    assert.equal(r.asked[0].includes('cannot go back to paying in OG'), needed === false, String(needed));
    assert.equal(r.asked.length, needed === false ? 2 : 1, String(needed));
    assert.match(r.said, /^allowance given — agent 893 /);
    assert.deepEqual(r.ran, []);
  }
});

test('after an allowance: moving now is recommended, Enter restarts a running agent and starts a stopped one, n leaves it as it is', async () => {
  const RESTART = ['stop 893', 'start 893'];
  for (const [phase, answer, ran] of [['running', '', RESTART], ['running', 'y', RESTART], ['running', 'n', []], ['running', 'no', []], ['running', 'what', []], ['stopped', '', ['start 893']], ['stopped', 'n', []]]) {
    const r = await allow({ needed: false, phase, answers: ['y', answer] });
    assert.match(r.asked[1], /Recommended.*\[Y\/n\]: $/);
    assert.match(r.asked[1], phase === 'running' ? /what it is doing is interrupted/ : /charged while it runs/);
    assert.deepEqual(r.ran, ran, `${phase} ${answer}`);
    assert.match(r.said, ran.length ? /its data moves once it runs — storage 893 shows/ : /not now — it moves at its next start/);
  }
  for (const phase of ['deploying', 'failed']) assert.equal((await allow({ needed: false, phase, answers: ['y'] })).asked.length, 1);
  assert.deepEqual((await allow({ needed: false, answers: ['n'] })).ran, [], 'no allowance, no move');
});

test('the question at a deploy names the allowance, that there is no way back and what happens unpaid', async () => {
  const { askStorageCardAtDeploy } = await import('../dist/cli/storage.js');
  const asked = [];
  const answers = ['x', '1'];
  const micros = await askStorageCardAtDeploy({ attestorConfig: async () => CFG, ask: async (q) => { asked.push(q); return answers.shift(); } });
  assert.equal(micros, 1_000_000);
  assert.equal(asked.length, 2, 'what is no amount is asked again');
  for (const part of [/from your 0G account\? Type a monthly allowance/, /cannot go back to paying in OG/, /nobody pays for is deleted/, /Enter: no/]) assert.match(asked[0], part);
  assert.doesNotMatch(asked[0], /\bcard\b/);
});

test('allowance: bare it lists, with an id it shows one agent, and without an amount it gives nothing', async () => {
  const { allowanceOp } = await import('../dist/cli/storage.js');
  const status = { account: ACCOUNT, state: 'active', capMicros: 1_000_000, usedMicros: 120_000, heldBytes: 0, maxBytes: 1024, paidUntil: null, keptUntil: null, offers: [], needed: true };
  const all = ioOf({ status });
  await allowanceOp(all.io, []);
  assert.deepEqual(all.said, ['none of your agents keep data on 0G Storage\n']);
  const one = ioOf({ status });
  await allowanceOp(one.io, ['893']);
  assert.match(one.said.join(''), /^allowance active, at most \$1\.00 a month; \$0\.12 used this month$/m);
  for (const args of [['893', 'from=x'], ['893', 'a', 'b'], ['893', '0']]) {
    const wrong = ioOf({ status });
    await allowanceOp(wrong.io, args);
    assert.deepEqual(wrong.said, ['usage: allowance 893 <dollars> [from=<0G account id>]\n'], args.join(' '));
  }
});

test('a small amount of stored data is not shown as nothing', async () => {
  const { allowanceOp } = await import('../dist/cli/storage.js');
  for (const [heldBytes, shown] of [[0, '0.0 MB'], [54, '54 bytes'], [20_000, '19.5 KB'], [200_000, '0.2 MB']]) {
    const { io, said } = ioOf({ status: { account: ACCOUNT, state: 'active', needed: true, heldBytes, maxBytes: 20 * 1024 ** 3 } });
    await allowanceOp(io, ['893']);
    assert.ok(said.join('').includes(`stored    ${shown} of 20.0 GB\n`), said.join(''));
  }
});
