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
  assert.ok(text.includes(`storage  ${ACCOUNT}`), text);
  assert.match(text, /unpaid/);
});

test('storage <id> open: it opens one and prints the id and the line to send to whoever pays', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const made = ioOf({ opened: { account: ACCOUNT, state: 'none' } });
  await storageOp(made.io, ['893', 'open']);
  assert.deepEqual(made.calls.open, [SEAL], 'the storage account is opened for the right agent');
  assert.equal(made.calls.status.length, 0, 'opening reads no status first');
  const text = made.said.join('\n');
  assert.ok(text.includes(`storage  ${ACCOUNT}`), text);
  assert.ok(text.includes(`storage offer ${ACCOUNT} <dollars>`), 'the line to send to whoever pays');
  assert.match(text, /send whoever pays/i);
});

test('storage <id> open: with an account there it prints that account and the offer line', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const there = ioOf({ status: { account: OTHER, state: 'none' }, opened: { account: OTHER, state: 'none' } });
  await storageOp(there.io, ['893', 'open']);
  const text = there.said.join('\n');
  assert.ok(text.includes(`storage  ${OTHER}`), text);
  assert.ok(text.includes(`storage offer ${OTHER} <dollars>`), text);
  assert.deepEqual(there.calls.open, [SEAL]);
});

test('storage <id> open: a refusal is said in the table\'s words, not a stack', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const { StorageCardMissingError } = await import('../dist/index.js');
  const refused = ioOf({ sealOpen: () => { throw new StorageCardMissingError('other', 'this agent needs a card'); } });
  await storageOp(refused.io, ['893', 'open']);
  const text = refused.said.join('\n');
  assert.match(text, /a former owner's card pays for this agent; it needs one of yours to start/);
  assert.match(text, /storage 893 card/);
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
