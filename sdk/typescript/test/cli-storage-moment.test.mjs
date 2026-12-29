import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.TZ = 'Asia/Shanghai';
process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-moment-xdg'));

const END = Date.UTC(2026, 11, 29, 12, 1, 50) / 1000;
const NOW = (END - 9 * 3600) * 1000;
const SEAL = `0x${'7d'.repeat(32)}`;
const CFG = { storage: { chain_id: 16602, card_micros: 1000000, confirm_url: null } };

test('the reason table says when the month turns as a moment in the reader\'s zone, not a UTC day', async () => {
  const { storageReasonWords } = await import('../dist/cli/storageWords.js');
  const soon = storageReasonWords('sponsor_cap', { id: '812', resetsAt: END, now: NOW });
  assert.deepEqual(soon.helps, ['storage 812 card <a higher amount>', 'or wait until 2026-12-29 20:01 (in 9 hours)']);
  const days = storageReasonWords('sponsor_cap', { id: '812', resetsAt: NOW / 1000 + 5 * 86400, now: NOW });
  assert.deepEqual(days.helps, ['storage 812 card <a higher amount>', 'or wait until 2027-01-03']);
  const never = storageReasonWords('sponsor_cap', { id: '812', resetsAt: null, now: NOW });
  assert.deepEqual(never.helps, ['storage 812 card <a higher amount>']);
});

test('the reason table with no id keeps the wait and drops only the commands', async () => {
  const { storageReasonWords } = await import('../dist/cli/storageWords.js');
  const words = storageReasonWords('sponsor_cap', { id: null, resetsAt: END, now: NOW });
  assert.deepEqual(words.helps, ['or wait until 2026-12-29 20:01 (in 9 hours)']);
});

const ioOf = (status, said, rows = []) => ({
  ag: {
    attestorConfig: async () => CFG,
    agent: { listMyDeployments: async () => rows },
    storage: { status: async () => status, open: async () => status, accept: async () => status },
  },
  ask: async () => { throw new Error('asked'); },
  say: (t) => said.push(t),
  findRow: async () => ({ sealId: SEAL, agentId: 812n, name: 'Li bot' }),
  accountServiceFromEnv: () => null,
  now: () => NOW,
});

test('storage <id>: until and kept-until are moments (in under two days the time of day and the hours), a none date is —', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const said = [];
  const status = { account: '01a2ad12-bbd6-75f7-bba9-ed32da3b4745', state: 'active', capMicros: null, usedMicros: 0, paidUntil: NOW / 1000 + 30 * 3600, keptUntil: END, offers: [], needed: true };
  await storageOp(ioOf(status, said), ['812']);
  const until = said.find((l) => l.startsWith('until '));
  assert.equal(until, 'until    2026-12-30 17:01 (in 30 hours); kept until 2026-12-29 20:01 (in 9 hours)\n');
});

test('storage <id>: a paid-until or kept-until that is none prints —', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const said = [];
  for (const none of [null, 0]) {
    const status = { account: '01a2ad12-bbd6-75f7-bba9-ed32da3b4745', state: 'active', capMicros: null, usedMicros: 0, paidUntil: none, keptUntil: none, offers: [], needed: true };
    said.length = 0;
    await storageOp(ioOf(status, said), ['812']);
    assert.equal(said.find((l) => l.startsWith('until ')), 'until    —\n', `${none}`);
  }
});

test('the storage list: the ends column is a moment too, and — when it is none', async () => {
  const { storageOp } = await import('../dist/cli/storage.js');
  const rows = [
    { agentId: 812n, sealId: SEAL, name: 'Li bot', phase: 'running', storage: { state: 'active', capMicros: null, endsAt: END } },
    { agentId: 813n, sealId: `0x${'7e'.repeat(32)}`, name: 'other', phase: 'running', storage: { state: 'active', capMicros: null, endsAt: null } },
  ];
  const said = [];
  await storageOp(ioOf(null, said, rows), []);
  const lines = said.join('\n').split('\n');
  assert.match(lines.find((l) => l.startsWith('812')), /ends 2026-12-29 20:01 \(in 9 hours\)/);
  assert.match(lines.find((l) => l.startsWith('813')), /ends —/);
});
