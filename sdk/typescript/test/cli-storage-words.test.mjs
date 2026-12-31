import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.TZ = 'Asia/Shanghai';
process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-words-xdg'));

const END = Date.UTC(2026, 11, 29, 12, 1, 50) / 1000;
const NOW = (END - 9 * 3600) * 1000;
const RESETS = Date.UTC(2027, 0, 1, 8, 0, 0) / 1000;

const mod = () => import('../dist/cli/storageWords.js').catch((e) => {
  throw new Error(`dist/cli/storageWords.js is missing (${e.message})`);
});

test('every reason of the table has its words and its help (the wait is a moment of the passed clock, once a UTC day)', async () => {
  const { storageReasonWords } = await mod();
  const cap = storageReasonWords('sponsor_cap', { id: '812', resetsAt: RESETS, now: NOW });
  assert.equal(cap.lead, 'this agent has used up its storage allowance for this month');
  assert.deepEqual(cap.helps, ['allowance 812 <a higher amount>', 'or wait until 2027-01-01']);
  assert.deepEqual(storageReasonWords('principal_budget', { id: '812', resetsAt: null, now: NOW }).helps, ['allowance 812 <a higher amount>']);

  const empty = storageReasonWords('runway', { id: '812' });
  assert.equal(empty.lead, "the 0G account that pays for this agent's storage is empty");
  assert.deepEqual(empty.helps, ['top it up at 0G Account']);
  for (const reason of ['no_funds', 'account_budget']) {
    assert.equal(storageReasonWords(reason, { id: '812' }).lead, "the 0G account that pays for this agent's storage is empty");
  }

  const ending = storageReasonWords('sponsor_ending', { id: '812' });
  assert.equal(ending.lead, 'the storage allowance of this agent has ended');
  assert.deepEqual(ending.helps, ['allowance 812 <dollars>']);

  const full = storageReasonWords('full', { id: '812' });
  assert.equal(full.lead, 'this agent stores as much as its allowance pays for');
  assert.deepEqual(full.helps, ['allowance 812 <a higher amount>']);

  const other = storageReasonWords('key_unknown', { id: '812' });
  assert.equal(other.lead, 'the storage service refuses this agent (key_unknown)');
  assert.deepEqual(other.helps, []);

  const soon = storageReasonWords('sponsor_cap', { id: '812', resetsAt: END, now: NOW });
  assert.equal(soon.helps[1], 'or wait until 2026-12-29 20:01 (in 9 hours)');
  const alone = storageReasonWords('sponsor_cap', { id: null, resetsAt: END, now: NOW });
  assert.deepEqual(alone.helps, ['or wait until 2026-12-29 20:01 (in 9 hours)'], 'no id: the wait stays, the commands go');
});

test('storage_card_missing by state, and the help is always the card command', async () => {
  const { storageCardMissingWords } = await mod();
  const none = storageCardMissingWords('none', { id: '812' });
  assert.equal(none.lead, "this agent's data is on 0G Storage: it needs an allowance from your 0G account to start");
  assert.deepEqual(none.helps, ['allowance 812 <dollars>']);
  assert.equal(storageCardMissingWords('waiting', { id: '812' }).lead, storageCardMissingWords('none', { id: '812' }).lead);
  assert.equal(storageCardMissingWords('other', { id: '812' }).lead, "a former owner's allowance pays for this agent; it needs one of yours to start");
  for (const state of ['ending', 'unpaid']) {
    assert.equal(storageCardMissingWords(state, { id: '812' }).lead, 'the storage allowance of this agent has ended');
    assert.deepEqual(storageCardMissingWords(state, { id: '812' }).helps, ['allowance 812 <dollars>']);
  }
});

test('whose names the clone this one was cloned from', async () => {
  const { storageReasonWords } = await mod();
  const sourceSeal = `0x${'ab'.repeat(32)}`;
  const words = storageReasonWords('runway', { id: '812', whose: sourceSeal });
  assert.equal(words.lead, `the storage of agent ${sourceSeal} this one was cloned from: the 0G account that pays for this agent's storage is empty`);
  assert.deepEqual(words.helps, ['its owner has to help']);
  const own = storageReasonWords('runway', { id: '812', whose: 'own' });
  assert.equal(own.lead, "the 0G account that pays for this agent's storage is empty");
});
