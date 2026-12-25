import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'storage-words-xdg'));

const mod = () => import('../dist/StorageWords.js').catch((e) => {
  throw new Error(`dist/StorageWords.js is missing — red until S4 lands (${e.message})`);
});

test('every reason of the table has its words and its help', async () => {
  const { storageReasonWords } = await mod();
  const cap = storageReasonWords('sponsor_cap', { id: '812', resetsAt: 1798761600 });
  assert.equal(cap.lead, 'this agent has used up what its card allows for this month');
  assert.deepEqual(cap.helps, ['storage 812 card <a higher amount>', 'or wait until 2027-01-01']);
  assert.deepEqual(storageReasonWords('principal_budget', { id: '812', resetsAt: null }).helps, ['storage 812 card <a higher amount>']);

  const empty = storageReasonWords('runway', { id: '812' });
  assert.equal(empty.lead, "the 0G account that pays for this agent's storage is empty");
  assert.deepEqual(empty.helps, ['top it up at 0G Account']);
  for (const reason of ['no_funds', 'account_budget']) {
    assert.equal(storageReasonWords(reason, { id: '812' }).lead, "the 0G account that pays for this agent's storage is empty");
  }

  const ending = storageReasonWords('sponsor_ending', { id: '812' });
  assert.equal(ending.lead, 'the card of this agent has ended');
  assert.deepEqual(ending.helps, ['storage 812 card']);

  const full = storageReasonWords('full', { id: '812' });
  assert.equal(full.lead, 'this agent stores as much as its card pays for');
  assert.deepEqual(full.helps, ['storage 812 card <a higher amount>']);

  const other = storageReasonWords('key_unknown', { id: '812' });
  assert.equal(other.lead, 'the storage service refuses this agent (key_unknown)');
  assert.deepEqual(other.helps, []);

  const dateOf = (unix) => `day ${unix}`;
  const dated = storageReasonWords('sponsor_cap', { id: '812', resetsAt: 1798761600, dateOf });
  assert.equal(dated.helps[1], 'or wait until day 1798761600');
});

test('storage_card_missing by state, and the help is always the card command', async () => {
  const { storageCardMissingWords } = await mod();
  const none = storageCardMissingWords('none', { id: '812' });
  assert.equal(none.lead, "this agent's data is on 0G Storage: it needs a card from your 0G account to start");
  assert.deepEqual(none.helps, ['storage 812 card']);
  assert.equal(storageCardMissingWords('waiting', { id: '812' }).lead, storageCardMissingWords('none', { id: '812' }).lead);
  assert.equal(storageCardMissingWords('other', { id: '812' }).lead, "a former owner's card pays for this agent; it needs one of yours to start");
  for (const state of ['ending', 'unpaid']) {
    assert.equal(storageCardMissingWords(state, { id: '812' }).lead, 'the card of this agent has ended');
    assert.deepEqual(storageCardMissingWords(state, { id: '812' }).helps, ['storage 812 card']);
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
