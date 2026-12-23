import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'pay-question-xdg'));

/**
 * the pay question says what Enter will do — the remembered answer, or
 * that it cancels — instead of taking the remembered one silently.
 */

const askOf = (replies) => {
  const asked = [];
  return { asked, ask: async (q) => { asked.push(q); return replies.length ? replies.shift() : ''; } };
};

test('with a remembered answer the question ends with [Enter = that way], and Enter takes it', async () => {
  const { pickPayFrom } = await import('../dist/cli/payFrom.js');
  for (const [last, label] of [['0g-account', '0G account'], ['deposit', 'sandbox deposit']]) {
    const { ask, asked } = askOf(['']);
    assert.equal(await pickPayFrom({ ask, say: () => {} }, last), last);
    assert.match(asked[0], new RegExp(`\\[Enter = ${label}\\]: $`), asked[0]);
  }
});

test('without a remembered answer the question ends with [Enter cancels], and Enter cancels', async () => {
  const { pickPayFrom } = await import('../dist/cli/payFrom.js');
  const { ask, asked } = askOf(['']);
  const said = [];
  assert.equal(await pickPayFrom({ ask, say: (t) => said.push(t) }, null), null);
  assert.match(asked[0], /\[Enter cancels\]: $/, asked[0]);
  assert.deepEqual(said, [], 'the command says the cancelled line, not the question');
});

test('an answer still names a way by number or word, and anything else is refused', async () => {
  const { pickPayFrom } = await import('../dist/cli/payFrom.js');
  assert.equal(await pickPayFrom({ ask: async () => '1', say: () => {} }, null), '0g-account');
  assert.equal(await pickPayFrom({ ask: async () => 'account', say: () => {} }, null), '0g-account');
  assert.equal(await pickPayFrom({ ask: async () => '2', say: () => {} }, null), 'deposit');
  await assert.rejects(() => pickPayFrom({ ask: async () => '3', say: () => {} }, null), /answer 1 \(0G account\) or 2 \(sandbox deposit\), not '3'/);
});
