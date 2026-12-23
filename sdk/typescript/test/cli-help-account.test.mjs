import { test } from 'node:test';
import assert from 'node:assert/strict';

/**
 * The help knows the new words: `account` has an entry and stands in the
 * money group before `balance`; `reset` and `retry` name pay= and the
 * running-sandbox purse rule; `deploy` says it asks who pays where the
 * attestor takes a 0G account; every word the shell completes has an entry
 * and a group, or is a named exception.
 */

const { managerHelp, managerHelpFor, managerHelpShort, L1_WORDS } = await import('../dist/cli/commands/interactive.js');
const HELP_LEN = 200;

test('help account finds the entry: what it allows, how long, and what revoke leaves running', () => {
  const e = managerHelpFor('account', HELP_LEN);
  assert.ok(e, 'account has no entry in the full help');
  assert.match(e, /account \[allow <days> \| revoke\]/);
  assert.match(e, /this wallet lets AgentDNA pay for from its 0G account/);
  assert.match(e, /1 (to|–|-) 366 days/);
  assert.match(e, /revoke ends it/);
  assert.match(e, /what runs +goes on until it is stopped/);
});

test('account stands in the money group, before balance', () => {
  const short = managerHelpShort(HELP_LEN);
  const money = short.split('\n').find((l) => l.includes('account'));
  assert.ok(money, 'no group line names account');
  assert.match(money, /^\s*money\s/, `the group is money, not: ${money}`);
  const ai = money.indexOf('account');
  const bi = money.indexOf('balance');
  assert.ok(bi > ai, `balance comes after account: ${money}`);
});

test('reset and retry name [pay=0g-account|deposit] and the running-sandbox purse rule', () => {
  const reset = managerHelpFor('reset', HELP_LEN);
  assert.match(reset, /\[pay=0g-account\|deposit\]/);
  assert.match(reset, /changes? (its|the) purse/);
  assert.match(reset, /only (with|a) `?reset`?/i);
  const retry = managerHelpFor('retry', HELP_LEN);
  assert.match(retry, /\[pay=0g-account\|deposit\]/);
  assert.match(retry, /changes? (its|the) purse/);
});

test('deploy says it asks who pays where the attestor takes a 0G account', () => {
  const deploy = managerHelpFor('deploy', HELP_LEN);
  assert.match(deploy, /asks who pays/);
  assert.match(deploy, /0G account/);
});

test('every completed word has an entry in the full help and stands in a group, or is a named exception', () => {
  const full = managerHelp(HELP_LEN);
  const short = managerHelpShort(HELP_LEN);
  const exceptions = ['help'];
  for (const word of L1_WORDS.map((w) => w.trim())) {
    if (exceptions.includes(word)) continue;
    assert.ok(managerHelpFor(word, HELP_LEN), `no entry in the full help for: ${word}`);
    assert.ok(full.includes(word), `the full help does not name: ${word}`);
    assert.match(short, new RegExp(`(^|[^\\w])${word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^\\w]|$)`), `no group names: ${word}`);
  }
});

test('the one-shot --help text names account too', async () => {
  const { spawn } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const { join } = await import('node:path');
  const MAIN = join(fileURLToPath(import.meta.url), '..', '..', 'dist', 'cli', 'main.js');
  const child = spawn(process.execPath, [MAIN, '--help'], { env: { ...process.env, NO_COLOR: '1' } });
  let out = '';
  child.stdout.on('data', (d) => (out += d));
  await new Promise((r) => child.on('close', r));
  assert.match(out, /account \[allow <days> \| revoke\]/);
});
