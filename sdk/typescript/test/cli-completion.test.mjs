// The settings/-completer dispatch, as a pure function. It has broken twice —
// first `settings <agent> k=v` completing nothing past the agent, then
// `/settings model=` (position one in a session) falling through to the
// key-only table — so the split between "first argument" and "k=v anywhere"
// is pinned here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { completeLine, completeTail, L1_ARGS, L1_WORDS, L2_ARGS, L2_WORDS } from '../dist/cli/commands/interactive.js';

const MODELS = ['glm-5.2', 'glm-5.3', 'deepseek-v4-pro'];
const L1 = { completions: ['settings ', 'list'], args: { settings: () => ['436', '405'], list: ['--mine'] }, models: MODELS };
const L2 = { completions: ['/settings', '/think'], args: { '/settings': ['provider=', 'model=', 'thinking=', 'others='], '/think': ['low', 'high', 'max'] }, models: MODELS };

test('L2 /settings model= completes catalog values at position one (the live bug)', () => {
  const [hits] = completeLine('/settings model=', L2);
  assert.ok(hits.includes('model=glm-5.3'), `got ${hits.join(',')}`);
  assert.ok(hits.every((h) => h.startsWith('model=')));
});

test('L2 /settings model=glm-5.3 narrows to the match', () => {
  const [hits] = completeLine('/settings model=glm-5.3', L2);
  assert.deepEqual(hits, ['model=glm-5.3']);
});

test('L2 /settings bare offers the keys, versions (the list to pin from) and subagents (the picker)', () => {
  const [hits] = completeLine('/settings ', L2);
  assert.deepEqual(hits.sort(), ['harness=', 'model=', 'others=', 'provider=', 'sealed=', 'subagents', 'thinking=', 'versions'].sort());
  assert.deepEqual(completeLine('/settings ve', L2)[0], ['versions']);
});

test('L2 /settings thinking= offers the trio', () => {
  const [hits] = completeLine('/settings thinking=', L2);
  assert.deepEqual(hits.sort(), ['thinking=high', 'thinking=low', 'thinking=max'].sort());
});

test('L1 settings first token completes agent ids, not k=v', () => {
  const [hits] = completeLine('settings 4', L1);
  assert.deepEqual(hits, ['436', '405'].filter((x) => x.startsWith('4')));
});

test('L1 settings k=v completes after the agent id', () => {
  const [hits] = completeLine('settings 436 model=glm-5.', L1);
  assert.ok(hits.includes('model=glm-5.3') && hits.includes('model=glm-5.2'));
});

test('provider= completes registered managed and native names', () => {
  assert.deepEqual(completeTail('/settings', 'provider=', MODELS), ['provider=0g-compute', 'provider=openai', 'provider=anthropic']);
});

test('others= is opaque — no value suggestions', () => {
  // completeTail returns the key list only (no value branch for others=).
  const hits = completeTail('/settings', 'others=', MODELS);
  assert.ok(!hits.some((h) => h.startsWith('others={')));
});

test('a non-k=v command is unaffected (/think levels via the args table)', () => {
  const [hits] = completeLine('/think l', L2);
  assert.deepEqual(hits, ['low']);
});

test('empty model cache degrades to the bare key, never throws', () => {
  const [hits] = completeLine('/settings model=', { ...L2, models: [] });
  assert.deepEqual(hits, ['model=']);
});

// ── update-hint helpers (interactive.ts) ─────────────────────────────────────
// A wrong version compare either nags on every start or never hints at all;
// hostOf feeds every prompt's environment marker.
const { compareVersions, hostOf } = await import('../dist/cli/commands/interactive.js');

test('compareVersions: numeric dot-compare, not lexicographic', () => {
  assert.equal(compareVersions('0.1.7', '0.1.7'), 0);
  assert.equal(compareVersions('0.1.9', '0.1.10'), -1, '9 < 10 numerically (lexicographic would say otherwise)');
  assert.equal(compareVersions('0.2.0', '0.1.99'), 1);
  assert.equal(compareVersions('0.1.7', '0.1.7.1'), -1, 'longer tail counts');
});

test('compareVersions: suffixed and garbage parts never mis-trigger', () => {
  assert.equal(compareVersions('0.1.7-rc1', '0.1.7'), 0, 'suffix parses to its numeric prefix');
  assert.equal(compareVersions('0.1.x', '0.1.0'), 0, 'unparsable part counts as 0');
  assert.equal(compareVersions('garbage', '0.0.1'), -1, 'fully garbage never claims to be newer');
});

test('hostOf: hostname out of a URL, graceful on garbage', () => {
  assert.equal(hostOf('https://attestor.35-225-105-127.sslip.io'), 'attestor.35-225-105-127.sslip.io');
  assert.equal(hostOf('https://agentdna.0g.ai/'), 'agentdna.0g.ai');
  assert.equal(hostOf(undefined), 'unset');
  assert.equal(hostOf('not a url'), 'not a url'.slice(0, 24));
});

test('L1: after `cred <agent>` the second word completes the subcommand, not another agent', () => {
  const L1c = { completions: ['cred '], args: { cred: () => ['532', '531', 'pending', 'notify ', 'presets'] }, models: MODELS };
  assert.deepEqual(completeLine('cred 5', L1c)[0], ['532', '531']);
  const [hits, word] = completeLine('cred 532 app', L1c);
  assert.deepEqual([hits, word], [['approve '], 'app']);
  assert.ok(completeLine('cred 532 ', L1c)[0].includes('presets'));
  // Past the subcommand nothing is offered (names, ids, k=v are free-form).
  assert.deepEqual(completeLine('cred 532 approve 0x', L1c)[0], []);
});

test('/settings offers subagents (the picker) beside its keys', () => {
  const [hits, word] = completeLine('/settings sub', { completions: [], args: {}, models: [] });
  assert.deepEqual([hits, word], [['subagents'], 'sub']);
});

test('L1: every command that takes a word after it offers something at Tab', () => {
  const nothingToOffer = ['deploy'];
  for (const word of L1_WORDS.filter((w) => w.endsWith(' '))) assert.ok(L1_ARGS[word.trim()] || nothingToOffer.includes(word.trim()), word);
});

test('L1: account, allowance, storage, start and reset complete what follows them', () => {
  const at = (line) => completeLine(line, { completions: L1_WORDS, args: L1_ARGS, models: [] });
  assert.deepEqual(at('allow'), [['allowance '], 'allow']);
  assert.deepEqual(at('account '), [['topup ', 'allow ', 'revoke'], '']);
  assert.deepEqual(at('account to'), [['topup '], 'to']);
  assert.deepEqual(at('storage of'), [['offer '], 'of']);
  assert.deepEqual(at('storage 823 '), [['open', 'accept '], '']);
  assert.deepEqual(at('allowance 823 ')[0], [], 'an amount is typed, not another agent');
  assert.deepEqual(at('start 823 pay=d'), [['pay=deposit'], 'pay=d']);
  assert.deepEqual(at('reset 823 '), [['pay=0g-account', 'pay=deposit'], '']);
});

test('what the manager does to one agent, that agent\'s session does too, or it says here why not', () => {
  const notInASession = {
    call: 'for an agent of somebody else', rate: 'for an agent of somebody else',
    retry: 'a deploy that failed has no session', status: 'the card and a bare Enter show it',
    clone: 'not there yet', transfer: 'not there yet', authorizer: 'not there yet', grant: 'not there yet', revoke: 'not there yet',
  };
  const missing = L1_WORDS.map((w) => w.trim()).filter((w) => L1_ARGS[w] && !['account', 'list', 'help'].includes(w) && !L2_WORDS.includes(`/${w}`));
  assert.deepEqual(missing.sort(), Object.keys(notInASession).sort());
});

test('a session: /allowance and /storage complete', () => {
  const at = (line) => completeLine(line, { completions: L2_WORDS, args: L2_ARGS, models: [] });
  assert.deepEqual(at('/allow'), [['/allowance '], '/allow']);
  assert.deepEqual(at('/storage '), [['open', 'accept '], '']);
  assert.deepEqual(at('/storage a'), [['accept '], 'a']);
});
