// The status row's words while a turn runs (turnWords.ts): one per turn,
// how long it has run, the tokens the model wrote.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TURN_WORDS, elapsedText, pickTurnWord, stepTokens, tokensText } from '../dist/cli/turnWords.js';

test('a word per turn from the list; time as 14s, 6m 17s, 1h 2m; tokens as ↓ 812 / 10.9k / 123k', () => {
  assert.equal(pickTurnWord(0), TURN_WORDS[0]);
  assert.equal(pickTurnWord(0.999999), TURN_WORDS[TURN_WORDS.length - 1]);
  assert.ok(TURN_WORDS.includes(pickTurnWord()));
  assert.deepEqual([elapsedText(14_900), elapsedText(377_000), elapsedText(3_720_000), elapsedText(-5)], ['14s', '6m 17s', '1h 2m', '0s']);
  assert.deepEqual([tokensText(0), tokensText(812), tokensText(10_900), tokensText(123_456)], ['', '↓ 812 tokens', '↓ 10.9k tokens', '↓ 123k tokens']);
  assert.equal(stepTokens([{ usage: { output_tokens: 500, input_tokens: 9000 } }, { usage: { output_tokens: 312 } }, {}]), 812);
});
