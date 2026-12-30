import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.TZ = 'Asia/Shanghai';
const { momentWords } = await import('../dist/cli/moment.js');

const END = Date.UTC(2026, 11, 29, 12, 1, 50) / 1000;
const before = (seconds) => momentWords(END, (END - seconds) * 1000);

test('far ahead a moment is its day, in the reader\'s own zone', () => {
  assert.equal(before(30 * 86400), '2026-12-29');
  assert.equal(before(2 * 86400), '2026-12-29');
  assert.equal(momentWords(Date.UTC(2026, 11, 29, 20, 0) / 1000, 0), '2026-12-30');
});

test('with less than two days to go the time of day and how long it is', () => {
  assert.equal(before(2 * 86400 - 1), '2026-12-29 20:01 (in 47 hours)');
  assert.equal(before(9 * 3600), '2026-12-29 20:01 (in 9 hours)');
  assert.equal(before(7200), '2026-12-29 20:01 (in 2 hours)');
  assert.equal(before(7199), '2026-12-29 20:01 (in 119 min)');
  assert.equal(before(60), '2026-12-29 20:01 (in 1 min)');
});

test('a moment that is now or gone is the time alone', () => {
  assert.equal(before(59), '2026-12-29 20:01');
  assert.equal(before(-3600), '2026-12-29 20:01');
});
