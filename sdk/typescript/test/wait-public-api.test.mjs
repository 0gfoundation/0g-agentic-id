import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const SOURCE = readFileSync(new URL('../src/AgenticID.ts', import.meta.url), 'utf8');

function docOf(method) {
  const at = SOURCE.indexOf(`  async ${method}(`);
  assert.ok(at > 0, `${method} is defined`);
  const start = SOURCE.lastIndexOf('/**', at);
  const end = SOURCE.indexOf('*/', start);
  assert.ok(start > 0 && end > 0 && end < at, `${method} carries a doc block`);
  return SOURCE.slice(start, end + 2);
}

test('the public wait API shows read, send, wait in its examples', () => {
  for (const method of ['waitForMint', 'waitForRunning']) {
    const doc = docOf(method);
    const example = doc.match(/@example\n([\s\S]*?)(\*\/|$)/)?.[1] ?? '';
    assert.match(example, /readStages\(/, `${method}'s example reads the stages first`);
    assert.match(example, new RegExp(`${method}\\([^\\n]*before`), `${method}'s example hands the wait the reading it took`);
  }
});

test('the waits say a run without a before reading is only for a request that has not been sent yet', () => {
  for (const method of ['waitForMint', 'waitForRunning']) {
    assert.match(
      docOf(method),
      /before[\s\S]*not[\s\S]*been[\s\S]*sent[\s\S]*yet/,
      `${method} documents the no-before case`,
    );
  }
});
