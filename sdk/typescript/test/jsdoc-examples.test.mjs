import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const SOURCE = readFileSync(new URL('../src/AgenticID.ts', import.meta.url), 'utf8');

function docOf(method) {
  const at = SOURCE.indexOf(`  async ${method}(`);
  assert.ok(at > 0, `${method} is defined`);
  const start = SOURCE.lastIndexOf('/**', at);
  const end = SOURCE.indexOf('*/', start);
  assert.ok(start > 0 && end > 0 && end < at, `${method} carries a doc block`);
  return SOURCE.slice(start, end + 2);
}

function exampleOf(method) {
  const doc = docOf(method);
  const raw = doc.match(/@example\n([\s\S]*?)\*\//)?.[1] ?? '';
  assert.ok(raw.includes('await'), `${method}'s doc block carries a code example`);
  return raw
    .split('\n')
    .map((line) => line.replace(/^\s*\*\s?/, ''))
    .join('\n')
    .trim();
}

test('each public wait example typechecks against the built types', () => {
  const methods = ['waitForMint', 'waitForRunning'];
  const here = dirname(fileURLToPath(import.meta.url));
  const checkPath = join(here, 'jsdoc-example.check.ts');
  const prologue = [
    "import type { AgentDNA } from '../dist/index.js';",
    'declare const ag: AgentDNA;',
    "declare const sealId: `0x${string}`;",
    '',
  ];
  const bodies = methods.map((m) => `async function example_${m}() {\n${exampleOf(m)}\n}`);
  writeFileSync(checkPath, [...prologue, ...bodies, ''].join('\n'));
  try {
    const tsc = spawnSync(
      join(here, '..', 'node_modules', '.bin', 'tsc'),
      ['--noEmit', '--strict', '--target', 'ES2020', '--module', 'CommonJS', '--moduleResolution', 'node', '--skipLibCheck', checkPath],
      { encoding: 'utf8' },
    );
    assert.equal(tsc.status, 0, `the examples do not compile:\n${tsc.stdout}${tsc.stderr}`);
  } finally {
    rmSync(checkPath, { force: true });
  }
});
