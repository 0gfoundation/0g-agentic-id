import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= '/tmp/browser-bundle-xdg';

const { AgentDNA, AttestorClient, makeAgentClient, createSessionLogin, parseDelegationRecord } = await import('../dist/browser.js');

const NODE_BUILTINS = ['assert', 'child_process', 'cluster', 'crypto', 'dgram', 'dns', 'fs', 'http', 'https', 'module', 'net', 'os', 'path', 'process', 'readline', 'stream', 'string_decoder', 'tls', 'tty', 'url', 'util', 'v8', 'vm', 'worker_threads', 'zlib'];

test('the browser entry exports what the console needs', () => {
  assert.equal(typeof AgentDNA, 'function');
  assert.equal(typeof AttestorClient, 'function');
  assert.equal(typeof makeAgentClient, 'function');
  assert.equal(typeof createSessionLogin, 'function');
  assert.equal(typeof parseDelegationRecord, 'function');
});

test('bundling the browser entry for the browser pulls in no Node built-in', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'browser-bundle-'));
  const out = join(dir, 'out.js');
  const { build } = await import('esbuild');
  await build({
    entryPoints: [new URL('../dist/browser.js', import.meta.url).pathname],
    bundle: true,
    platform: 'browser',
    format: 'esm',
    outfile: out,
    logLevel: 'warning',
  });
  assert.ok(existsSync(out), 'esbuild wrote no bundle');
  const bundle = readFileSync(out, 'utf8');
  const offenders = [];
  for (const builtin of NODE_BUILTINS) {
    for (const form of [`require("${builtin}")`, `require('${builtin}')`, `require("node:${builtin}")`, `require('node:${builtin}')`, `from "node:${builtin}"`, `from 'node:${builtin}'`]) {
      if (bundle.includes(form)) offenders.push(form);
    }
  }
  assert.deepEqual(offenders, [], `the browser bundle imports Node built-ins: ${offenders.join(', ')}`);
}, { timeout: 120_000 });
