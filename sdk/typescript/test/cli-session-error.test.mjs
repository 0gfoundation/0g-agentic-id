// A command that fails inside a session prints `error: …` and its remedy —
// never the program's stack. The path that had it: `/use` another agent whose
// sandbox is unreachable; the re-attach inside enterSession failed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const OTHER_SEAL = `0x${'43'.repeat(32)}`;

const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'cli-session-error-'));
  const child = spawn(process.execPath, [MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let stdout = '';
  child.stderr.on('data', () => {});
  child.stdout.on('data', (d) => (stdout += d));
  child.on('error', reject);
  const t = setTimeout(() => { child.kill('SIGKILL'); }, 20000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout }); });
});

const att = () => new Promise((resolve) => {
  const rows = [
    { seal_id: SEAL, agent_id: 42, phase: 'offline', framework: '0g-harness', owner: ME, agent_card: { name: 'off', url: 'https://8080-sb-1.proxy.example/hello' }, created_at: '2026-11-18T00:00:00Z' },
    { seal_id: OTHER_SEAL, phase: 'creating', framework: '0g-harness', owner: ME, agent_card: { name: 'minting' }, created_at: '2026-11-18T00:00:00Z' },
  ];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      let parsed = null;
      try { parsed = chunks.length ? JSON.parse(chunks.toString()) : null; } catch { parsed = null; }
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
      return json(200, { chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`, frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: `0x${'77'.repeat(20)}` });
    }
    if (req.method === 'GET' && url.pathname === '/deployments') return json(200, rows);
    if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return json(200, rows[0]);
    if (req.method === 'GET' && url.pathname === `/deployment/${OTHER_SEAL}`) return json(200, rows[1]);
    if (url.pathname === '/rpc' && req.method === 'POST') {
      const one = (r) => r.method === 'eth_chainId'
        ? { jsonrpc: '2.0', id: r.id, result: '0x7a69' }
        : { jsonrpc: '2.0', id: r.id, result: r.method === 'eth_getBalance' ? '0x8ac7230489e7ffff' : `0x${'0'.repeat(64)}` };
      return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
    }
    json(404, { error: 'not found' });
    });
  });
  server.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}`, server }));
});

test('a command that fails inside a session says error and its remedy, never the stack', async () => {
  const a = await att();
  try {
    const prefix = `0x${OTHER_SEAL.slice(2, 12)}`;
    const r = await run(a, `use 42\n/use ${prefix}\nquit\n`);
    assert.match(r.stdout, /error: /, r.stdout);
    assert.match(r.stdout, /→ /, `no remedy shown: ${r.stdout}`);
    assert.doesNotMatch(r.stdout, /\[stack\]/, r.stdout);
    assert.doesNotMatch(r.stdout, /^ {4}at /m, r.stdout);
  } finally {
    a.server.closeAllConnections?.();
    a.server.close();
  }
});
