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
const FAILED_SEAL = `0x6224b71b9a${'cd'.repeat(27)}`;

function run(args, env = {}, input) {
  return new Promise((resolve, reject) => {
    const home = mkdtempSync(join(tmpdir(), 'agcli-unreadable-'));
    const child = spawn(process.execPath, [MAIN, ...args], {
      env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', ...env },
    });
    if (input !== undefined) {
      child.stdin.on('error', () => {});
      child.stdin.end(input);
    }
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function unreadableAttestor() {
  let retries = 0;
  const rows = [
    { seal_id: FAILED_SEAL, phase: 'failed', framework: '0g-harness', owner: ME, agent_card: { name: 'stuck' }, created_at: '2026-11-18T00:00:00Z' },
  ];
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (o, code = 200) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
    if (url.pathname === '/config') return json({ chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`, frameworks: [{ name: '0g-harness' }] });
    if (url.pathname === '/deployments') return json(rows);
    if (url.pathname === '/retry' && req.method === 'POST') {
      retries += 1;
      return json({ ok: true });
    }
    if (url.pathname === '/rpc') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString());
        const one = (r) => ({ jsonrpc: '2.0', id: r.id, result: r.method === 'eth_chainId' ? '0x7a69' : `0x${'0'.repeat(64)}` });
        return json(Array.isArray(body) ? body.map(one) : one(body));
      });
      return;
    }
    res.statusCode = 503;
    res.end('');
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}`, retries: () => retries })));
}

const close = (s) => { s.closeAllConnections?.(); s.close(); };

test('shell: a retry whose reading never succeeds sends nothing and says only that the state is unreadable', async () => {
  const att = await unreadableAttestor();
  try {
    const r = await run([], { AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY }, `retry ${FAILED_SEAL}\nquit\n`);
    assert.match(r.stdout, /Can't read the agent's state right now — try again\.\n/, r.stdout);
    assert.doesNotMatch(r.stdout, /still failing/, r.stdout);
    assert.doesNotMatch(r.stdout, /once the cause is fixed/, r.stdout);
    assert.equal(att.retries(), 0);
  } finally {
    close(att.server);
  }
});
