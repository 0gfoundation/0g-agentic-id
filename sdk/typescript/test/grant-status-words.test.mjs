import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress } from 'viem';

process.env.XDG_CONFIG_HOME ??= '/tmp/grant-status-words-xdg';

const { sandboxGrantStatus } = await import('../dist/SandboxGrant.js');
const { SandboxSellerError } = await import('../dist/SandboxSeller.js');

/**
 * sandboxGrantStatus carries the body's words on both ways again, and a
 * 503 sandbox_broker_unavailable is a SandboxSellerError. The deposit way's
 * plain error is byte for byte the one on e2e24754.
 */

const OWNER = getAddress('0x' + 'aa'.repeat(20));
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const BROKER_503 = JSON.stringify({ error: { code: 'sandbox_broker_unavailable', message: 'the sandbox broker cannot be reached' } });

async function withAttestor(status, body, fn) {
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (code, b) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(typeof b === 'string' ? b : JSON.stringify(b)); };
    if (url.pathname === '/config') {
      return json(200, { sandbox_provider_addr: '0x' + '77'.repeat(20), sandbox_grantee: '0x' + 'ee'.repeat(20), sandbox_broker: BROKER });
    }
    if (url.pathname === '/sandbox-grant') return json(status, body);
    json(404, { error: 'not found' });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

test('deposit way: a plain 503 is the refusal of e2e24754, byte for byte, with the body\'s words', async () => {
  await withAttestor(503, 'kms is restarting', async (base) => {
    await assert.rejects(
      sandboxGrantStatus(base, OWNER),
      (e) => {
        assert.equal(e.message, '/sandbox-grant failed: HTTP 503 kms is restarting');
        assert.equal(e.httpStatus, 503);
        assert.equal(e.httpWhat, '/sandbox-grant');
        assert.equal(e.httpBody, 'kms is restarting');
        return true;
      },
    );
  });
});

test('account way: a plain 503 carries the body\'s words the same way', async () => {
  await withAttestor(503, 'kms is restarting', async (base) => {
    await assert.rejects(
      sandboxGrantStatus(base, OWNER, '0g-account'),
      (e) => {
        assert.equal(e.message, '/sandbox-grant failed: HTTP 503 kms is restarting');
        assert.equal(e.httpBody, 'kms is restarting');
        return true;
      },
    );
  });
});

test('both ways: a 503 sandbox_broker_unavailable is a SandboxSellerError with the attestor\'s sentence', async () => {
  await withAttestor(503, BROKER_503, async (base) => {
    await assert.rejects(
      sandboxGrantStatus(base, OWNER),
      (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable' && e.message === 'the sandbox broker cannot be reached',
    );
    await assert.rejects(
      sandboxGrantStatus(base, OWNER, '0g-account'),
      (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable' && e.message === 'the sandbox broker cannot be reached',
    );
  });
});
