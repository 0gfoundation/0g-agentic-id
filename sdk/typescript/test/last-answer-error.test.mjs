import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress } from 'viem';

process.env.XDG_CONFIG_HOME ??= '/tmp/last-answer-error-xdg';

const { AttestorClient, SandboxSellerError } = await import('../dist/index.js');

/**
 * the transient-retry POSTs (/deploy, /clone) keep trying as today, but
 * what is thrown at the end is the mapped error of the last answer when
 * there is one — a 503 sandbox_broker_unavailable reaches the caller as a
 * SandboxSellerError carrying the attestor's own sentence, not a plain
 * HTTP error.
 */

const OWNER = '0x' + 'aa'.repeat(20);
const SEAL = `0x${'5e'.repeat(32)}`;
const BROKER = {
  app_id: 'broker-app',
  url: 'https://broker.example',
  signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
};
const PROVIDER = '0x' + '77'.repeat(20);
const SENTENCE = 'the sandbox broker cannot be reached: this attestor may not order for a 0G account any more';
const BODY_503 = { error: { code: 'sandbox_broker_unavailable', message: SENTENCE } };

async function withAttestor(statusFor, fn) {
  const posts = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : null;
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          sandbox_snapshot: '0g-sealed',
          sandbox_provider_addr: PROVIDER,
          sandbox_broker: BROKER,
          sandbox_grantee: '0x' + 'ee'.repeat(20),
        });
      }
      if (req.method === 'POST' && url.pathname === '/deploy') {
        posts.push(body);
        const status = statusFor(posts.length);
        if (status === 503) return json(503, BODY_503);
        return json(200, { seal_id: SEAL, agent_seal_addr: OWNER });
      }
      json(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ctx = {
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: { agenticID: '0x' + 'cc'.repeat(20) },
    chain: { id: 16602 },
    account: { address: getAddress(OWNER) },
    walletClient: { signMessage: async () => `0x${'ab'.repeat(65)}` },
  };
  try {
    await fn({ ctx, posts });
  } finally {
    server.close();
  }
}

test('three 503 sandbox_broker_unavailable answers: SandboxSellerError with the attestor\'s sentence, three requests, one idempotency key', async () => {
  await withAttestor(() => 503, async ({ ctx, posts }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
      (e) => {
        assert.ok(e instanceof SandboxSellerError, `a SandboxSellerError, not ${e.constructor.name}: ${e.message}`);
        assert.equal(e.code, 'sandbox_broker_unavailable');
        assert.equal(e.message, SENTENCE);
        return true;
      },
    );
    assert.equal(posts.length, 3, 'tried three times');
    assert.equal(new Set(posts.map((b) => b.idempotency_key)).size, 1, 'one idempotency key across all three');
  });
});

test('two 503 answers and then a 200: the answer comes back', async () => {
  await withAttestor((n) => (n <= 2 ? 503 : 200), async ({ ctx, posts }) => {
    const c = new AttestorClient(ctx);
    const r = await c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } });
    assert.equal(r.seal_id, SEAL);
    assert.equal(posts.length, 3);
    assert.equal(new Set(posts.map((b) => b.idempotency_key)).size, 1);
  });
});
