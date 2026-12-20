/**
 * T37: parallel calls must not sign the same handshake twice.
 *
 * sealed refuses a delegation-signed request whose signature it has already
 * seen (409 "this signed request was already used"), and viem signing is
 * deterministic, so two mints in the same second produce the same signature.
 * The fake agent below reproduces that refusal; the SDK above it is the real
 * AgentApi + makeAgentClient over the real fetch — only the agent is faked.
 *
 * - ten parallel calls on a fresh client make exactly one /_seal/auth POST
 *   and all ten succeed;
 * - two clients for the same agent from one AgentApi instance mint once;
 * - parallel 401s (the agent rotated its token) re-mint once, together.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { AgentApi } from '../dist/AgenticID.js';

const AGENTIC_ID = '0x00000000000000000000000000000000000000A9';
const OWNER = '0x00000000000000000000000000000000000000E1';

/** Fake agent: bearer /v1/ route, /hello + /card.json for discovery, and a
 *  /_seal/auth that refuses a repeated signature with 409. `rotate()` drops
 *  the current token and starts a fresh replay epoch, like a reset would. */
async function fakeAgent() {
  const authCalls = [];
  let epoch = 0;
  let current = null;
  const seen = new Map();
  const server = http.createServer((req, res) => {    if (req.url === '/hello') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        agent: OWNER, owner: OWNER, services: [],
        routes: [{ prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false }],
      }));
      return;
    }
    if (req.url === '/card.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ url: `${base}/hello` }));
      return;
    }
    if (req.url === '/_seal/auth' && req.method === 'POST') {
      const sig = req.headers['x-auth-signature'];
      authCalls.push({ sig, epoch });
      if (seen.get(sig) === epoch) {
        res.writeHead(409).end('this signed request was already used; sign a fresh one');
        return;
      }
      seen.set(sig, epoch);
      current = `tok${authCalls.length}`;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ token: current }));
      return;
    }
    if (req.url.startsWith('/v1/')) {
      if (req.headers.authorization === `Bearer ${current}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(401).end();
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base,
    authCalls,
    rotate: () => { current = null; epoch += 1; },
    close: () => new Promise((r) => server.close(r)),
  };
}

function api(fakeBase) {
  const ctx = {
    addresses: { agenticID: AGENTIC_ID },
    publicClient: {
      readContract: async ({ functionName }) => {
        if (functionName === 'tokenURI') return `${fakeBase}/card.json`;
        if (functionName === 'getSealId') return `0x${'5e'.repeat(32)}`;
        throw new Error(`unstubbed read: ${functionName}`);
      },
    },
    walletClient: { signMessage: async () => `0x${'cd'.repeat(65)}` },
    account: { address: OWNER },
  };
  return new AgentApi(ctx);
}

test('ten parallel calls on a fresh client make one /_seal/auth request and all succeed', async () => {
  const agent = await fakeAgent();
  try {
    const c = await api(agent.base).client(agent.base, { agentId: 61n });
    const res = await Promise.all(Array.from({ length: 10 }, () => c.fetch('/v1/sessions')));
    assert.equal(res.filter((r) => r.status === 200).length, 10, 'all ten succeed');
    assert.equal(agent.authCalls.length, 1, 'exactly one auth POST');
  } finally {
    await agent.close();
  }
});

test('two clients for the same agent from one instance mint once', async () => {
  const agent = await fakeAgent();
  try {
    const ag = api(agent.base);
    const [c1, c2] = await Promise.all([ag.client(agent.base, { agentId: 61n }), ag.client(agent.base, { agentId: 61n })]);
    const res = await Promise.all([c1.fetch('/v1/sessions'), c2.fetch('/v1/tasks')]);
    assert.equal(res.filter((r) => r.status === 200).length, 2, 'both clients succeed');
    assert.equal(agent.authCalls.length, 1, 'one mint shared across clients');
  } finally {
    await agent.close();
  }
});

test('parallel 401s drop the stale token and re-mint once', async () => {
  const agent = await fakeAgent();
  try {
    const c = await api(agent.base).client(agent.base, { agentId: 61n });
    assert.equal((await c.fetch('/v1/sessions')).status, 200);
    assert.equal(agent.authCalls.length, 1, 'primed with one mint');
    agent.rotate();
    const res = await Promise.all(Array.from({ length: 10 }, () => c.fetch('/v1/sessions')));
    assert.equal(res.filter((r) => r.status === 200).length, 10, 'all ten recover');
    assert.equal(agent.authCalls.length, 2, 'exactly one re-mint');
  } finally {
    await agent.close();
  }
});
