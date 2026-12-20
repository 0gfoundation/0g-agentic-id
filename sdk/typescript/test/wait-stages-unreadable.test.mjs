import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AgentApi } from '../dist/AgenticID.js';

const SEAL = `0x${'5e'.repeat(32)}`;

function failingDeploymentServer() {
  const readCounter = { n: 0 };
  const server = http.createServer((req, res) => {
    if (req.url === `/deployment/${SEAL}`) {
      readCounter.n += 1;
      res.writeHead(503).end();
      return;
    }
    res.writeHead(404).end();
  });
  return { server, countReads: () => readCounter.n };
}

async function fixture() {
  const fx = failingDeploymentServer();
  await new Promise((r) => fx.server.listen(0, '127.0.0.1', r));
  const api = new AgentApi({
    attestorUrl: `http://127.0.0.1:${fx.server.address().port}`,
    addresses: {},
    publicClient: { getChainId: async () => 16602, readContract: async () => 0n },
  });
  return { server: fx.server, api, countReads: fx.countReads };
}

function unreadable(e) {
  return e instanceof Error && e.code === 'stages_unreadable' && /Can't read the agent's state right now/.test(e.message);
}

test('a waitForMint without a before reads three times one second apart, then throws stages_unreadable', async () => {
  const { server, api, countReads } = await fixture();
  const started = Date.now();
  try {
    await assert.rejects(() => api.waitForMint(SEAL, { timeoutMs: 400, pollIntervalMs: 50 }), unreadable);
    assert.ok(Date.now() - started >= 1_900, 'the three readings run one second apart');
    assert.equal(countReads(), 3);
  } finally {
    server.close();
  }
});

test('a waitForRunning without a before reads three times one second apart, then throws stages_unreadable', async () => {
  const { server, api, countReads } = await fixture();
  const started = Date.now();
  try {
    await assert.rejects(() => api.waitForRunning(SEAL, { timeoutMs: 400, pollIntervalMs: 50 }), unreadable);
    assert.ok(Date.now() - started >= 1_900, 'the three readings run one second apart');
    assert.equal(countReads(), 3);
  } finally {
    server.close();
  }
});
