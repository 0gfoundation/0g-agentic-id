import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AgentApi } from '../dist/AgenticID.js';

const SEAL = `0x${'5e'.repeat(32)}`;
const NOT_STARTED = { state: 'not_started' };
const OLD = '2026-12-19T10:00:00Z';
const CAN_READ = /Can't read the agent's state right now — try again\./;
const DOC = {
  storage_stage: { state: 'failed', at: OLD, reason: 'storage upload refused: bucket sealed' },
  mint_stage: NOT_STARTED,
  container_stage: NOT_STARTED,
};

function flakyDeploymentServer(fails) {
  let seen = 0;
  let requests = 0;
  const server = http.createServer((req, res) => {
    if (req.url === `/deployment/${SEAL}`) {
      if (seen++ < fails) { res.writeHead(503).end(); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(DOC));
      return;
    }
    res.writeHead(404).end();
  });
  return {
    server,
    countSent: () => requests,
    markSent: () => { requests += 1; },
  };
}

async function retryFixture(fails) {
  const fx = flakyDeploymentServer(fails);
  await new Promise((r) => fx.server.listen(0, '127.0.0.1', r));
  const api = new AgentApi({
    attestorUrl: `http://127.0.0.1:${fx.server.address().port}`,
    addresses: {},
    publicClient: { getChainId: async () => 16602, readContract: async () => 0n },
  });
  api.attestor = { isRuntimeOperator: async () => false, retry: async () => { fx.markSent(); } };
  api.credentials = { setModelKey: async () => ({ version: 1, valueHash: '0x1' }), resyncModelKey: async () => 'in_sync' };
  return { fx, api };
}

test('readStages returns the reading when it fails twice and then succeeds', async () => {
  const { fx, api } = await retryFixture(2);
  try {
    const stages = await api.readStages(SEAL);
    assert.equal(stages.storage.reason, 'storage upload refused: bucket sealed');
  } finally {
    fx.server.close();
  }
});

test('readStages refuses without any reading after three failures, one second apart', async () => {
  const { fx, api } = await retryFixture(3);
  const started = Date.now();
  try {
    await assert.rejects(() => api.readStages(SEAL), CAN_READ);
    assert.ok(Date.now() - started >= 1_900, 'the three readings run one second apart');
  } finally {
    fx.server.close();
  }
});

test('the interactive retry reads first and sends the request only when the reading is good', async () => {
  const { retryMintRecovery } = await import('../dist/cli/commands/interactive.js');
  const { fx, api } = await retryFixture(1);
  let minted = 0n;
  api.id.getAgentIdBySealId = async () => minted;
  api.attestor.retry = async () => { setTimeout(() => { minted = 7n; }, 400); };
  try {
    const agentId = await retryMintRecovery(api, SEAL, { apiKey: 'sk-1' });
    assert.equal(agentId, 7n);
  } finally {
    fx.server.close();
  }
});

test('the interactive retry sends no request when the reading fails three times', async () => {
  const { retryMintRecovery } = await import('../dist/cli/commands/interactive.js');
  const { fx, api } = await retryFixture(3);
  api.attestor.retry = async () => { throw new Error('the request must not be sent'); };
  let minted = 0n;
  api.id.getAgentIdBySealId = async () => minted;
  try {
    await assert.rejects(() => retryMintRecovery(api, SEAL, { apiKey: 'sk-1' }), CAN_READ);
    assert.equal(minted, 0n);
  } finally {
    fx.server.close();
  }
});

test('lifecycleBaseline reads with the same three tries before a start or reset is sent', async () => {
  const { lifecycleBaseline } = await import('../dist/cli/commands/interactive.js');
  const fx = flakyDeploymentServer(2);
  await new Promise((r) => fx.server.listen(0, '127.0.0.1', r));
  try {
    const b = await lifecycleBaseline(`http://127.0.0.1:${fx.server.address().port}`, SEAL);
    assert.equal(b.state, 'not_started');
  } finally {
    fx.server.close();
  }
});

test('lifecycleBaseline refuses after three failures so no start or reset request is sent', async () => {
  const { lifecycleBaseline } = await import('../dist/cli/commands/interactive.js');
  const fx = flakyDeploymentServer(3);
  await new Promise((r) => fx.server.listen(0, '127.0.0.1', r));
  try {
    await assert.rejects(
      () => lifecycleBaseline(`http://127.0.0.1:${fx.server.address().port}`, SEAL),
      CAN_READ,
    );
  } finally {
    fx.server.close();
  }
});
