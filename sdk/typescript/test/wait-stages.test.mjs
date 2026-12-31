import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AgentApi } from '../dist/AgenticID.js';

const SEAL_ID = `0x${'5e'.repeat(32)}`;

const OLD = '2026-12-19T10:00:00Z';
const T1 = '2026-12-19T11:00:00Z';
const T2 = '2026-12-19T12:00:00Z';

function stageDocFactory(steps) {
  let reads = 0;
  return { next: () => steps[Math.min(reads++, steps.length - 1)] };
}

async function fakeAttestor({ detail, deployments, minted }) {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(req.url);
    if (req.url === `/deployment/${SEAL_ID}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(detail.next()));
      return;
    }
    if (req.url.startsWith('/deployments')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(deployments.next()));
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ctx = {
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: {},
    publicClient: {
      getChainId: async () => 16602,
      readContract: async ({ functionName }) => {
        if (functionName === 'getAgentIdBySealId') return minted() ? 42n : 0n;
        throw new Error(`unstubbed read: ${functionName}`);
      },
    },
  };
  return { server, seen, agent: new AgentApi(ctx) };
}

test('waitForMint ignores the mint stage a retry wrote before the wait, and returns the minted id', async () => {
  const detail = stageDocFactory([
    { phase: 'failed', mint_stage: { state: 'failed', at: OLD, reason: 'cloneFrom 0x9 reverted: insufficient funds' }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'not_started' } },
    { phase: 'failed', mint_stage: { state: 'submitted', at: T1 }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'not_started' } },
    { phase: 'failed', mint_stage: { state: 'confirmed', at: T2 }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'not_started' } },
  ]);
  const rows = stageDocFactory([
    [{ seal_id: SEAL_ID, phase: 'failed', last_provision_error: 'cloneFrom 0x9 reverted: insufficient funds' }],
    [{ seal_id: SEAL_ID, phase: 'failed' }],
    [{ seal_id: SEAL_ID, phase: 'deployed', agent_id: '42' }],
  ]);
  const minted = { value: false };
  const s = await fakeAttestor({ detail, deployments: rows, minted: () => minted.value });
  try {
    const p = s.agent.waitForMint(SEAL_ID, { pollIntervalMs: 5, timeoutMs: 5_000 });
    await new Promise((r) => setTimeout(r, 20));
    minted.value = true;
    assert.equal(await p, 42n);
  } finally {
    s.server.close();
  }
});

test('waitForRunning ignores a container stage written before the wait and returns the url once confirmed fresh', async () => {
  const detail = stageDocFactory([
    { phase: 'failed', mint_stage: { state: 'confirmed', at: OLD }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'failed', at: OLD, reason: 'sandbox boot failed' } },
    { phase: 'failed', mint_stage: { state: 'confirmed', at: OLD }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'submitted', at: T1 } },
    { phase: 'running', mint_stage: { state: 'confirmed', at: OLD }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'confirmed', at: T2 } },
  ]);
  const rows = stageDocFactory([
    [{ seal_id: SEAL_ID, phase: 'failed', last_provision_error: 'sandbox boot failed' }],
    [{ seal_id: SEAL_ID, phase: 'failed' }],
    [{ seal_id: SEAL_ID, phase: 'running', agent_id: '42', agent_card: { url: 'http://127.0.0.1:9/hello' } }],
  ]);
  const s = await fakeAttestor({ detail, deployments: rows, minted: () => true });
  try {
    const got = await s.agent.waitForRunning(SEAL_ID, { pollIntervalMs: 5, timeoutMs: 5_000 });
    assert.equal(got.agentId, 42n);
    assert.equal(got.url, 'http://127.0.0.1:9');
  } finally {
    s.server.close();
  }
});

test('a sandbox that is refused while the mint is on its way does not hide the new agent', async () => {
  const detail = stageDocFactory([
    { phase: 'deploying', mint_stage: { state: 'not_started' }, storage_stage: { state: 'confirmed', at: T1 }, container_stage: { state: 'not_started' } },
    { phase: 'failed', mint_stage: { state: 'submitted', at: T1 }, storage_stage: { state: 'confirmed', at: T1 }, container_stage: { state: 'failed', at: T2, reason: 'insufficient balance' } },
  ]);
  const minted = { value: false };
  const s = await fakeAttestor({ detail, deployments: stageDocFactory([[]]), minted: () => minted.value });
  try {
    const before = {};
    const p = s.agent.waitForMint(SEAL_ID, { before, pollIntervalMs: 5, timeoutMs: 5_000 });
    setTimeout(() => { minted.value = true; }, 60);
    assert.equal(await p, 42n);
    await assert.rejects(
      s.agent.waitForRunning(SEAL_ID, { before, pollIntervalMs: 5, timeoutMs: 5_000 }),
      /failed — insufficient balance/,
    );
  } finally {
    s.server.close();
  }
});

test('a mint that never lands tells of the sandbox that was refused too', async () => {
  const detail = stageDocFactory([
    { phase: 'failed', mint_stage: { state: 'submitted', at: T1 }, storage_stage: { state: 'confirmed', at: T1 }, container_stage: { state: 'failed', at: T2, reason: 'insufficient balance' } },
  ]);
  const s = await fakeAttestor({ detail, deployments: stageDocFactory([[]]), minted: () => false });
  try {
    await assert.rejects(
      s.agent.waitForMint(SEAL_ID, { before: {}, pollIntervalMs: 5, timeoutMs: 60 }),
      /not minted within 60ms; its sandbox was refused: insufficient balance/,
    );
  } finally {
    s.server.close();
  }
});

test('a stage freshly failed while waiting still fails the wait', async () => {
  const detail = stageDocFactory([
    { phase: 'failed', mint_stage: { state: 'not_started' }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'not_started' } },
    { phase: 'failed', mint_stage: { state: 'failed', at: T1, reason: 'registerWithSeal reverted: seal already registered' }, storage_stage: { state: 'confirmed', at: OLD }, container_stage: { state: 'not_started' } },
  ]);
  const s = await fakeAttestor({ detail, deployments: stageDocFactory([[{ seal_id: SEAL_ID, phase: 'failed' }]]), minted: () => false });
  try {
    await assert.rejects(
      s.agent.waitForMint(SEAL_ID, { pollIntervalMs: 5, timeoutMs: 5_000 }),
      /failed — registerWithSeal reverted: seal already registered/,
    );
  } finally {
    s.server.close();
  }
});

test('waitForMint: a container that failed first does not end it, the mint beside it does; a mint that failed still does', async () => {
  const NO_ROOM = 'the sandbox provider has no room for another sandbox right now';
  const row = (mint) => ({ phase: 'failed', mint_stage: mint, storage_stage: { state: 'submitted', at: T1 }, container_stage: { state: 'failed', at: T1, reason: NO_ROOM } });
  const none = stageDocFactory([[]]);
  const before = { storage: { state: 'not_started' }, mint: { state: 'not_started' }, container: { state: 'not_started' } };
  let polls = 0;
  const detail = { next: () => { polls += 1; return row({ state: polls > 2 ? 'submitted' : 'not_started' }); } };
  const s = await fakeAttestor({ detail, deployments: none, minted: () => polls >= 4 });
  const f = await fakeAttestor({ detail: stageDocFactory([row({ state: 'failed', at: T1, reason: 'insufficient funds' })]), deployments: none, minted: () => false });
  try {
    assert.equal(await s.agent.waitForMint(SEAL_ID, { before, pollIntervalMs: 5, timeoutMs: 5_000 }), 42n);
    assert.ok(polls >= 4);
    await assert.rejects(f.agent.waitForMint(SEAL_ID, { before, pollIntervalMs: 5, timeoutMs: 5_000 }), /failed — insufficient funds/);
  } finally {
    s.server.close();
    f.server.close();
  }
});
