import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AgentApi } from '../dist/AgenticID.js';
import { deployWithInference } from '../dist/cli/inference.js';
import { inferenceProvider } from '../dist/Providers.js';

const SEAL = `0x${'5e'.repeat(32)}`;
const OLD = '2026-12-19T10:00:00Z';
const T1 = '2026-12-19T11:00:00Z';
const T2 = '2026-12-19T12:00:00Z';
const AGENT_SEAL = `0x${'a5'.repeat(20)}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fakeAttestor(doc, rows, opts = {}) {
  const server = http.createServer((req, res) => {
    if (req.url === `/deployment/${SEAL}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ phase: doc.container_stage?.state === 'failed' ? 'failed' : 'deployed', ...doc }));
      return;
    }
    if (req.url?.startsWith('/deployments')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(rows));
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const api = new AgentApi({
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: {},
    publicClient: {
      getChainId: async () => 16602,
      readContract: async ({ functionName }) => {
        if (functionName === 'getAgentIdBySealId') return opts.minted?.() ?? 0n;
        if (functionName === 'getAgentSeal') return AGENT_SEAL.toUpperCase();
        throw new Error(`unstubbed read: ${functionName}`);
      },
    },
  });
  api.attestor = {
    isRuntimeOperator: async () => false,
    deploy: async () => ({ seal_id: SEAL, agent_seal_addr: AGENT_SEAL }),
    retry: async (p) => { await p.beforeWrite?.(); },
  };
  return { server, api };
}

const NOT_STARTED = { state: 'not_started' };

test("deploy wait:'minted' throws at once with the reason when storage fails while the wallet signs", async () => {
  const doc = { storage_stage: NOT_STARTED, mint_stage: NOT_STARTED, container_stage: NOT_STARTED };
  const s = await fakeAttestor(doc, []);
  s.api.credentials = {
    setModelKey: async () => {
      doc.storage_stage = { state: 'failed', at: T1, reason: 'storage upload refused: 0G storage unreachable' };
      await sleep(80);
      return { version: 1, valueHash: '0x1' };
    },
    resyncModelKey: async () => 'in_sync',
  };
  try {
    await assert.rejects(
      s.api.deploy({ sandbox: { apiKey: 'sk-1' } }, { wait: 'minted', preflight: false, timeoutMs: 20_000, pollIntervalMs: 10 }),
      /failed — storage upload refused: 0G storage unreachable/,
    );
  } finally {
    s.server.close();
  }
});

test("deploy wait:'running' throws at once with the reason when the container fails while the wallet signs after the mint", async () => {
  const doc = { storage_stage: NOT_STARTED, mint_stage: NOT_STARTED, container_stage: NOT_STARTED };
  let sets = 0;
  const s = await fakeAttestor(doc, [{ seal_id: SEAL, phase: 'deployed' }], { minted: () => sets > 0 });
  s.api.credentials = {
    setModelKey: async () => {
      sets += 1;
      if (sets === 1) {
        doc.storage_stage = { state: 'confirmed', at: T1 };
        throw new Error('attestor has no credential sets');
      }
      doc.container_stage = { state: 'failed', at: T2, reason: 'sandbox boot failed: image pull denied' };
      await sleep(80);
      return { version: 1, valueHash: '0x1' };
    },
    resyncModelKey: async () => 'in_sync',
  };
  try {
    await assert.rejects(
      s.api.deploy({ sandbox: { apiKey: 'sk-1' } }, { wait: 'running', preflight: false, timeoutMs: 20_000, pollIntervalMs: 10 }),
      /failed — sandbox boot failed: image pull denied/,
    );
  } finally {
    s.server.close();
  }
});

test('the interactive retry wait throws at once with the reason when the re-run stage fails while the wallet signs', async () => {
  const { retryMintRecovery } = await import('../dist/cli/commands/interactive.js');
  assert.equal(typeof retryMintRecovery, 'function');
  const doc = {
    storage_stage: { state: 'failed', at: OLD, reason: 'storage upload refused: bucket sealed' },
    mint_stage: NOT_STARTED,
    container_stage: NOT_STARTED,
  };
  const s = await fakeAttestor(doc, []);
  s.api.credentials = {
    setModelKey: async () => {
      doc.storage_stage = { state: 'failed', at: T1, reason: 'storage upload refused: 0G storage unreachable' };
      await sleep(80);
      return { version: 1, valueHash: '0x1' };
    },
  };
  try {
    await assert.rejects(
      retryMintRecovery(s.api, SEAL, { apiKey: 'sk-1' }),
      /failed — storage upload refused: 0G storage unreachable/,
    );
  } finally {
    s.server.close();
  }
});

test("deployWithInference hands the wait the reading deploy took before the request", async () => {
  const doc = { storage_stage: NOT_STARTED, mint_stage: NOT_STARTED, container_stage: NOT_STARTED };
  const s = await fakeAttestor(doc, []);
  Object.assign(s.api, {
    refreshProviders: async () => [inferenceProvider('0g-compute')],
    assertProviderSupported: async () => {},
  });
  s.api.credentials = {
    setModelKey: async () => {
      doc.storage_stage = { state: 'failed', at: T1, reason: 'storage upload refused: 0G storage unreachable' };
      await sleep(80);
      return { version: 1, valueHash: '0x1' };
    },
    resyncModelKey: async () => 'in_sync',
  };
  const realWaitForMint = s.api.waitForMint.bind(s.api);
  const seen = [];
  s.api.waitForMint = (seal, o) => {
    seen.push(o?.before);
    return realWaitForMint(seal, { ...o, timeoutMs: 400, pollIntervalMs: 10 });
  };
  const ag = { agent: s.api, credentials: { setModelKey: async () => ({ version: 1, valueHash: '0x1' }) } };
  try {
    await assert.rejects(
      deployWithInference(ag, { name: 't', provider: '0g-compute', model: 'm', provision: true, apiKey: 'sk-1' }),
      /failed — storage upload refused: 0G storage unreachable/,
    );
    assert.ok(typeof seen[0] === 'object', 'the wait was given the reading deploy took before the request');
  } finally {
    s.server.close();
  }
});
