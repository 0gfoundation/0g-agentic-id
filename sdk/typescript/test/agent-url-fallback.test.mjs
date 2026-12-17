import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';
import { AgentApi } from '../dist/AgenticID.js';
import { signServeProof } from '../dist/ServeProof.js';

const AGENTIC_ID = '0x00000000000000000000000000000000000000A9';
const REGISTRY = '0x00000000000000000000000000000000000000F7';
const OWNER = '0x00000000000000000000000000000000000000E1';
const SEAL_ID = `0x${'5e'.repeat(32)}`;
const agentSeal = privateKeyToAccount(`0x${'a1'.repeat(32)}`);
const impostor = privateKeyToAccount(`0x${'b2'.repeat(32)}`);
const UNREACHABLE_CARD = 'http://127.0.0.1:1/card.json';

async function proofHeader({ agentId, signer }) {
  const now = BigInt(Math.floor(Date.now() / 1000));
  const params = {
    chainId: 16602n, verifyingContract: AGENTIC_ID, validator: REGISTRY, submitter: OWNER,
    agentId, timestamp: now, deadline: now + 3600n,
    taskHash: `0x${'11'.repeat(32)}`, dataHashes: [], frameworkHash: `0x${'22'.repeat(32)}`,
  };
  const proof = await signServeProof(params, (hash) => signer.sign({ hash }));
  const env = {
    agent_id: String(agentId), submitter: OWNER, timestamp: Number(now), deadline: Number(now + 3600n),
    task_hash: params.taskHash, data_hashes: [], framework_hash: params.frameworkHash, validator: REGISTRY,
  };
  return `${proof.signature}.${Buffer.from(JSON.stringify(env)).toString('base64url')}`;
}

async function stub({ helloAgentId = 61n, helloSigner = agentSeal, cardServed = false } = {}) {
  const seen = [];
  const header = await proofHeader({ agentId: helloAgentId, signer: helloSigner });
  const server = http.createServer((req, res) => {
    seen.push(req.url);
    const base = `http://127.0.0.1:${server.address().port}`;
    if (req.url === '/hello') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Agent-Proof': header });
      res.end(JSON.stringify({ agent: OWNER, owner: OWNER, services: [], routes: [{ prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false }] }));
      return;
    }
    if (req.url === `/deployment/${SEAL_ID}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ phase: 'running', agent_card: { url: `${base}/hello` } }));
      return;
    }
    if (req.url === '/card.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ url: `${base}/hello` }));
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const ctx = {
    attestorUrl: base,
    addresses: { agenticID: AGENTIC_ID, verifiedFeedback: REGISTRY },
    publicClient: {
      getChainId: async () => 16602,
      readContract: async ({ functionName }) => {
        if (functionName === 'tokenURI') return cardServed ? `${base}/card.json` : UNREACHABLE_CARD;
        if (functionName === 'getSealId') return SEAL_ID;
        if (functionName === 'getAgentSeal') return agentSeal.address;
        throw new Error(`unstubbed read: ${functionName}`);
      },
    },
    walletClient: { signMessage: async () => `0x${'cd'.repeat(65)}` },
    account: { address: OWNER },
  };
  return { server, base, seen, agent: new AgentApi(ctx) };
}

test('an unreadable AgentCard falls back to the attestor URL once /hello proves it is the agent', async () => {
  const s = await stub();
  try {
    const c = await s.agent.client(61n);
    assert.equal(typeof c.chat, 'function');
    assert.ok(s.seen.includes(`/deployment/${SEAL_ID}`));
  } finally {
    s.server.close();
  }
});

test('the attestor URL is refused when /hello is signed as another agent', async () => {
  const s = await stub({ helloAgentId: 62n });
  try {
    await assert.rejects(() => s.agent.client(61n), /signed as agent 62, not 61/);
  } finally {
    s.server.close();
  }
});

test('the attestor URL is refused when /hello is not signed by the on-chain agentSeal', async () => {
  const s = await stub({ helloSigner: impostor });
  try {
    await assert.rejects(() => s.agent.client(61n), /not signed by agent 61's on-chain agentSeal/);
  } finally {
    s.server.close();
  }
});

test('a readable AgentCard decides the URL and the attestor is not asked', async () => {
  const s = await stub({ cardServed: true });
  try {
    const c = await s.agent.client(61n);
    assert.equal(typeof c.chat, 'function');
    assert.ok(!s.seen.includes(`/deployment/${SEAL_ID}`));
  } finally {
    s.server.close();
  }
});
