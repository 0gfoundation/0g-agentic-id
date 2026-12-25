import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';
import { AgentApi } from '../dist/AgenticID.js';
import { keccak256, toBytes } from 'viem';
import { signServeProof } from '../dist/ServeProof.js';
import { taskHashOf } from '../dist/taskHash.js';

const AGENTIC_ID = '0x00000000000000000000000000000000000000A9';
const REGISTRY = '0x00000000000000000000000000000000000000F7';
const OWNER = '0x00000000000000000000000000000000000000E1';
const SEAL_ID = `0x${'5e'.repeat(32)}`;
const agentSeal = privateKeyToAccount(`0x${'a1'.repeat(32)}`);
const impostor = privateKeyToAccount(`0x${'b2'.repeat(32)}`);
const UNREACHABLE_CARD = 'http://127.0.0.1:1/card.json';

async function proofHeader({ agentId, signer, body, age = 0 }) {
  const now = BigInt(Math.floor(Date.now() / 1000) - age);
  const taskHash = taskHashOf({ method: 'GET', uri: '/hello', reqBodyHash: keccak256(toBytes('')), respBodyHash: keccak256(toBytes(body)), statusCode: 200 });
  const params = {
    chainId: 16602n, verifyingContract: AGENTIC_ID, validator: REGISTRY, submitter: OWNER,
    agentId, timestamp: now, deadline: now + 3600n,
    taskHash, dataHashes: [], frameworkHash: `0x${'22'.repeat(32)}`,
  };
  const proof = await signServeProof(params, (hash) => signer.sign({ hash }));
  const env = {
    agent_id: String(agentId), submitter: OWNER, timestamp: Number(now), deadline: Number(now + 3600n),
    task_hash: params.taskHash, data_hashes: [], framework_hash: params.frameworkHash, validator: REGISTRY,
  };
  return `${proof.signature}.${Buffer.from(JSON.stringify(env)).toString('base64url')}`;
}

const helloOf = (base) => JSON.stringify({ agent: OWNER, owner: OWNER, public_url: base, services: [], routes: [{ prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false }] });

async function stub({ helloAgentId = 61n, helloSigner = agentSeal, cardServed = false, hello } = {}) {
  const seen = [];
  const reads = [];
  const server = http.createServer(async (req, res) => {
    seen.push(req.url);
    const base = `http://127.0.0.1:${server.address().port}`;
    if (req.url === '/hello') {
      if (hello) { await hello(res, base); return; }
      const body = helloOf(base);
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Agent-Proof': await proofHeader({ agentId: helloAgentId, signer: helloSigner, body }) });
      res.end(body);
      return;
    }
    if (req.url === `/deployment/${SEAL_ID}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ phase: 'running', agent_card: { url: `${base}/hello` } }));
      return;
    }
    if (req.url === '/_seal/auth') {
      seen.push(req.headers['x-auth-message'].split(':')[1]);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ token: 'tok' }));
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
    chain: { id: 16602 },
    addresses: { agenticID: AGENTIC_ID, verifiedFeedback: REGISTRY },
    publicClient: {
      getChainId: async () => 16602,
      readContract: async ({ functionName }) => {
        reads.push(functionName);
        if (functionName === 'tokenURI') return cardServed ? `${base}/card.json` : UNREACHABLE_CARD;
        if (functionName === 'getSealId') return SEAL_ID;
        if (functionName === 'getAgentSeal') return agentSeal.address;
        throw new Error(`unstubbed read: ${functionName}`);
      },
    },
    walletClient: { signMessage: async () => `0x${'cd'.repeat(65)}` },
    account: { address: OWNER },
  };
  return { server, base, seen, reads, agent: new AgentApi(ctx) };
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

async function withStub(opts, run) {
  const s = await stub(opts);
  try {
    await run(s);
  } finally {
    s.server.close();
  }
}

test('a known URL opens the agent with one /hello and its two on-chain facts, and says which they were', () => withStub({}, async (s) => {
  const c = await s.agent.client(61n, { known: { url: `${s.base}/hello` } });
  assert.deepEqual(s.seen, ['/hello']);
  assert.deepEqual([...s.reads].sort(), ['getAgentSeal', 'getSealId']);
  assert.deepEqual(c.identity, { sealId: SEAL_ID, agentSeal: agentSeal.address });
  assert.equal(c.base, s.base);
  assert.equal(typeof c.chat, 'function');
}));

test('a known URL with its facts opens the agent and signs the owner in without a chain read', () => withStub({}, async (s) => {
  const c = await s.agent.client(61n, { known: { url: s.base, sealId: SEAL_ID, agentSeal: agentSeal.address } });
  await c.fetch('/v1/models');
  assert.deepEqual(s.reads, []);
  assert.deepEqual(s.seen, ['/hello', '/_seal/auth', SEAL_ID, '/v1/models']);
}));

test('kept seals of another agent under the same id are both read again', () => withStub({}, async (s) => {
  const c = await s.agent.client(61n, { known: { url: s.base, sealId: `0x${'4d'.repeat(32)}`, agentSeal: impostor.address } });
  assert.deepEqual([...s.reads].sort(), ['getAgentSeal', 'getSealId']);
  assert.deepEqual(c.identity, { sealId: SEAL_ID, agentSeal: agentSeal.address });
}));

for (const [what, opts] of [['another agent', { helloAgentId: 62n }], ['another key', { helloSigner: impostor }]]) {
  test(`a known URL signed by ${what} is not used: the chain decides`, () => withStub({ cardServed: true, ...opts }, async (s) => {
    const c = await s.agent.client(61n, { known: { url: s.base } });
    assert.ok(s.reads.includes('tokenURI'));
    assert.ok(s.seen.includes('/card.json'));
    assert.equal(c.identity, undefined);
  }));
}

test('a known URL that does not answer rejects at once, without asking the chain for another', () => withStub({ cardServed: true }, async (s) => {
  await assert.rejects(() => s.agent.client(61n, { known: { url: 'http://127.0.0.1:1' } }), /agent 61: http:\/\/127\.0\.0\.1:1 did not answer/);
  assert.ok(!s.reads.includes('tokenURI'));
}));

const AGENT_URL = 'https://8080-agent.example';

const HOSTS = {
  'passes the agent\'s /hello on': async (res) => {
    const body = helloOf(AGENT_URL);
    res.writeHead(200, { 'X-Agent-Proof': await proofHeader({ agentId: 61n, signer: agentSeal, body }) }).end(body);
  },
  'kept a /hello the agent signed 59 minutes ago': async (res) => {
    const body = helloOf(AGENT_URL);
    res.writeHead(200, { 'X-Agent-Proof': await proofHeader({ agentId: 61n, signer: agentSeal, body, age: 3540 }) }).end(body);
  },
  'puts its own body under the agent\'s signature': async (res, base) => {
    res.writeHead(200, { 'X-Agent-Proof': await proofHeader({ agentId: 61n, signer: agentSeal, body: helloOf(AGENT_URL) }) }).end(helloOf(base));
  },
  'names no address': async (res) => {
    const body = JSON.stringify({ services: [], routes: [] });
    res.writeHead(200, { 'X-Agent-Proof': await proofHeader({ agentId: 61n, signer: agentSeal, body }) }).end(body);
  },
};

for (const [what, hello] of Object.entries(HOSTS)) {
  for (const seals of [{}, { sealId: SEAL_ID, agentSeal: agentSeal.address }]) {
    test(`a known URL whose host ${what} is not used${seals.sealId ? ', with kept seals' : ''}`, () => withStub({ cardServed: true, hello }, async (s) => {
      const c = await s.agent.client(61n, { known: { url: s.base, ...seals } });
      assert.equal(c.identity, undefined);
      assert.ok(s.reads.includes('tokenURI'));
    }));
  }

  test(`the attestor's URL is refused when its host ${what}`, () => withStub({ hello }, async (s) => {
    await assert.rejects(() => s.agent.client(61n), /did not prove itself/);
    assert.ok(!s.seen.includes('/_seal/auth'));
  }));
}

test('a known URL that redirects /hello to the agent is not used', () => withStub({ cardServed: true }, async (agent) => {
  await withStub({ cardServed: true, hello: async (res) => { res.writeHead(302, { Location: `${agent.base}/hello` }).end(); } }, async (s) => {
    const c = await s.agent.client(61n, { known: { url: s.base } });
    assert.equal(c.identity, undefined);
  });
}));
