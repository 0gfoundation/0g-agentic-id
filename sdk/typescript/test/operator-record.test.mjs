import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { createWalletClient, getAddress, hashTypedData, http, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/operator-record-xdg';

const { AgentDNA, delegationTypedData, parseDelegationRecord } = await import('../dist/index.js');
const VECTORS = JSON.parse(readFileSync(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));

const REGISTER_ROUTE = VECTORS.wire.routes.find((r) => r.name === 'register') ?? {
  name: 'register',
  method: 'POST',
  path: '/delegations',
  auth_message_format: null,
  body: {
    record: {
      owner: '0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A',
      holder: '0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7',
      kind: 'session',
      agents: [],
      permissions: ['status', 'session', 'logs', 'settings', 'credentials', 'merge', 'start', 'stop'],
      expires_at: 1766369800,
      issued_at: 1765851400,
      id: '0x1111111111111111111111111111111111111111111111111111111111111101',
    },
    signature: '0x137d22d113326ae12f0773f5af009c91e981d051ce120d408bfe60bb883e84ad19cd7d6cc2ddca7c555bd4a712b4a9176c6af43b2490eedb1f02e3330e08e88c1b',
  },
  headers: {},
  response: {
    agents: [],
    expires_at: 1766369800,
    first_seen: '2025-12-16T03:16:40Z',
    holder: '0x0efa4839adfae39e34f93673028efb33af0b0cf7',
    id: '0x1111111111111111111111111111111111111111111111111111111111111101',
    issued_at: 1765851400,
    kind: 'session',
    last_seen: '2025-12-16T03:16:40Z',
    owner: '0xbd897102a8c2ae0d883f51648eea5f17bbef819a',
    permissions: ['status', 'session', 'logs', 'settings', 'credentials', 'merge', 'start', 'stop'],
    revoked: false,
    revoked_at: null,
    state: 'active',
  },
};

const OWNER = privateKeyToAccount('0x' + 'ab'.repeat(32));
const OTHER = privateKeyToAccount('0x' + 'cd'.repeat(32));
const DOMAIN = { chainId: 16602, contract: '0x' + 'aa'.repeat(20) };
const VECTOR_DOMAIN = { chainId: VECTORS.domain.chain_id, contract: VECTORS.domain.verifying_contract };
const ADDRESSES = {
  agenticID: DOMAIN.contract,
  teeDataVerifier: '0x' + '01'.repeat(20),
  verifiedFeedback: '0x' + '02'.repeat(20),
};
const SEALS = [
  { seal: '0x' + '11'.repeat(32), agentSeal: '0x' + '21'.repeat(20) },
  { seal: '0x' + '12'.repeat(32), agentSeal: '0x' + '22'.repeat(20) },
];
const HOLDER = '0x' + '77'.repeat(20);
const now = Math.floor(Date.now() / 1000);

function mockProvider({ signer = OWNER } = {}) {
  const calls = [];
  return {
    calls,
    provider: {
      async request(args) {
        calls.push({ method: args.method, params: args.params });
        if (args.method === 'eth_requestAccounts') return [OWNER.address];
        if (args.method === 'eth_signTypedData_v4') {
          const typed = JSON.parse(args.params[1]);
          return signer.signTypedData({ domain: typed.domain, types: typed.types, primaryType: typed.primaryType, message: typed.message });
        }
        throw new Error('unexpected method ' + args.method);
      },
    },
  };
}

function metamaskProvider() {
  return {
    async request(args) {
      if (args.method === 'eth_requestAccounts') return [OWNER.address];
      if (args.method === 'eth_signTypedData_v4') {
        const typed = JSON.parse(args.params[1]);
        const types = { EIP712Domain: [], ...typed.types };
        return OWNER.sign({ hash: hashTypedData({ domain: typed.domain, types, primaryType: typed.primaryType, message: typed.message }) });
      }
      throw new Error('unexpected method ' + args.method);
    },
  };
}

test('a wallet that takes the domain fields from the EIP712Domain type it is sent, as MetaMask does, signs an operator record that verifies and is registered', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor();
  try {
    const out = await createOperatorRecord({
      attestorUrl: base(s.port), provider: metamaskProvider(), domain: DOMAIN, holder: HOLDER,
      agents: [SEALS[0].seal], permissions: ['start'], now,
    });
    assert.equal(getAddress(await recoverTypedDataAddress({ ...delegationTypedData(out.record, DOMAIN), signature: out.signature })), OWNER.address);
    assert.deepEqual(s.seen.map((r) => `${r.method} ${r.path}`), [`GET /deployment/${SEALS[0].seal}`, 'POST /delegations']);
    assert.equal(s.seen[1].body, JSON.stringify({ record: out.record, signature: out.signature }));
  } finally {
    s.server.close();
  }
});

function refuseRpcToWalletClient(rpc) {
  const original = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url.startsWith('http://127.0.0.1:1')) {
      rpc.push(url);
      return Promise.reject(new Error('the walletClient was asked for a JSON-RPC call'));
    }
    return original(input, init);
  };
  return () => {
    globalThis.fetch = original;
  };
}

test('a viem walletClient with a local account issues an operator record with no owner given, and no RPC call is made', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor();
  const rpc = [];
  const restore = refuseRpcToWalletClient(rpc);
  try {
    const walletClient = createWalletClient({ account: privateKeyToAccount('0x' + 'ef'.repeat(32)), transport: http('http://127.0.0.1:1') });
    const out = await createOperatorRecord({
      attestorUrl: base(s.port), walletClient, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now,
    });
    const owner = getAddress(walletClient.account.address);
    assert.equal(getAddress(out.record.owner), owner);
    assert.equal(getAddress(await recoverTypedDataAddress({ ...delegationTypedData(out.record, DOMAIN), signature: out.signature })), owner);
    assert.deepEqual(rpc, []);
    assert.deepEqual(s.seen.map((r) => `${r.method} ${r.path}`), [`GET /deployment/${SEALS[0].seal}`, 'POST /delegations']);
    const again = await createOperatorRecord({
      attestorUrl: base(s.port), walletClient, owner: walletClient.account.address, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now,
    });
    assert.equal(getAddress(again.record.owner), owner);
    assert.deepEqual(rpc, []);
    await assert.rejects(
      createOperatorRecord({ attestorUrl: base(s.port), walletClient, owner: OWNER.address, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now }),
      /JSON-RPC call/,
    );
    assert.equal(rpc.length, 1);
  } finally {
    restore();
    s.server.close();
  }
});

function mockAttestor(opts = {}) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, path: url.pathname, body, headers: req.headers });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      const row = opts.anyAgent ? { seal: url.pathname.slice('/deployment/'.length), agentSeal: SEALS[0].agentSeal } : SEALS.find((s) => url.pathname === `/deployment/${s.seal}`);
      if (row && req.method === 'GET') {
        return json(200, opts.deployment ? opts.deployment(row) : { seal_id: row.seal, agent_seal_addr: row.agentSeal, owner: OWNER.address, agent_id: 7, phase: 'running' });
      }
      if (req.method === 'POST' && url.pathname === '/delegations') {
        if (opts.register) return json(opts.register.code, opts.register.body);
        const { record } = JSON.parse(body);
        return json(200, {
          ...record,
          owner: record.owner.toLowerCase(),
          holder: record.holder.toLowerCase(),
          revoked: false,
          revoked_at: null,
          first_seen: '2025-12-17T00:00:00Z',
          last_seen: '2025-12-17T00:00:00Z',
          state: 'active',
        });
      }
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

const base = (port) => `http://127.0.0.1:${port}`;
const POSTED_HEADERS = ['x-auth-message', 'x-auth-signature', 'x-delegation-record', 'x-delegation-signature'];

test('createOperatorRecord asks the wallet for one signature, then registers the record', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor();
  try {
    const { provider, calls } = mockProvider();
    const out = await createOperatorRecord({
      attestorUrl: base(s.port), provider, domain: DOMAIN, holder: HOLDER,
      agents: [SEALS[1].seal, SEALS[0].seal], permissions: ['start', 'logs'], expiresAt: now + 86400, now,
    });
    assert.deepEqual(calls.map((c) => c.method), ['eth_requestAccounts', 'eth_signTypedData_v4']);
    assert.deepEqual(out, { record: parseDelegationRecord(out.record), signature: out.signature });
    const record = out.record;
    assert.equal(record.kind, 'operator');
    assert.equal(getAddress(record.owner), OWNER.address);
    assert.equal(getAddress(record.holder), HOLDER);
    assert.deepEqual(record.agents, [SEALS[1].seal, SEALS[0].seal]);
    assert.deepEqual(record.permissions, ['start', 'logs']);
    assert.equal(record.issued_at, now);
    assert.equal(record.expires_at, now + 86400);
    assert.match(record.id, /^0x[0-9a-f]{64}$/);
    assert.equal(calls[1].params[0], OWNER.address);
    const typed = JSON.parse(calls[1].params[1]);
    const expected = JSON.parse(JSON.stringify(delegationTypedData(record, DOMAIN), (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
    assert.deepEqual(typed, {
      ...expected,
      types: {
        EIP712Domain: [
          { name: 'name', type: 'string' },
          { name: 'version', type: 'string' },
          { name: 'chainId', type: 'uint256' },
          { name: 'verifyingContract', type: 'address' },
        ],
        ...expected.types,
      },
    });
    assert.equal(getAddress(await recoverTypedDataAddress({ ...delegationTypedData(record, DOMAIN), signature: out.signature })), OWNER.address);
    assert.deepEqual(s.seen.map((r) => `${r.method} ${r.path}`), [
      `GET /deployment/${SEALS[1].seal}`,
      `GET /deployment/${SEALS[0].seal}`,
      'POST /delegations',
    ]);
    const post = s.seen[2];
    assert.equal(post.body, JSON.stringify({ record, signature: out.signature }));
    for (const h of POSTED_HEADERS) assert.equal(post.headers[h], undefined, h);
  } finally {
    s.server.close();
  }
});

test('createOperatorRecord is in the Node entry too and takes a walletClient: no expiry means 0, two records get two ids', async () => {
  const node = await import('../dist/index.js');
  assert.equal(typeof node.createOperatorRecord, 'function');
  const s = await mockAttestor();
  try {
    const walletClient = { signTypedData: (args) => OWNER.signTypedData(args) };
    const common = { attestorUrl: base(s.port), walletClient, owner: OWNER.address, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['status'], now };
    const first = await node.createOperatorRecord(common);
    const second = await node.createOperatorRecord(common);
    assert.equal(first.record.expires_at, 0);
    assert.notEqual(first.record.id, second.record.id);
    assert.equal(s.seen.filter((r) => r.method === 'POST').length, 2);
  } finally {
    s.server.close();
  }
});

test("createOperatorRecord refuses before the wallet is asked: no agents, a permission outside operator_allowed, a holder that is a listed agent's agentSeal, an unknown agent, a past expiry", async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor();
  try {
    const { provider, calls } = mockProvider();
    const common = { attestorUrl: base(s.port), provider, domain: DOMAIN, holder: HOLDER, now };
    const refused = (opts, re) => assert.rejects(createOperatorRecord({ ...common, ...opts }), re, JSON.stringify(opts));
    await refused({ agents: [], permissions: ['start'] }, /at least one agent/);
    for (const name of ['credentials', 'recreate', 'retry', 'owner', '']) {
      await refused({ agents: [SEALS[0].seal], permissions: ['start', name] }, new RegExp(`permission.*${name || '""'}`));
    }
    await refused({ agents: [SEALS[0].seal, SEALS[1].seal], permissions: ['start'], holder: SEALS[1].agentSeal }, /agentSeal/);
    await refused({ agents: [SEALS[0].seal, '0x' + 'ff'.repeat(32)], permissions: ['start'] }, /HTTP 404/);
    await refused({ agents: [SEALS[0].seal], permissions: ['start'], expiresAt: now - 1 }, /expiresAt/);
    await refused({ agents: [SEALS[0].seal], permissions: ['start'], expiresAt: 1.5 }, /expiresAt/);
    await refused({ agents: [SEALS[0].seal], permissions: ['start'], holder: 'not-an-address' }, /holder/);
    await refused({ agents: ['0x1234'], permissions: ['start'] }, /agents/);
    assert.deepEqual(calls, []);
    assert.equal(s.seen.some((r) => r.method === 'POST'), false);
  } finally {
    s.server.close();
  }
});

test('createOperatorRecord refuses a repeated agent, in either case, and more than 64 agents, before any request or signature', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor();
  try {
    const { provider, calls } = mockProvider();
    const common = { attestorUrl: base(s.port), provider, domain: DOMAIN, holder: HOLDER, permissions: ['start'], now };
    await assert.rejects(
      createOperatorRecord({ ...common, agents: [SEALS[0].seal, SEALS[1].seal, `0x${SEALS[0].seal.slice(2).toUpperCase()}`] }),
      new RegExp(`lists each agent once.*${SEALS[0].seal}`),
    );
    const many = Array.from({ length: 65 }, (_, i) => '0x' + i.toString(16).padStart(2, '0').repeat(32));
    await assert.rejects(createOperatorRecord({ ...common, agents: many }), /at most 64 agents.*65/);
    assert.deepEqual(calls, []);
    assert.deepEqual(s.seen, []);
  } finally {
    s.server.close();
  }
});

test('an operator record takes up to 64 agents', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor({ anyAgent: true });
  try {
    const agents = Array.from({ length: 64 }, (_, i) => '0x' + (i + 1).toString(16).padStart(2, '0').repeat(32));
    const out = await createOperatorRecord({
      attestorUrl: base(s.port), walletClient: { signTypedData: (args) => OWNER.signTypedData(args) }, owner: OWNER.address,
      domain: DOMAIN, holder: HOLDER, agents, permissions: ['start'], now,
    });
    assert.deepEqual(out.record.agents, agents);
    assert.equal(s.seen.filter((r) => r.method === 'GET').length, 64);
    assert.equal(s.seen.filter((r) => r.method === 'POST').length, 1);
  } finally {
    s.server.close();
  }
});

test('a row without an agentSeal address cannot clear the holder: refused, wallet not asked', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor({ deployment: (row) => ({ seal_id: row.seal, owner: OWNER.address, agent_id: null }) });
  try {
    const { provider, calls } = mockProvider();
    await assert.rejects(
      createOperatorRecord({ attestorUrl: base(s.port), provider, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now }),
      /agentSeal/,
    );
    assert.deepEqual(calls, []);
  } finally {
    s.server.close();
  }
});

test('a wallet signature that does not recover to the owner is refused and nothing is registered', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const s = await mockAttestor();
  try {
    const { provider, calls } = mockProvider({ signer: OTHER });
    await assert.rejects(
      createOperatorRecord({ attestorUrl: base(s.port), provider, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now }),
      /owner/,
    );
    assert.deepEqual(calls.map((c) => c.method), ['eth_requestAccounts', 'eth_signTypedData_v4']);
    assert.equal(s.seen.some((r) => r.method === 'POST'), false);
  } finally {
    s.server.close();
  }
});

test('a refused registration, or an answer for another record, rejects the issuance', async () => {
  const { createOperatorRecord } = await import('../dist/browser.js');
  assert.equal(typeof createOperatorRecord, 'function');
  const refused = await mockAttestor({ register: { code: 403, body: { error: 'the owner of this record is not the live owner of every listed agent' } } });
  try {
    const walletClient = { signTypedData: (args) => OWNER.signTypedData(args) };
    const common = { attestorUrl: base(refused.port), walletClient, owner: OWNER.address, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now };
    await assert.rejects(createOperatorRecord(common), /HTTP 403.*not the live owner/);
  } finally {
    refused.server.close();
  }
  const other = await mockAttestor({ register: { code: 200, body: { ...REGISTER_ROUTE.response } } });
  try {
    const walletClient = { signTypedData: (args) => OWNER.signTypedData(args) };
    await assert.rejects(
      createOperatorRecord({ attestorUrl: base(other.port), walletClient, owner: OWNER.address, domain: DOMAIN, holder: HOLDER, agents: [SEALS[0].seal], permissions: ['start'], now }),
      /another record/,
    );
  } finally {
    other.server.close();
  }
});

test('ag.delegations.register posts the vectors register entry byte for byte, with no auth or record headers', async () => {
  assert.equal(REGISTER_ROUTE.method, 'POST');
  assert.equal(REGISTER_ROUTE.path, '/delegations');
  const s = await mockAttestor({ register: { code: 200, body: REGISTER_ROUTE.response } });
  try {
    const ag = new AgentDNA({ attestorUrl: base(s.port), addresses: ADDRESSES, account: OWNER });
    const listed = await ag.delegations.register(REGISTER_ROUTE.body.record, REGISTER_ROUTE.body.signature);
    const post = s.seen.find((r) => r.method === 'POST');
    assert.equal(post.path, '/delegations');
    assert.equal(post.body, JSON.stringify(REGISTER_ROUTE.body));
    for (const h of POSTED_HEADERS) assert.equal(post.headers[h], undefined, h);
    const answered = REGISTER_ROUTE.response;
    assert.deepEqual(listed.record, parseDelegationRecord({
      owner: answered.owner, holder: answered.holder, kind: answered.kind, agents: answered.agents,
      permissions: answered.permissions, expires_at: answered.expires_at, issued_at: answered.issued_at, id: answered.id,
    }));
    assert.equal(listed.state, 'active');
    const sent = JSON.parse(post.body);
    assert.equal(getAddress(await recoverTypedDataAddress({ ...delegationTypedData(parseDelegationRecord(sent.record), VECTOR_DOMAIN), signature: sent.signature })), getAddress(VECTORS.keys.owner));
  } finally {
    s.server.close();
  }
});

test('ag.delegations.register under a login sends no holder signature and no record headers', async () => {
  const { createSessionLogin } = await import('../dist/browser.js');
  const s = await mockAttestor({ register: { code: 200, body: REGISTER_ROUTE.response } });
  try {
    const session = await createSessionLogin({ provider: mockProvider().provider, domain: DOMAIN, now });
    const ag = new AgentDNA({ attestorUrl: base(s.port), addresses: ADDRESSES, delegation: { record: session.record, signature: session.signature, holderKey: session.holderKey } });
    await ag.delegations.register(REGISTER_ROUTE.body.record, REGISTER_ROUTE.body.signature);
    const post = s.seen.find((r) => r.method === 'POST');
    for (const h of POSTED_HEADERS) assert.equal(post.headers[h], undefined, h);
    assert.equal(post.body, JSON.stringify(REGISTER_ROUTE.body));
  } finally {
    s.server.close();
  }
});

test('a refused registration reports the status and the attestor text', async () => {
  const s = await mockAttestor({ register: { code: 403, body: { error: 'the record must be signed by its own owner' } } });
  try {
    const ag = new AgentDNA({ attestorUrl: base(s.port), addresses: ADDRESSES, account: OWNER });
    await assert.rejects(ag.delegations.register(REGISTER_ROUTE.body.record, '0x' + '00'.repeat(65)), /HTTP 403.*signed by its own owner/);
  } finally {
    s.server.close();
  }
});
