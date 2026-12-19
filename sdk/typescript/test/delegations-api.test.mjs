import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-api-xdg';

const { AgentDNA, parseDelegationRecord } = await import('../dist/index.js');
const { createSessionLogin, memoryLoginStore, signOutThisDevice, signOutEverywhere } = await import('../dist/browser.js');

const OWNER = privateKeyToAccount('0x' + 'ab'.repeat(32));
const DOMAIN = { chainId: 16602, contract: '0x' + 'aa'.repeat(20) };
const ADDRESSES = {
  agenticID: DOMAIN.contract,
  teeDataVerifier: '0x' + '01'.repeat(20),
  verifiedFeedback: '0x' + '02'.repeat(20),
};
const now = Math.floor(Date.now() / 1000);

async function login() {
  return createSessionLogin({
    provider: {
      async request(args) {
        if (args.method === 'eth_requestAccounts') return [OWNER.address];
        const typed = JSON.parse(args.params[1]);
        return OWNER.signTypedData({ domain: typed.domain, types: typed.types, primaryType: typed.primaryType, message: typed.message });
      },
    },
    domain: DOMAIN,
    now,
  });
}

function mockAttestor(revokedRows = []) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      const signer = req.headers['x-auth-message']
        ? getAddress(await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] }))
        : null;
      seen.push({ method: req.method, url: req.url, body, signer, record: req.headers['x-delegation-record'], delegationSig: req.headers['x-delegation-signature'] });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (url.pathname === '/config') return json(200, { chain_id: DOMAIN.chainId, console_origins: ['https://console.example'] });
      if (req.method === 'GET' && url.pathname === '/delegations') {
        return json(200, {
          delegations: [
            { ...DELEGATION_ROW, kind: 'session', state: 'active' },
            { ...DELEGATION_ROW, kind: 'operator', id: '0x' + 'ee'.repeat(32), state: 'revoked', revoked_at: 1765000000 },
            ...revokedRows,
          ],
        });
      }
      if (req.method === 'POST' && url.pathname === '/delegations/revoke') return json(200, { revoked: 1 });
      if (req.method === 'GET' && url.pathname === '/delegations/revoked') {
        return json(200, { owner: OWNER.address, revoked: ['0x' + 'ee'.repeat(32)], session_cutoff: now });
      }
      if (req.method === 'POST' && url.pathname === '/delegations/revoke-all') return json(200, { revoked: 2 });
      res.writeHead(404).end('{}');
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

const DELEGATION_ROW = {
  owner: OWNER.address,
  holder: '0x' + '55'.repeat(20),
  kind: 'session',
  agents: [],
  permissions: ['status', 'start', 'stop'],
  expires_at: now + 3600,
  issued_at: now,
  id: '0x' + 'dd'.repeat(32),
};

function agAt(port, session) {
  const config = {
    attestorUrl: `http://127.0.0.1:${port}`,
    addresses: ADDRESSES,
    ...(session ? { delegation: { record: session.record, signature: session.signature, holderKey: session.holderKey } } : { account: OWNER }),
  };
  return new AgentDNA(config);
}

test('sign out this device: holder-signed revoke of its own record, then the key is forgotten', async () => {
  const s = await mockAttestor();
  try {
    const session = await login();
    const ag = agAt(s.port, session);
    const store = memoryLoginStore();
    await store.save(session);
    await signOutThisDevice(store, (login) => ag.delegations.revoke(login));
    const revoke = s.seen.find((r) => r.url === '/delegations/revoke');
    assert.ok(revoke, 'no revoke request reached the attestor');
    assert.equal(revoke.signer, getAddress(session.holder));
    assert.equal(JSON.parse(revoke.body).id, session.record.id);
    assert.ok(revoke.record && revoke.delegationSig, 'the record headers ride the revoke');
    const record = parseDelegationRecord(JSON.parse(Buffer.from(revoke.record, 'base64').toString('utf8')));
    assert.equal(record.id, session.record.id);
    assert.equal(await store.load(), null);
  } finally {
    s.server.close();
  }
});

test('revokeAll(sessions) is wallet-signed by the owner', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, null);
    const store = memoryLoginStore();
    const session = await login();
    await store.save(session);
    await signOutEverywhere(store, () => ag.delegations.revokeAll({ kind: 'session' }));
    const revokeAll = s.seen.find((r) => r.url === '/delegations/revoke-all');
    assert.ok(revokeAll);
    assert.equal(revokeAll.signer, getAddress(OWNER.address));
    assert.equal(revokeAll.record, undefined);
    assert.equal(await store.load(), null);
  } finally {
    s.server.close();
  }
});

test('revokeAll refuses under the login alone: it is the owner wallet that signs', async () => {
  const s = await mockAttestor();
  try {
    const session = await login();
    const ag = agAt(s.port, session);
    await assert.rejects(ag.delegations.revokeAll({ kind: 'session' }), /never delegate/);
    assert.equal(s.seen.some((r) => r.url === '/delegations/revoke-all'), false);
  } finally {
    s.server.close();
  }
});

test('list parses the logins and operators the attestor has seen, with state', async () => {
  const s = await mockAttestor();
  try {
    const session = await login();
    const ag = agAt(s.port, session);
    const listed = await ag.delegations.list();
    assert.equal(s.seen.find((r) => r.url.startsWith('/delegations?owner=')).url.includes(OWNER.address), true);
    assert.equal(listed.length, 2);
    assert.equal(listed[0].record.kind, 'session');
    assert.equal(listed[0].state, 'active');
    assert.equal(listed[1].record.kind, 'operator');
    assert.equal(listed[1].state, 'revoked');
    assert.equal(listed[1].revokedAt, 1765000000);
  } finally {
    s.server.close();
  }
});

test('list reads when a record was revoked from RFC3339 text as from a unix integer, and sets nothing for any other value', async () => {
  const revoked = (id, revoked_at) => ({ ...DELEGATION_ROW, kind: 'operator', id, state: 'revoked', revoked_at });
  const s = await mockAttestor([
    revoked('0x' + 'bb'.repeat(32), '2025-12-06T05:46:40Z'),
    revoked('0x' + 'cc'.repeat(32), '2025-12-06T05:46:40.500Z'),
    revoked('0x' + 'ce'.repeat(32), '2025-12-06T13:46:40+08:00'),
    revoked('0x' + 'cf'.repeat(32), 'yesterday'),
    revoked('0x' + 'cd'.repeat(32), 0),
    revoked('0x' + 'cb'.repeat(32), -1),
  ]);
  try {
    const listed = await agAt(s.port, await login()).delegations.list();
    assert.deepEqual(
      listed.map((d) => [d.record.id, d.revokedAt]),
      [
        ['0x' + 'dd'.repeat(32), undefined],
        ['0x' + 'ee'.repeat(32), 1765000000],
        ['0x' + 'bb'.repeat(32), 1765000000],
        ['0x' + 'cc'.repeat(32), 1765000000],
        ['0x' + 'ce'.repeat(32), 1765000000],
        ['0x' + 'cf'.repeat(32), undefined],
        ['0x' + 'cd'.repeat(32), undefined],
        ['0x' + 'cb'.repeat(32), undefined],
      ],
    );
  } finally {
    s.server.close();
  }
});

test('list under the login is holder-signed and asks for the record owner', async () => {
  const s = await mockAttestor();
  try {
    const session = await login();
    const ag = agAt(s.port, session);
    await ag.delegations.list();
    const row = s.seen.find((r) => r.url.startsWith('/delegations?owner='));
    assert.equal(row.signer, getAddress(session.holder));
    assert.equal(row.url.includes(OWNER.address), true);
  } finally {
    s.server.close();
  }
});

test('list refuses a row that lists more than 64 agents or one agent twice as it refuses any other malformed row', async () => {
  const sealIds = Array.from({ length: 65 }, (_, i) => '0x' + 'cd'.repeat(31) + i.toString(16).padStart(2, '0'));
  const twice = '0x' + 'ab'.repeat(32);
  for (const [name, row] of [
    ['65 distinct agents', { ...DELEGATION_ROW, kind: 'operator', state: 'active', agents: sealIds }],
    ['one agent listed twice', { ...DELEGATION_ROW, kind: 'operator', state: 'active', agents: [twice, twice] }],
    ['one agent listed twice in two spellings', { ...DELEGATION_ROW, kind: 'operator', state: 'active', agents: [twice, '0x' + 'AB'.repeat(32)] }],
    ['an agent id that is not 32-byte hex, for comparison', { ...DELEGATION_ROW, state: 'active', agents: ['0x1234'] }],
  ]) {
    const s = await mockAttestor([row]);
    try {
      await assert.rejects(agAt(s.port, await login()).delegations.list(), { name: 'Error', message: 'malformed_record: the delegation record is not well formed' }, name);
    } finally {
      s.server.close();
    }
  }
});

test("the shared vectors' in-scope and out-of-scope seal ids decide agent scope", async () => {
  const { checkDelegationRules } = await import('../dist/index.js');
  const { readFile } = await import('node:fs/promises');
  const VECTORS = JSON.parse(await readFile(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));
  const owner = VECTORS.agents.in_scope === undefined ? OWNER.address : VECTORS.cases[1].record.owner;
  const holder = getAddress(VECTORS.cases[1].record.holder);
  const inScope = VECTORS.agents.in_scope;
  const outOfScope = VECTORS.agents.out_of_scope;
  const agentSeal = '0x' + '77'.repeat(20);
  const base = {
    owner, holder, kind: 'operator',
    agents: [inScope],
    permissions: ['status'],
    expires_at: VECTORS.now + 3600, issued_at: VECTORS.now,
    id: '0x' + '44'.repeat(32),
  };
  const verdicts = {
    inScope: checkDelegationRules(base, holder, inScope, agentSeal, owner, 0, 'status', VECTORS.now, () => false),
    outOfScope: checkDelegationRules(base, holder, outOfScope, agentSeal, owner, 0, 'status', VECTORS.now, () => false),
  };
  assert.deepEqual(verdicts.inScope, { allow: true });
  assert.deepEqual(verdicts.outOfScope, { allow: false, refusal: 'agent_out_of_scope' });
});

test("the revoked-id list reads /delegations/revoked from the attestor", async () => {
  const s = await mockAttestor();
  try {
    const session = await login();
    const ag = agAt(s.port, session);
    const since = now - 60;
    const revoked = await ag.delegations.revoked(since);
    const row = s.seen.find((r) => r.url.startsWith('/delegations/revoked'));
    assert.ok(row);
    assert.equal(row.url, `/delegations/revoked?owner=${OWNER.address}&since=${since}`);
    assert.equal(row.signer, null, 'the revoked pull is public and unsigned');
    assert.deepEqual(revoked.ids, ['0x' + 'ee'.repeat(32)]);
  } finally {
    s.server.close();
  }
});
