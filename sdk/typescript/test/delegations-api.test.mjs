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

function mockAttestor() {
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
          records: [
            { record: { ...DELEGATION_ROW, kind: 'session' }, state: 'active' },
            { record: { ...DELEGATION_ROW, kind: 'operator', id: '0x' + 'ee'.repeat(32) }, state: 'revoked', revoked_at: 1765000000 },
          ],
        });
      }
      if (req.method === 'POST' && url.pathname === '/delegations/revoke') return json(200, { revoked: 1 });
      if (req.method === 'POST' && url.pathname === '/delegations/revoke-sessions') return json(200, { revoked: 2 });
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

test('revoke-sessions is wallet-signed by the owner', async () => {
  const s = await mockAttestor();
  try {
    const ag = agAt(s.port, null);
    const store = memoryLoginStore();
    const session = await login();
    await store.save(session);
    await signOutEverywhere(store, () => ag.delegations.revokeSessions());
    const revokeAll = s.seen.find((r) => r.url === '/delegations/revoke-sessions');
    assert.ok(revokeAll);
    assert.equal(revokeAll.signer, getAddress(OWNER.address));
    assert.equal(revokeAll.record, undefined);
    assert.equal(await store.load(), null);
  } finally {
    s.server.close();
  }
});

test('revoke-sessions refuses under the login alone: it is the owner wallet that signs', async () => {
  const s = await mockAttestor();
  try {
    const session = await login();
    const ag = agAt(s.port, session);
    await assert.rejects(ag.delegations.revokeSessions(), /never delegate/);
    assert.equal(s.seen.some((r) => r.url === '/delegations/revoke-sessions'), false);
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
