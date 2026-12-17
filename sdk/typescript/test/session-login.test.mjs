import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createWalletClient, getAddress, hashTypedData, http, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/session-login-xdg';

const { SESSION_MAX_SECONDS, SESSION_PRESET, checkDelegation, verifyDelegationSignature, delegationTypedData, parseDelegationRecord } =
  await import('../dist/index.js');
const L = () => import('../dist/browser.js');

const OWNER_KEY = '0x' + 'ab'.repeat(32);
const OWNER = privateKeyToAccount(OWNER_KEY);
const DOMAIN = { chainId: 16602, contract: '0x' + 'aa'.repeat(20) };
const AGENT_SEAL_ID = '0x' + '02'.repeat(32);
const AGENT_SEAL = '0x' + '03'.repeat(20);
const now = Math.floor(Date.now() / 1000);

function mockProvider() {
  const calls = [];
  return {
    calls,
    provider: {
      async request(args) {
        calls.push(args.method);
        if (args.method === 'eth_requestAccounts') return [OWNER.address];
        if (args.method === 'eth_signTypedData_v4') {
          const typed = JSON.parse(args.params[1]);
          return OWNER.signTypedData({ domain: typed.domain, types: typed.types, primaryType: typed.primaryType, message: typed.message });
        }
        throw new Error('unexpected method ' + args.method);
      },
    },
  };
}

function mockAttestor(register) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body, headers: req.headers });
      const row = register == null ? null : JSON.parse(body).record;
      if (register === 'refused') {
        res.writeHead(403, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: 'the owner of this record has no deployment' }));
      }
      if (register === 'owner_has_no_deployment' || register === 'other_code') {
        res.writeHead(403, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: { code: register === 'owner_has_no_deployment' ? 'owner_has_no_deployment' : 'owner_not_live_owner', message: 'the owner of this record has no deployment' } }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ...row, revoked: false, revoked_at: null, first_seen: 't', last_seen: 't', state: 'active' }));
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

test('createSessionLogin registers the login right after the wallet signs it', async () => {
  const { createSessionLogin } = await L();
  const s = await mockAttestor('ok');
  try {
    const { provider, calls } = mockProvider();
    const login = await createSessionLogin({ provider, domain: DOMAIN, now, attestorUrl: `http://127.0.0.1:${s.port}` });
    assert.deepEqual(s.seen.map((r) => `${r.method} ${r.url}`), ['POST /delegations']);
    assert.equal(s.seen[0].body, JSON.stringify({ record: login.record, signature: login.signature }));
    for (const h of ['x-auth-message', 'x-auth-signature', 'x-delegation-record', 'x-delegation-signature']) {
      assert.equal(s.seen[0].headers[h], undefined, h);
    }
    assert.deepEqual(calls, ['eth_requestAccounts', 'eth_signTypedData_v4']);
    assert.equal(login.registered, true);
  } finally {
    s.server.close();
  }
});

test('a login made without an attestor is not registered anywhere', async () => {
  const { createSessionLogin } = await L();
  const login = await createSessionLogin({ provider: mockProvider().provider, domain: DOMAIN, now });
  assert.equal(login.registered, false);
});

test('a first-time owner the attestor answers owner_has_no_deployment gets the login back, unregistered', async () => {
  const { createSessionLogin } = await L();
  const s = await mockAttestor('owner_has_no_deployment');
  try {
    const { provider, calls } = mockProvider();
    const login = await createSessionLogin({ provider, domain: DOMAIN, now, attestorUrl: `http://127.0.0.1:${s.port}` });
    assert.equal(login.registered, false);
    assert.equal(s.seen.map((r) => `${r.method} ${r.url}`).join(','), 'POST /delegations');
    assert.equal(s.seen[0].body, JSON.stringify({ record: login.record, signature: login.signature }));
    assert.deepEqual(calls, ['eth_requestAccounts', 'eth_signTypedData_v4']);
    assert.equal((await verifyDelegationSignature(parseDelegationRecord(login.record), login.signature, DOMAIN)).allow, true);
  } finally {
    s.server.close();
  }
});

test('createSessionLogin refuses when the attestor does not take the registration', async () => {
  const { createSessionLogin } = await L();
  const s = await mockAttestor('refused');
  try {
    const { provider } = mockProvider();
    await assert.rejects(
      createSessionLogin({ provider, domain: DOMAIN, now, attestorUrl: `http://127.0.0.1:${s.port}` }),
      /HTTP 403.*no deployment/,
    );
  } finally {
    s.server.close();
  }
  const coded = await mockAttestor('other_code');
  try {
    const { provider } = mockProvider();
    await assert.rejects(
      createSessionLogin({ provider, domain: DOMAIN, now, attestorUrl: `http://127.0.0.1:${coded.port}` }),
      /HTTP 403.*owner_not_live_owner/,
    );
  } finally {
    coded.server.close();
  }
});

test('a login record passes the PR 1 check and carries a wallet signature', async () => {
  const { createSessionLogin } = await L();
  const { provider } = mockProvider();
  const login = await createSessionLogin({ provider, domain: DOMAIN, now });
  const record = parseDelegationRecord(login.record);
  assert.equal(getAddress(record.holder), getAddress(login.holder));
  assert.equal(getAddress(record.owner), getAddress(OWNER.address));
  assert.equal(record.kind, 'session');
  assert.deepEqual(record.agents, []);
  assert.deepEqual(record.permissions, [...SESSION_PRESET]);
  assert.match(record.id, /^0x[0-9a-fA-F]{64}$/);
  assert.ok(record.expires_at > record.issued_at && record.expires_at <= record.issued_at + SESSION_MAX_SECONDS);
  assert.equal(await recoverTypedDataAddress({ ...delegationTypedData(record, DOMAIN), signature: login.signature }), OWNER.address);
  const verdict = await checkDelegation(
    record, login.signature, DOMAIN, login.holder, AGENT_SEAL_ID, AGENT_SEAL, OWNER.address, 0, 'settings',
    now, () => false,
  );
  assert.deepEqual(verdict, { allow: true });
  assert.equal((await verifyDelegationSignature(record, login.signature, DOMAIN)).allow, true);
  assert.equal(privateKeyToAccount(login.holderKey).address, login.holder);
});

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

test('a wallet that takes the domain fields from the EIP712Domain type it is sent, as MetaMask does, signs a login that verifies', async () => {
  const { createSessionLogin } = await L();
  const login = await createSessionLogin({ provider: metamaskProvider(), domain: DOMAIN, now });
  assert.equal((await verifyDelegationSignature(parseDelegationRecord(login.record), login.signature, DOMAIN)).allow, true);
});

test('asking for more than 7 days refuses before the wallet is asked', async () => {
  const { createSessionLogin, SessionLoginRefusedError } = await L();
  const { provider, calls } = mockProvider();
  await assert.rejects(
    createSessionLogin({ provider, domain: DOMAIN, now, durationSec: SESSION_MAX_SECONDS + 1 }),
    (e) => e instanceof SessionLoginRefusedError && e.code === 'session_expires_beyond_seven_days',
  );
  assert.deepEqual(calls, []);
});

test('a permission outside the session preset refuses before the wallet is asked', async () => {
  const { createSessionLogin, SessionLoginRefusedError } = await L();
  const { provider, calls } = mockProvider();
  await assert.rejects(
    createSessionLogin({ provider, domain: DOMAIN, now, permissions: ['status', 'recreate'] }),
    (e) => e instanceof SessionLoginRefusedError && e.code === 'outside_session_preset',
  );
  assert.deepEqual(calls, []);
});

test('a zero and a negative duration refuse before the wallet is asked', async () => {
  const { createSessionLogin, SessionLoginRefusedError } = await L();
  const { provider, calls } = mockProvider();
  await assert.rejects(createSessionLogin({ provider, domain: DOMAIN, now, durationSec: 0 }), (e) => e instanceof SessionLoginRefusedError);
  await assert.rejects(createSessionLogin({ provider, domain: DOMAIN, now, durationSec: -60 }), (e) => e instanceof SessionLoginRefusedError);
  assert.deepEqual(calls, []);
});

test('a viem-shaped wallet client can sign the record instead of an EIP-1193 provider', async () => {
  const { createSessionLogin } = await L();
  const login = await createSessionLogin({
    walletClient: { signTypedData: async (args) => OWNER.signTypedData(args) },
    owner: OWNER.address,
    domain: DOMAIN,
    now,
  });
  const record = parseDelegationRecord(login.record);
  assert.equal(await recoverTypedDataAddress({ ...delegationTypedData(record, DOMAIN), signature: login.signature }), OWNER.address);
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

test('a viem walletClient with a local account signs a login with no owner given, and no RPC call is made', async () => {
  const { createSessionLogin } = await L();
  const rpc = [];
  const restore = refuseRpcToWalletClient(rpc);
  try {
    const walletClient = createWalletClient({ account: privateKeyToAccount('0x' + 'ef'.repeat(32)), transport: http('http://127.0.0.1:1') });
    const login = await createSessionLogin({ walletClient, domain: DOMAIN, now });
    const record = parseDelegationRecord(login.record);
    assert.equal(getAddress(record.owner), getAddress(walletClient.account.address));
    assert.equal(
      getAddress(await recoverTypedDataAddress({ ...delegationTypedData(record, DOMAIN), signature: login.signature })),
      getAddress(walletClient.account.address),
    );
    assert.deepEqual(rpc, []);
  } finally {
    restore();
  }
});

test('a viem walletClient with a local account signs for an owner equal to that account, and asks its RPC for any other owner', async () => {
  const { createSessionLogin } = await L();
  const rpc = [];
  const restore = refuseRpcToWalletClient(rpc);
  try {
    const walletClient = createWalletClient({ account: privateKeyToAccount('0x' + 'ef'.repeat(32)), transport: http('http://127.0.0.1:1') });
    const login = await createSessionLogin({ walletClient, owner: walletClient.account.address, domain: DOMAIN, now });
    assert.equal(getAddress(parseDelegationRecord(login.record).owner), getAddress(walletClient.account.address));
    assert.deepEqual(rpc, []);
    await assert.rejects(createSessionLogin({ walletClient, owner: OWNER.address, domain: DOMAIN, now }), /JSON-RPC call/);
    assert.equal(rpc.length, 1);
  } finally {
    restore();
  }
});

test('the in-memory store round-trips a login and clears it', async () => {
  const { createSessionLogin, memoryLoginStore } = await L();
  const { provider } = mockProvider();
  const login = await createSessionLogin({ provider, domain: DOMAIN, now });
  const store = memoryLoginStore();
  await store.save(login);
  const back = await store.load();
  assert.deepEqual(back.record, login.record);
  assert.equal(back.signature, login.signature);
  assert.equal(back.holderKey, login.holderKey);
  await store.clear();
  assert.equal(await store.load(), null);
});

test('the localStorage store keeps a login under the given key', async () => {
  const { createSessionLogin, localStorageLoginStore } = await L();
  const { provider } = mockProvider();
  const login = await createSessionLogin({ provider, domain: DOMAIN, now });
  const data = new Map();
  globalThis.localStorage = {
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => data.set(k, String(v)),
    removeItem: (k) => data.delete(k),
  };
  try {
    const store = localStorageLoginStore('console-login');
    await store.save(login);
    const back = await store.load();
    assert.equal(back.holderKey, login.holderKey);
    assert.equal(data.get('console-login').includes(login.holderKey), true);
    await store.clear();
    assert.equal(await store.load(), null);
    assert.equal(data.has('console-login'), false);
  } finally {
    delete globalThis.localStorage;
  }
});

test('a stored login whose key does not match its holder is refused', async () => {
  const { createSessionLogin, memoryLoginStore } = await L();
  const { provider } = mockProvider();
  const login = await createSessionLogin({ provider, domain: DOMAIN, now });
  const store = memoryLoginStore();
  await store.save({ ...login, holderKey: '0x' + 'cd'.repeat(32) });
  await assert.rejects(store.load(), /holder/);
});
