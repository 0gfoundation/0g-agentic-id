import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { recoverMessageAddress, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { CredentialsApi, OwnerWalletRequiredError, credentialSetTypes, CREDENTIALS_DOMAIN_NAME, CREDENTIALS_DOMAIN_VERSION } from '../dist/index.js';
import { credOp, renderPending, urlWord } from '../dist/cli/credentials.js';

const SEAL_PUB = '0x024e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e';
const SEAL_ID = '0x0fb3604de692a0a2ceae1d9e655d0dc28a8a81340534df4ba5c9a66a375f7c8f';
const CHAIN_ID = 16602;
const CONTRACT = '0x5BB5000000000000000000000000000000000001';
const owner = privateKeyToAccount('0x' + '11'.repeat(32));
const holder = privateKeyToAccount('0x' + '22'.repeat(32));
const stranger = privateKeyToAccount('0x' + '33'.repeat(32));
const domain = { name: CREDENTIALS_DOMAIN_NAME, version: CREDENTIALS_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT };
const github = { name: 'github', value: 'a token', hosts: ['api.github.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }] };

async function backend({ phase = 'running', knowsLogins = true, skipped = {} } = {}) {
  const requests = [], loaded = [];
  let stored = { version: 0, owner_epoch: 5, document: null };
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', async () => {
      const { pathname } = new URL(req.url, 'http://x');
      const json = (status, answer) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(answer)); };
      if (pathname.startsWith('/deployment/')) return json(200, { phase, url: `http://127.0.0.1:${server.address().port}` });
      const signer = await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] });
      requests.push({ what: `${req.method} ${pathname}`, signer, record: Object.keys(req.headers).filter((h) => /delegation/.test(h)).length > 0 });
      if (req.method === 'GET') return json(200, stored);
      const isAgent = pathname.startsWith('/_seal/');
      if (isAgent && !knowsLogins && signer !== owner.address) return json(401, { message: 'not the owner' });
      if (pathname === '/_seal/credentials/disconnect') return json(200, { revoked: true });
      const doc = pathname === '/credentials' ? JSON.parse(body).document : JSON.parse(body);
      const setSigner = await recoverTypedDataAddress({ domain, types: credentialSetTypes, primaryType: 'CredentialSet', signature: doc.signature,
        message: { sealId: doc.set.seal_id, ownerEpoch: BigInt(doc.set.owner_epoch), version: BigInt(doc.set.version), entries: doc.set.entries.map((e) => ({ name: e.name, defHash: e.def_hash })) } });
      if (setSigner !== owner.address) return json(403, { code: 'owner_signature_required' });
      if (!isAgent) stored = { version: doc.set.version, owner_epoch: doc.set.owner_epoch, document: doc };
      else loaded.push(doc.set.entries.map((e) => e.name));
      return json(200, { version: doc.set.version, skipped });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { requests, loaded, close: () => server.close(), url: `http://127.0.0.1:${server.address().port}` };
}

function walletOf(account) {
  const asked = [];
  return { asked, account, walletClient: {
    signMessage: ({ message }) => { asked.push('message'); return account.signMessage({ message }); },
    signTypedData: (typed) => { asked.push(typed.primaryType); return account.signTypedData(typed); },
  } };
}

function underLogin(url, permissions = ['credentials']) {
  const now = Math.floor(Date.now() / 1000);
  const ctx = { attestorUrl: url, chain: { id: CHAIN_ID }, addresses: { agenticID: CONTRACT },
    delegation: { account: holder, signature: '0x' + '00'.repeat(65), record: { owner: owner.address, holder: holder.address, kind: 'session', agents: [], permissions, issued_at: now, expires_at: now + 3600, id: '0x' + 'ab'.repeat(32) } } };
  return new CredentialsApi(ctx, { agentSealPubkey: async () => SEAL_PUB, modelKeyBinding: async () => ({ route_hash: '0x' + 'cd'.repeat(32) }) });
}

const KEY = 'k'.repeat(44);
const nothing = async () => {};
const withGithub = (c) => c.put(SEAL_ID, [github], { baseVersion: 0, wallet: walletOf(owner) });
const withModelKey = (c) => c.setModelKey(SEAL_ID, '0g-compute', KEY, { wallet: walletOf(owner) });
const WRITES = [
  ['put', nothing, (c, wallet) => c.put(SEAL_ID, [github], { baseVersion: 0, wallet })],
  ['setAllowReveal', withGithub, (c, wallet) => c.setAllowReveal(SEAL_ID, 'github', true, { wallet })],
  ['remove', withGithub, (c, wallet) => c.remove(SEAL_ID, 'github', { wallet })],
  ['setModelKey', nothing, (c, wallet) => c.setModelKey(SEAL_ID, '0g-compute', KEY, { wallet })],
  ['setModelKey of a new agent', nothing, (c, wallet) => c.setModelKey(SEAL_ID, '0g-compute', KEY, { newAgent: true, push: false, wallet })],
  ['removeModelKey', withModelKey, (c, wallet) => c.removeModelKey(SEAL_ID, '0g-compute', { wallet })],
];

for (const [what, prepare, write] of WRITES) {
  test(`under a login, ${what} asks the owner's wallet for the set alone`, async () => {
    const b = await backend(), c = underLogin(b.url), wallet = walletOf(owner);
    try {
      await prepare(c);
      const before = b.requests.length;
      await write(c, wallet);
      assert.deepEqual(wallet.asked, ['CredentialSet']);
      assert.ok(b.requests.slice(before).some((r) => r.what === 'POST /credentials'));
      for (const r of b.requests) assert.deepEqual([r.what, r.signer, r.record], [r.what, holder.address, true]);
    } finally { b.close(); }
  });

  test(`under a login, ${what} wants the owner's wallet, and sends nothing without it`, async () => {
    const b = await backend(), c = underLogin(b.url), other = walletOf(stranger);
    try {
      await prepare(c);
      const before = b.requests.length;
      await assert.rejects(write(c, undefined), OwnerWalletRequiredError);
      await assert.rejects(write(c, other), /a set is signed by the owner/);
      assert.deepEqual([other.asked, b.requests.length], [[], before]);
    } finally { b.close(); }
  });
}

test('a login that may not touch credentials writes no set, whoever signs it', async () => {
  const b = await backend();
  try {
    const wallet = walletOf(owner);
    await assert.rejects(underLogin(b.url, ['status']).put(SEAL_ID, [github], { baseVersion: 0, wallet }), /credentials permission/);
    assert.deepEqual([wallet.asked, b.requests], [[], []]);
  } finally { b.close(); }
});

const sent = (b, what) => b.requests.filter((r) => r.what === what);
const using = async (kind, work) => {
  const b = await backend(kind);
  try { await work(b, underLogin(b.url)); } finally { b.close(); }
};

for (const [what, prepare, write] of WRITES.filter(([name]) => !name.includes('new agent'))) {
  test(`${what} can be stored alone, and handed to the running agent afterwards by the login`, () => using({}, async (b, c) => {
    await prepare(c);
    const before = b.loaded.length, wallet = walletOf(owner);
    const alone = Object.create(c, { });
    const put = { put: (id, entries, o) => c.put(id, entries, { ...o, push: false }), setAllowReveal: (id, n, a, o) => c.setAllowReveal(id, n, a, { ...o, push: false }),
      remove: (id, n, o) => c.remove(id, n, { ...o, push: false }), setModelKey: (id, p, k, o) => c.setModelKey(id, p, k, { ...o, push: false }), removeModelKey: (id, p, o) => c.removeModelKey(id, p, { ...o, push: false }) };
    await write(Object.assign(alone, put), wallet);
    assert.equal(b.loaded.length, before);
    assert.deepEqual(await c.apply(SEAL_ID), { applied: true, skipped: {} });
    assert.deepEqual([b.loaded.length, wallet.asked], [before + 1, ['CredentialSet']]);
    assert.ok(sent(b, 'POST /_seal/credentials').every((r) => r.signer === holder.address && r.record));
  }));
}

test('an agent from before logins refuses the hand-over of a login, which is told, and takes it from the wallet', () => using({ knowsLogins: false }, async (b, c) => {
  const wallet = walletOf(owner);
  const out = await c.put(SEAL_ID, [github], { baseVersion: 0, wallet });
  assert.deepEqual([out.version, out.applied], [1, false]);
  assert.match(out.pushWarning, /HTTP 401/);
  await assert.rejects(c.apply(SEAL_ID), (e) => e.status === 401);
  assert.deepEqual(b.loaded, []);
  assert.deepEqual(await c.apply(SEAL_ID, { wallet }), { applied: true, skipped: {} });
  assert.deepEqual([wallet.asked, b.loaded], [['CredentialSet', 'message'], [['github']]]);
  assert.deepEqual(sent(b, 'POST /_seal/credentials').at(-1), { what: 'POST /_seal/credentials', signer: owner.address, record: false });
  await assert.rejects(c.apply(SEAL_ID, { wallet: walletOf(stranger) }), /a set is signed by the owner/);
}));

test('what the agent left out is told with its reason', () => using({ skipped: { github: 'no signer' } }, async (b, c) => {
  const wallet = walletOf(owner);
  assert.deepEqual((await c.put(SEAL_ID, [github], { baseVersion: 0, wallet })).skipped, { github: 'no signer' });
  assert.deepEqual(await c.apply(SEAL_ID), { applied: true, skipped: { github: 'no signer' } });
  const lines = [];
  await credOp({ credentials: { get: (id) => c.get(id), put: (id, entries, o) => c.put(id, entries, { ...o, wallet }) } }, SEAL_ID, ['set', 'github', 'preset=github'], { json: false, out: (l) => lines.push(l), secret: async () => 'v' });
  assert.ok(lines.includes('stored, but the running agent left it out: no signer'), lines.join('|'));
}));

test('an agent that does not run is not asked: it loads the set at its next start', () => using({ phase: 'stopped' }, async (b, c) => {
  assert.deepEqual(await c.apply(SEAL_ID), { applied: false, skipped: {} });
  await c.put(SEAL_ID, [github], { baseVersion: 0, wallet: walletOf(owner) });
  assert.deepEqual([await c.apply(SEAL_ID), b.loaded], [{ applied: false, skipped: {} }, []]);
}));

test('a connection is disconnected by the login and removed with one signature', () => using({}, async (b, c) => {
  await withGithub(c);
  const wallet = walletOf(owner);
  const out = await c.disconnect(SEAL_ID, 'github', { wallet, push: false });
  assert.deepEqual([out.removed, out.revoked, wallet.asked, sent(b, 'POST /_seal/credentials/disconnect').length], [true, true, ['CredentialSet'], 1]);
  assert.equal((await c.disconnect(SEAL_ID, 'github')).removed, false);
  const before = b.requests.length;
  await assert.rejects(c.disconnect(SEAL_ID, 'github', { wallet: walletOf(stranger) }), /a set is signed by the owner/);
  assert.equal(b.requests.length, before);
}));

test('the first key of an agent asks once under a login, also when a set is there already', () => using({}, async (b, c) => {
  await withGithub(c);
  const wallet = walletOf(owner);
  await c.setModelKey(SEAL_ID, '0g-compute', KEY, { newAgent: true, push: false, wallet });
  assert.deepEqual([wallet.asked, (await c.get(SEAL_ID)).definitions.map((d) => d.name)], [['CredentialSet'], ['github', 'model.0g-compute']]);
}));

test('a URL from an agent is one word in any shell', () => {
  const plain = /^"https:\/\/[A-Za-z0-9.-]+(:\d+)?(\/([A-Za-z0-9\-._~:/?&=+,;@]|%[0-9A-Fa-f]{2})*)?"$/;
  for (const raw of ["https://m.example/a\\';id;#", 'https://m.example/?a&calc.exe&', "https://m.example/?x='|calc;'", 'https://m.example/$(id)`id`!!', 'https://m.example/?p=%USERNAME%&q=%4', 'https://m.example/\u201d;id', 'https://b\u00fccher.example/\u00fc']) {
    assert.match(urlWord(raw), plain, raw);
  }
  assert.equal(urlWord('https://mcp.linear.app/mcp?a=1&b=%20x'), '"https://mcp.linear.app/mcp?a=1&b=%20x"');
  for (const raw of [undefined, '', 'http://m.example/', 'https://a:b@m.example/', 'javascript:alert(1)', 'https://[::1]/x']) assert.equal(urlWord(raw), '<mcp-url>', String(raw));
});

test('the lines offered for a request hold nothing of the agent that a shell could read', () => {
  const ask = (more) => ({ auth_req_id: '0x1234567890', facts: {}, reason: '', status: 'pending', expires_at: 0, ...more });
  const lines = renderPending([ask({ op: 'login', name: 'linear', params: { url: 'https://m.example/$(id)' } }), ask({ op: 'add', name: 'x', params: { preset: '$(id)' } }), ask({ op: 'add', name: 'y', params: { preset: 'github' } })]);
  const answers = lines.filter((l) => l.includes('answer:')).join('\n');
  assert.ok(!answers.includes('$('), answers);
  assert.match(answers, /connect linear "https:\/\/m\.example\/%24%28id%29"/);
  assert.match(answers, /set x …/);
  assert.match(answers, /set y preset=github/);
});
