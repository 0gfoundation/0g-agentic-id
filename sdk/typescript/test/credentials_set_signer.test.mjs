import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { recoverMessageAddress, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { CredentialsApi, definitionOf, OwnerWalletRequiredError, credentialSetTypes, CREDENTIALS_DOMAIN_NAME, CREDENTIALS_DOMAIN_VERSION } from '../dist/index.js';
import { credOp, isSameUrl, renderPending, urlWord } from '../dist/cli/credentials.js';

const SEAL_PUB = '0x024e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e';
const SEAL_ID = '0x0fb3604de692a0a2ceae1d9e655d0dc28a8a81340534df4ba5c9a66a375f7c8f';
const CHAIN_ID = 16602;
const CONTRACT = '0x5BB5000000000000000000000000000000000001';
const owner = privateKeyToAccount('0x' + '11'.repeat(32));
const holder = privateKeyToAccount('0x' + '22'.repeat(32));
const stranger = privateKeyToAccount('0x' + '33'.repeat(32));
const domain = { name: CREDENTIALS_DOMAIN_NAME, version: CREDENTIALS_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT };
const github = { name: 'github', value: 'a token', hosts: ['api.github.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }] };

async function backend({ phase = 'running', knowsLogins = true, skipped = {}, answer = {} } = {}) {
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
      return json(200, { version: doc.set.version, skipped, ...(isAgent ? answer : {}) });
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

test('an address from an agent stands in a line to paste only when no shell reads a sign of it as its own', () => {
  for (const [raw, word] of [['https://mcp.linear.app/mcp', '"https://mcp.linear.app/mcp"'], ['https://M.Example', '"https://m.example/"'], ['https://m.example:8443/a;b,c@d?x=1+2:3', '"https://m.example:8443/a;b,c@d?x=1+2:3"']]) assert.equal(urlWord(raw), word);
  for (const raw of [
    "https://m.example/a\\';id;#", 'https://m.example/?a&calc.exe&', "https://m.example/?x='|calc;'", 'https://m.example/$(id)`id`', 'https://m.example/!!', 'https://m.example/a b', 'https://m.example/”;id',
    'https://m.example/?k=%DEEPSEEK_API_KEY%20', 'https://m.example/?p=%USERNAME%', 'https://m.example/a%20b', 'https://m.example/"', 'https://m.example/^',
    undefined, '', 'http://m.example/', 'https://a:b@m.example/', 'https://a@m.example/', 'javascript:alert(1)', 'https://[::1]/x',
  ]) assert.equal(urlWord(raw), '<mcp-url>', String(raw));
});

test('the lines offered for a request hold nothing of the agent that a shell could read', () => {
  const ask = (more) => ({ auth_req_id: '0x1234567890', facts: {}, reason: '', status: 'pending', expires_at: 0, ...more });
  const login = (url, facts = {}) => ask({ op: 'login', name: 'linear', params: { url }, facts });
  const answers = (requests, stored = new Map()) => renderPending(requests, stored).filter((l) => l.includes('answer:')).map((l) => l.replace(/^ *answer: 0g-agentdna cred \S+ /, '').replace(/ +\(or deny\)$/, ''));
  assert.deepEqual(answers([
    login('https://mcp.linear.app/mcp'), login('https://m.example/$(id)'), login('https://mcp.linear.app/mcp', { source: 'sealed' }),
    ask({ op: 'add', name: 'x', params: { preset: '$(id)' } }), ask({ op: 'add', name: 'y', params: { preset: 'github' } }),
  ]), ['connect linear "https://mcp.linear.app/mcp"', 'connect linear <mcp-url>', 'connect linear', 'set x …', 'set y preset=github']);
});

test('a line offers the address of the agent only for a name nothing is stored under: connecting replaces what is there', async () => {
  const url = 'https://mcp.linear.app/mcp';
  const request = { auth_req_id: '0x1234567890', op: 'login', name: 'linear', params: { url }, facts: {}, reason: '', status: 'pending', expires_at: 0 };
  const said = (stored) => { const lines = renderPending([request], stored); return [lines.at(-1).replace(/^ *answer: 0g-agentdna cred \S+ /, '').replace(/ +\(or deny\)$/, ''), lines.at(-2).trim()]; };
  assert.deepEqual([new Map(), new Map([['linear', url]]), new Map([['linear', 'https://MCP.linear.app/mcp']]), undefined].map((stored) => said(stored)[0]), [`connect linear "${url}"`, 'connect linear', 'connect linear', 'connect linear <mcp-url>']);
  assert.deepEqual(said(new Map([['linear', 'https://mine.example/mcp']])), ['connect linear <mcp-url>', 'linear is connected to https://mine.example/mcp; connecting it to another address replaces that']);
  assert.deepEqual(said(new Map([['linear', '']])), ['deny 0x12345678   (or rm linear first, then connect it)', 'linear is a credential already, not a connection; the request does not change it']);

  const entry = { name: 'linear', hosts: ['mine.example'], positions: [], mcp: { url: 'https://mine.example/mcp' } };
  const run = async (args, { get, pending = [request] }) => {
    const out = [], reads = [];
    const ag = { credentials: { pending: async () => pending, agentUrl: async () => 'https://agent.example', get: async () => { reads.push(1); return get(); } } };
    await credOp(ag, SEAL_ID, args, { json: false, out: (l) => out.push(l), secret: async () => '' }).catch((e) => out.push(e.remedy));
    return [out.join('\n'), reads.length];
  };
  const holds = async () => ({ version: 1, definitions: [entry] });
  for (const args of [['pending'], ['approve', '0x12345678']]) {
    const [text, reads] = await run(args, { get: holds });
    assert.match(text, /connect linear <mcp-url>/);
    assert.equal(text.includes(`connect linear "${url}"`), false);
    assert.equal(reads, 1);
    assert.match((await run(args, { get: async () => { throw new Error('HTTP 503'); } }))[0], /connect linear <mcp-url>/);
    assert.match((await run(args, { get: async () => ({ version: 0, definitions: [] }) }))[0], /connect linear "https:\/\/mcp\.linear\.app\/mcp"/);
  }
  assert.equal((await run(['pending'], { get: holds, pending: [{ ...request, facts: { source: 'sealed' } }] }))[1], 0);
  const plain = { name: 'linear', hosts: ['mine.example'], positions: [] };
  const [text] = await run(['approve', '0x12345678'], { get: async () => ({ version: 1, definitions: [plain] }) });
  assert.match(text, /deny 0x12345678/);
  assert.doesNotMatch(text, /connect linear/);
});

test('a connection is one however its address is written, and keeps its client and scopes', async () => {
  const stored = definitionOf({ name: 'stripe', hosts: ['mcp.stripe.com'], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], mcp: { url: 'https://mcp.stripe.com', client_id: 'mine', scopes: ['read'] } }, '');
  const puts = [], done = [];
  const ag = { credentials: {
    get: async () => ({ version: 1, ownerEpoch: 0, document: null, definitions: [stored] }), put: async (_, entries) => { puts.push(entries.find((e) => e.name === 'stripe').mcp); return { version: 2 }; },
    agentUrl: async () => 'https://agent.example', loaded: async () => ({ version: 1, entries: [] }), connect: async (_, name) => { done.push(name); return { authorizeUrl: 'https://auth.example/x' }; },
  } };
  const connect = (...url) => credOp(ag, SEAL_ID, ['connect', 'stripe', ...url], { json: false, out: () => {}, secret: async () => '' });
  for (const url of [[], ['https://mcp.stripe.com'], ['https://mcp.stripe.com/'], ['https://MCP.stripe.com/']]) await connect(...url);
  assert.deepEqual([puts, done.length], [[], 4]);
  await connect('https://mcp.stripe.com/v2');
  assert.deepEqual(puts, [{ url: 'https://mcp.stripe.com/v2' }]);
  assert.deepEqual([isSameUrl(undefined, undefined), isSameUrl('no url', 'no url'), isSameUrl('no url', 'another'), isSameUrl(undefined, 'https://m.example')], [true, true, false, false]);
});

test('an answer that does not name the set it was given is not taken for a yes', async () => {
  for (const answer of [{ version: undefined }, { version: 1 }, { version: '2' }]) {
    await using({ answer }, async (b, c) => {
      await c.put(SEAL_ID, [github], { baseVersion: 0, push: false, wallet: walletOf(owner) });
      await c.setAllowReveal(SEAL_ID, 'github', true, { push: false, wallet: walletOf(owner) });
      await assert.rejects(c.apply(SEAL_ID), /its answer names version .*, not 2/);
    });
  }
});
