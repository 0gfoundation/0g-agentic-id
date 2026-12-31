import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';

import { privateKeyToAccount } from 'viem/accounts';
import { recoverMessageAddress } from 'viem';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'agent-storage-xdg'));

const mod = () => import('../dist/AgentStorage.js').catch((e) => {
  throw new Error(`dist/AgentStorage.js is missing — red until S1 lands (${e.message})`);
});

const KEY = `0x${'42'.repeat(32)}`;
const ACCOUNT = privateKeyToAccount(KEY);
const SEAL = `0x${'7d'.repeat(32)}`;
const LOWER_SEAL = SEAL.toLowerCase();

const STORAGE_CONFIG = {
  relayer: 'https://relayer.example', chain_id: 16602,
  account_url: 'https://galileo-account-server.0g.ai', signin_domain: 'galileo-account.0g.ai',
  card_micros: 1000000, confirm_url: null,
};

const FULL_ANSWER = {
  account: '01a2aca3-507e-7766-93af-0bffe322d384',
  state: 'active',
  cap_micros: 1000000, used_micros: 120000,
  held_bytes: 5000000, max_bytes: 21474836480,
  paid_until: 1798761600, kept_until: null,
  offers: [{ id: 'off-1', sponsor_id: 'sp-1', cap_micros: 1000000, expires_at: 1798797513 }],
  needed: true,
};

function mockAttestor(handlers) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const raw = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, path: url.pathname, query: url.searchParams, headers: req.headers, raw });
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (req.method === 'GET' && url.pathname === '/config') return json(200, {});
      const h = handlers?.[req.method + ' ' + url.pathname];
      if (h) return h(json, res, { query: url.searchParams, raw });
      res.writeHead(404).end('not found');
    });
  });
  server.unref();
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => resolve({
      server, port: server.address().port, seen: () => seen,
    })));
}

const okAnswer = (json) => json(200, FULL_ANSWER);

let cached = null;
const loadOnce = async () => { cached ??= await mod(); return cached; };
const agAt = async (port) => {
  const { AgentStorage } = await loadOnce();
  return new AgentStorage(
    { attestorUrl: `http://127.0.0.1:${port}`, account: ACCOUNT, walletClient: { signMessage: ({ message }) => ACCOUNT.signMessage({ message }) }, chain: { id: 16602 } },
  );
};

test('status: one request, the wire form comes back as AgentStorage', async () => {
  const a = await mockAttestor({ 'GET /storage/account': okAnswer });
  const ag = await agAt(a.port);
  const s = await ag.status(SEAL);
  assert.equal(s.account, FULL_ANSWER.account);
  assert.equal(s.state, 'active');
  assert.equal(s.capMicros, 1000000);
  assert.equal(s.usedMicros, 120000);
  assert.equal(s.heldBytes, 5000000);
  assert.equal(s.maxBytes, 21474836480);
  assert.equal(s.paidUntil, 1798761600);
  assert.equal(s.keptUntil, null);
  assert.equal(s.offers[0].sponsorId, 'sp-1');
  assert.equal(s.offers[0].expiresAt, 1798797513);
  assert.equal(s.needed, true);
  assert.equal(a.seen().length, 1, 'one request only (no /config)');
  a.server.close();
});

test('status: signed as /settings is, over AgenticID.Storage.v1:…:read', async () => {
  const a = await mockAttestor({ 'GET /storage/account': okAnswer });
  const ag = await agAt(a.port);
  await ag.status(SEAL);
  const req = a.seen().find((r) => r.path === '/storage/account');
  const message = req.headers['x-auth-message'];
  const m = /^AgenticID\.Storage\.v1:(0x[0-9a-f]{64}):(\d{10}):read$/.exec(message);
  assert.ok(m, `the message is the contract's shape: ${message}`);
  assert.equal(m[1], LOWER_SEAL);
  assert.ok(Math.abs(Number(m[2]) - Math.floor(Date.now() / 1000)) <= 300);
  assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), ACCOUNT.address);
  a.server.close();
});

test('open and accept: the seal id in the body, accept-<offer id> signed', async () => {
  const a = await mockAttestor({ 'POST /storage/account': okAnswer, 'POST /storage/account/accept': okAnswer });
  const ag = await agAt(a.port);
  await ag.open(SEAL);
  let req = a.seen().find((r) => r.method === 'POST' && r.path === '/storage/account');
  assert.deepEqual(JSON.parse(req.raw), { seal_id: LOWER_SEAL });
  assert.match(req.headers['x-auth-message'], /:open$/);
  await ag.accept(SEAL, 'off-1');
  req = a.seen().find((r) => r.path === '/storage/account/accept');
  assert.deepEqual(JSON.parse(req.raw), { seal_id: LOWER_SEAL, sponsorship: 'off-1' });
  assert.match(req.headers['x-auth-message'], /:accept-off-1$/);
  a.server.close();
});

test('a state the SDK does not know stays the word it is', async () => {
  const a = await mockAttestor({ 'GET /storage/account': (json) => json(200, { ...FULL_ANSWER, state: 'pausing' }) });
  const ag = await agAt(a.port);
  assert.equal((await ag.status(SEAL)).state, 'pausing');
  a.server.close();
});

test('each refusal: the class, the fields, the attestor\'s sentence', async () => {
  const { StorageCardMissingError, StorageRefusedError, AgentStorageError, StorageCardRefusedError } = await loadOnce();
  const refuse = (code, fields = {}) => (json) => json(
    { storage_card_missing: 402, storage_refused: 402, wallet_signature_needed: 403, no_such_offer: 404, storage_busy: 409, storage_not_ready: 503, storage_unavailable: 503, storage_off: 404, card_refused: 409 }[code],
    { error: { code, message: `the ${code} sentence` }, ...fields },
  );
  const a = await mockAttestor({ 'GET /storage/account': refuse('storage_card_missing', { state: 'other' }) });
  const ag = await agAt(a.port);
  const missing = await ag.status(SEAL).then(() => null, (e) => e);
  assert.ok(missing instanceof StorageCardMissingError);
  assert.equal(missing.state, 'other');
  assert.equal(missing.message, 'the storage_card_missing sentence');
  a.server.close();

  const b = await mockAttestor({ 'GET /storage/account': refuse('storage_refused', { reason: 'sponsor_cap', resets_at: 1798761600, whose: 'own' }) });
  const agB = await agAt(b.port);
  const refused = await agB.status(SEAL).then(() => null, (e) => e);
  assert.ok(refused instanceof StorageRefusedError);
  assert.equal(refused.reason, 'sponsor_cap');
  assert.equal(refused.resetsAt, 1798761600);
  assert.equal(refused.whose, 'own');
  assert.equal(refused.message, 'the storage_refused sentence');
  b.server.close();

  const c = await mockAttestor({ 'GET /storage/account': refuse('storage_refused', { reason: 'runway', resets_at: null, whose: SEAL }) });
  const agC = await agAt(c.port);
  const cloned = await agC.status(SEAL).then(() => null, (e) => e);
  assert.equal(cloned.whose, SEAL);
  c.server.close();

  for (const code of ['wallet_signature_needed', 'no_such_offer', 'storage_busy', 'storage_not_ready', 'storage_unavailable', 'storage_off']) {
    const s = await mockAttestor({ 'GET /storage/account': refuse(code) });
    const e = await (await agAt(s.port)).status(SEAL).then(() => null, (err) => err);
    assert.ok(e instanceof AgentStorageError, `${code} is an AgentStorageError`);
    assert.equal(e.code, code);
    s.server.close();
  }

  const d = await mockAttestor({ 'POST /storage/account/accept': refuse('card_refused', { reason: 'sponsor_unfunded', storage: FULL_ANSWER }) });
  const card = await (await agAt(d.port)).accept(SEAL, 'off-1').then(() => null, (e) => e);
  assert.ok(card instanceof StorageCardRefusedError);
  assert.equal(card.reason, 'sponsor_unfunded');
  assert.equal(card.storage.account, FULL_ANSWER.account);
  assert.equal(card.storage.state, 'active');
  d.server.close();
});

test('an older attestor (404 without a code) reads as storage_off', async () => {
  const { AgentStorageError } = await loadOnce();
  const a = await mockAttestor({ 'GET /storage/account': (json) => json(404, { error: { message: 'not found here' } }) });
  const e = await (await agAt(a.port)).status(SEAL).then(() => null, (err) => err);
  assert.ok(e instanceof AgentStorageError);
  assert.equal(e.code, 'storage_off');
  a.server.close();
});

test('a 503 is tried again as other calls are; a 409 is final', async () => {
  let flaky = 2;
  let hits = 0;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      hits++;
      const url = new URL(req.url, 'http://x');
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (req.method === 'GET' && url.pathname === '/config') return json(200, {});
      if (req.method === 'GET' && url.pathname === '/storage/account') {
        if (flaky-- > 0) return json(503, { error: { code: 'storage_unavailable', message: 'retry me' } });
        return json(200, FULL_ANSWER);
      }
      res.writeHead(404).end();
    });
  });
  server.unref();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ok = await (await agAt(server.address().port)).status(SEAL);
  assert.equal(ok.state, 'active');
  assert.equal(hits, 3, 'two 503 answers, then the good one');
  server.close();

  let busyHits = 0;
  const busy = createServer((req, res) => {
    req.on('end', () => {
      busyHits++;
      res.writeHead(409, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'storage_busy', message: 'busy' } }));
    });
    req.resume();
  });
  busy.unref();
  await new Promise((r) => busy.listen(0, '127.0.0.1', r));
  const agBusy = await agAt(busy.address().port);
  await assert.rejects(() => agBusy.status(SEAL));
  assert.equal(busyHits, 1, 'a 409 is not retried');
  busy.close();
});

test('a login with the settings permission may read; its holder signs and its record rides', async () => {
  const holder = privateKeyToAccount(`0x${'43'.repeat(32)}`);
  const a = await mockAttestor({ 'GET /storage/account': okAnswer });
  const { AgentStorage } = await loadOnce();
  const ctx = {
    attestorUrl: `http://127.0.0.1:${a.port}`,
    delegation: {
      record: {
        owner: ACCOUNT.address, holder: holder.address, id: `0x${'01'.repeat(32)}`, kind: 'session',
        permissions: ['settings'], agents: [], issued_at: 1, expires_at: 99,
      },
      signature: `0x${'02'.repeat(65)}`,
      account: holder,
    },
  };
  const ag = new AgentStorage({ ...ctx, attestorUrl: `http://127.0.0.1:${a.port}` });
  const s = await ag.status(SEAL);
  assert.equal(s.state, 'active');
  const req = a.seen().find((r) => r.path === '/storage/account');
  assert.ok(req.headers['x-delegation-record'], 'the login record rides along');
  assert.equal(await recoverMessageAddress({ message: req.headers['x-auth-message'], signature: req.headers['x-auth-signature'] }), holder.address);
  a.server.close();
});

test('a login without the settings permission refuses before anything is sent', async () => {
  const holder = privateKeyToAccount(`0x${'43'.repeat(32)}`);
  const { AgentStorage, MissingPermissionError } = await Promise.all([loadOnce(), import('../dist/index.js')]).then(([m, i]) => ({ ...m, MissingPermissionError: i.MissingPermissionError }));
  const a = await mockAttestor({ 'GET /storage/account': okAnswer });
  const ctx = {
    attestorUrl: `http://127.0.0.1:${a.port}`,
    delegation: {
      record: {
        owner: ACCOUNT.address, holder: holder.address, id: `0x${'01'.repeat(32)}`, kind: 'session',
        permissions: ['stop'], agents: [], issued_at: 1, expires_at: 99,
      },
      signature: `0x${'02'.repeat(65)}`,
      account: holder,
    },
  };
  const ag = new AgentStorage({ ...ctx, attestorUrl: `http://127.0.0.1:${a.port}` });
  const e = await ag.status(SEAL).then(() => null, (err) => err);
  assert.ok(e instanceof MissingPermissionError);
  assert.equal(a.seen().filter((r) => r.path === '/storage/account').length, 0);
  a.server.close();
});

test('an application whose record names the agent and settings reads, opens and takes; for another agent nothing is sent', async () => {
  const holder = privateKeyToAccount(`0x${'43'.repeat(32)}`);
  const a = await mockAttestor({ 'GET /storage/account': okAnswer, 'POST /storage/account': okAnswer, 'POST /storage/account/accept': okAnswer });
  const { AgentStorage } = await loadOnce();
  const { AgentOutOfScopeError } = await import('../dist/index.js');
  const record = {
    owner: ACCOUNT.address, holder: holder.address, id: `0x${'01'.repeat(32)}`, kind: 'operator',
    permissions: ['status', 'settings'], agents: [SEAL], issued_at: 1, expires_at: 0,
  };
  const ag = new AgentStorage({ attestorUrl: `http://127.0.0.1:${a.port}`, delegation: { record, signature: `0x${'02'.repeat(65)}`, account: holder } });
  for (const call of [() => ag.status(SEAL), () => ag.open(SEAL), () => ag.accept(SEAL, 'off-1')]) {
    assert.equal((await call()).state, 'active');
  }
  const sent = a.seen().filter((r) => r.path.startsWith('/storage/account'));
  assert.deepEqual(sent.map((r) => `${r.method} ${r.path}`), ['GET /storage/account', 'POST /storage/account', 'POST /storage/account/accept']);
  for (const r of sent) {
    assert.deepEqual(JSON.parse(Buffer.from(r.headers['x-delegation-record'], 'base64').toString('utf8')).agents, [SEAL]);
    assert.equal(await recoverMessageAddress({ message: r.headers['x-auth-message'], signature: r.headers['x-auth-signature'] }), holder.address);
  }
  const OTHER = `0x${'7e'.repeat(32)}`;
  for (const call of [() => ag.status(OTHER), () => ag.open(OTHER), () => ag.accept(OTHER, 'off-1')]) {
    assert.ok((await call().then(() => null, (e) => e)) instanceof AgentOutOfScopeError);
  }
  assert.equal(a.seen().filter((r) => r.path.startsWith('/storage/account')).length, 3, 'nothing more was sent');
  a.server.close();
});

test('accountAnswerOf turns a storage answer of /start, /reset and /retry into the storage errors', async () => {
  const { StorageCardMissingError, StorageRefusedError } = await loadOnce();
  const { accountAnswerOf } = await import('../dist/SandboxSeller.js');
  const none = accountAnswerOf(402, JSON.stringify({ error: { code: 'storage_card_missing', message: 'needs a card' }, state: 'none' }), () => null);
  assert.ok(none instanceof StorageCardMissingError);
  assert.equal(none.state, 'none');
  const refused = accountAnswerOf(402, JSON.stringify({ error: { code: 'storage_refused', message: 'no money' }, reason: 'no_funds', resets_at: null, whose: 'own' }), () => null);
  assert.ok(refused instanceof StorageRefusedError);
  assert.equal(refused.reason, 'no_funds');
  assert.equal(refused.resetsAt, null);
  assert.equal(accountAnswerOf(200, '{}', () => null), null);
  assert.equal(accountAnswerOf(402, JSON.stringify({ error: { code: 'account_refused', message: 'x' } }), () => null).code, 'account_refused', 'the earlier codes keep their classes');
});

test('storageOfRow: a listing row carries storage as camelCase, missing or malformed is null', async () => {
  const { storageOfRow } = await loadOnce();
  assert.deepEqual(storageOfRow({ state: 'active', cap_micros: 1000000, ends_at: 1798761600 }), { state: 'active', capMicros: 1000000, endsAt: 1798761600 });
  assert.equal(storageOfRow(null), null);
  assert.equal(storageOfRow(undefined), null);
  assert.equal(storageOfRow('active'), null);
  assert.equal(storageOfRow({}), null);
});

test('the config carries the attestor\'s storage slice, and ag.storage answers through the facade', async () => {
  const { AgenticID } = await import('../dist/index.js');
  const a = await mockAttestor({ 'GET /storage/account': okAnswer });
  const cfgServer = createServer((req, res) => {
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (url.pathname === '/config') return json(200, { storage: STORAGE_CONFIG, chain_id: 16602 });
      if (req.method === 'GET' && url.pathname === '/storage/account') return json(200, FULL_ANSWER);
      res.writeHead(404).end();
    });
    req.resume();
  });
  cfgServer.unref();
  await new Promise((r) => cfgServer.listen(0, '127.0.0.1', r));
  const ag = new AgenticID({
    attestorUrl: `http://127.0.0.1:${cfgServer.address().port}`,
    account: ACCOUNT,
    addresses: { agenticID: `0x${'11'.repeat(20)}` },
  });
  assert.equal(typeof ag.storage.status, 'function');
  assert.equal(typeof ag.storage.open, 'function');
  assert.equal(typeof ag.storage.accept, 'function');
  const cfg = await ag.attestorConfig();
  assert.deepEqual(cfg.storage, STORAGE_CONFIG);
  const s = await ag.storage.status(SEAL);
  assert.equal(s.state, 'active');
  assert.equal(s.account, FULL_ANSWER.account);
  cfgServer.close();
  a.server.close();
});

test('listMyDeployments rows carry storage when the attestor sends it, null when it does not', async () => {
  const { AgenticID } = await import('../dist/index.js');
  const withRow = { seal_id: LOWER_SEAL, agent_id: '0x77', phase: 'running', storage: { state: 'active', cap_micros: 1000000, ends_at: 1798761600 } };
  const withoutRow = { seal_id: LOWER_SEAL, agent_id: '0x77', phase: 'running' };
  const srv = (rows) => {
    const s = createServer((req, res) => {
      req.on('end', () => {
        const url = new URL(req.url, 'http://x');
        if (url.pathname === '/config') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({})); return; }
        if (url.pathname === '/deployments') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(rows)); return; }
        res.writeHead(404).end();
      });
      req.resume();
    });
    s.unref();
    return new Promise((r) => s.listen(0, '127.0.0.1', () => r(s)));
  };
  const s1 = await srv([withRow]);
  const ag1 = new AgenticID({ attestorUrl: `http://127.0.0.1:${s1.address().port}`, account: ACCOUNT, addresses: { agenticID: `0x${'11'.repeat(20)}` } });
  const rows1 = await ag1.agent.listMyDeployments();
  assert.deepEqual(rows1[0].storage, { state: 'active', capMicros: 1000000, endsAt: 1798761600 });
  s1.close();
  const s2 = await srv([withoutRow]);
  const ag2 = new AgenticID({ attestorUrl: `http://127.0.0.1:${s2.address().port}`, account: ACCOUNT, addresses: { agenticID: `0x${'11'.repeat(20)}` } });
  assert.equal((await ag2.agent.listMyDeployments())[0].storage, null, 'a row without storage reads as null');
  s2.close();
});

test('a refusal the SDK does not know stays a plain error with the attestor\'s sentence', async () => {
  const { AgentStorageError } = await loadOnce();
  const a = await mockAttestor({ 'GET /storage/account': (json) => json(401, { error: { code: 'unauthorized', message: 'not the current owner' } }) });
  const ag = await agAt(a.port);
  const e401 = await ag.status(SEAL).then(() => null, (err) => err);
  assert.ok(!(e401 instanceof AgentStorageError), 'a wrong owner is not "storage is off"');
  assert.match(e401.message, /HTTP 401/);
  assert.match(e401.message, /not the current owner/);
  a.server.close();

  const b = await mockAttestor({ 'GET /storage/account': (json) => json(404, { error: { code: 'not_found', message: 'no such agent' } }) });
  const e404 = await (await agAt(b.port)).status(SEAL).then(() => null, (err) => err);
  assert.ok(!(e404 instanceof AgentStorageError));
  assert.match(e404.message, /HTTP 404/);
  b.server.close();

  const c = await mockAttestor({ 'GET /storage/account': (json, res) => { res.writeHead(502, { 'content-type': 'text/html' }); res.end('<html><body>Bad Gateway from the proxy</body></html>'); } });
  const e502 = await (await agAt(c.port)).status(SEAL).then(() => null, (err) => err);
  assert.ok(!(e502 instanceof AgentStorageError));
  assert.match(e502.message, /HTTP 502/);
  assert.match(e502.message, /Bad Gateway/);
  c.server.close();
});

test('a route is given the time the attestor may take: read 15 s, open and accept 40 s', async () => {
  const seen = [];
  const original = AbortSignal.timeout;
  AbortSignal.timeout = (ms) => { seen.push(ms); return original(ms); };
  try {
    const a = await mockAttestor({ 'GET /storage/account': okAnswer, 'POST /storage/account': okAnswer, 'POST /storage/account/accept': okAnswer });
    const ag = await agAt(a.port);
    await ag.status(SEAL);
    await ag.open(SEAL);
    await ag.accept(SEAL, 'off-1');
    assert.deepEqual(seen, [15_000, 40_000, 40_000]);
    a.server.close();
  } finally {
    AbortSignal.timeout = original;
  }
});

test('storageOfRow: cap_micros and ends_at stay null when the row cannot say', async () => {
  const { storageOfRow } = await loadOnce();
  assert.deepEqual(storageOfRow({ state: 'waiting', cap_micros: null, ends_at: null }), { state: 'waiting', capMicros: null, endsAt: null });
  assert.deepEqual(storageOfRow({ state: 'ending' }), { state: 'ending', capMicros: null, endsAt: null });
  assert.deepEqual(storageOfRow({ state: 'active', cap_micros: 1000000, ends_at: 1798761600 }), { state: 'active', capMicros: 1000000, endsAt: 1798761600 });
});

test('a 200 whose body has no state word is an error, and card_refused may carry no storage', async () => {
  const { AgentStorageError, StorageCardRefusedError } = await loadOnce();
  for (const bad of ['', '[]', 'null', '{"account":null}', '"text"']) {
    const a = await mockAttestor({ 'GET /storage/account': (json, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(bad); } });
    const e = await (await agAt(a.port)).status(SEAL).then(() => null, (err) => err);
    assert.ok(e instanceof AgentStorageError, `${bad} is an error`);
    assert.equal(e.code, 'bad_answer');
    a.server.close();
  }
  const b = await mockAttestor({ 'POST /storage/account/accept': (json) => json(409, { error: { code: 'card_refused', message: 'no money now', reason: 'sponsor_unfunded' } }) });
  const card = await (await agAt(b.port)).accept(SEAL, 'off-1').then(() => null, (err) => err);
  assert.ok(card instanceof StorageCardRefusedError);
  assert.equal(card.storage, null);
  b.server.close();
});

const busyAttestor = (busy, onAccept = () => {}) => {
  let hits = 0;
  return mockAttestor({ 'POST /storage/account/accept': (json) => {
    hits += 1;
    onAccept(hits);
    return hits <= busy ? json(409, { error: { code: 'storage_busy', message: 'one at a time' } }) : json(200, FULL_ANSWER);
  } });
};
const impatient = async (port, timing, signMessage) => {
  const { AgentStorage } = await loadOnce();
  return new AgentStorage({ attestorUrl: `http://127.0.0.1:${port}`, account: ACCOUNT, walletClient: { signMessage }, chain: { id: 16602 } }, timing);
};
const acceptsOf = (a) => a.seen().filter((r) => r.path === '/storage/account/accept').map((r) => r.headers['x-auth-message']);

test('a busy attestor is asked again with the one signature, for as long as the limit says', async (t) => {
  const real = Date.now;
  let ahead = 0;
  Date.now = () => real() + ahead;
  t.after(() => { Date.now = real; });
  const signed = [];
  const sign = ({ message }) => { signed.push(message); return ACCOUNT.signMessage({ message }); };
  const a = await busyAttestor(3);
  assert.equal((await (await impatient(a.port, { busyRetryMs: 5, busyLimitMs: 60_000 }, sign)).accept(SEAL, 'off-1')).state, 'active');
  assert.equal(signed.length, 1, `signed once (${JSON.stringify(signed)})`);
  assert.deepEqual(acceptsOf(a), Array(4).fill(signed[0]), 'three busy answers, then the good one');
  a.server.close();

  // Every answer takes 20 s of the clock: the limit, and a deadline, are passed at the third one.
  for (const limited of ['by its limit', 'by a deadline']) {
    const b = await busyAttestor(100_000, () => { ahead += 20_000; });
    const timing = { busyRetryMs: 5, busyLimitMs: limited === 'by its limit' ? 30_000 : 3_600_000 };
    const opts = limited === 'by a deadline' ? { deadline: { at: Date.now() + 50_000 } } : {};
    const err = await (await impatient(b.port, timing, sign)).accept(SEAL, 'off-1', opts).then(() => null, (e) => e);
    assert.equal(err?.code, 'storage_busy', `${limited}: ${err}`);
    assert.equal(acceptsOf(b).length, 3, limited);
    b.server.close();
  }
});

test('a pause that would last past the deadline is not begun', async () => {
  const a = await busyAttestor(100_000);
  const ag = await impatient(a.port, { busyRetryMs: 5_000, busyLimitMs: 3_600_000 }, ({ message }) => ACCOUNT.signMessage({ message }));
  const began = performance.now();
  const err = await ag.accept(SEAL, 'off-1', { deadline: { at: Date.now() + 3_000 } }).then(() => null, (e) => e);
  assert.equal(err?.code, 'storage_busy', String(err));
  assert.ok(performance.now() - began < 2_500, 'it did not wait');
  a.server.close();
});

test('a deadline that passes while a busy attestor is given its pause leaves the word it gave last', async (t) => {
  const real = Date.now;
  const timeout = globalThis.setTimeout;
  let ahead = 0;
  Date.now = () => real() + ahead;
  globalThis.setTimeout = (fn, ms, ...rest) => timeout((...a) => { if (ms === 7) ahead += 60_000; fn(...a); }, ms, ...rest);
  t.after(() => { Date.now = real; globalThis.setTimeout = timeout; });
  const a = await busyAttestor(100_000);
  const ag = await impatient(a.port, { busyRetryMs: 7, busyLimitMs: 3_600_000 }, ({ message }) => ACCOUNT.signMessage({ message }));
  const err = await ag.accept(SEAL, 'off-1', { deadline: { at: Date.now() + 30_000 } }).then(() => null, (e) => e);
  assert.equal(err?.code, 'storage_busy', String(err));
  assert.equal(acceptsOf(a).length, 1);
  a.server.close();
});

test('a signature that has grown old at the wallet is not sent a second time: the accept is signed anew', async (t) => {
  const real = Date.now;
  let ahead = 0;
  Date.now = () => real() + ahead;
  t.after(() => { Date.now = real; });
  const signed = [];
  const a = await busyAttestor(1);
  const ag = await impatient(a.port, { busyRetryMs: 5, busyLimitMs: 60_000 }, ({ message }) => {
    if (!signed.length) ahead += 250_000;
    signed.push(message);
    return ACCOUNT.signMessage({ message });
  });
  assert.equal((await ag.accept(SEAL, 'off-1')).state, 'active');
  assert.equal(signed.length, 2, JSON.stringify(signed));
  assert.deepEqual(acceptsOf(a), signed);
  const age = Math.floor(Date.now() / 1000) - Number(signed[1].split(':')[2]);
  assert.ok(age < 60, `the second one is ${age} s old`);
  a.server.close();
});

test('a deadline ends the attempts of a call, and grows by what the wallet takes to sign', async () => {
  const a = await mockAttestor({ 'GET /storage/account': okAnswer });
  const ag = await impatient(a.port, {}, async ({ message }) => { await new Promise((r) => setTimeout(r, 120)); return ACCOUNT.signMessage({ message }); });
  const deadline = { at: Date.now() + 60 };
  const before = deadline.at;
  assert.equal((await ag.status(SEAL, { deadline })).state, 'active');
  assert.ok(deadline.at - before >= 110, `${deadline.at - before} ms added`);
  const over = await (await agAt(a.port)).status(SEAL, { deadline: { at: Date.now() - 1000 } }).then(() => null, (e) => e);
  assert.match(String(over), /the attestor did not answer in time/);
  assert.equal(a.seen().length, 1, 'nothing is sent once it is over');
  a.server.close();
});
