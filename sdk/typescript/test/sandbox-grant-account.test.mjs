import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createWalletClient, getAddress, http, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-grant-acct-xdg';

const {
  AgentDNA, ensureSandboxGrant, sandboxCanonical, SandboxSellerError, SandboxGrantMissingError,
} = await import('../dist/index.js');
const browser = await import('../dist/browser.js');

const VECTORS = JSON.parse(readFileSync(new URL('./assets/sandbox-grant-account-vectors.json', import.meta.url), 'utf8'));
const sha256Hex = (text) => `0x${createHash('sha256').update(text, 'utf8').digest('hex')}`;

const OWNER = privateKeyToAccount('0x' + '3c'.repeat(32));
const GRANTEE = '0x' + 'ee'.repeat(20);
const PROVIDER = '0x' + '77'.repeat(20);
const BROKER_SIGNER = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
const SEAL = `0x${'5e'.repeat(32)}`;
const FIXED_NOW = Math.floor(Date.now() / 1000);

function mockAttestor({ config = {}, grant, postStatus = 200, postBody } = {}) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : null;
      seen.push({ method: req.method, url: req.url, body, text });
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, { sandbox_grantee: GRANTEE, sandbox_provider_addr: PROVIDER, ...config });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: GRANTEE, grant: grant ?? null });
      }
      if ((req.method === 'POST' || req.method === 'DELETE') && url.pathname === '/sandbox-grant') {
        if (postStatus !== 200) return json(postStatus, postBody ?? { error: { code: 'other', message: 'no' } });
        return json(200, req.method === 'POST' ? { owner: OWNER.address, grantee: GRANTEE, actions: body.body ? JSON.parse(body.body).actions : [], valid_until: 0, created_at: FIXED_NOW } : { revoked: true });
      }
      res.writeHead(404).end('{}');
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

async function withMock(opts, fn) {
  const s = await mockAttestor(opts);
  try {
    return await fn(s);
  } finally {
    s.server.close();
  }
}

const agAt = (port) => new AgentDNA({
  attestorUrl: `http://127.0.0.1:${port}`,
  addresses: { agenticID: '0x' + '01'.repeat(20), teeDataVerifier: '0x' + '02'.repeat(20), verifiedFeedback: '0x' + '03'.repeat(20) },
  account: OWNER,
});

async function decodeGrantPost(s) {
  const post = s.seen.find((r) => r.method === 'POST' && r.url === '/sandbox-grant');
  assert.ok(post, 'no POST /sandbox-grant');
  const env = post.body.sandbox_envelope;
  const message = Buffer.from(env.signed_message_b64, 'base64').toString('utf8');
  assert.equal(getAddress(await recoverMessageAddress({ message, signature: env.wallet_signature })), getAddress(OWNER.address));
  return { post, decoded: JSON.parse(message), env };
}

test('the SDK signs the account grant vectors byte for byte', async () => {
  for (const v of VECTORS.cases) {
    const message = sandboxCanonical({
      action: v.action, resourceId: v.resourceId, payload: v.payload, provider: v.provider,
      ttlSec: v.expiresAt - v.nowSec, now: v.nowSec, nonce: v.nonce, body: v.body,
    });
    assert.equal(message, v.message, v.name);
    assert.equal(Buffer.from(message, 'utf8').toString('base64'), v.messageB64, v.name);
    assert.equal(sha256Hex(v.body), v.bodySha256, v.name);
    assert.equal(getAddress(await recoverMessageAddress({ message: v.message, signature: v.signature })), getAddress(v.address), v.name);
    assert.deepEqual(v.payload, JSON.parse(v.body || '{}'), 'the payload is the body object, keys in its order');
    if (v.method === 'POST') {
      assert.deepEqual(Object.keys(JSON.parse(v.body)), ['actions', 'valid_until'], 'the body spells the grant the contract requires');
    }
  }
});

test('an account-way allow signs the body as the payload against the broker signer', async () => {
  const until = FIXED_NOW + 90 * 86400;
  await withMock({ config: { sandbox_broker: { app_id: 'broker-app', url: 'https://b', signer: BROKER_SIGNER } } }, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create', 'start', 'stop', 'delete'], validUntil: until });
    const { post, decoded } = await decodeGrantPost(s);
    assert.equal(decoded.action, 'POST:/api/grants');
    assert.equal(decoded.resource_id, GRANTEE);
    assert.equal(getAddress(decoded.provider), getAddress(BROKER_SIGNER));
    assert.deepEqual(decoded.payload, { actions: ['create', 'start', 'stop', 'delete'], valid_until: until });
    assert.equal(post.body.body, `{"actions":["create","start","stop","delete"],"valid_until":${until}}`);
    assert.equal(decoded.body_sha256, sha256Hex(post.body.body));
  });
});

test('an account-way allow requires validUntil, in the future, at most 366 days ahead', async () => {
  const config = { sandbox_broker: { app_id: 'broker-app', url: 'https://b', signer: BROKER_SIGNER } };
  await withMock({ config }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'] }), /validUntil/);
    await assert.rejects(ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'], validUntil: FIXED_NOW - 1 }), /validUntil/);
    await assert.rejects(ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'], validUntil: FIXED_NOW + 367 * 86400 }), /366/);
    assert.equal(s.seen.some((r) => r.method === 'POST'), false, 'refused before any request');
    await ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'], validUntil: FIXED_NOW + 366 * 86400 });
    assert.ok(s.seen.some((r) => r.method === 'POST'));
  });
});

test('an account-way allow refuses an action outside create, start, stop, delete', async () => {
  const config = { sandbox_broker: { app_id: 'broker-app', url: 'https://b', signer: BROKER_SIGNER } };
  await withMock({ config }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(
      ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create', 'reset'], validUntil: FIXED_NOW + 86400 }),
      /create, start, stop or delete/,
    );
    assert.equal(s.seen.some((r) => r.method === 'POST'), false);
  });
});

test('an account-way allow with no broker refuses before the wallet is asked', async () => {
  await withMock({}, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(
      ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'], validUntil: FIXED_NOW + 86400 }),
      (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable',
    );
    await assert.rejects(ag.sandboxGrant.status(undefined, { payFrom: '0g-account' }), (e) => e instanceof SandboxSellerError);
    assert.equal(s.seen.some((r) => r.method === 'POST'), false);
  });
});

test('an account-way status reads /sandbox-grant with way=account', async () => {
  const config = { sandbox_broker: { app_id: 'broker-app', url: 'https://b', signer: BROKER_SIGNER } };
  const grant = { owner: OWNER.address, grantee: GRANTEE, actions: ['create', 'start'], valid_until: FIXED_NOW + 86400, created_at: 1 };
  await withMock({ config, grant }, async (s) => {
    const ag = agAt(s.port);
    const answer = await ag.sandboxGrant.status(OWNER.address, { payFrom: '0g-account' });
    assert.equal(s.seen.find((r) => r.url.includes('way=account')).url, `/sandbox-grant?owner=${OWNER.address}&way=account`);
    assert.equal(answer.grant.actions[0], 'create');
  });
});

test('a deposit-way status still reads without a way, as today', async () => {
  await withMock({}, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.status(OWNER.address);
    assert.equal(s.seen.find((r) => r.url.includes('way=')), undefined);
  });
});

test('an account-way revoke signs against the broker signer', async () => {
  const config = { sandbox_broker: { app_id: 'broker-app', url: 'https://b', signer: BROKER_SIGNER } };
  await withMock({ config }, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.revoke({ payFrom: '0g-account' });
    const del = s.seen.find((r) => r.method === 'DELETE' && r.url === '/sandbox-grant');
    assert.ok(del);
    const message = Buffer.from(del.body.sandbox_envelope.signed_message_b64, 'base64').toString('utf8');
    const decoded = JSON.parse(message);
    assert.equal(decoded.action, `DELETE:/api/grants/${GRANTEE}`);
    assert.equal(getAddress(decoded.provider), getAddress(BROKER_SIGNER));
    assert.deepEqual(decoded.payload, {});
  });
});

test('ensureSandboxGrant on the account way signs only when a wanted action or the end is missing', async () => {
  const config = { sandbox_broker: { app_id: 'broker-app', url: 'https://b', signer: BROKER_SIGNER } };
  const until = FIXED_NOW + 90 * 86400;
  const wants = { attestorUrl: null, walletClient: createWalletClient({ account: OWNER, chain: undefined, transport: http('http://127.0.0.1:9') }) };
  await withMock({ config, grant: { owner: OWNER.address, grantee: GRANTEE, actions: ['create', 'start', 'stop', 'delete'], valid_until: until, created_at: 1 } }, async (s) => {
    const r = await ensureSandboxGrant({ ...wants, attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['create'], validUntil: until, owner: OWNER.address });
    assert.equal(r.prompted, false, 'a living grant covering the actions signs nothing');
    assert.equal(s.seen.some((x) => x.method === 'POST'), false);
  });
  await withMock({ config, grant: { owner: OWNER.address, grantee: GRANTEE, actions: ['create', 'stop'], valid_until: until, created_at: 1 } }, async (s) => {
    const r = await ensureSandboxGrant({ ...wants, attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['start', 'create'], validUntil: until, owner: OWNER.address });
    assert.equal(r.prompted, true);
    const { decoded } = await decodeGrantPost(s);
    assert.deepEqual(decoded.payload.actions, ['start', 'create', 'stop'], 'the union of the wanted and the stored living actions');
  });
  await withMock({ config, grant: { owner: OWNER.address, grantee: GRANTEE, actions: ['create', 'start', 'stop', 'delete'], valid_until: FIXED_NOW + 30, created_at: 1 } }, async (s) => {
    const r = await ensureSandboxGrant({ ...wants, attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['create'], validUntil: until, owner: OWNER.address });
    assert.equal(r.prompted, true, 'a grant ending within 60 s is replaced');
  });
  await withMock({ config, grant: { owner: OWNER.address, grantee: GRANTEE, actions: ['stop'], valid_until: FIXED_NOW - 10, created_at: 1 } }, async (s) => {
    const r = await ensureSandboxGrant({ ...wants, attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['create'], validUntil: until, owner: OWNER.address });
    assert.equal(r.prompted, true, 'an ended grant is replaced');
    const { decoded } = await decodeGrantPost(s);
    assert.deepEqual(decoded.payload.actions, ['create'], 'nothing of an ended grant survives in the union');
  });
});

test('ensureSandboxGrant asks for no grant action twice and requires validUntil on the account way', async () => {
  const until = FIXED_NOW + 30 * 86400;
  await withMock({ config: { sandbox_broker: { app_id: 'b', url: 'https://b', signer: BROKER_SIGNER } }, grant: null }, async (s) => {
    await assert.rejects(
      ensureSandboxGrant({
        attestorUrl: `http://127.0.0.1:${s.port}`, payFrom: '0g-account', actions: ['create'],
        owner: OWNER.address,
        walletClient: createWalletClient({ account: OWNER, chain: undefined, transport: http('http://127.0.0.1:9') }),
      }),
      /validUntil/,
    );
    assert.equal(s.seen.some((r) => r.method === 'POST'), false);
    void until;
  });
});

test('409 superseded says the later grant or revocation stays', async () => {
  await withMock({
    config: { sandbox_broker: { app_id: 'b', url: 'https://b', signer: BROKER_SIGNER } },
    postStatus: 409,
    postBody: { error: { code: 'superseded', message: 'this wallet has granted or revoked something later; that stays' } },
  }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(
      ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'], validUntil: FIXED_NOW + 86400 }),
      /this wallet has granted or revoked something later; that stays/,
    );
  });
});

test('the deposit way of allow and revoke works without a validUntil, as today', async () => {
  await withMock({}, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.allow();
    await ag.sandboxGrant.revoke();
    const { decoded } = await decodeGrantPost(s);
    assert.deepEqual(decoded.payload, {});
    assert.equal(getAddress(decoded.provider), getAddress(PROVIDER));
  });
});

test('a deposit way without validUntil stays 0, an account grant never has one', async () => {
  await withMock({}, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.allow({ actions: ['start', 'stop'] });
    const { decoded } = await decodeGrantPost(s);
    assert.equal(decoded.payload.valid_until, undefined, 'the deposit way keeps its open grant');
  });
  await withMock({ config: { sandbox_broker: { app_id: 'b', url: 'https://b', signer: BROKER_SIGNER } } }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(
      ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create'], validUntil: 0 }),
      /validUntil/,
    );
    assert.equal(s.seen.some((r) => r.method === 'POST'), false, 'the account way never has an open grant');
  });
});

test('browser.ts exports the grant surface with the account way', async () => {
  assert.equal(typeof browser.ensureSandboxGrant, 'function');
  assert.equal(typeof browser.SandboxGrantMissingError, 'function');
  assert.equal(typeof browser.SandboxSellerError, 'function');
});

test('an old attestor answer of the grant relay stays the http refusal it is', async () => {
  await withMock({ postStatus: 400, postBody: { error: { code: 'bad_request', message: 'field: valid_until' } } }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.sandboxGrant.allow({ actions: ['start'] }), (e) => /bad_request|HTTP 400/.test(e.message));
  });
});
