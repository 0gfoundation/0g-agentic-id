import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createWalletClient, getAddress, http, recoverMessageAddress, toHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-grant-xdg';

const {
  AgentDNA, AttestorClient, sandboxCanonical, ensureSandboxGrant,
  SandboxGrantUnavailableError, SandboxGrantMissingError,
} = await import('../dist/index.js');
const browser = await import('../dist/browser.js');

const OWNER = privateKeyToAccount('0x' + '3c'.repeat(32));
const HOLDER = '0x' + '55'.repeat(20);
const GRANTEE = '0x' + 'ee'.repeat(20);
const PROVIDER = '0x' + '77'.repeat(20);
const SEAL = `0x${'5e'.repeat(32)}`;
const DOMAIN = { chainId: 16602, contract: '0x' + 'aa'.repeat(20) };
const ADDRESSES = {
  agenticID: DOMAIN.contract,
  teeDataVerifier: '0x' + '01'.repeat(20),
  verifiedFeedback: '0x' + '02'.repeat(20),
};
const FIXED_NOW = 1797480000;
const FIXED_NONCE = '0123456789abcdef0123456789abcdef';

function mockAttestor({ grant, config, startStopStatus = 200, startStopBody = '' } = {}) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, { sandbox_grantee: GRANTEE, sandbox_provider_addr: PROVIDER, ...(config ?? {}) });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: GRANTEE, grant: grant ?? null });
      }
      if ((req.method === 'POST' || req.method === 'DELETE') && url.pathname === '/sandbox-grant') {
        return json(200, { ok: true });
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { seal_id: SEAL, sandbox_id: 'sb-1', settings_version: 2 });
      }
      if (req.method === 'POST' && (url.pathname === '/start' || url.pathname === '/stop')) {
        if (startStopStatus !== 200) {
          res.writeHead(startStopStatus, { 'content-type': 'text/plain' });
          return res.end(startStopBody);
        }
        return json(202, { accepted: true });
      }
      res.writeHead(404).end('{}');
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, port: server.address().port, seen,
  })));
}

async function withMock(opts, fn) {
  const s = await mockAttestor(opts);
  try {
    return await fn(s);
  } finally {
    s.server.close();
  }
}

function agAt(port, session) {
  return new AgentDNA({
    attestorUrl: `http://127.0.0.1:${port}`,
    addresses: ADDRESSES,
    ...(session
      ? { delegation: { record: session.record, signature: session.signature, holderKey: session.holderKey } }
      : { account: OWNER }),
  });
}

async function sessionLogin() {
  const { createSessionLogin } = await import('../dist/browser.js');
  return createSessionLogin({
    provider: {
      async request(args) {
        if (args.method === 'eth_requestAccounts') return [OWNER.address];
        const typed = JSON.parse(args.params[1]);
        return OWNER.signTypedData({ domain: typed.domain, types: typed.types, primaryType: typed.primaryType, message: typed.message });
      },
    },
    domain: DOMAIN,
    now: FIXED_NOW,
  });
}

function eip1193(signLog) {
  return {
    async request(args) {
      signLog.push(args);
      if (args.method === 'eth_requestAccounts') return [OWNER.address];
      assert.equal(args.method, 'personal_sign');
      const text = Buffer.from(String(args.params[0]).slice(2), 'hex').toString('utf8');
      return OWNER.signMessage({ message: text });
    },
  };
}

test('sandboxCanonical keeps signEnvelope\'s exact bytes for a fixed nonce and clock', () => {
  assert.equal(
    sandboxCanonical({ action: 'stop', resourceId: 'sb-1', payload: {}, provider: PROVIDER, ttlSec: 180, now: FIXED_NOW, nonce: FIXED_NONCE }),
    `{"action":"stop","expires_at":${FIXED_NOW + 180},"nonce":"${FIXED_NONCE}","payload":{},"provider":"${PROVIDER}","resource_id":"sb-1"}`,
  );
  assert.equal(
    sandboxCanonical({ action: 'start', resourceId: '', payload: { snapshot: '0g-sealed' }, ttlSec: 900, now: FIXED_NOW, nonce: FIXED_NONCE }),
    `{"action":"start","expires_at":${FIXED_NOW + 900},"nonce":"${FIXED_NONCE}","payload":{"snapshot":"0g-sealed"},"resource_id":""}`,
  );
  const binding = { chain_id: DOMAIN.chainId, contract: DOMAIN.contract, seal_id: SEAL, operator_version: 3 };
  assert.equal(
    sandboxCanonical({ action: 'create', resourceId: 'sb-2', payload: {}, provider: PROVIDER, ttlSec: 180, agenticBinding: binding, now: FIXED_NOW, nonce: FIXED_NONCE }),
    `{"action":"create","agentic_id":{"chain_id":${DOMAIN.chainId},"contract":"${DOMAIN.contract}","seal_id":"${SEAL}","operator_version":3},"expires_at":${FIXED_NOW + 180},"nonce":"${FIXED_NONCE}","payload":{},"provider":"${PROVIDER}","resource_id":"sb-2"}`,
  );
  assert.equal(typeof sandboxCanonical({ action: 'stop', resourceId: 'sb-1', payload: {}, ttlSec: 180 }), 'string');
});

test('status GETs /sandbox-grant with the owner and returns the parsed answer', async () => {
  const grant = { owner: OWNER.address, grantee: GRANTEE, actions: ['start', 'stop'], valid_until: 0, created_at: FIXED_NOW };
  await withMock({ grant }, async (s) => {
    const ag = agAt(s.port);
    const answer = await ag.sandboxGrant.status(OWNER.address);
    assert.equal(s.seen.find((r) => r.url.startsWith('/sandbox-grant?owner=')).url, `/sandbox-grant?owner=${OWNER.address}`);
    assert.deepEqual(answer, { grantee: GRANTEE, grant });
    const agNoArg = agAt(s.port);
    assert.equal((await agNoArg.sandboxGrant.status()).grantee, GRANTEE);
    assert.ok(s.seen.find((r) => r.url === `/sandbox-grant?owner=${OWNER.address}`));
  });
});

test('status() on a session asks for the record owner', async () => {
  await withMock({}, async (s) => {
    const session = await sessionLogin();
    const ag = agAt(s.port, session);
    const answer = await ag.sandboxGrant.status();
    assert.equal(s.seen.find((r) => r.url.startsWith('/sandbox-grant?owner=')).url, `/sandbox-grant?owner=${OWNER.address}`);
    assert.equal(answer.grantee, GRANTEE);
    assert.equal(answer.grant, null);
  });
});

test('allow signs the grant envelope to the /config grantee and POSTs it', async () => {
  await withMock({}, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.allow();
    const post = s.seen.find((r) => r.method === 'POST' && r.url === '/sandbox-grant');
    assert.ok(post, 'no POST /sandbox-grant');
    const env = post.body.sandbox_envelope;
    assert.equal(env.wallet_address, OWNER.address);
    const message = Buffer.from(env.signed_message_b64, 'base64').toString('utf8');
    const decoded = JSON.parse(message);
    assert.equal(decoded.action, 'grant');
    assert.equal(decoded.resource_id, GRANTEE);
    assert.deepEqual(decoded.payload, { actions: ['start', 'stop'], valid_until: 0 });
    assert.equal(decoded.provider, PROVIDER);
    assert.ok(decoded.expires_at > Math.floor(Date.now() / 1000));
    assert.equal(getAddress(await recoverMessageAddress({ message, signature: env.wallet_signature })), getAddress(OWNER.address));
  });
});

test('revoke DELETEs a revoke-grant envelope with an empty payload', async () => {
  await withMock({}, async (s) => {
    const ag = agAt(s.port);
    await ag.sandboxGrant.revoke();
    const del = s.seen.find((r) => r.method === 'DELETE' && r.url === '/sandbox-grant');
    assert.ok(del, 'no DELETE /sandbox-grant');
    const message = Buffer.from(del.body.sandbox_envelope.signed_message_b64, 'base64').toString('utf8');
    const decoded = JSON.parse(message);
    assert.equal(decoded.action, 'revoke-grant');
    assert.equal(decoded.resource_id, GRANTEE);
    assert.deepEqual(decoded.payload, {});
    assert.equal(decoded.provider, PROVIDER);
  });
});

test('allow and revoke refuse before any request on a session delegation', async () => {
  await withMock({}, async (s) => {
    const session = await sessionLogin();
    const ag = agAt(s.port, session);
    await assert.rejects(ag.sandboxGrant.allow(), /a sandbox grant is signed by the owner's wallet/);
    await assert.rejects(ag.sandboxGrant.revoke(), /a sandbox grant is signed by the owner's wallet/);
    assert.equal(s.seen.some((r) => r.url.startsWith('/sandbox-grant')), false);
  });
});

test('allow throws SandboxGrantUnavailableError when /config has no sandbox_grantee', async () => {
  const s = await mockAttestor({ config: { sandbox_grantee: null } });
  try {
    const ag = agAt(s.port);
    await assert.rejects(ag.sandboxGrant.allow(), SandboxGrantUnavailableError);
  } finally {
    s.server.close();
  }
});

test('allow surfaces a non-2xx POST as an httpRefusal', async () => {
  const s2 = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const url = new URL(req.url, 'http://x');
        const body = Buffer.concat(chunks).toString('utf8');
        if (req.method === 'GET' && url.pathname === '/config') {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ sandbox_grantee: GRANTEE, sandbox_provider_addr: PROVIDER }));
        }
        if (url.pathname === '/sandbox-grant') {
          res.writeHead(503, { 'content-type': 'text/plain' });
          return res.end('attestor unavailable');
        }
        res.writeHead(404).end('{}');
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
  try {
    const ag = agAt(s2.port);
    await assert.rejects(ag.sandboxGrant.allow(), (e) => {
      assert.equal(e.httpStatus, 503);
      assert.match(e.message, /HTTP 503/);
      return true;
    });
  } finally {
    s2.server.close();
  }
});

test('ensureSandboxGrant: a covering grant prompts nothing', async () => {
  await withMock({ grant: { owner: OWNER.address, grantee: GRANTEE, actions: ['start', 'stop'], valid_until: 0, created_at: FIXED_NOW } }, async (s) => {
    const signLog = [];
    const out = await ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, owner: OWNER.address, provider: eip1193(signLog) });
    assert.deepEqual(out, { grantee: GRANTEE, prompted: false });
    assert.equal(signLog.length, 0, 'the wallet was touched');
  });
});

test('ensureSandboxGrant: a grant expiring within 60 s is renewed', async () => {
  const expiring = { owner: OWNER.address, grantee: GRANTEE, actions: ['start', 'stop'], valid_until: Math.floor(Date.now() / 1000) + 30, created_at: FIXED_NOW };
  await withMock({ grant: expiring }, async (s) => {
    const signLog = [];
    const out = await ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, provider: eip1193(signLog) });
    assert.equal(out.prompted, true);
    assert.equal(signLog.filter((r) => r.method === 'personal_sign').length, 1);
  });
});

test('ensureSandboxGrant: a stop-only grant does not cover start', async () => {
  const stopOnly = { owner: OWNER.address, grantee: GRANTEE, actions: ['stop'], valid_until: 0, created_at: FIXED_NOW };
  await withMock({ grant: stopOnly }, async (s) => {
    const signLog = [];
    const out = await ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, provider: eip1193(signLog) });
    assert.equal(out.prompted, true);
    assert.equal(signLog.filter((r) => r.method === 'personal_sign').length, 1);
  });
});

test('ensureSandboxGrant: no grant → one personal_sign of the canonical message, then the POST', async () => {
  await withMock({}, async (s) => {
    const signLog = [];
    const out = await ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, provider: eip1193(signLog) });
    assert.deepEqual(out, { grantee: GRANTEE, prompted: true });
    const signs = signLog.filter((r) => r.method === 'personal_sign');
    assert.equal(signs.length, 1);
    assert.equal(signLog.filter((r) => r.method === 'eth_requestAccounts').length, 1);
    const post = s.seen.find((r) => r.method === 'POST' && r.url === '/sandbox-grant');
    assert.ok(post);
    const env = post.body.sandbox_envelope;
    const message = Buffer.from(env.signed_message_b64, 'base64').toString('utf8');
    assert.equal(signs[0].params[0], toHex(message));
    const decoded = JSON.parse(message);
    assert.equal(decoded.action, 'grant');
    assert.equal(decoded.resource_id, GRANTEE);
    assert.deepEqual(decoded.payload, { actions: ['start', 'stop'], valid_until: 0 });
    assert.equal(decoded.provider, PROVIDER);
    assert.equal(getAddress(await recoverMessageAddress({ message, signature: env.wallet_signature })), getAddress(OWNER.address));
    assert.equal(env.wallet_address, OWNER.address);
  });
});

test('ensureSandboxGrant: a walletClient signs once with signMessage', async () => {
  await withMock({}, async (s) => {
    const signLog = [];
    const walletClient = {
      account: OWNER,
      signMessage: async ({ account, message }) => {
        signLog.push({ account, message });
        return OWNER.signMessage({ message });
      },
    };
    const out = await ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, walletClient });
    assert.equal(out.prompted, true);
    assert.equal(signLog.length, 1);
    assert.equal(signLog[0].account.address, OWNER.address);
    const post = s.seen.find((r) => r.method === 'POST' && r.url === '/sandbox-grant');
    const message = Buffer.from(post.body.sandbox_envelope.signed_message_b64, 'base64').toString('utf8');
    assert.equal(signLog[0].message, message);
  });
});

test('ensureSandboxGrant: a local-account walletClient signs locally, not over its transport', async () => {
  await withMock({}, async (s) => {
    const transportCalls = [];
    const walletClient = createWalletClient({
      account: OWNER,
      transport: http('http://127.0.0.1:9/', {
        fetch: async (...args) => {
          transportCalls.push(String(args[0]));
          throw new Error('the transport must not be used');
        },
      }),
    });
    const out = await ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, owner: OWNER.address, walletClient });
    assert.equal(out.prompted, true);
    assert.equal(transportCalls.length, 0, 'a personal_sign went over the transport');
    const post = s.seen.find((r) => r.method === 'POST' && r.url === '/sandbox-grant');
    const env = post.body.sandbox_envelope;
    const message = Buffer.from(env.signed_message_b64, 'base64').toString('utf8');
    assert.equal(
      getAddress(await recoverMessageAddress({ message, signature: env.wallet_signature })),
      getAddress(OWNER.address),
    );
  });
});

test('ensureSandboxGrant: no sandbox_grantee → SandboxGrantUnavailableError', async () => {
  const s = await mockAttestor({ config: { sandbox_grantee: null } });
  try {
    await assert.rejects(
      ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, owner: OWNER.address }),
      SandboxGrantUnavailableError,
    );
  } finally {
    s.server.close();
  }
});

test('ensureSandboxGrant: a refused POST names the status and body', async () => {
  const s = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const url = new URL(req.url, 'http://x');
        if (req.method === 'GET' && url.pathname === '/config') {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ sandbox_grantee: GRANTEE, sandbox_provider_addr: PROVIDER }));
        }
        if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ grantee: GRANTEE, grant: null }));
        }
        if (req.method === 'POST' && url.pathname === '/sandbox-grant') {
          res.writeHead(400, { 'content-type': 'text/plain' });
          return res.end('the provider refused the envelope');
        }
        res.writeHead(404).end('{}');
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
  try {
    await assert.rejects(
      ensureSandboxGrant({ attestorUrl: `http://127.0.0.1:${s.port}`, owner: OWNER.address, provider: eip1193([]) }),
      /400.*the provider refused the envelope/s,
    );
  } finally {
    s.server.close();
  }
});

test('revoke surfaces a non-2xx DELETE as an httpRefusal', async () => {
  const s = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const url = new URL(req.url, 'http://x');
        if (req.method === 'GET' && url.pathname === '/config') {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ sandbox_grantee: GRANTEE, sandbox_provider_addr: PROVIDER }));
        }
        if (req.method === 'DELETE' && url.pathname === '/sandbox-grant') {
          res.writeHead(500, { 'content-type': 'text/plain' });
          return res.end('the provider is down');
        }
        res.writeHead(404).end('{}');
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
  try {
    const ag = agAt(s.port);
    await assert.rejects(ag.sandboxGrant.revoke(), (e) => {
      assert.equal(e.httpStatus, 500);
      assert.match(e.message, /HTTP 500.*the provider is down/);
      return true;
    });
  } finally {
    s.server.close();
  }
});

test('a 409 whose error.message starts with sandbox_grant_missing (code conflict) throws SandboxGrantMissingError on stop', async () => {
  const body = JSON.stringify({ error: { code: 'conflict', message: `sandbox_grant_missing: the owner has not allowed ${OWNER.address} to stop their sandboxes` } });
  await withMock({ startStopStatus: 409, startStopBody: body }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.agent.stop(SEAL, 'sb-1'), (e) => {
      assert.ok(e instanceof SandboxGrantMissingError);
      assert.equal(e.code, 'sandbox_grant_missing');
      assert.equal(e.grantee, GRANTEE);
      assert.equal(e.action, 'stop');
      assert.match(e.message, /sandbox_grant_missing/);
      return true;
    });
  });
});

test('a 409 whose error.message starts with sandbox_grant_missing (code conflict) throws SandboxGrantMissingError on start', async () => {
  const body = JSON.stringify({ error: { code: 'conflict', message: `sandbox_grant_missing: the owner has not allowed ${OWNER.address} to start their sandboxes` } });
  await withMock({ startStopStatus: 409, startStopBody: body }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.agent.start(SEAL, 'sb-1'), (e) => {
      assert.ok(e instanceof SandboxGrantMissingError);
      assert.equal(e.grantee, GRANTEE);
      assert.equal(e.action, 'start');
      return true;
    });
  });
});

test('a 409 with error.code sandbox_grant_missing throws SandboxGrantMissingError even when the message differs', async () => {
  const body = JSON.stringify({ error: { code: 'sandbox_grant_missing', message: 'the owner has not allowed this attestor yet' } });
  await withMock({ startStopStatus: 409, startStopBody: body }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.agent.stop(SEAL, 'sb-1'), (e) => {
      assert.ok(e instanceof SandboxGrantMissingError);
      assert.equal(e.action, 'stop');
      return true;
    });
  });
});

test('a 409 with any other error body is the usual httpRefusal', async () => {
  const body = JSON.stringify({ error: { code: 'conflict', message: 'sandbox_id_mismatch: another attestor owns this sandbox' } });
  await withMock({ startStopStatus: 409, startStopBody: body }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.agent.stop(SEAL, 'sb-1'), (e) => {
      assert.ok(!(e instanceof SandboxGrantMissingError));
      assert.equal(e.httpStatus, 409);
      assert.equal(e.httpWhat, '/stop');
      assert.match(e.message, /HTTP 409/);
      assert.match(e.httpBody ?? e.message, /sandbox_id_mismatch/);
      return true;
    });
  });
});

test('agent.stop and agent.start answered 409 sandbox_grant_missing throw SandboxGrantMissingError', async () => {
  await withMock({ startStopStatus: 409, startStopBody: 'sandbox_grant_missing: the owner has not granted this attestor' }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(ag.agent.stop(SEAL, 'sb-1'), (e) => {
      assert.ok(e instanceof SandboxGrantMissingError);
      assert.equal(e.code, 'sandbox_grant_missing');
      assert.equal(e.grantee, GRANTEE);
      assert.equal(e.action, 'stop');
      assert.match(e.message, /sandbox_grant_missing/);
      return true;
    });
    await assert.rejects(ag.agent.start(SEAL, 'sb-1'), (e) => {
      assert.ok(e instanceof SandboxGrantMissingError);
      assert.equal(e.grantee, GRANTEE);
      assert.equal(e.action, 'start');
      return true;
    });
  });
});

test('dist/browser.js exports the sandbox-grant names', () => {
  assert.equal(typeof browser.ensureSandboxGrant, 'function');
  assert.equal(typeof browser.SandboxGrantMissingError, 'function');
  assert.equal(typeof browser.SandboxGrantUnavailableError, 'function');
  assert.equal(typeof browser.sandboxCanonical, 'function');
});

test('AttestorClient exposes the three sandbox-grant methods', () => {
  assert.equal(typeof AttestorClient.prototype.sandboxGrantStatus, 'function');
  assert.equal(typeof AttestorClient.prototype.allowSandboxGrant, 'function');
  assert.equal(typeof AttestorClient.prototype.revokeSandboxGrant, 'function');
});
