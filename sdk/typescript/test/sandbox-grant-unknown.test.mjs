import { test, mock } from 'node:test';
import assert from 'node:assert/strict';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-grant-unknown-xdg';

const {
  sandboxGrantRequest, ensureSandboxGrant, SandboxGrantSupersededError, SandboxGrantUnknownError,
  GRANT_RELAY_TIMEOUT_MS, GRANT_STATUS_RETRY_DELAY_MS, GRANT_STATUS_ATTEMPTS,
} = await import('../dist/index.js');

const OWNER = '0x' + 'ab'.repeat(20);
const GRANTEE = `0x${'ee'.repeat(20)}`;
const URL_BASE = 'http://grant.example';
const NOW = 1_700_000_000;
const VALID_UNTIL = NOW + 86400;
const ACTIONS = ['create', 'start', 'stop', 'delete'];
const SIG = `0x${'ab'.repeat(65)}`;

const signer = () => ({
  attestorUrl: URL_BASE,
  owner: OWNER,
  now: NOW,
  nonce: 'n1',
  retryDelayMs: 1,
  walletClient: { account: { address: OWNER }, signMessage: async () => SIG },
});

const config = () => new Response(JSON.stringify({
  sandbox_grantee: GRANTEE,
  sandbox_broker: { app_id: 'b', url: 'https://broker.example', signer: `0x${'3c'.repeat(20)}` },
}), { status: 200 });

const timeoutError = () => new DOMException('The operation was aborted due to timeout', 'TimeoutError');

function stubFetch({ relay = () => Promise.reject(timeoutError()), status = () => Promise.resolve(new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 })) } = {}) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const u = String(input);
    calls.push({ u, method: init.method ?? 'GET' });
    if (u.endsWith('/config')) return config();
    if (u.includes('/sandbox-grant') && (init.method === 'POST' || init.method === 'DELETE')) return relay(init);
    if (u.includes('/sandbox-grant')) return status();
    throw new Error(`unexpected url: ${u}`);
  };
  return {
    calls,
    statusReads: () => calls.filter((c) => c.method === 'GET' && c.u.includes('/sandbox-grant')),
    relays: () => calls.filter((c) => c.method !== 'GET'),
    restore: () => { globalThis.fetch = real; },
  };
}

test('the relay of a grant waits 25 s for the attestor', () => {
  assert.equal(GRANT_RELAY_TIMEOUT_MS, 25_000);
  assert.equal(GRANT_STATUS_RETRY_DELAY_MS, 2_000);
  assert.equal(GRANT_STATUS_ATTEMPTS, 3);
});

test('the broker answer after 12 s is taken: the allow holds', async () => {
  const real = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const u = String(input);
    if (u.endsWith('/config')) return config();
    if (u.includes('/sandbox-grant') && (init.method === 'POST' || init.method === 'DELETE')) {
      return await new Promise((resolve, reject) => {
        const t = setTimeout(() => resolve(new Response('{}', { status: 200 })), 12_000);
        init.signal?.addEventListener('abort', () => { clearTimeout(t); reject(new Error('signal aborted')); });
      });
    }
    if (u.includes('/sandbox-grant')) return new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 });
    throw new Error(`unexpected url: ${u}`);
  };
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    const p = sandboxGrantRequest(signer(), 'grant', ACTIONS, VALID_UNTIL, '0g-account');
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    mock.timers.tick(12_000);
    await p;
  } finally {
    mock.timers.reset();
    globalThis.fetch = real;
  }
});

test('a relay that times out is confirmed by the permission: allow as asked', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({
    grantee: GRANTEE, grant: { owner: OWNER, grantee: GRANTEE, actions: ACTIONS, valid_until: VALID_UNTIL, created_at: 1 },
  }), { status: 200 })) });
  try {
    await sandboxGrantRequest(signer(), 'grant', ACTIONS, VALID_UNTIL, '0g-account');
    assert.equal(s.statusReads().length, 1, 'the permission was read once');
  } finally { s.restore(); }
});

test('a broken connection is confirmed the same way', async () => {
  const s = stubFetch({
    relay: () => Promise.reject(new TypeError('fetch failed')),
    status: () => Promise.resolve(new Response(JSON.stringify({
      grantee: GRANTEE, grant: { owner: OWNER, grantee: GRANTEE, actions: ACTIONS, valid_until: VALID_UNTIL, created_at: 1 },
    }), { status: 200 })),
  });
  try {
    await sandboxGrantRequest(signer(), 'grant', ACTIONS, VALID_UNTIL, '0g-account');
    assert.equal(s.statusReads().length, 1);
  } finally { s.restore(); }
});

test('a revoke that times out is confirmed when the permission is none', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 })) });
  try {
    await sandboxGrantRequest(signer(), 'revoke', [], 0, '0g-account');
    assert.equal(s.relays().length, 1);
  } finally { s.restore(); }
});

test('a revoke that timed out but still stands says no answer came and what holds now', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({
    grantee: GRANTEE, grant: { owner: OWNER, grantee: GRANTEE, actions: ACTIONS, valid_until: VALID_UNTIL, created_at: 1 },
  }), { status: 200 })) });
  try {
    await assert.rejects(
      sandboxGrantRequest(signer(), 'revoke', [], 0, '0g-account'),
      (e) => e instanceof SandboxGrantUnknownError
        && /no answer came to the change of the 0G account's permission/.test(e.message)
        && /it now holds one until \d{4}-\d{2}-\d{2}T/.test(e.message),
    );
  } finally { s.restore(); }
});

test('an allow that timed out and did not take says what the permission is now', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({
    grantee: GRANTEE, grant: { owner: OWNER, grantee: GRANTEE, actions: ['start'], valid_until: NOW + 60, created_at: 1 },
  }), { status: 200 })) });
  try {
    await assert.rejects(
      sandboxGrantRequest(signer(), 'grant', ACTIONS, VALID_UNTIL, '0g-account'),
      (e) => e instanceof SandboxGrantUnknownError && /it now holds one until \d{4}-\d{2}-\d{2}T/.test(e.message),
    );
  } finally { s.restore(); }
});

test('a permission that cannot be read says to look at it again before you sign', async () => {
  let reads = 0;
  const s = stubFetch({ status: () => { reads += 1; return Promise.resolve(new Response('down', { status: 500 })); } });
  try {
    await assert.rejects(
      sandboxGrantRequest(signer(), 'revoke', [], 0, '0g-account'),
      (e) => e instanceof SandboxGrantUnknownError && /look at it again before you sign/.test(e.message),
    );
    assert.equal(reads, 3, 'it was read up to three times');
  } finally { s.restore(); }
});

test('a 503 sandbox_broker_unavailable from the attestor is confirmed the same way', async () => {
  const s = stubFetch({
    relay: () => Promise.resolve(new Response(JSON.stringify({ error: { code: 'sandbox_broker_unavailable', message: 'down' } }), { status: 503 })),
    status: () => Promise.resolve(new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 })),
  });
  try {
    await sandboxGrantRequest(signer(), 'revoke', [], 0, '0g-account');
    assert.equal(s.statusReads().length, 1);
  } finally { s.restore(); }
});

test('superseded stays as today', async () => {
  const s = stubFetch({
    relay: () => Promise.resolve(new Response(JSON.stringify({ error: { code: 'superseded' } }), { status: 409 })),
  });
  try {
    await assert.rejects(
      sandboxGrantRequest(signer(), 'grant', ACTIONS, VALID_UNTIL, '0g-account'),
      (e) => e instanceof SandboxGrantSupersededError,
    );
    assert.equal(s.statusReads().length, 0, 'no permission read for a superseded grant');
  } finally { s.restore(); }
});

test('on the deposit way a relay that times out fails as before, no permission read', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 })) });
  try {
    await assert.rejects(sandboxGrantRequest(signer(), 'revoke', [], 0, undefined));
    assert.equal(s.statusReads().length, 0);
  } finally { s.restore(); }
});

test('ensureSandboxGrant: a grant that timed out is confirmed by the permission', async () => {
  let reads = 0;
  const s = stubFetch({
    relay: () => Promise.reject(timeoutError()),
    status: () => {
      reads += 1;
      return Promise.resolve(new Response(JSON.stringify({
        grantee: GRANTEE,
        grant: reads > 1 ? { owner: OWNER, grantee: GRANTEE, actions: ACTIONS, valid_until: VALID_UNTIL, created_at: 1 } : null,
      }), { status: 200 }));
    },
  });
  try {
    const r = await ensureSandboxGrant({
      attestorUrl: URL_BASE, walletClient: signer().walletClient, owner: OWNER,
      actions: ACTIONS, validUntil: VALID_UNTIL, payFrom: '0g-account', now: NOW,
    });
    assert.equal(r.prompted, true);
  } finally { s.restore(); }
});

test('ensureSandboxGrant: an allow that timed out and did not take is unknown', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 })) });
  try {
    await assert.rejects(
      ensureSandboxGrant({
        attestorUrl: URL_BASE, walletClient: signer().walletClient, owner: OWNER,
        actions: ACTIONS, validUntil: VALID_UNTIL, payFrom: '0g-account', now: NOW,
      }),
      (e) => e instanceof SandboxGrantUnknownError,
    );
  } finally { s.restore(); }
});

test('a permission that was taken away by the unknown change says it now holds none', async () => {
  const s = stubFetch({ status: () => Promise.resolve(new Response(JSON.stringify({ grantee: GRANTEE, grant: null }), { status: 200 })) });
  try {
    await assert.rejects(
      sandboxGrantRequest(signer(), 'grant', ACTIONS, VALID_UNTIL, '0g-account'),
      (e) => e instanceof SandboxGrantUnknownError
        && /no answer came to the change of the 0G account's permission; it now holds none/.test(e.message),
    );
  } finally { s.restore(); }
});

const halfBody = (status) => (init = {}) => new Response(
  new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('{"ok":true,')),
      init.signal?.addEventListener('abort', () => c.error(new DOMException('The operation was aborted due to timeout', 'TimeoutError')));
    },
  }),
  { status, headers: { 'content-type': 'application/json' } },
);

test('a relay that sends its headers and then half a body cannot hold the caller forever', async () => {
  const s = stubFetch({
    relay: (init) => Promise.resolve(halfBody(200)(init)),
    status: () => Promise.resolve(new Response(JSON.stringify({
      grantee: GRANTEE, grant: { owner: OWNER, grantee: GRANTEE, actions: ACTIONS, valid_until: VALID_UNTIL, created_at: 1 },
    }), { status: 200 })),
  });
  try {
    const bounded = sandboxGrantRequest({ ...signer(), relayTimeoutMs: 100 }, 'grant', ACTIONS, VALID_UNTIL, '0g-account');
    const done = await Promise.race([bounded.then(() => 'done', (e) => `threw: ${e.message}`), new Promise((r) => setTimeout(() => r('held'), 1500))]);
    assert.notEqual(done, 'held', 'the caller was held forever by a body that never ends');
    assert.equal(done, 'done', `the grant holds; instead: ${done}`);
  } finally { s.restore(); }
});

test('half a body after a refusal is the refusal it says', async () => {
  const s = stubFetch({ relay: (init) => Promise.resolve(halfBody(409)(init)), status: () => Promise.resolve(new Response('down', { status: 500 })) });
  try {
    const bounded = sandboxGrantRequest({ ...signer(), relayTimeoutMs: 100 }, 'grant', ACTIONS, VALID_UNTIL, '0g-account');
    const done = await Promise.race([bounded.then(() => 'done', (e) => `threw: ${e.name}: ${e.message}`), new Promise((r) => setTimeout(() => r('held'), 1500))]);
    assert.notEqual(done, 'held', 'the caller was held forever by a body that never ends');
    assert.match(done, /threw: .*\/sandbox-grant failed: HTTP 409/, `the refusal it says: ${done}`);
  } finally { s.restore(); }
});
