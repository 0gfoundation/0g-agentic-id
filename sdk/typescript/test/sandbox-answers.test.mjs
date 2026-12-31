import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-answers-xdg';

const {
  AgentDNA, AttestorClient, AccountRefusedError, SandboxSellerError, SandboxGrantMissingError,
} = await import('../dist/index.js');
const browser = await import('../dist/browser.js');

const OWNER = '0x' + 'aa'.repeat(20);
const SEAL = `0x${'5e'.repeat(32)}`;
const SIG = `0x${'ab'.repeat(65)}`;
const PROVIDER = '0x' + '77'.repeat(20);
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const ADDRESSES = {
  agenticID: '0x' + '01'.repeat(20),
  teeDataVerifier: '0x' + '02'.repeat(20),
  verifiedFeedback: '0x' + '03'.repeat(20),
};

async function withRefusals({ refusals = [], config = { sandbox_broker: BROKER } } = {}, fn) {
  const log = [];
  const signed = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : null;
      log.push({ method: req.method, path: url.pathname, body });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, { sandbox_snapshot: '0g-sealed', sandbox_provider_addr: PROVIDER, ...config });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        return json(200, { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 });
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { seal_id: SEAL, settings_version: 2, sandbox_id: 'sb-1', sandbox_way: 'account' });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: '0x' + 'ee'.repeat(20), grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: 2000000000, created_at: 1 } });
      }
      if (req.method === 'POST') {
        const refusal = refusals.find((r) => r.path === url.pathname);
        if (refusal) return json(refusal.status, refusal.body);
        return json(200, { seal_id: SEAL, agent_seal_addr: OWNER });
      }
      json(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const c = new AttestorClient({
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: {},
    account: { address: OWNER },
    walletClient: { signMessage: async ({ message }) => { signed.push(message); return SIG; } },
  });
  try {
    await fn({ c, log, signed, port: server.address().port });
  } finally {
    server.close();
  }
}

const DEPLOY_PARAMS = { name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } };

test('402 account_refused becomes AccountRefusedError with reason and message', async () => {
  await withRefusals({ refusals: [{
    path: '/deploy', status: 402,
    body: { error: { code: 'account_refused', message: 'this 0G account has no funds left' }, way: 'account', action: 'create', reason: 'no_funds' },
  }] }, async ({ c }) => {
    await assert.rejects(c.deploy(DEPLOY_PARAMS), (e) =>
      e instanceof AccountRefusedError && e.reason === 'no_funds' && e.message === 'this 0G account has no funds left');
  });
});

test('an unknown account reason is shown as the attestor says it', async () => {
  await withRefusals({ refusals: [{
    path: '/deploy', status: 402,
    body: { error: { code: 'account_refused', message: 'the key reached its monthly order budget' }, way: 'account', action: 'create', reason: 'key_budget' },
  }] }, async ({ c }) => {
    await assert.rejects(c.deploy(DEPLOY_PARAMS), (e) =>
      e instanceof AccountRefusedError && e.reason === 'key_budget' && /monthly order budget/.test(e.message));
  });
});

test('a broker that does not know the wallet is account_refused too', async () => {
  await withRefusals({ refusals: [{
    path: '/deploy', status: 402,
    body: { error: { code: 'account_refused', message: 'the wallet key cannot be used' }, reason: 'unknown_key' },
  }] }, async ({ c }) => {
    await assert.rejects(c.deploy(DEPLOY_PARAMS), (e) => e instanceof AccountRefusedError && e.reason === 'unknown_key');
  });
});

test('402 and 409 sandbox_grant_missing become SandboxGrantMissingError with payFrom and action', async () => {
  await withRefusals({ refusals: [
    { path: '/deploy', status: 402, body: { error: { code: 'sandbox_grant_missing', message: 'allow the attestor to order for you' }, way: 'account', action: 'create' } },
    { path: '/start', status: 409, body: { error: { code: 'sandbox_grant_missing', message: 'the grant does not name start' }, way: 'account', action: 'start' } },
  ] }, async ({ c }) => {
    await assert.rejects(c.deploy(DEPLOY_PARAMS), (e) =>
      e instanceof SandboxGrantMissingError && e.payFrom === '0g-account' && e.action === 'create');
    await assert.rejects(c.lifecycle('start', { sealId: SEAL, sandboxId: 'sb-1' }), (e) =>
      e instanceof SandboxGrantMissingError && e.payFrom === '0g-account' && e.action === 'start');
  });
});

test('a deposit-way sandbox_grant_missing keeps its shape and gains payFrom', async () => {
  await withRefusals({ refusals: [
    { path: '/stop', status: 409, body: { error: { code: 'sandbox_grant_missing', message: 'no grant for this attestor' } } },
  ], config: {} }, async ({ c }) => {
    await assert.rejects(c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' }), (e) =>
      e instanceof SandboxGrantMissingError && e.payFrom !== '0g-account');
  });
});

test('409 wrong_seller, 409 not_the_payer and 503 sandbox_broker_unavailable become SandboxSellerError', async () => {
  for (const [status, code] of [[409, 'wrong_seller'], [409, 'not_the_payer'], [503, 'sandbox_broker_unavailable']]) {
    await withRefusals({ refusals: [{
      path: '/stop', status,
      body: { error: { code, message: `this is ${code}` } },
    }] }, async ({ c }) => {
      await assert.rejects(c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' }), (e) =>
        e instanceof SandboxSellerError && e.code === code && e.message === `this is ${code}`);
    });
  }
});

test('after a refusal the next request is signed for the seller /config names by then', async () => {
  const NEXT = '0x90F79bf6EB2c4f870365E785982E1f101E93b906';
  const WRONG = { error: { code: 'wrong_seller', message: 'signed for another seller' } };
  const STALE = { error: { code: 'bad_request', message: 'owner envelope targets another provider; refresh config and sign again' } };
  const onAccount = [{ sandbox_broker: BROKER }, { sandbox_broker: { ...BROKER, signer: NEXT } }, BROKER.signer];
  const onDeposit = [{}, { sandbox_provider_addr: NEXT }, PROVIDER];
  for (const [what, path, status, body, [before, after, first], ask] of [
    ['a stop on the account way', '/stop', 409, WRONG, onAccount, (c) => c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' })],
    ['a stop on the deposit way', '/stop', 400, STALE, onDeposit, (c) => c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' })],
    ['a retry', '/retry', 409, WRONG, onAccount, (c) => c.retry({ sealId: SEAL, payFrom: '0g-account' })],
    ['a deploy', '/deploy', 409, WRONG, onAccount, (c) => c.deploy(DEPLOY_PARAMS)],
  ]) {
    const refusals = [{ path, status, body }];
    const config = { ...before };
    await withRefusals({ refusals, config }, async ({ c, signed }) => {
      const signedFor = () => JSON.parse(signed.at(-1)).provider;
      await assert.rejects(ask(c), what);
      assert.equal(signedFor(), first, what);
      refusals.length = 0;
      Object.assign(config, after);
      await ask(c);
      assert.equal(signedFor(), NEXT, what);
    });
  }
});

test('an answer without these fields stays the plain refusal it is today', async () => {
  await withRefusals({ refusals: [{
    path: '/stop', status: 409,
    body: { error: { code: 'some_old_code', message: 'an older attestor answer' } },
  }] }, async ({ c }) => {
    await assert.rejects(c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' }), (e) =>
      !(e instanceof SandboxSellerError) && !(e instanceof AccountRefusedError) && !(e instanceof SandboxGrantMissingError)
        && /an older attestor answer/.test(e.message));
  });
});

test('a repeated deploy with the same idempotency key and bytes gets the first answer, not a spent-envelope error', async () => {
  const answers = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, { sandbox_snapshot: '0g-sealed', sandbox_provider_addr: PROVIDER, sandbox_broker: BROKER });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        return json(200, { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 });
      }
      if (req.method === 'POST' && url.pathname === '/deploy') {
        answers.push(body);
        if (answers.length === 1) return json(500, { error: 'transient' });
        return json(200, { seal_id: SEAL, agent_seal_addr: OWNER });
      }
      json(404, {});
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const c = new AttestorClient({
      attestorUrl: `http://127.0.0.1:${server.address().port}`,
      addresses: {},
      account: { address: OWNER },
      walletClient: { signMessage: async () => SIG },
    });
    const accepted = await c.deploy({ ...DEPLOY_PARAMS, idempotencyKey: 'fixed-key' });
    assert.equal(accepted.seal_id, SEAL);
    assert.equal(answers.length, 2, 'the retry POSTs the same idempotency key');
    assert.equal(answers[0].idempotency_key, 'fixed-key');
    assert.equal(answers[1].idempotency_key, 'fixed-key');
  } finally {
    server.close();
  }
});

test('the new errors are exported from index.ts and browser.ts', async () => {
  assert.equal(typeof AccountRefusedError, 'function');
  assert.equal(typeof SandboxSellerError, 'function');
  assert.equal(typeof browser.AccountRefusedError, 'function');
  assert.equal(typeof browser.SandboxSellerError, 'function');
  assert.equal(typeof browser.SandboxGrantMissingError, 'function');
});

test('the AgentDNA facade re-exports the new errors', async () => {
  const ag = new AgentDNA({ attestorUrl: 'http://127.0.0.1:1', addresses: ADDRESSES, account: { address: OWNER } });
  assert.ok(ag);
  const mod = await import('../dist/index.js');
  assert.equal(typeof mod.AccountRefusedError, 'function');
  assert.equal(typeof mod.SandboxSellerError, 'function');
});
