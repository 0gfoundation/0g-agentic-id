import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-way-xdg';

const {
  AgentDNA, AttestorClient, SandboxSellerError,
} = await import('../dist/index.js');

const OWNER = '0x' + 'aa'.repeat(20);
const SEAL = `0x${'5e'.repeat(32)}`;
const SIG = `0x${'ab'.repeat(65)}`;
const PROVIDER = '0x' + '77'.repeat(20);
const BROKER = {
  app_id: 'broker-app',
  url: 'https://broker.example',
  signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
};
const ADDRESSES = {
  agenticID: '0x' + '01'.repeat(20),
  teeDataVerifier: '0x' + '02'.repeat(20),
  verifiedFeedback: '0x' + '03'.repeat(20),
};

async function withAttestor({ config, deployments = {}, sealId = SEAL } = {}, fn) {
  const log = [];
  const signed = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : null;
      log.push({ method: req.method, path: url.pathname, query: url.search, body });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        const { operator, ...rest } = config ?? {};
        return json(200, { sandbox_snapshot: '0g-sealed', sandbox_provider_addr: PROVIDER, ...rest });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        return json(200, { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 });
      }
      if (req.method === 'GET' && url.pathname === '/operator' && config?.operator) {
        return json(200, config.operator);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${sealId}`) {
        return json(200, { seal_id: sealId, settings_version: 2, ...(deployments[sealId] ?? {}) });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') {
        return json(200, []);
      }
      if (req.method === 'POST') return json(200, { seal_id: sealId, agent_seal_addr: OWNER });
      json(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ctx = {
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: { agenticID: '0x' + 'cc'.repeat(20) },
    chain: { id: 16602 },
    account: { address: OWNER },
    walletClient: { signMessage: async ({ message }) => { signed.push(message); return SIG; } },
  };
  try {
    await fn({ ctx, AttestorClient, log, signed, port: server.address().port });
  } finally {
    server.close();
  }
}

const lastEnvelope = (signed) => {
  assert.ok(signed.length, 'nothing was signed');
  return JSON.parse(signed[signed.length - 1]);
};

const deployCalls = (log) => log.filter((r) => r.method === 'POST').map((r) => r.path);

test('an account-way deploy names the broker signer as the envelope provider', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, log, signed }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } });
    const env = lastEnvelope(signed);
    assert.equal(env.action, 'create');
    assert.equal(getAddress(env.provider), getAddress(BROKER.signer));
    assert.notEqual(getAddress(env.provider), getAddress(PROVIDER));
    assert.ok(deployCalls(log).includes('/deploy'));
  });
});

test('a deposit-way deploy keeps the provider address, as today', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: {} });
    assert.equal(getAddress(lastEnvelope(signed).provider), getAddress(PROVIDER));
  });
});

test('an account-way deploy without a broker configured refuses, nothing signed', async () => {
  await withAttestor({}, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
      (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable',
    );
    assert.equal(signed.length, 0, 'refused before the signature');
  });
});

test('a null broker signer is re-read once, then refuses with nothing signed', async () => {
  await withAttestor({ config: { sandbox_broker: { ...BROKER, signer: null } } }, async ({ ctx, log, signed }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.lifecycle('start', { sealId: SEAL, payFrom: '0g-account' }),
      (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable',
    );
    assert.equal(log.filter((r) => r.path === '/config').length, 2, '/config is read once more');
    assert.equal(signed.length, 0);
  });
});

test('envelopeTtlSec above 300 is refused before the signature on the account way', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.deploy({
        name: 'a', description: 'b',
        sandbox: { payFrom: '0g-account' },
        envelopeTtlSec: 301,
      }),
      /300/,
    );
    assert.equal(signed.length, 0, 'refused before the signature');
  });
});

test('an envelopeTtlSec of 301 on the deposit way works as today', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: {}, envelopeTtlSec: 900 });
    assert.ok(signed.length > 0);
  });
});

test('start and stop follow sandbox_way; the other way is refused before signing', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'account' } },
  }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('start', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(getAddress(lastEnvelope(signed).provider), getAddress(BROKER.signer));
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(getAddress(lastEnvelope(signed).provider), getAddress(BROKER.signer));
    const before = signed.length;
    await assert.rejects(
      c.lifecycle('start', { sealId: SEAL, sandboxId: 'sb-1', payFrom: 'deposit' }),
      (e) => e instanceof SandboxSellerError && e.code === 'wrong_seller',
    );
    await assert.rejects(
      c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1', payFrom: 'deposit' }),
      (e) => e instanceof SandboxSellerError && e.code === 'wrong_seller',
    );
    assert.equal(signed.length, before, 'a call naming the other way signs nothing');
  });
});

test('a deposit-way sandbox on a broker attestor keeps the deposit provider', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'deposit' } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('start', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(getAddress(lastEnvelope(signed).provider), getAddress(PROVIDER));
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(getAddress(lastEnvelope(signed).provider), getAddress(PROVIDER));
  });
});

test('a stop reads exactly one deployment row and one /config with a broker', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'deposit' } },
  }, async ({ ctx, log }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(log.filter((r) => r.path === '/config').length, 1, '/config kept for the client life');
    assert.equal(log.filter((r) => r.path === `/deployment/${SEAL}`).length, 2, 'one row per stop');
  });
});

test('a stop without a broker reads no deployment row at all', async () => {
  await withAttestor({ deployments: { [SEAL]: { sandbox_id: 'sb-1' } } }, async ({ ctx, log, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(log.filter((r) => r.path === `/deployment/${SEAL}`).length, 0);
    assert.equal(getAddress(lastEnvelope(signed).provider), getAddress(PROVIDER));
  });
});

test('a given sandbox id that is not the row\'s refuses before the signature', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-9', sandbox_way: 'account' } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' }),
      /the agent's sandbox has changed since it was read/,
    );
    assert.equal(signed.length, 0);
  });
});

test('a stop of a way the attestor states neither signs for the deposit provider', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1' } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    const env = lastEnvelope(signed);
    assert.equal(env.action, 'stop');
    assert.equal(getAddress(env.provider), getAddress(PROVIDER));
  });
});

test('an account-way reset inherits the way of the sandbox it replaces', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'account', settings_version: 2 } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('reset', { sealId: SEAL });
    const env = lastEnvelope(signed);
    assert.equal(env.action, 'create');
    assert.equal(getAddress(env.provider), getAddress(BROKER.signer));
  });
});

test('a first start with no io sandbox goes the way the call names', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { settings_version: 2 } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('start', { sealId: SEAL, resolveSandbox: true, payFrom: '0g-account' });
    const env = lastEnvelope(signed);
    assert.equal(env.action, 'create');
    assert.equal(getAddress(env.provider), getAddress(BROKER.signer));
  });
});

test('an operator agentic_id stays in the message on the account way', async () => {
  await withAttestor({
    config: {
      sandbox_broker: BROKER,
      operator: { owner: '0x' + 'bb'.repeat(20), operator: OWNER, version: 1, allow_recreate: true, expires_at: 4102444800, checkpoint: { number: 1, hash: `0x${'ab'.repeat(32)}` } },
    },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'account', settings_version: 2 } },
  }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('start', { sealId: SEAL, sandboxId: 'sb-1' });
    const env = lastEnvelope(signed);
    assert.equal(env.action, 'start');
    assert.ok(env.agentic_id, 'the operator binding stays in the message');
    assert.equal(env.agentic_id.seal_id, SEAL);
  });
});

async function agAt(port, opts = {}) {
  const { AgentDNA: A } = await import('../dist/index.js');
  return new A({
    attestorUrl: `http://127.0.0.1:${port}`,
    addresses: ADDRESSES,
    account: privateKeyToAccount('0x' + '3c'.repeat(32)),
    ...opts,
  });
}

function myListServer(rows, config) {
  const server = createServer((req, res) => {
    const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && url.pathname === '/config') return json(200, { sandbox_snapshot: '0g-sealed', sandbox_provider_addr: PROVIDER, ...(config ?? {}) });
    if (req.method === 'GET' && url.pathname === '/deployments') {
      return json(200, rows);
    }
    json(404, {});
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, port: server.address().port })));
}

test('listMyDeployments rows say the way from placement, and deployment(sealId) from sandbox_way', async () => {
  const rows = [
    { seal_id: SEAL, phase: 'running', sandbox_id: 'sb-1', placement: { payer: OWNER, provider_app_id: 'p1', preview_urls: { '8080': 'https://acct.example' } } },
    { seal_id: '0x' + '11'.repeat(32), phase: 'running', sandbox_id: 'sb-2', placement: null },
    { seal_id: '0x' + '22'.repeat(32), phase: 'offline' },
  ];
  const s = await myListServer(rows, { sandbox_broker: BROKER });
  try {
    const ag = await agAt(s.port);
    const mine = await ag.agent.listMyDeployments();
    assert.equal(mine[0].payFrom, '0g-account');
    assert.equal(mine[0].placement.previewUrls['8080'], 'https://acct.example');
    assert.equal(mine[1].payFrom, 'deposit');
    assert.equal(mine[1].placement, null);
    assert.equal(mine[2].payFrom, null);
  } finally {
    s.server.close();
  }
});

test('agent.deployment(sealId) says the way from sandbox_way', async () => {
  const cases = [
    [{ sandbox_id: 'sb-1', sandbox_way: 'account' }, '0g-account'],
    [{ sandbox_id: 'sb-1', sandbox_way: 'deposit' }, 'deposit'],
    [{ sandbox_id: 'sb-1' }, 'deposit'],
    [{}, null],
  ];
  for (const [row, expected] of cases) {
    const server = createServer((req, res) => {
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      const url = new URL(req.url, 'http://x');
      if (req.method === 'GET' && url.pathname === '/config') return json(200, { sandbox_snapshot: '0g-sealed' });
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) return json(200, { seal_id: SEAL, ...row });
      json(404, {});
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      const ag = await agAt(server.address().port);
      const d = await ag.agent.deployment(SEAL);
      assert.equal(d.payFrom, expected, JSON.stringify(row));
    } finally {
      server.close();
    }
  }
});
