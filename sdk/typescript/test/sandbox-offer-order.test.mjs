import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress } from 'viem';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-price-xdg';

const {
  AgentDNA, AttestorClient, SandboxOfferError, SandboxSellerError, sandboxOffer,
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
const OFFER = { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 };

async function withAttestor({ config, deployments = {}, offer = OFFER, deployStatus = 0, ctxPayFrom, sealId = SEAL } = {}, fn) {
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
        return json(200, { sandbox_snapshot: '0g-sealed', sandbox_provider_addr: PROVIDER, ...(typeof rest === 'function' ? rest() : rest) });
      }
      if (req.method === 'GET' && url.pathname === '/operator' && config?.operator) {
        return json(200, config.operator);
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        if (offer === 'missing') return json(404, { error: 'not found' });
        if (offer === 'hang') return;
        if (offer === null)
          return json(503, { error: { code: 'sandbox_broker_unavailable', message: 'the sandbox broker cannot be reached' } });
        if (offer === 'garbage') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('not json at all'); }
        return json(200, typeof offer === 'function' ? offer(url.searchParams.get('snapshot')) : offer);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${sealId}`) {
        return json(200, { seal_id: sealId, settings_version: 2, ...(deployments[sealId] ?? {}) });
      }
      if (req.method === 'GET' && url.pathname === '/deployments') {
        return json(200, []);
      }
      if (req.method === 'POST' && url.pathname === '/deploy' && deployStatus) {
        return json(deployStatus, { error: { code: 'bad_request', message: 'the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again' } });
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
    payFrom: ctxPayFrom,
    walletClient: { signMessage: async ({ message }) => { signed.push(message); return SIG; } },
  };
  try {
    await fn({ ctx, log, signed, url: ctx.attestorUrl });
  } finally {
    server.close();
  }
}

const lastEnvelope = (signed) => {
  assert.ok(signed.length, 'nothing was signed');
  return JSON.parse(signed[signed.length - 1]);
};

const offerReads = (log) => log.filter((r) => r.method === 'GET' && r.path === '/sandbox-offer');
const posts = (log, path) => log.filter((r) => r.method === 'POST' && r.path === path);

test('sandboxOffer reads both prices and the provider count, snapshot named', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ url }) => {
    const offer = await sandboxOffer(url, { snapshot: '0g-sealed' });
    assert.deepEqual(offer, { snapshot: '0g-sealed', hourlyMicros: 10800, stoppedHourlyMicros: 200, providers: 2 });
    const ag = new AgentDNA({ attestorUrl: url, addresses: { agenticID: '0x' + 'cc'.repeat(20) } });
    assert.deepEqual(await ag.sandboxOffer({ snapshot: '0g-sealed' }), offer);
  });
});

test('a price that is not a whole number is no price; 0 is a price', async () => {
  await withAttestor({ offer: { snapshot: '0g-sealed', hourly_micros: -1, stopped_hourly_micros: 1.5, providers: 1 } }, async ({ url }) => {
    const offer = await sandboxOffer(url);
    assert.equal(offer.hourlyMicros, null, '-1 is no price');
    assert.equal(offer.stoppedHourlyMicros, null, '1.5 is no price');
  });
  await withAttestor({ offer: { snapshot: '0g-sealed', hourly_micros: 0, stopped_hourly_micros: 0, providers: 1 } }, async ({ url }) => {
    const offer = await sandboxOffer(url);
    assert.equal(offer.hourlyMicros, 0, '0 is a price');
    assert.equal(offer.stoppedHourlyMicros, 0, '0 is a price while stopped too');
  });
});

test('a 503 from the attestor is SandboxSellerError sandbox_broker_unavailable', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER }, offer: null }, async ({ url }) => {
    await assert.rejects(sandboxOffer(url), (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable');
  });
});

test('deploy: nothing is signed when nobody offers the image', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER }, offer: { snapshot: '0g-sealed', hourly_micros: null, stopped_hourly_micros: null, providers: 0 } }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
      (e) => e instanceof SandboxOfferError && /no sandbox provider offers this agent's image/.test(e.message),
    );
    assert.equal(signed.length, 0, 'no wallet call at all');
  });
});

test('deploy: the limit named is signed as the payload limit, no offer read', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account', maxHourlyMicros: 1000 } });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, 1000);
    assert.equal(offerReads(log).length, 0, 'a named limit reads no offer');
  });
});

test('deploy: the default limit is the price and a half more, rounded up, from one read', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER }, offer: { snapshot: '0g-sealed', hourly_micros: 10001, stopped_hourly_micros: 200, providers: 3 } }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, Math.ceil(10001 * 1.5));
    assert.equal(offerReads(log).length, 1, 'the offer is read once per create');
  });
});

test('deploy: the offer names the very snapshot that is signed', async () => {
  const seen = [];
  await withAttestor({
    config: { sandbox_broker: BROKER },
    offer: (snap) => { seen.push(snap); return { snapshot: snap, hourly_micros: 500, stopped_hourly_micros: 10, providers: 1 }; },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account', sealedImage: '0g-img-x' } });
    assert.deepEqual(seen, ['0g-img-x']);
    assert.equal(lastEnvelope(signed).payload.snapshot, '0g-img-x');
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, 750);
  });
});

test('reset: the limit is signed, from the row the way is inherited', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'account' } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('reset', { sealId: SEAL });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, Math.ceil(10800 * 1.5));
  });
});

test('reset: a named limit overrides the offer on the account way', async () => {
  await withAttestor({
    config: { sandbox_broker: BROKER },
    deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'account' } },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('reset', { sealId: SEAL, maxHourlyMicros: 7 });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, 7);
  });
});

test('start without a sandbox is a create and carries the limit of the client payFrom', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER }, ctxPayFrom: '0g-account' }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.lifecycle('start', { sealId: SEAL, resolveSandbox: true });
    assert.equal(lastEnvelope(signed).action, 'create');
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, Math.ceil(10800 * 1.5));
    assert.ok(posts(log, '/start').length, 'the start request was sent');
  });
});

test('retry carries the limit on the account way and only the payload differs on the deposit way', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.retry({ sealId: SEAL, payFrom: '0g-account', maxHourlyMicros: 9 });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, 9);
    await c.retry({ sealId: SEAL });
    assert.equal(lastEnvelope(signed).action, 'create');
    assert.equal('max_hourly_micros' in lastEnvelope(signed).payload, false, 'a deposit create carries no limit');
  });
});

test('a limit that is not a whole number from 1 to 2^53-1 is refused before anything is read or signed', async () => {
  const badValues = [0, -1, 1.5, '5', 2 ** 53, NaN];
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, log, signed }) => {
    const c = new AttestorClient(ctx);
    for (const v of badValues) {
      log.length = 0;
      signed.length = 0;
      await assert.rejects(c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account', maxHourlyMicros: v } }));
      assert.equal(log.length, 0, `nothing was read for ${String(v)}`);
      assert.equal(signed.length, 0, `nothing was signed for ${String(v)}`);
    }
    log.length = 0;
    signed.length = 0;
    await assert.rejects(c.lifecycle('reset', { sealId: SEAL, maxHourlyMicros: 0 }));
    await assert.rejects(c.retry({ sealId: SEAL, maxHourlyMicros: 0 }));
    await assert.rejects(c.lifecycle('start', { sealId: SEAL, resolveSandbox: true, maxHourlyMicros: 0 }));
    assert.equal(log.length, 0, 'nothing was read');
    assert.equal(signed.length, 0, 'nothing was signed');
  });
});

test('a deposit deploy changes no request: payload byte for byte, no offer read', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: {} });
    assert.deepEqual(lastEnvelope(signed).payload, { snapshot: '0g-sealed', sealed: true, env: {} });
    assert.equal(offerReads(log).length, 0, 'a deposit create asks for no offer');
  });
});

test('a deposit start, reset, retry and stop change no request: no offer read, no limit', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER }, deployments: { [SEAL]: { sandbox_id: 'sb-1', sandbox_way: 'deposit' } } }, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    signed.length = 0;
    await c.lifecycle('start', { sealId: SEAL, sandboxId: 'sb-1' });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, undefined);
    signed.length = 0;
    await c.lifecycle('stop', { sealId: SEAL, sandboxId: 'sb-1' });
    signed.length = 0;
    await c.lifecycle('reset', { sealId: SEAL });
    assert.equal(lastEnvelope(signed).payload.max_hourly_micros, undefined);
    signed.length = 0;
    await c.retry({ sealId: SEAL });
    assert.equal('max_hourly_micros' in lastEnvelope(signed).payload, false);
    assert.equal(offerReads(log).length, 0, 'a deposit create asks for no offer');
  });
});

test('an attestor without a broker keeps the deposit create as today', async () => {
  await withAttestor({}, async ({ ctx, signed, log }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: {} });
    assert.deepEqual(lastEnvelope(signed).payload, { snapshot: '0g-sealed', sealed: true, env: {} });
    assert.equal(offerReads(log).length, 0);
  });
});

test('the attestor refusal of a create without a limit reaches the caller with its sentence', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER }, deployStatus: 400 }, async ({ ctx }) => {
    const c = new AttestorClient(ctx);
    await assert.rejects(
      c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account', maxHourlyMicros: 1000 } }),
      (e) => /the signed request names no highest price per hour \(max_hourly_micros\); look at the price and sign again/.test(e.message),
    );
  });
});

const unreadableReasons = {
  broker503: { offer: null, why: (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable' },
  timeout: { offer: 'hang', why: (e) => /timeout|aborted/i.test(e.message) },
  notFound: { offer: 'missing', why: (e) => /\/sandbox-offer failed: HTTP 404/.test(e.message) },
  noJson: { offer: 'garbage', why: (e) => /\/sandbox-offer answered no JSON/.test(e.message) },
};

test('an account-way create whose offer cannot be read signs nothing, posts nothing, and the reason reaches the caller', async () => {
  process.env.AGENTIC_SANDBOX_OFFER_TIMEOUT_MS = '150';
  try {
    for (const [name, mode] of Object.entries(unreadableReasons)) {
      await withAttestor({
        config: { sandbox_broker: BROKER },
        offer: mode.offer,
        deployments: {},
        ctxPayFrom: '0g-account',
      }, async ({ ctx, signed, log }) => {
        const c = new AttestorClient(ctx);
        const calls = {
          deploy: () => c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
          start: () => c.lifecycle('start', { sealId: SEAL, resolveSandbox: true }),
          reset: () => c.lifecycle('reset', { sealId: SEAL }),
          retry: () => c.retry({ sealId: SEAL, payFrom: '0g-account' }),
        };
        for (const [op, call] of Object.entries(calls)) {
          signed.length = 0;
          log.length = 0;
          await assert.rejects(call(), (e) => mode.why(e), `${op} on a ${name} offer was not refused with its reason`);
          assert.equal(signed.length, 0, `${op}/${name}: nothing was signed`);
          assert.equal(log.filter((r) => r.method === 'POST').length, 0, `${op}/${name}: nothing was posted`);
          assert.equal(log.filter((r) => r.method === 'GET' && r.path === '/sandbox-offer').length, 1, `${op}/${name}: the offer was asked for once`);
        }
      });
    }
  } finally {
    delete process.env.AGENTIC_SANDBOX_OFFER_TIMEOUT_MS;
  }
});

test('deploy: the image is resolved once, and the snapshot signed is the one the offer was read for', async () => {
  let configReads = 0;
  const seen = [];
  await withAttestor({
    config: () => {
      configReads += 1;
      return { sandbox_broker: BROKER, frameworks: [{ name: '0g-harness', image: configReads === 1 ? 'img-a' : 'img-b' }] };
    },
    offer: (snap) => { seen.push(snap); return { snapshot: snap ?? '', hourly_micros: 500, stopped_hourly_micros: 10, providers: 1 }; },
  }, async ({ ctx, signed }) => {
    const c = new AttestorClient(ctx);
    await c.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } });
    const payload = lastEnvelope(signed).payload;
    assert.equal(payload.snapshot, seen[seen.length - 1], `the signed snapshot is the image the offer was read for: ${JSON.stringify(payload)} vs ${JSON.stringify(seen)}`);
    assert.equal(payload.max_hourly_micros, 750, `the limit is the one the offer gave: ${JSON.stringify(payload)}`);
  });
});

test('the price is read without a process: a browser has none', async () => {
  await withAttestor({ config: { sandbox_broker: BROKER } }, async ({ url }) => {
    const saved = globalThis.process;
    delete (globalThis as { process?: unknown }).process;
    try {
      const offer = await sandboxOffer(url);
      assert.equal(offer.hourlyMicros, 10800);
    } finally {
      (globalThis as { process?: unknown }).process = saved;
    }
  });
});
