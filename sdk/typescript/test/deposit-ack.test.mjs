import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/deposit-ack-xdg';

const { AgentDNA } = await import('../dist/index.js');

const OWNER = privateKeyToAccount('0x' + '4c'.repeat(32));
const SEAL = `0x${'5e'.repeat(32)}`;
const PROVIDER = '0x' + '77'.repeat(20);
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const CONTRACT = '0x' + 'bb'.repeat(20);
const ADDRESSES = {
  agenticID: '0x' + '01'.repeat(20),
  teeDataVerifier: '0x' + '02'.repeat(20),
  verifiedFeedback: '0x' + '03'.repeat(20),
  tappRegistry: CONTRACT,
  sandboxServing: CONTRACT,
};
const APP_IDS = { attestor_app_id: 'app-attestor', kms_app_id: 'app-kms', sandbox_app_id: 'app-sandbox', sandbox_grantee: '0x' + 'ee'.repeat(20) };

function attestorServer({ field, broker } = {}) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null });
      const json = (code, b) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          sandbox_snapshot: '0g-sealed',
          sandbox_provider_addr: PROVIDER,
          ...APP_IDS,
          ...(field !== undefined ? { deposit_ack_app_ids: field } : {}),
          ...(broker ? { sandbox_broker: BROKER } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        return json(200, { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: '0x' + 'ee'.repeat(20), grant: { owner: OWNER.address, grantee: '0x' + 'ee'.repeat(20), actions: ['create', 'start', 'stop', 'delete'], valid_until: Math.floor(Date.now() / 1000) + 86400, created_at: 1 } });
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { seal_id: SEAL, settings_version: 2, sandbox_id: 'sb-1', sandbox_way: 'deposit' });
      }
      if (req.method === 'POST') {
        if (url.pathname === '/deploy' || url.pathname === '/clone' || url.pathname === '/start') {
          return json(200, { seal_id: SEAL, agent_seal_addr: OWNER.address });
        }
        return json(200, { ok: true });
      }
      json(404, {});
    });
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, port: server.address().port, seen })));
}

function stubClient({ acked = () => true } = {}) {
  const reads = [];
  const client = {
    readContract: async ({ functionName, args }) => {
      if (functionName === 'getBalance') return [10n ** 18n, 0n, 0n];
      if (functionName === 'getAgentSeal') return '0x' + '99'.repeat(20);
      assert.equal(functionName, 'isAcknowledged');
      reads.push(args[1]);
      return acked(args[1]);
    },
    getCode: async () => '0x',
  };
  return { client, reads: { get count() { return reads.length; }, items: reads } };
}

function agAt(port, { acked, addresses = ADDRESSES, account = OWNER, componentAppIds } = {}) {
  const stub = stubClient({ acked });
  const ag = new AgentDNA({ attestorUrl: `http://127.0.0.1:${port}`, account, addresses, ...(componentAppIds ? { componentAppIds } : {}) });
  ag['ctx'].publicClient = stub.client;
  ag['ctx'].walletClient = { ...ag['ctx'].walletClient, writeContract: async () => '0xtx' };
  return { ag, chainReads: stub.reads };
}

function balanceOk(ag) {
  ag.agent.attestor.getEffectiveBalance = async () => ({ balanceWei: 10n ** 18n, reservedWei: 0n, outstandingDebtWei: 0n, pendingSettlementWei: 0n, availableWei: 10n ** 18n });
}

async function withServer(opts, fn) {
  const s = await attestorServer(opts);
  try {
    return await fn(s);
  } finally {
    s.server.close();
  }
}

// — ackStatus / ack: attestor (with field, empty field, without) × way × explicit ids —

test('with the field, the deposit way acknowledges only the attestor\'s deposit list', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    const answer = await ag.ackStatus(OWNER.address);
    assert.deepEqual(answer, { allAcked: false, missing: ['app-sandbox'] });
    assert.deepEqual(chainReads.items, ['app-sandbox']);
    assert.equal(chainReads.count, 1, 'one chain read, not one per legacy component');
  });
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    const answer = await ag.ackStatus(OWNER.address, { payFrom: 'deposit' });
    assert.deepEqual(answer, { allAcked: false, missing: ['app-sandbox'] });
    assert.equal(chainReads.count, 1);
  });
});

test('with the field, the account way acknowledges nothing: no chain read, no address needed', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag, chainReads } = agAt(s.port);
    const answer = await ag.ackStatus(OWNER.address, { payFrom: '0g-account' });
    assert.deepEqual(answer, { allAcked: true, missing: [] });
    assert.equal(chainReads.count, 0);
    const keyless = new AgentDNA({ attestorUrl: `http://127.0.0.1:${s.port}`, addresses: ADDRESSES });
    keyless['ctx'].publicClient = stubClient().client;
    const none = await keyless.ackStatus(undefined, { payFrom: '0g-account' });
    assert.deepEqual(none, { allAcked: true, missing: [] }, 'no address is needed when nothing is read');
    await assert.rejects(keyless.ackStatus(), /no user address/, 'the deposit way still needs one');
  });
});

test('an empty field means nothing to acknowledge on every way', async () => {
  for (const payFrom of [undefined, 'deposit', '0g-account']) {
    await withServer({ field: [] }, async (s) => {
      const { ag, chainReads } = agAt(s.port);
      assert.deepEqual(await ag.ackStatus(OWNER.address, { payFrom }), { allAcked: true, missing: [] });
      assert.equal(chainReads.count, 0);
      assert.equal(await ag.ack({ payFrom }), null);
    });
  }
});

test('without the field, everything is as it always was', async () => {
  await withServer({}, async (s) => {
    const { ag, chainReads } = agAt(s.port);
    await ag.ackStatus(OWNER.address);
    assert.deepEqual(chainReads.items, ['app-attestor', 'app-kms', 'app-sandbox']);
    chainReads.items.length = 0;
    await ag.ackStatus(OWNER.address, { payFrom: '0g-account' });
    assert.deepEqual(chainReads.items, ['app-attestor', 'app-kms']);
  });
});

test('a field that is no list, or an entry that is no text, is as if there were no field', async () => {
  for (const field of ['app-sandbox', 3, { 0: 'app-sandbox' }, ['app-sandbox', 7]]) {
    await withServer({ field }, async (s) => {
      const { ag, chainReads } = agAt(s.port);
      await ag.ackStatus(OWNER.address);
      assert.deepEqual(chainReads.items, ['app-attestor', 'app-kms', 'app-sandbox'], JSON.stringify(field));
      chainReads.items.length = 0;
      const r = await ag.ackStatus(OWNER.address, { payFrom: '0g-account' });
      assert.deepEqual(r, { allAcked: true, missing: [] }, 'the account way is fine either way');
      assert.deepEqual(chainReads.items, ['app-attestor', 'app-kms'], JSON.stringify(field));
    });
  }
});

test('an explicit componentAppIds wins over the field on both ways', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { componentAppIds: ['app-a', 'app-b', 'app-sandbox'], acked: () => false });
    const r = await ag.ackStatus(OWNER.address);
    assert.deepEqual(r.missing, ['app-a', 'app-b', 'app-sandbox']);
    assert.deepEqual(chainReads.items, ['app-a', 'app-b', 'app-sandbox']);
    chainReads.items.length = 0;
    const r2 = await ag.ackStatus(OWNER.address, { payFrom: '0g-account' });
    assert.deepEqual(r2.missing, ['app-a', 'app-b'], 'the account way drops the sandbox slot, as today');
    assert.deepEqual(chainReads.items, ['app-a', 'app-b']);
  });
});

test('components() keeps describing all three apps, whatever the way or the field', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag } = agAt(s.port);
    ag['ctx'].publicClient.readContract = async ({ functionName, args }) => {
      if (functionName === 'getAppInfo') {
        return { composeHash: '0x' + '11'.repeat(32), volumesHash: '0x' + '22'.repeat(32), imageHashes: [], owner: OWNER.address, registeredAt: 1n };
      }
      if (functionName === 'getAckVersion') return 1n;
      if (functionName === 'getNodeList') return [];
      if (functionName === 'isAcknowledged') return false;
      throw new Error(`unexpected read ${functionName} ${args?.join(',')}`);
    };
    const listed = await ag.components(OWNER.address);
    assert.deepEqual(listed.map((c) => c.appId), ['app-attestor', 'app-kms', 'app-sandbox']);
  });
});

test('ack(): null when nothing is missing, the missing app written when one is', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag } = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    assert.equal(await ag.ack({ payFrom: '0g-account' }), null);
    const wrote = [];
    ag['ctx'].walletClient.writeContract = async (x) => {
      wrote.push(x);
      return '0xtx';
    };
    const tx = await ag.ack();
    assert.equal(tx, '0xtx');
    assert.deepEqual(wrote[0].args, [['app-sandbox']]);
  });
});

// — the preflight of deploy and clone, with the field —

const NEW_TEXT = (who, apps) =>
  `the sandbox provider's version is not acknowledged by ${who}: ${apps} — call ack() once, then retry`;
const OLD_TEXT = (who, apps) =>
  `trust roots not acknowledged for ${who}: ${apps} — call ack() once, then retry`;

test('a deposit-way create with the field: preflight asks only the deposit list, and says it the new way', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    ag.agent.preflightCanReceiveNfts = async () => {};
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b', sandbox: {} }),
      (e) => e.message === NEW_TEXT(OWNER.address, 'app-sandbox'),
    );
    assert.deepEqual(chainReads.items, ['app-sandbox']);
  });
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag } = agAt(s.port);
    ag.agent.preflightCanReceiveNfts = async () => {};
    balanceOk(ag);
    const accepted = await ag.agent.deploy({ name: 'a', description: 'b', sandbox: {} });
    assert.equal(accepted.sealId, SEAL);
  });
});

test('an account-way create with the field: no acknowledgement is read, the grant still is', async () => {
  await withServer({ field: ['app-sandbox'], broker: true }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: () => false });
    ag.agent.preflightCanReceiveNfts = async () => {};
    const accepted = await ag.agent.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } });
    assert.equal(accepted.sealId, SEAL);
    assert.equal(chainReads.count, 0, 'no acknowledgement was read');
    assert.ok(s.seen.find((r) => r.url === `/sandbox-grant?owner=${OWNER.address}&way=account`));
  });
});

test('a mint-only deploy with the field: no acknowledgement is read', async () => {
  await withServer({ field: ['app-sandbox'] }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: () => false });
    ag.agent.preflightCanReceiveNfts = async () => {};
    const accepted = await ag.agent.deploy({ name: 'a', description: 'b' });
    assert.equal(accepted.sealId, SEAL);
    assert.equal(chainReads.count, 0);
  });
});

test('a clone with the field: nothing with a broker, the deposit list without one', async () => {
  await withServer({ field: ['app-sandbox'], broker: true }, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: () => false });
    ag.agent.preflightCanReceiveNfts = async () => {};
    ag.agent.id.cloneSourceOf = async () => 1n;
    await ag.agent.clone({ sourceAgentId: 1n, targetOwner: OWNER.address });
    assert.equal(chainReads.count, 0, 'a clone with a broker acknowledges nothing');
  });
  for (const acked of [() => true, (id) => id !== 'app-sandbox']) {
    await withServer({ field: ['app-sandbox'], broker: false }, async (s) => {
      const { ag, chainReads } = agAt(s.port, { acked });
      ag.agent.preflightCanReceiveNfts = async () => {};
      ag.agent.id.cloneSourceOf = async () => 1n;
      if (acked('app-sandbox')) {
        await ag.agent.clone({ sourceAgentId: 1n, targetOwner: OWNER.address });
      } else {
        await assert.rejects(
          ag.agent.clone({ sourceAgentId: 1n, targetOwner: OWNER.address }),
          (e) => e.message === NEW_TEXT(OWNER.address, 'app-sandbox'),
        );
        assert.deepEqual(chainReads.items, ['app-sandbox']);
      }
    });
  }
});

test('without the field the old text and the old set stay', async () => {
  await withServer({}, async (s) => {
    const { ag, chainReads } = agAt(s.port, { acked: (id) => id !== 'app-attestor' });
    ag.agent.preflightCanReceiveNfts = async () => {};
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b', sandbox: {} }),
      (e) => e.message === OLD_TEXT(OWNER.address, 'app-attestor'),
    );
    assert.deepEqual(chainReads.items, ['app-attestor', 'app-kms', 'app-sandbox']);
  });
});
