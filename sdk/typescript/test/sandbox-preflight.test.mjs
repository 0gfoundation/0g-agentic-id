import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-preflight-xdg';

const {
  AgentDNA, SandboxGrantMissingError, SandboxSellerError,
} = await import('../dist/index.js');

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

function attestorServer({ grant, deployStatus = 200, broker = true } = {}) {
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
          ...(broker ? { sandbox_broker: BROKER } : {}),
        });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        return json(200, { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') {
        return json(200, { grantee: '0x' + 'ee'.repeat(20), grant: grant ?? null });
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { seal_id: SEAL, settings_version: 2, sandbox_id: 'sb-1', sandbox_way: 'account' });
      }
      if (req.method === 'POST') {
        if (deployStatus !== 200) return json(deployStatus, { error: { code: 'other', message: 'no' } });
        return json(200, { seal_id: SEAL, agent_seal_addr: OWNER.address });
      }
      json(404, {});
    });
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, port: server.address().port, seen })));
}

function stubClient({ acked = () => true } = {}) {
  return {
    readContract: async ({ functionName, args }) => {
      if (functionName === 'getAgentSeal') return '0x' + '99'.repeat(20);
      assert.equal(functionName, 'isAcknowledged');
      return acked(args[1]);
    },
  };
}

function agAt(port, { acked, addresses = ADDRESSES } = {}) {
  const ag = new AgentDNA({ attestorUrl: `http://127.0.0.1:${port}`, account: OWNER, addresses });
  ag['ctx'].publicClient = stubClient({ acked });
  ag['ctx'].walletClient = { ...ag['ctx'].walletClient, writeContract: async () => '0xtx' };
  return ag;
}

async function withServer(opts, fn) {
  const s = await attestorServer(opts);
  try {
    return await fn(s);
  } finally {
    s.server.close();
  }
}

test('ackStatus with payFrom 0g-account checks only the attestor and kms acknowledgements', async () => {
  await withServer({}, async (s) => {
    const ag = agAt(s.port);
    const answer = await ag.ackStatus(OWNER.address, { payFrom: '0g-account' });
    assert.deepEqual(answer, { allAcked: true, missing: [] });
  });
});

test('ackStatus acknowledges missing slots; without the option all components, as today', async () => {
  const checked = [];
  const acked = (appId) => { checked.push(appId); return true; };
  await withServer({}, async (s) => {
    const ag = agAt(s.port, { acked });
    await ag.ackStatus(OWNER.address, { payFrom: '0g-account' });
    assert.deepEqual(checked, ['app-attestor', 'app-kms']);
    checked.length = 0;
    await ag.ackStatus(OWNER.address);
    assert.deepEqual(checked, ['app-attestor', 'app-kms', 'app-sandbox']);
  });
});

test('ack() with payFrom 0g-account writes no tx for an acked-only-in-sandbox-slot owner', async () => {
  await withServer({}, async (s) => {
    const ag = agAt(s.port, { acked: (appId) => appId !== 'app-sandbox' });
    const tx = await ag.ack({ payFrom: '0g-account' });
    assert.equal(tx, null, 'the sandbox slot does not block the account way');
    const tx2 = await ag.ack();
    assert.ok(tx2, 'without the option the sandbox slot still has to be acknowledged');
  });
});

const nowSec = () => Math.floor(Date.now() / 1000);

test('an account-way deploy checks the two acknowledgements, then a living create grant, and no balance', async () => {
  const calls = [];
  await withServer({ grant: null }, async (s) => {
    const ag = agAt(s.port);
    ag.agent.attestor.getEffectiveBalance = async () => { calls.push('balance'); throw new Error('the account way reads no balance'); };
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
      (e) => e instanceof SandboxGrantMissingError && e.action === 'create' && e.payFrom === '0g-account',
    );
    assert.deepEqual(calls, [], 'no balance was read');
  });
  const grant = { owner: OWNER.address, grantee: '0x' + 'ee'.repeat(20), actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec() + 86400, created_at: 1 };
  await withServer({ grant }, async (s) => {
    const ag = agAt(s.port);
    const accepted = await ag.agent.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } });
    assert.equal(accepted.sealId, SEAL);
    assert.ok(s.seen.find((r) => r.url === `/sandbox-grant?owner=${OWNER.address}&way=account`));
  });
});

test('an ended or create-less grant is not enough for an account-way deploy', async () => {
  const grant = { owner: OWNER.address, grantee: '0x' + 'ee'.repeat(20), actions: ['start'], valid_until: nowSec() + 86400, created_at: 1 };
  await withServer({ grant }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
      (e) => e instanceof SandboxGrantMissingError && e.action === 'create',
    );
  });
  const ended = { ...grant, actions: ['create'], valid_until: nowSec() - 100 };
  await withServer({ grant: ended }, async (s) => {
    const ag = agAt(s.port);
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b', sandbox: { payFrom: '0g-account' } }),
      (e) => e instanceof SandboxGrantMissingError && e.action === 'create',
    );
  });
});

test('a deposit-way deploy keeps the balance check, as today', async () => {
  await withServer({}, async (s) => {
    const ag = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b', sandbox: {} }),
      (e) => /acknowledged|sandbox balance/.test(e.message),
    );
  });
});

test('a mint-only deploy and a clone with a broker check the two acknowledgements and no deposit', async () => {
  await withServer({ broker: true }, async (s) => {
    const ag = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    ag.agent.preflightCanReceiveNfts = async () => {};
    const accepted = await ag.agent.deploy({ name: 'a', description: 'b' });
    assert.equal(accepted.sealId, SEAL);
  });
  await withServer({ broker: true }, async (s) => {
    const ag = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    ag.agent.preflightCanReceiveNfts = async () => {};
    ag.agent.id.cloneSourceOf = async () => 1n;
    ag.agent.attestor.clone = async () => ({ seal_id: SEAL, agent_seal_addr: OWNER.address });
    await ag.agent.clone({ sourceAgentId: 1n, targetOwner: OWNER.address });
  });
  await withServer({ broker: false }, async (s) => {
    const ag = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
    ag.agent.preflightCanReceiveNfts = async () => {};
    await assert.rejects(
      ag.agent.deploy({ name: 'a', description: 'b' }),
      (e) => /trust roots not acknowledged/.test(e.message),
      'without a broker the sandbox slot still has to be acknowledged',
    );
  });
});

test('an account-way start needs the payer grant that names start, before the signature', async () => {
  for (const withGrant of [false, true]) {
    const grant = { owner: OWNER.address, grantee: '0x' + 'ee'.repeat(20), actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec() + 86400, created_at: 1 };
    await withServer({ grant: withGrant ? grant : null }, async (s) => {
      const ag = agAt(s.port, { acked: (id) => id !== 'app-sandbox' });
      const err = await ag.agent.start(SEAL, 'sb-1').then(() => null, (e) => e);
      if (!withGrant) {
        assert.ok(err instanceof SandboxGrantMissingError && err.action === 'start', 'missing start grant refuses');
        assert.equal(err.payFrom, '0g-account');
        assert.equal(s.seen.some((r) => r.method === 'POST' && r.url === '/start'), false, 'nothing was posted');
      } else {
        assert.equal(err, null);
        assert.ok(s.seen.some((r) => r.method === 'POST' && r.url === '/start'));
      }
    });
  }
});

test('an account-way stop needs no grant, as before', async () => {
  await withServer({ grant: null }, async (s) => {
    const ag = agAt(s.port, { acked: () => true });
    const e = await ag.agent.stop(SEAL, 'sb-1').then(() => null, (err) => err);
    assert.equal(e, null, 'the stop went through with no grant at all');
  });
});

test('a deploy asks its questions at the same time, and names the first one that is answered no', async () => {
  await withServer({ broker: false }, async (s) => {
    let unacked = false;
    const ag = agAt(s.port, { acked: () => !unacked });
    let atOnce = 0;
    let most = 0;
    const slowly = async (answer) => {
      atOnce += 1;
      most = Math.max(most, atOnce);
      await new Promise((r) => setTimeout(r, 40));
      atOnce -= 1;
      return answer();
    };
    const chain = ag['ctx'].publicClient;
    ag['ctx'].publicClient = {
      readContract: (q) => slowly(() => chain.readContract(q)),
      getCode: () => slowly(() => undefined),
    };
    let left = 10n ** 18n;
    ag.agent['attestor'].getEffectiveBalance = () => slowly(() => ({ availableWei: left }));
    const deploy = () => ag.agent.deploy({ name: 'a', description: 'd', inference: { provider: '0g-compute', model: 'glm-5.3' }, sandbox: {} });
    await deploy();
    assert.ok(most >= 3, `${most} at once`);
    const registry = () => s.seen.filter((r) => r.url.startsWith('/inference/providers') || r.url === '/config').length;
    const before = registry();
    await deploy();
    assert.equal(registry(), before, 'what was read a moment ago stands');
    [unacked, left] = [true, 0n];
    await assert.rejects(deploy(), /not acknowledged/);
    let balances = 0;
    const read = ag.agent['attestor'].getEffectiveBalance;
    ag.agent['attestor'].getEffectiveBalance = () => { balances += 1; return read(); };
    ag['ctx'].account = { ...ag['ctx'].account, type: 'json-rpc' };
    await assert.rejects(deploy(), /not acknowledged/);
    assert.equal(balances, 0, 'a person is not asked to sign for a deploy that is refused anyway');
    unacked = false;
    await assert.rejects(deploy(), /sandbox balance/);
    assert.equal(balances, 1);
  });
});
