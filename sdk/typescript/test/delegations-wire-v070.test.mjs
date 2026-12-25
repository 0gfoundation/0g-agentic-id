import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-wire-v070-xdg';

const { AgentDNA, checkDelegationRules } = await import('../dist/index.js');

const NOW = 1765855000;
const CONTRACT = '0x' + 'aa'.repeat(20);
const CHAIN_ID = 16602;
function pinNow(t) {
  t.mock.timers.enable({ apis: ['Date'] });
  t.mock.timers.setTime(NOW * 1000);
}

const OWNER = privateKeyToAccount('0x' + '21'.repeat(32));
const HOLDER = privateKeyToAccount('0x' + '22'.repeat(32));
const RECORD_ID = '0x' + '11'.repeat(32);

const ADDRESSES = { agenticID: CONTRACT, teeDataVerifier: '0x' + '01'.repeat(20), verifiedFeedback: '0x' + '02'.repeat(20) };

async function mockAttestor(responses) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      const answer = responses.find((r) => req.url.startsWith(r.match));
      if (!answer) {
        res.writeHead(404).end('{}');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(answer.json));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { seen, close: () => new Promise((resolve) => server.close(resolve)), port: server.address().port };
}

const agAt = (port, config) => new AgentDNA({ attestorUrl: `http://127.0.0.1:${port}`, addresses: ADDRESSES, chain: { id: CHAIN_ID, ...(config?.chain ?? {}) }, ...config });

const LIST_RESPONSE = { delegations: [] };

test('the list message names the chain and the contract', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations?', json: LIST_RESPONSE }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await ag.delegations.list();
    const req = s.seen.find((r) => r.url.startsWith('/delegations?'));
    assert.ok(req, 'no list request reached the attestor');
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegations:${CHAIN_ID}:${CONTRACT}:${getAddress(OWNER.address)}:${NOW}`);
    assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), OWNER.address);
  } finally {
    await s.close();
  }
});

test('the revoke-by-id message names the chain and the contract', async (t) => {
  pinNow(t);
  const s = await mockAttestor([{ match: '/delegations/revoke', json: { ok: true } }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await ag.delegations.revoke(RECORD_ID);
    const req = s.seen.find((r) => r.url === '/delegations/revoke');
    assert.ok(req, 'no revoke request reached the attestor');
    const message = req.headers['x-auth-message'];
    assert.equal(message, `0GDelegationRevoke:${CHAIN_ID}:${CONTRACT}:${getAddress(OWNER.address)}:${RECORD_ID}:${NOW}`);
    assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), OWNER.address);
  } finally {
    await s.close();
  }
});

for (const kind of ['session', 'operator']) {
  test(`revokeAll(${kind}) posts the pinned request to /delegations/revoke-all`, async (t) => {
    pinNow(t);
    const s = await mockAttestor([{ match: '/delegations/revoke-all', json: { ok: true } }]);
    try {
      const ag = agAt(s.port, { account: OWNER });
      await ag.delegations.revokeAll({ kind });
      const req = s.seen.find((r) => r.url === '/delegations/revoke-all');
      assert.ok(req, 'no revoke-all request reached the attestor');
      assert.equal(req.method, 'POST');
      const message = req.headers['x-auth-message'];
      assert.equal(message, `0GDelegationRevokeAll:${CHAIN_ID}:${CONTRACT}:${getAddress(OWNER.address)}:${kind}:${NOW}`);
      assert.equal(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] }), OWNER.address);
      assert.deepEqual(JSON.parse(req.body), { owner: OWNER.address, kind });
    } finally {
      await s.close();
    }
  });
}

test('revokeAll refuses an unknown kind', async (t) => {
  const s = await mockAttestor([{ match: '/delegations/revoke-all', json: { ok: true } }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await assert.rejects(ag.delegations.revokeAll({ kind: 'operatorrecords' }), /kind/);
    assert.equal(s.seen.length, 0);
  } finally {
    await s.close();
  }
});

test('the revoked pull parses operator_cutoff and, with seal=, owner_since', async (t) => {
  const answer = {
    revoked: [RECORD_ID],
    session_cutoff: 100,
    operator_cutoff: 200,
    owner_since: 300,
    as_of: NOW,
  };
  const s = await mockAttestor([{ match: '/delegations/revoked', json: answer }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    const revoked = await ag.delegations.revoked(0, RECORD_ID);
    const req = s.seen.find((r) => r.url.startsWith('/delegations/revoked'));
    assert.ok(req, 'no revoked pull reached the attestor');
    assert.equal(req.url, `/delegations/revoked?owner=${getAddress(OWNER.address)}&seal=${RECORD_ID}&since=0`);
    assert.deepEqual(revoked.ids, [RECORD_ID]);
    assert.equal(revoked.sessionCutoff, 100);
    assert.equal(revoked.operatorCutoff, 200);
    assert.equal(revoked.ownerSince, 300);
  } finally {
    await s.close();
  }
});

test('the SDK check applies the operator cutoff', async () => {
  const record = {
    owner: OWNER.address,
    holder: HOLDER.address,
    kind: 'operator',
    agents: [RECORD_ID],
    permissions: ['status'],
    expires_at: 0,
    issued_at: 150,
    id: RECORD_ID,
  };
  const allow = (cutoffs) => checkDelegationRules(
    record, getAddress(HOLDER.address), RECORD_ID, getAddress(OWNER.address), getAddress(OWNER.address), 0, 'status', NOW, () => false, cutoffs,
  );
  assert.deepEqual(allow({ operator: 200 }).refusal ?? 'allow', 'revoked');
  assert.equal(allow({ operator: 100 }).allow, true);
  assert.equal(allow({ session: 500, operator: 0 }).allow, true);
});
