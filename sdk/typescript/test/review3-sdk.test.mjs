import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { keccak256, getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  AgentDNA, parseDelegationRecord, checkDelegationRules, SESSION_PRESET, delegationTypedData,
} from '../dist/index.js';

const CHAIN_ID = 16602;
const CONTRACT = '0x' + 'aa'.repeat(20);
const ADDRESSES = { agenticID: CONTRACT, teeDataVerifier: '0x' + '02'.repeat(20), verifiedFeedback: '0x' + '03'.repeat(20) };
const OWNER = privateKeyToAccount('0x' + '31'.repeat(32));
const HOLDER_KEY = `0x${'3d'.repeat(32)}`;
const HOLDER = privateKeyToAccount(HOLDER_KEY);
const SEAL_ID = '0x' + '5e'.repeat(32);
const now = Math.floor(Date.now() / 1000);

async function sessionRecord(permissions) {
  const raw = { owner: OWNER.address, holder: HOLDER.address, kind: 'session', agents: [], permissions, expires_at: now + 3600, issued_at: now, id: '0x' + '77'.repeat(32) };
  return parseDelegationRecord(raw);
}

async function loginDelegation(permissions) {
  const raw = { owner: OWNER.address, holder: HOLDER.address, kind: 'session', agents: [], permissions, expires_at: now + 3600, issued_at: now, id: '0x' + '77'.repeat(32) };
  return { record: parseDelegationRecord(raw), signature: await OWNER.signTypedData(delegationTypedData(raw, { chainId: CHAIN_ID, contract: getAddress(CONTRACT) })), holderKey: HOLDER_KEY };
}

const withStatus = ['status'];

async function attestorWith(refusals = [], config = { chain_id: CHAIN_ID }) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      const url = new URL(req.url, 'http://x');
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (url.pathname === '/config') return json(200, config);
      const refusal = refusals.find((r) => url.pathname.startsWith(r.match));
      if (refusal) return json(refusal.code, refusal.body);
      return json(404, { error: { code: 'not_found', message: url.pathname } });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { seen, close: () => new Promise((resolve) => server.close(resolve)), port: server.address().port };
}

const agAt = (port, config) => new AgentDNA({
  attestorUrl: `http://127.0.0.1:${port}`,
  addresses: ADDRESSES,
  chain: { id: CHAIN_ID },
  ...config,
});

test('notifyAddress needs only the status permission under a login', async () => {
  const s = await attestorWith([{ match: '/credentials/notify', code: 200, body: { email: null, enabled: true } }]);
  try {
    const ag = agAt(s.port, { delegation: await loginDelegation(withStatus) });
    assert.deepEqual(await ag.credentials.notifyAddress(), { email: null, enabled: true });
  } finally {
    await s.close();
  }
});

test('getEffectiveBalance declines under a login: the owner wallet must read it', async () => {
  const s = await attestorWith([], { chain_id: CHAIN_ID, sandbox_endpoint: 'http://127.0.0.1:9' });
  try {
    const ag = agAt(s.port, { delegation: await loginDelegation([...SESSION_PRESET]) });
    await assert.rejects(ag.getEffectiveBalance(), (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required');
    assert.equal(s.seen.some((c) => c.url.includes('/api/balance')), false, 'the provider was never asked');
  } finally {
    await s.close();
  }
});

test('sandboxAccount declines under a login: a wallet asks about its own 0G account', async () => {
  const s = await attestorWith([], { chain_id: CHAIN_ID, sandbox_broker: { app_id: 'broker', url: 'https://broker.test', signer: `0x${'3c'.repeat(20)}` } });
  try {
    const ag = agAt(s.port, { delegation: await loginDelegation([...SESSION_PRESET]) });
    await assert.rejects(ag.sandboxAccount(), (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required' && /its own 0G account/.test(e.message));
    assert.equal(s.seen.some((c) => c.url.includes('/sandbox-account')), false, 'nobody was asked');
  } finally {
    await s.close();
  }
});

test('retry under a login says the owner wallet is required, not a missing permission', async () => {
  const s = await attestorWith();
  try {
    const ag = agAt(s.port, { delegation: await loginDelegation([...SESSION_PRESET]) });
    await assert.rejects(ag.agent.retry(SEAL_ID), (e) => e.name === 'OwnerWalletRequiredError' && e.code === 'owner_wallet_required');
  } finally {
    await s.close();
  }
});

test('an empty kind parses and the rules name it unknown_kind', () => {
  const base = { owner: OWNER.address, holder: HOLDER.address, kind: '', agents: [], permissions: ['status'], expires_at: now + 3600, issued_at: now, id: '0x' + '77'.repeat(32) };
  const record = parseDelegationRecord(base);
  assert.equal(record.kind, '');
  const verdict = checkDelegationRules(record, HOLDER.address, SEAL_ID, '0x' + 'a1'.repeat(20), OWNER.address, 0, 'status', now, () => false);
  assert.equal(verdict.allow, false);
  assert.equal(verdict.refusal, 'unknown_kind');
});

test('attestor refusals surface their refusal name as the error code', async () => {
  const s = await attestorWith([{ match: '/delegations', code: 403, body: { error: { code: 'agent_out_of_scope', message: 'this agent is not in the record' } } }]);
  try {
    const ag = agAt(s.port, { account: OWNER });
    await assert.rejects(ag.delegations.list(), (e) => e.code === 'agent_out_of_scope' && e.httpStatus === 403 && /agent_out_of_scope/.test(e.message));
  } finally {
    await s.close();
  }
});
