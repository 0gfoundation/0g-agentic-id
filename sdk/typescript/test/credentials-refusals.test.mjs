import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';
import { CredentialsApi, registerDelegation, delegationTypedData, parseDelegationRecord } from '../dist/index.js';

const CHAIN_ID = 16602;
const CONTRACT = '0x' + 'aa'.repeat(20);
const SEAL_ID = '0x' + '5e'.repeat(32);
const OWNER = privateKeyToAccount('0x' + '22'.repeat(32));

async function refusingAttestor(matches) {
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const found = matches.find((m) => m.match(url, req.method));
      if (found) {
        res.writeHead(found.status, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { code: found.code, message: found.code } }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'not_found', message: url.pathname } }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, port: server.address().port };
}

function api(port, owner) {
  const ctx = {
    attestorUrl: `http://127.0.0.1:${port}`,
    chain: { id: CHAIN_ID },
    addresses: { agenticID: CONTRACT },
    account: owner,
    walletClient: {
      signMessage: ({ message }) => owner.signMessage({ message }),
      signTypedData: (args) => owner.signTypedData(args),
    },
  };
  return new CredentialsApi(ctx, { agentSealPubkey: async () => '0x' + '04'.repeat(33) });
}

test('credentials.get surfaces the attestor refusal as the error code', async () => {
  const s = await refusingAttestor([{ match: (u, m) => m === 'GET' && u.pathname === '/credentials', status: 403, code: 'session_record_required' }]);
  try {
    await assert.rejects(api(s.port, OWNER).get(SEAL_ID), (e) => e.code === 'session_record_required' && e.httpStatus === 403);
  } finally {
    s.server.close();
  }
});

test('credentials.pendingCounts surfaces the attestor refusal as the error code', async () => {
  const s = await refusingAttestor([{ match: (u) => u.pathname === '/credentials/pending', status: 403, code: 'missing_permission' }]);
  try {
    await assert.rejects(api(s.port, OWNER).pendingCounts(), (e) => e.code === 'missing_permission' && e.httpStatus === 403);
  } finally {
    s.server.close();
  }
});

test('credentials.notifyAddress surfaces the attestor refusal as the error code', async () => {
  const s = await refusingAttestor([{ match: (u, m) => m === 'GET' && u.pathname === '/credentials/notify', status: 403, code: 'unknown_permission' }]);
  try {
    await assert.rejects(api(s.port, OWNER).notifyAddress(), (e) => e.code === 'unknown_permission' && e.httpStatus === 403);
  } finally {
    s.server.close();
  }
});

test('registerDelegation surfaces the attestor refusal as the error code, with the httpErrorCode alias', async () => {
  const s = await refusingAttestor([{ match: (u, m) => m === 'POST' && u.pathname === '/delegations', status: 403, code: 'outside_operator_set' }]);
  try {
    const raw = { owner: OWNER.address, holder: OWNER.address, kind: 'operator', agents: ['0x' + 'ab'.repeat(32)], permissions: ['start'],
      expires_at: 1766369800, issued_at: 1765851400, id: '0x' + '11'.repeat(32) };
    const signature = await OWNER.signTypedData(delegationTypedData(raw, { chainId: CHAIN_ID, contract: CONTRACT }));
    await assert.rejects(
      registerDelegation(`http://127.0.0.1:${s.port}`, parseDelegationRecord(raw), signature),
      (e) => e.code === 'outside_operator_set' && e.httpErrorCode === 'outside_operator_set' && e.httpStatus === 403,
    );
  } finally {
    s.server.close();
  }
});
