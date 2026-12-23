import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'z11-cover-xdg'));

/**
 * Z11: one check, one place — grantCoversAction says whether a grant covers
 * an action now, for every caller (the SDK's preflights and the CLI's
 * permission question). A grant that has ended, has no end, names another
 * action, carries no list of actions, or is null, covers nothing.
 */

const { grantCoversAction } = await import('../dist/SandboxGrant.js');

const now = Math.floor(Date.now() / 1000);

test('table: what covers an action', () => {
  assert.equal(typeof grantCoversAction, 'function', 'the one check exists, exported from SandboxGrant');
  const living = { owner: 'o', grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: now + 3600, created_at: 1 };
  assert.equal(grantCoversAction({ grantee: 'g', grant: living }, 'create', now), true, 'a living grant naming the action covers it');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, valid_until: now - 1 } }, 'create', now), false, 'a grant that has ended covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, valid_until: undefined } }, 'create', now), false, 'a grant with no end covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: living }, 'delete', now), true);
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, actions: ['start', 'stop', 'delete'] } }, 'create', now), false, 'a wrong action covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, actions: 'create' } }, 'create', now), false, 'actions that is no list covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, actions: null } }, 'create', now), false);
  assert.equal(grantCoversAction({ grantee: 'g', grant: null }, 'create', now), false, 'no grant covers nothing');
  assert.equal(grantCoversAction(null, 'create', now), false);
  const endsNow = { ...living, valid_until: now };
  assert.equal(grantCoversAction({ grantee: 'g', grant: endsNow }, 'create', now), false, 'ending exactly now is not living');
});

test('an answer that cannot be had lets the request through, as today', async () => {
  const { AttestorClient } = await import('../dist/AttestorClient.js');
  const { createServer } = await import('node:http');
  const { getAddress } = await import('viem');
  const SEAL = `0x${'5e'.repeat(32)}`;
  const server = createServer((req, res) => {
    const json = (code, b) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && url.pathname === '/config') {
      return json(200, { sandbox_provider_addr: '0x' + '77'.repeat(20), sandbox_grantee: '0x' + 'ee'.repeat(20), sandbox_broker: { app_id: 'b', url: 'https://b', signer: '0x' + '3c'.repeat(20) } });
    }
    if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(503, { error: { code: 'down', message: 'grant read down' } });
    if (req.method === 'GET' && url.pathname === '/operator') return json(404, { error: 'not found' });
    if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
      return json(200, { seal_id: SEAL, agent_id: 42, phase: 'stopped', settings_version: 2, sandbox_id: 'sb-1', sandbox_way: 'account' });
    }
    if (req.method === 'POST') return json(200, { ok: true });
    json(404, {});
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ctx = {
      attestorUrl: `http://127.0.0.1:${server.address().port}`,
      addresses: { agenticID: '0x' + 'cc'.repeat(20) },
      chain: { id: 16602 },
      account: { address: getAddress('0x' + 'aa'.repeat(20)) },
      walletClient: { signMessage: async () => `0x${'ab'.repeat(65)}` },
    };
    const c = new AttestorClient(ctx);
    await c.lifecycle('start', { sealId: SEAL, payFrom: '0g-account' });
  } finally {
    server.close();
  }
});
