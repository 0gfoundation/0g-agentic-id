import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { toFunctionSelector } from 'viem';

/**
 * The cards and /balance name the purse that really pays: an agent the 0G
 * account pays for shows no prepaid balance, no runway and no alert about the
 * deposit, /balance names the account, and only deposit-paid running agents
 * count for the rate and the runway.
 */

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const CONTAINER = 'https://8080-sb-1.proxy.example';
const PAYER = '0x' + '12'.repeat(20);
const OG = 10n ** 18n;

const { agentCardView, walletCardView } = await import('../dist/cli/commands/interactive.js');

const depositCard = () => ({ name: 'st', gasWei: OG / 2n, prepaidWei: 186n * OG / 10n, availableWei: 186n * OG / 10n, runwayMin: 20 * 60 });

test('the agent card: a deposit-paid agent is as before, word for word', () => {
  const v = agentCardView({ agentId: '636', phase: 'running', card: depositCard(), payFrom: 'deposit' });
  assert.equal(v.money, 'agent wallet 0.5 OG · prepaid 18.6 OG ≈ 20 h');
  assert.deepEqual(v.alerts, []);
});

test('the agent card: an agent the 0G account pays for names it, no prepaid, no runway, no deposit alert', () => {
  const v = agentCardView({ agentId: '636', phase: 'running', card: depositCard(), payFrom: '0g-account' });
  assert.equal(v.money, 'agent wallet 0.5 OG · sandbox paid from the 0G account');
  assert.deepEqual(v.alerts, [], 'no alert about the sandbox balance or the deposit');
  const nothing = agentCardView({ agentId: '636', phase: 'running', card: { gasWei: OG / 2n, prepaidWei: 0n, availableWei: 0n, runwayMin: 0 }, payFrom: '0g-account' });
  assert.equal(nothing.money, 'agent wallet 0.5 OG · sandbox paid from the 0G account');
  assert.deepEqual(nothing.alerts, ['agent wallet low — its commits to chain may fail; /topup'], 'only what is about the agent, nothing about a deposit');
});

test('the agent card: an operator that pays comes first, on either purse', () => {
  const op = '0x1234567890abcdef1234567890abcdef12345678';
  assert.equal(agentCardView({ agentId: '636', phase: 'running', card: depositCard(), operator: op, payFrom: '0g-account' }).money, 'agent wallet 0.5 OG · sandbox paid by operator 0x1234…5678');
  assert.equal(agentCardView({ agentId: '636', phase: 'running', card: depositCard(), operator: op, payFrom: 'deposit' }).money, 'agent wallet 0.5 OG · sandbox paid by operator 0x1234…5678');
});

test('the agent card: no purse known (an agent without a sandbox) reads as before', () => {
  const v = agentCardView({ agentId: '7', phase: 'stopped', card: { gasWei: OG }, payFrom: null });
  assert.equal(v.money, 'agent wallet 1 OG');
  assert.equal(agentCardView({ agentId: '7', phase: 'stopped', stale: true }).money, 'balances not read yet');
});

test('the wallet card: only deposit-paid running agents make the rate and the runway', () => {
  const W = '0x2AB7F05bA6560ef2B21Aa1b52FCc96DB51Cfa0B3';
  const common = { host: 'h', wallet: W, ack: 'ok', modelKey: true, notices: [] };
  const onlyAccount = { nativeWei: OG, prepaidWei: 186n * OG / 10n, availableWei: 186n * OG / 10n, burnPerMinWei: 0n, runwayMin: null, depositRunning: 0, accountRunning: 2, total: 2 };
  const oneDeposit = { ...onlyAccount, burnPerMinWei: 4n * OG / 1000n, runwayMin: 14 * 60, depositRunning: 1, accountRunning: 1, total: 2 };
  const none = { nativeWei: OG, prepaidWei: 186n * OG / 10n, availableWei: 186n * OG / 10n, burnPerMinWei: 0n, runwayMin: null, depositRunning: 0, accountRunning: 0, total: 0 };
  assert.equal(walletCardView({ ...common, data: onlyAccount, broker: true }).money, 'wallet 1 OG · prepaid 18.6 OG');
  assert.equal(walletCardView({ ...common, data: oneDeposit, broker: true }).money, 'wallet 1 OG · prepaid 18.6 OG ≈ 14 h');
  assert.equal(walletCardView({ ...common, data: none, broker: true }).money, 'wallet 1 OG · prepaid 18.6 OG');
});

test('the wallet card: the stop alert, where the attestor has a broker, only for a deposit-paid running agent', () => {
  const W = '0x2AB7F05bA6560ef2B21Aa1b52FCc96DB51Cfa0B3';
  const common = { host: 'h', wallet: W, ack: 'ok', modelKey: true, notices: [] };
  const accountOnly = { nativeWei: OG, prepaidWei: 0n, availableWei: 0n, burnPerMinWei: 0n, runwayMin: null, depositRunning: 0, accountRunning: 2, total: 2 };
  assert.deepEqual(walletCardView({ ...common, data: accountOnly, broker: true }).alerts, [], 'a 0 OG deposit with nothing it pays for raises no alarm');
  const withDeposit = { ...accountOnly, depositRunning: 1, accountRunning: 1 };
  assert.match(walletCardView({ ...common, data: withDeposit, broker: true }).alerts.join('\n'), /sandboxes can be stopped — deposit/);
  assert.match(walletCardView({ ...common, data: accountOnly, broker: false }).alerts.join('\n'), /sandboxes can be stopped — deposit/, 'without a broker, as today');
});

// — /balance in the session, piped against a mock attestor —

const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'cli-cards-purse-'));
  const child = spawn(process.execPath, [MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let stdout = '';
  child.stderr.on('data', () => {});
  child.stdout.on('data', (d) => (stdout += d));
  child.on('error', reject);
  const t = setTimeout(() => { child.kill('SIGKILL'); }, 20000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout }); });
});

function attestor({ way = 'deposit', placement } = {}) {
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness' }], sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          sandbox_grantee: `0x${'ee'.repeat(20)}`,
        });
      }
      if (req.method === 'GET' && url.pathname === '/agentcard/42') return json(200, { url: `${CONTAINER}/hello` });
      if (req.method === 'GET' && url.pathname === '/deployments') {
        return json(200, [{
          seal_id: SEAL, agent_id: 42, phase: 'running', framework: '0g-harness', owner: ME,
          agent_card: { name: 'st', url: `${CONTAINER}/hello` }, sandbox_id: 'sb-1', sandbox_way: way,
          ...(placement ? { placement } : {}), created_at: '2026-12-01T00:00:00Z', settings_version: 2,
        }]);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { seal_id: SEAL, agent_id: 42, phase: 'running', sandbox_id: 'sb-1', sandbox_way: way, ...(placement ? { placement } : {}), settings_version: 2 });
      }
      if (url.pathname === '/rpc') {
        const encStr = (s) => {
          const h = Buffer.from(s, 'utf8').toString('hex');
          return '0x' + '20'.padStart(64, '0') + BigInt(s.length).toString(16).padStart(64, '0') + h;
        };
        const one = (r) => {
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x00' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('tokenURI(uint256)')) {
            return { jsonrpc: '2.0', id: r.id, result: encStr(`http://127.0.0.1:${server.address().port}/agentcard/42`) };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('isAcknowledged(address,string)')) {
            return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          }
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(320)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: null });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      if (req.method === 'POST') return json(202, { ok: true });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

test('/balance: the 0G account pays — named, with the payer, no prepaid block', async () => {
  const att = await attestor({ way: 'account', placement: { payer: PAYER, provider_app_id: 'p' } });
  try {
    const r = await run(att, 'use 42\n/balance\n/back\nquit\n');
    assert.match(r.stdout, /sandbox — paid by the hour from the 0G account 0x1212…1212, not from your sandbox deposit\n/);
    assert.doesNotMatch(r.stdout, /prepaid account, pays the sandbox by the hour/);
  } finally { att.close(); }
});

test('/balance: a deposit-paid agent sees today\'s words, not one changed', async () => {
  const att = await attestor({ way: 'deposit' });
  try {
    const r = await run(att, 'use 42\n/balance\n/back\nquit\n');
    assert.match(r.stdout, /you — your prepaid account, pays the sandbox by the hour\n/);
    assert.doesNotMatch(r.stdout, /paid by the hour from the 0G account/);
  } finally { att.close(); }
});
