import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const ACC = '01a2c05e-7a2a-75d0-9fee-000000000001';

const behind = (o = {}) => ({
  account_id: ACC, serve: true, reason: '', sponsored: false,
  balance_micros: 19930000, left_micros: 4980000, resets_at: null,
  running_hourly_micros: 83333, spent: { today_micros: 400000, month_micros: 2100000 }, sandboxes: [], ...o,
});

async function attestor(p = {}) {
  let opens = 0;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (url.pathname === '/config') return json(200, { chain_id: 31337, sandbox_broker: { app_id: 'b', url: 'http://127.0.0.1:1', signer: `0x${'55'.repeat(20)}` }, sandbox_grantee: `0x${'88'.repeat(20)}` });
      if (url.pathname === '/sandbox-account') {
        if (p.openNew && opens++ < 2) return json(403, { error: 'unknown_key' });
        return json(200, behind(p.accountOf ?? {}));
      }
      if (url.pathname === '/sandbox-grant') return json(200, { grantee: 'g', grant: { actions: ['create', 'start', 'stop', 'delete'], valid_until: 1893456000 } });
      return json(404, { error: 'no' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections?.(); server.close(); } };
}

const shell = (att, acc, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'account-cmd-'));
  const child = spawn(process.execPath, [MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1',
      AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY,
      AGENTDNA_ACCOUNT_URL: acc.at, AGENTDNA_ACCOUNT_DOMAIN: acc.signinDomain },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let out = ''; let err = '';
  child.stderr.on('data', (d) => (err += d));
  child.stdout.on('data', (d) => (out += d));
  child.on('error', reject);
  const t = setTimeout(() => child.kill('SIGKILL'), 30_000);
  child.on('close', (code) => { clearTimeout(t); resolve({ code, out, err }); });
});

test('account shows the 0G account behind the wallet, its money, its spend and its permission', async () => {
  const att = await attestor();
  const { accountStandIn } = await import('./standins/account.mjs');
  const acc = await accountStandIn({ emails: {}, accounts: [{ id: ACC, kind: 'personal', name: '', status: 'active', role: 'owner' }] });
  try {
    const r = await shell(att, acc, 'account\nquit\n');
    const said = r.out;
    assert.ok(said.includes(`0G account   ${ACC}`), said);
    assert.ok(said.includes('money        $19.93 (sandboxes may use $4.98 of it now)'), said);
    assert.ok(/spent        \$0\.40 today, \$2\.10 this month; now \$0\.083 an hour/.test(said), said);
    assert.ok(/permission   create, start, stop, delete — until/.test(said), said);
  } finally { att.close(); acc.server.close(); }
});

test('account topup 5 adds five dollars by card', async () => {
  const att = await attestor();
  const { accountStandIn } = await import('./standins/account.mjs');
  const acc = await accountStandIn({ emails: {}, accounts: [{ id: ACC, kind: 'personal', name: '', status: 'active', role: 'owner' }] });
  try {
    const r = await shell(att, acc, 'account topup 5\nquit\n');
    const said = r.out;
    assert.ok(said.includes("pay on Stripe's page: https://checkout.stripe.com/"), said);
    assert.ok(/\$5\.00 added; the account has \$/.test(said), `${said}\n${r.err}`);
    assert.ok(acc.requests().includes(`POST /v1/accounts/${ACC}/topups`), acc.requests().join('\n'));
  } finally { att.close(); acc.server.close(); }
});

test('account with none behind the wallet asks the questions that open one', async () => {
  const att = await attestor({ openNew: true });
  const { accountStandIn } = await import('./standins/account.mjs');
  const acc = await accountStandIn({ emails: {}, accounts: [{ id: ACC, kind: 'personal', name: '', status: 'active', role: 'owner' }] });
  try {
    const r = await shell(att, acc, 'account\n3\n\nquit\nquit\n');
    const said = r.out;
    assert.ok(said.includes('this wallet has no 0G account yet. A 0G account pays in US dollars, by the minute'), said);
    assert.ok(said.includes('opening a 0G account for 0x'), said);
    assert.ok(said.includes('an e-mail address for notices about its money [Enter skips]'), said);
  } finally { att.close(); acc.server.close(); }
});

test('the home card names the 0G account beside the wallet and the deposit', async () => {
  const { walletCardView } = await import('../dist/cli/commands/interactive.js');
  const view = walletCardView({ host: 'h', wallet: '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A', ack: 'ok', modelKey: true, notices: [],
    data: { nativeWei: 3100000000000000000n, prepaidWei: 420000000000000000n, accountMicros: 19930000 } });
  assert.equal(view.money, 'wallet 3.1 OG · prepaid 0.42 OG · 0G account $19.93');
  const without = walletCardView({ host: 'h', wallet: '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A', ack: 'ok', modelKey: true, notices: [], data: {} });
  assert.ok(!/0G account/.test(without.money), 'an account that was not read says nothing, never $0.00');
});
