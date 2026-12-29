import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'account-setup-xdg'));

const { accountStandIn } = await import('./standins/account.mjs');
const KEY = `0x${'42'.repeat(32)}`;
const OWNER = privateKeyToAccount(KEY);
const ACC_ID = '01a2c05e-7a2a-75d0-9fee-000000000001';
const EMAIL = 'dao@jie.example';
const CODE = '123457';

const says = (lines) => (t) => lines.push(t);
const said = (lines, want) => lines.some((l) => l.includes(want));
async function setup(p = {}, answers = [], oauthRows = {}) {
  const lines = [];
  const acc = await accountStandIn({ ...p.standin, wallets: {}, emails: { [EMAIL]: { userId: 'u-email', created: false, wallet: null } , ...((p.standin ?? {}).emails ?? {}) } });
  const asked = [];
  let reads = 0;
  const behindWorld = { account: p.behind ?? null, throws: p.throws ?? null };
  const ag = {
    async sandboxAccount() {
      reads++;
      if (behindWorld.throws) throw behindWorld.throws;
      if (p.afterReads !== undefined && reads > p.afterReads) behindWorld.account = p.afterAccount;
      return behindWorld.account;
    },
  };
  const mod = await import('../dist/cli/account/setup.js').catch((e) => { throw new Error(`dist/cli/account/setup.js is missing (${e.message})`); });
  const io = {
    ag,
    ask: async (q) => { asked.push(q); return answers.length ? answers.shift() : ''; },
    say: says(lines),
    wallet: { account: { address: OWNER.address }, signMessage: ({ message }) => OWNER.signMessage({ message }) },
    service: { url: acc.at, signinDomain: acc.signinDomain },
    chainId: 16602,
    settleMs: p.settleMs ?? 1,
  };
  return { mod, io, lines, asked: () => asked, acc, reads: () => reads, behindWorld };
}

const OPTS_TEXT = [
  /this wallet has no 0G account yet\. A 0G account pays in US dollars, by the minute, for sandboxes and for what agents keep\./,
  /1\) I have one that I sign in to with an e-mail address: add this wallet to it/,
  /2\) I have one that I sign in to with Google or GitHub/,
  /3\) I have none: open one with this wallet/,
  /\[Enter cancels\]: $/,
];

test('no wallet asks for one (login unchanged), so nothing is asked here', async () => {
  const t = await setup({}, []);
  try {
    const { accountBehind } = t.mod;
    const r = await accountBehind(t.io, { ask: false });
    assert.equal(r.kind, 'none');
    assert.equal(t.acc.requests().length, 0, 'the stand-in was never asked anything');
  } finally { t.acc.server.close(); }
});

test('an account behind the wallet is answered without a question', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: 19000000, leftMicros: 19000000, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ behind: account }, []);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.equal(r.account.accountId, ACC_ID);
    assert.equal(t.asked().length, 0, 'nobody is asked anything when a wallet has an account');
  } finally { t.acc.server.close(); }
});

test('a wallet with no account, asked: the three ways, the ones that cannot be undone last', async () => {
  const t = await setup({}, []);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'none');
    const q = t.asked().join('\n');
    for (const want of OPTS_TEXT) assert.match(q, want, q);
    assert.equal(t.acc.requests().length, 0, 'Enter at the first question opens nothing');
  } finally { t.acc.server.close(); }
});

test('ask is false: no account and no question, just none', async () => {
  const t = await setup({}, ['3']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: false });
    assert.equal(r.kind, 'none');
    assert.equal(t.asked().length, 0);
    assert.equal(t.acc.requests().length, 0);
  } finally { t.acc.server.close(); }
});

test('an e-mail account: a code, then this wallet is added to it', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account, behind: null }, ['1', EMAIL, CODE]);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account', t.lines.join('\n'));
    assert.equal(t.asked()[1], 'e-mail address [Enter cancels]: ');
    assert.ok(said(t.lines, `a code is on its way to ${EMAIL}`), t.lines.join('\n'));
    assert.equal(t.asked()[2], 'code [Enter cancels]: ');
    const login = t.acc.seen().find((x) => x.path === '/v1/me/logins');
    assert.ok(login, t.acc.requests().join('\n'));
    assert.equal(JSON.parse(login.raw).kind, 'wallet');
  } finally { t.acc.server.close(); }
});

test('a wrong code twice, then the right one: said in place, without starting over', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account }, ['1', EMAIL, '000000', '000001', CODE, '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.ok(said(t.lines, 'that code is not right (2 tries left)'), t.lines.join('\n'));
    assert.ok(said(t.lines, 'that code is not right (1 try left)'), t.lines.join('\n'));
    assert.ok(said(t.lines, `a code is on its way to ${EMAIL}`));
    assert.equal(t.acc.seen().filter((x) => x.path === '/v1/auth/email/verify').length, 3);
  } finally { t.acc.server.close(); }
});

test('three wrong codes end it as none', async () => {
  const t = await setup({}, ['1', EMAIL, '000000', '000001', '000002', '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'none');
    assert.ok(said(t.lines, 'that code is not right (2 tries left)'), t.lines.join('\n'));
    assert.ok(said(t.lines, 'that code is not right (1 try left)'), t.lines.join('\n'));
    assert.ok(said(t.lines, 'that code is not right'), t.lines.join('\n'));
    assert.equal(t.acc.seen().filter((x) => x.path === '/v1/auth/email/verify').length, 3);
    assert.equal(t.acc.seen().find((x) => x.path === '/v1/me/logins'), undefined, 'nothing is bound after three wrong codes');
  } finally { t.acc.server.close(); }
});

test('a wallet that signs in to another 0G account is refused, and the way ends as none', async () => {
  const t = await setup({ standin: { bindRefuses: { status: 409, code: 'login_taken' } } }, ['1', EMAIL, CODE, '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'none');
    assert.ok(said(t.lines, 'this wallet signs in to another 0G account already; a wallet can be in one only'), t.lines.join('\n'));
  } finally { t.acc.server.close(); }
});

test('there was no account for the address yet: one is open now', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account, standin: { emailCreated: true, emails: { [EMAIL]: { userId: 'u-email', created: true } } } }, ['1', EMAIL, CODE]);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.ok(said(t.lines, `there was no account for ${EMAIL} yet: one is open now`), t.lines.join('\n'));
  } finally { t.acc.server.close(); }
});

test('too many codes for now: said once, nothing else opened', async () => {
  const t = await setup({ standin: { emailStartRefuses: { status: 429, code: 'rate_limited' } } }, ['1', EMAIL, '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'none');
    assert.ok(said(t.lines, 'too many codes for now: try again in a few minutes'), t.lines.join('\n'));
    assert.equal(t.acc.seen().find((x) => x.path === '/v1/me/logins'), undefined);
  } finally { t.acc.server.close(); }
});

test('an address without an @ is answered in place', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account }, ['1', 'dao.jie.example', EMAIL, CODE]);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.match(t.lines.join('\n'), /an e-mail address has an @ in it/);
    assert.equal(t.acc.seen().filter((x) => x.path === '/v1/auth/email/start').length, 1, 'the bad address never left the CLI');
  } finally { t.acc.server.close(); }
});

test('Google or GitHub: the page names the console, the wallet is added there', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account }, ['2', '', '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.match(t.lines.join('\n'), new RegExp(`open https://galileo-account\\.0g\\.ai, sign in as you always do, add the wallet 0x[0-9a-fA-F]{4}…[0-9a-fA-F]{4} under "Logins", then come back`));
    assert.match(t.asked().join('\n'), /press Enter when it is done \[q cancels\]: $/);
  } finally { t.acc.server.close(); }
});

test('q at the page ends it as none', async () => {
  const t = await setup({}, ['2', 'q', '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'none');
    assert.equal(t.acc.requests().length, 0);
  } finally { t.acc.server.close(); }
});

test('a wallet that has none: one is opened with the wallet, then notices', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: 0, leftMicros: 0, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account }, ['3', EMAIL, CODE]);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account', t.lines.join('\n'));
    assert.match(t.lines.join('\n'), /opening a 0G account for 0x/);
    const verify = t.acc.seen().find((x) => x.path === '/v1/auth/wallet/verify');
    assert.ok(verify, 'the wallet signed in');
    assert.ok(t.asked().includes('an e-mail address for notices about its money [Enter skips]: '));
  } finally { t.acc.server.close(); }
});

test('a notices address that has a 0G account of its own goes without', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: 0, leftMicros: 0, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account, standin: { emailBindRefuses: { status: 409, code: 'login_taken' } } }, ['3', EMAIL, CODE]);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account', t.lines.join('\n'));
    assert.match(t.lines.join('\n'), /that address has a 0G account of its own; this wallet's new one goes without it/);
  } finally { t.acc.server.close(); }
});

test('the notices address is skipped with Enter, and the account stays', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: 0, leftMicros: 0, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account }, ['3', '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.equal(t.acc.seen().find((x) => x.path === '/v1/me/logins/email/start'), undefined, 'no code is sent for a skipped address');
  } finally { t.acc.server.close(); }
});

test('a broker that still does not know the account sees it after one more try in a few seconds', async () => {
  const account = { accountId: ACC_ID, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 };
  const t = await setup({ afterReads: 2, afterAccount: account, settleMs: 1 }, ['2', '']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'account');
    assert.ok(t.reads() >= 2, 'the broker was looked at again after a moment');
  } finally { t.acc.server.close(); }
});

test('the account is there but the broker does not see it: one more look, then it ends as none', async () => {
  const t = await setup({}, ['1', EMAIL, CODE]);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'none');
    assert.match(t.lines.join('\n'), /the account is there, but the sandbox broker does not see it yet: try again in a minute/);
    assert.ok(t.reads() >= 3, `read again (${t.reads()})`);
  } finally { t.acc.server.close(); }
});

test('an attestor that does not answer about accounts ends the question as unreadable, and the caller goes on', async () => {
  const t = await setup({ throws: new Error('boom'), behind: null }, ['1']);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'unreadable');
    assert.equal(t.asked().length, 0, 'nobody is asked anything when the broker said nothing');
  } finally { t.acc.server.close(); }
});

test('an older attestor (404) is unreadable too', async () => {
  const t = await setup({ throws: Object.assign(new Error('the attestor answered nothing about the account'), { status: 404 }) }, []);
  try {
    const r = await t.mod.accountBehind(t.io, { ask: true });
    assert.equal(r.kind, 'unreadable');
  } finally { t.acc.server.close(); }
});
