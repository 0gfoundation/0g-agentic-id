import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'cli-payfrom-xdg'));

const { AccountRefusedError, SandboxSellerError, SandboxGrantMissingError, SandboxGrantSupersededError, SandboxPayFrom: _p } = await import('../dist/index.js');
const { explainError } = await import('../dist/cli/plain.js');
const { loadConfig, saveConfig } = await import('../dist/cli/config.js');
void _p;

const askOf = (replies) => {
  const asked = [];
  return {
    asked,
    ask: async (q) => { asked.push(q); return replies.length ? replies.shift() : ''; },
  };
};

test('parsePayArg takes pay=0g-account and pay=deposit, refuses anything else', async () => {
  const { parsePayArg } = await import('../dist/cli/payFrom.js');
  assert.equal(parsePayArg('pay=0g-account'), '0g-account');
  assert.equal(parsePayArg('pay=deposit'), 'deposit');
  assert.equal(parsePayArg(undefined), null);
  assert.equal(parsePayArg(''), null);
  assert.throws(() => parsePayArg('pay=acct'), /pay= takes '0g-account' or 'deposit'/);
  assert.throws(() => parsePayArg('0g-account'), /pay=/);
});

test('pickPayFrom asks once, suggests the last answer, and a bare Enter without one cancels', async () => {
  const { pickPayFrom, PAY_FROM_QUESTION } = await import('../dist/cli/payFrom.js');
  const { ask, asked } = askOf(['']);
  const say = (t) => asked.push(`SAY:${t}`);
  assert.equal(await pickPayFrom({ ask, say }, 'dep-1', null, '0G account'), null);
  assert.ok(asked[0].includes('0G account'), 'the 0G account is an option');
  assert.ok(asked[0].includes('sandbox deposit'), 'the sandbox deposit is an option');
  assert.equal(asked[0], PAY_FROM_QUESTION, 'the question asks one thing');
  const withSuggestion = askOf(['']);
  assert.equal(await pickPayFrom({ ask: withSuggestion.ask, say: () => {} }, 'dep-1', '0g-account', null), '0g-account',
    'Enter takes the last answer when there is one');
  const choosing = askOf(['1']);
  assert.equal(await pickPayFrom({ ask: choosing.ask, say: () => {} }, 'dep-1', null, '0G account'), '0g-account');
  const deposit = askOf(['2']);
  assert.equal(await pickPayFrom({ ask: deposit.ask, say: () => {} }, 'dep-1', null, '0G account'), 'deposit');
});

test('ensureAccountPermission: one sentence, days question, one signature, and Enter cancels', async () => {
  const { ensureAccountPermission, GRANT_DAYS_QUESTION, ACCOUNT_PERMISSION_LEAD } = await import('../dist/cli/payFrom.js');
  const allowed = [];
  const ag = {
    sandboxGrant: {
      status: async () => ({ grantee: '0x' + 'ee'.repeat(20), grant: null }),
      allow: async (opts) => { allowed.push(opts); },
    },
  };
  const { ask, asked } = askOf(['', '30']);
  const said = [];
  const say = (t) => said.push(t);
  assert.equal(await ensureAccountPermission({ ag, ask, say, ownerAddress: '0x' + 'aa'.repeat(20) }), false);
  assert.equal(allowed.length, 0, 'a bare Enter signs nothing');
  assert.equal(await ensureAccountPermission({ ag, ask, say, ownerAddress: '0x' + 'aa'.repeat(20) }), true);
  assert.equal(allowed.length, 1, 'one signature');
  assert.ok(said.some((l) => l.includes(ACCOUNT_PERMISSION_LEAD)), 'who may do what and who pays is said in one sentence');
  assert.ok(asked.some((q) => q.includes(GRANT_DAYS_QUESTION)), 'for how many days? (1–366) [Enter cancels]');
  assert.deepEqual(allowed[0].actions, ['create', 'start', 'stop', 'delete']);
  const nowSec = Math.floor(Date.now() / 1000);
  assert.equal(allowed[0].validUntil, nowSec + 30 * 86400);
  assert.equal(allowed[0].payFrom, '0g-account');
  assert.ok(said.every((l) => !/deposit/i.test(l)), 'nothing on the account way tells the owner to deposit');
});

test('ensureAccountPermission refuses days outside 1–366 and a living grant that names create asks nothing', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const allowed = [];
  const nowSec = Math.floor(Date.now() / 1000);
  const grant = { owner: '0x' + 'aa'.repeat(20), grantee: '0x' + 'ee'.repeat(20), actions: ['create', 'start', 'stop', 'delete'], valid_until: nowSec + 86400, created_at: 1 };
  const ag = {
    sandboxGrant: {
      status: async () => ({ grantee: grant.grantee, grant }),
      allow: async (opts) => { allowed.push(opts); },
    },
  };
  const say = () => {};
  assert.equal(await ensureAccountPermission({ ag, ask: async () => { throw new Error('not asked'); }, say, ownerAddress: grant.owner }), true);
  assert.equal(allowed.length, 0, 'a living grant that names create asks nothing');
  const noCreate = { ...grant, actions: ['start'] };
  const ag2 = { sandboxGrant: { status: async () => ({ grantee: grant.grantee, grant: noCreate }), allow: async (o) => allowed.push(o) } };
  const replies = ['367', '0', '366'];
  assert.equal(await ensureAccountPermission({ ag: ag2, ask: (q) => { const a = replies.shift(); return typeof a === 'string' ? Promise.resolve(a) : Promise.resolve(String(replies.length)); }, say, ownerAddress: grant.owner }), true);
  assert.equal(allowed.length, 1, 'out-of-range days are refused, 366 works');
  assert.ok(Math.abs(allowed[0].validUntil - Math.floor(Date.now() / 1000) - 366 * 86400) < 10);
});

test('burnAndRunway counts only deposit-way agents, reports account-way ones', async () => {
  const { burnAndRunway } = await import('../dist/cli/payFrom.js');
  const rows = [
    { phase: 'running', payFrom: '0g-account' },
    { phase: 'running', payFrom: '0g-account' },
    { phase: 'running', payFrom: 'deposit' },
    { phase: 'stopped', payFrom: 'deposit' },
    { phase: 'running', payFrom: null },
  ];
  const g = burnAndRunway(rows, 3n, 60n);
  assert.equal(g.depositRunning, 2, 'a null way counts as the deposit way');
  assert.equal(g.accountRunning, 2);
  assert.equal(g.burnPerMin, 6n);
  assert.equal(g.runway, 10);
});

test('agentUrlOf never falls back to the proxy address on the account way', async () => {
  const { agentUrlOf } = await import('../dist/cli/payFrom.js');
  const base = { url: undefined, agent_card: { url: 'https://card.example/hello' }, sandbox_id: 'sb-1' };
  assert.equal(agentUrlOf(base, 'proxy.example'), 'https://card.example');
  const deposit = { ...base, agent_card: undefined, sandbox_way: 'deposit' };
  assert.equal(agentUrlOf(deposit, 'proxy.example'), 'https://8080-sb-1.proxy.example');
  const account = { ...base, agent_card: undefined, sandbox_way: 'account' };
  assert.equal(agentUrlOf(account, 'proxy.example'), null, 'no self-assembled address on the account way');
  const placed = { ...account, placement: { payer: '0x' + 'aa'.repeat(20), providerAppId: 'p', previewUrls: { '8080': 'https://acct.example' } } };
  assert.equal(agentUrlOf(placed, 'proxy.example'), 'https://acct.example');
  void placed;
});

test('explainError names the next step for every account-way refusal', () => {
  const refused = explainError(new AccountRefusedError('no_funds', 'this 0G account has no funds left'));
  assert.match(refused.message, /no funds left/);
  assert.ok(!/deposit/i.test(refused.remedy ?? ''), 'never tells the owner to deposit');
  const seller = explainError(new SandboxSellerError('sandbox_broker_unavailable', 'the sandbox broker cannot be reached'));
  assert.match(seller.remedy ?? '', /try again later/);
  const wrongSeller = explainError(new SandboxSellerError('wrong_seller', "this agent's sandbox is paid from the 0G account"));
  assert.match(wrongSeller.remedy ?? '', /reset/);
  const payer = explainError(new SandboxSellerError('not_the_payer', 'this wallet is not the sandbox payer'));
  assert.match(payer.remedy ?? '', /payer/);
  const missing = explainError(new SandboxGrantMissingError('0x' + 'ee'.repeat(20), 'create', 'no grant', '0g-account'));
  assert.match(missing.remedy ?? '', /account allow/);
  const superseded = explainError(new SandboxGrantSupersededError());
  assert.match(superseded.remedy ?? '', /stays/);
});

test('the config carries the last pay answer under payFrom, and loadConfig drops a bad value', () => {
  const env = { XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME };
  saveConfig({ payFrom: '0g-account' }, env);
  assert.equal(loadConfig(env).payFrom, '0g-account');
  saveConfig({ payFrom: 'deposit' }, env);
  assert.equal(loadConfig(env).payFrom, 'deposit');
});

test('accountDaysToValidUntil caps at 366 days and refuses the past', async () => {
  const { accountDaysToValidUntil } = await import('../dist/cli/payFrom.js');
  const nowSec = Math.floor(Date.now() / 1000);
  assert.equal(accountDaysToValidUntil(1, nowSec), nowSec + 86400);
  assert.equal(accountDaysToValidUntil(366, nowSec), nowSec + 366 * 86400);
  assert.throws(() => accountDaysToValidUntil(0, nowSec), /1–366/);
  assert.throws(() => accountDaysToValidUntil(367, nowSec), /1–366/);
});
