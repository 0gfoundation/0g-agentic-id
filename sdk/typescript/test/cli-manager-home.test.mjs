// The manager in its framed view (interactive.ts): its home (the owner's
// agents, the running first), the wallet's card at its foot, and help by
// group, one command's entry on asking; a session's /help the same way. And
// the one-shot commands' lines, routed into the view while it is up.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { accountRunway, agentCardView, quietMinutes, agentRow, homeRows, managerHelpFor, managerHelpShort, readOnlyCommand, sessionHelpShort, sortAgents, spentAlert, walletCardView } from '../dist/cli/commands/interactive.js';
import { note, print, setHumanSink } from '../dist/cli/envelope.js';

const OG = 10n ** 18n;
const agent = (agentId, phase, name, framework = '0g-harness') => ({ agentId: agentId === null ? null : BigInt(agentId), sealId: `0x${'ab'.repeat(32)}`, phase, framework, name });

test('the order: running, deploying, failed, stopped, offline; the newest first within each', () => {
  const rows = [agent(500, 'stopped', 'a'), agent(636, 'running', 'b'), agent(645, 'running', 'c'), agent(533, 'offline', 'd'), agent(null, 'deploying', 'e'), agent(620, 'failed', 'f')];
  assert.deepEqual(sortAgents(rows).map((r) => r.name), ['c', 'b', 'e', 'f', 'a', 'd']);
});

test('the home: how many and how many run, a row each (mark, id, name, phase), the rest counted', () => {
  const rows = Array.from({ length: 11 }, (_, i) => agent(600 + i, i < 2 ? 'running' : 'stopped', `agent ${i}`));
  const out = homeRows(rows, { width: 80, colors: false, max: 8 });
  assert.equal(out[0], 'your agents (11 · 2 running)');
  assert.equal(out[1], '● 601  agent 1                       running');
  assert.equal(out[3], '○ 610  agent 10                      stopped');
  assert.equal(out.length, 10);
  assert.equal(out[9], '… 3 more — list');
  assert.deepEqual(homeRows([], { width: 80, colors: false, max: 8 }), ['no agents yet — `deploy` creates one']);
  assert.match(homeRows(null, { width: 80, colors: false, max: 8 })[0], /could not read them/);
  // Colours: the mark by phase; an unminted one by its sealId's start; a long name cut.
  assert.equal(agentRow(agent(636, 'running', 'x'), { width: 80, colors: true }), '\u001b[32m●\u001b[0m 636  x                             running');
  assert.match(agentRow(agent(null, 'deploying', 'y'.repeat(60)), { width: 60, colors: false }), /^● 0xabababab…  y+… +deploying$/);
  assert.ok([...agentRow(agent(1, 'stopped', 'z'.repeat(80)), { width: 60, colors: false })].length <= 60);
});

test('the wallet card: who and where, the trust root, the balances and runway, what needs the owner', () => {
  const W = '0x2AB7F05bA6560ef2B21Aa1b52FCc96DB51Cfa0B3';
  const data = { nativeWei: 686n * OG / 10n, prepaidWei: 102n * OG / 10n, burnPerMinWei: 12n * OG / 1000n, runwayMin: 14 * 60, depositRunning: 3, accountRunning: 0, total: 16 };
  let c = walletCardView({ host: 'dev.example', wallet: W, ack: 'ok', modelKey: true, notices: [], data });
  assert.deepEqual(c, { title: 'wallet 0x2AB7…a0B3 · dev.example', status: 'ack ok', tone: 'ok', money: 'wallet 68.6 OG · prepaid 10.2 OG ≈ 14 h', alerts: [] });
  // What can be spent read: the runway on it; nothing left, said, with the way out.
  c = walletCardView({ host: 'dev.example', wallet: W, ack: 'ok', modelKey: true, notices: [], data: { ...data, availableWei: 3n * OG, runwayMin: 4 * 60 } });
  assert.equal(c.money, 'wallet 68.6 OG · prepaid 10.2 OG (available 3 OG) ≈ 4 h');
  c = walletCardView({ host: 'dev.example', wallet: W, ack: 'ok', modelKey: true, notices: [], data: { ...data, availableWei: 0n, runwayMin: 0 } });
  assert.equal(c.money, 'wallet 68.6 OG · prepaid 10.2 OG (available 0 OG) ≈ 0 min');
  assert.deepEqual(c.alerts, ['the sandbox balance is spent (all of the 10.2 OG prepaid owed or queued): sandboxes can be stopped — deposit']);
  // Part owed, a little left; nothing owed but low: each said as it is.
  assert.equal(spentAlert(2n * OG, OG / 20n), 'the sandbox balance is spent (0.05 OG left; 1.95 OG of the 2 OG prepaid owed or queued): sandboxes can be stopped — deposit');
  assert.equal(spentAlert(OG / 20n, OG / 20n), 'the sandbox balance is under 0.1 OG (0.05 OG): sandboxes can be stopped — deposit');
  assert.equal(spentAlert(undefined, 0n), 'the sandbox balance is under 0.1 OG (0 OG): sandboxes can be stopped — deposit');
  assert.equal(spentAlert(OG / 20n, -OG / 50n), 'the sandbox balance is spent (all of the 0.05 OG prepaid owed or queued): sandboxes can be stopped — deposit', 'owed beyond the prepaid');
  // Nothing running: no runway; a short one: said, with the way out.
  assert.equal(walletCardView({ host: 'h', wallet: W, ack: 'ok', modelKey: true, notices: [], data: { ...data, burnPerMinWei: 0n, runwayMin: null, depositRunning: 0 } }).money, 'wallet 68.6 OG · prepaid 10.2 OG');
  c = walletCardView({ host: 'h', wallet: W, ack: 'MISSING — run `ack`', modelKey: false, notices: ['0.6.0 is out'], data: { ...data, prepaidWei: OG / 10n, runwayMin: 8 }, stale: true });
  assert.equal(c.status, 'trust root not acknowledged — ack');
  assert.equal(c.tone, 'warn');
  assert.deepEqual(c.alerts, [
    'the attestor did not answer — balances as last read',
    'the prepaid balance lasts about 8 min more at this rate — deposit',
    'no model key — login adds one (deploy and reset need it)',
    '0.6.0 is out',
  ]);
  // Before login.
  c = walletCardView({ host: '', wallet: null, ack: '', modelKey: false, notices: [], data: {} });
  assert.deepEqual([c.title, c.status, c.tone, c.money], ['no wallet · no attestor', 'login', 'warn', 'login sets the attestor and your owner key']);
});

test('help: by group, wrapped under each group; one command\'s entry; none for a word that is not one', () => {
  const h = managerHelpShort(80);
  assert.ok(h.split('\n').every((l) => [...l].length <= 80), h);
  assert.match(h, /^ {2}agents {2}list \[--all\] \[--running\] · use \[id\]/m);
  assert.match(managerHelpFor('list', 80), /^ {2}list \[--all\] \[--running\]\n {26}your agents on this attestor[^]*with --running only the running ones/);
  assert.match(h, /^ {2}money {3}account \[topup \[dollars\]\|allow <days>\|revoke\] ·\n {10}allowance \[id\] \[dollars\] · storage \[id\] · balance · deposit ·\n {10}withdraw$/m);
  assert.match(h, /help <command>: what one does · help all: every command/);
  assert.match(managerHelpFor('use', 80), /^ {2}use \[agentId\|sealId\] +enter YOUR agent's session/);
  assert.match(managerHelpFor('stop', 80), /stop a running agent/, 'start/stop/reset each its own');
  assert.equal(managerHelpFor('nope', 80), null);
  const s = sessionHelpShort(80);
  assert.match(s, /^type to chat · Esc stops a turn/);
  assert.match(s, /^ {2}move {4}\/use \[id\] · \/back · \/quit$/m);
  assert.ok(readOnlyCommand('/help files'), 'any /help runs during a turn');
});

test('the one-shot commands\' lines go where the framed view says while it is up', () => {
  const got = [];
  setHumanSink((t) => got.push(t));
  try {
    print('agentId:   636');
    note('reading…');
  } finally {
    setHumanSink(null);
  }
  assert.deepEqual(got, ['agentId:   636\n', 'reading…\n']);
});

test('the runway on both cards: the prepaid balance over what the agents running now cost (one, when none runs)', () => {
  const rc = { prepaidBalanceWei: 102n * OG / 10n, costPerMinWei: 4n * OG / 1000n, estimatedRunwayMinutes: 2550 };
  assert.equal(accountRunway(rc, 3), 850);
  assert.equal(accountRunway(rc, 0), 2550);
  assert.equal(accountRunway(rc, null), 2550);
  assert.equal(accountRunway({ ...rc, prepaidBalanceWei: null }, 3), 2550, 'unreadable: the runtime\'s estimate');
  assert.equal(accountRunway(rc, 3, 0n), 0, 'on what can be spent, when known');
  assert.equal(accountRunway(rc, 1, 4n * OG), 1000);
});

test('a running agent gone quiet (no report past its 5-min heartbeat and 2 more): said on its row and its card, before the attestor calls it stopped', () => {
  const now = Date.parse('2026-12-03T07:16:00Z');
  assert.equal(quietMinutes('running', '2026-12-03T07:10:00Z', now), null, '6 min: within the window');
  assert.equal(quietMinutes('running', '2026-12-03T06:56:48Z', now), 19);
  assert.equal(quietMinutes('stopped', '2026-12-03T06:56:48Z', now), null);
  assert.equal(quietMinutes('running', null, now), null);
  const r = { ...agent(645, 'running', 'integ'), reportAt: '2026-12-03T06:56:48Z' };
  assert.equal(agentRow(r, { width: 80, colors: false, now }), '● 645  integ                         running · quiet 19 min');
  assert.match(agentRow(r, { width: 80, colors: true, now }), /^\u001b\[33m●/);
  const card = agentCardView({ agentId: '636', phase: 'running', card: { warningAt: '2026-12-03T06:56:55Z' }, now });
  assert.deepEqual([card.status, card.tone], ['running · no report for 19 min', 'warn']);
  assert.deepEqual([agentCardView({ agentId: '636', phase: 'running', card: { warningAt: '2026-12-03T07:14:00Z' }, now }).status], ['running']);
});

test('Ctrl-C twice leaves one layer at a time, and one press too many never two', async () => {
  const { ctrlCSteps } = await import('../dist/cli/commands/interactive.js');
  const press = ctrlCSteps();
  assert.match(press(true, 1_000), /again to go back to your agents/);
  assert.equal(press(true, 1_500), 'back');
  assert.match(press(false, 1_700), /again to exit/, 'a third press only says how to exit');
  assert.equal(press(false, 1_900), 'exit');
  const slow = ctrlCSteps();
  slow(true, 0);
  assert.match(slow(true, 2_000), /again to go back/, 'two seconds later it counts anew');
  const between = ctrlCSteps();
  between(true, 0);
  assert.match(between(false, 100), /again to exit/, 'a press in the session does not count for the manager');
});
