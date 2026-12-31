// What the agent's background work needs from its owner, said in the session
// (taskNotices.ts): a task's question or action as the agent records it,
// whatever the task's state; a run that stopped without a result; a browser
// hand-off in a task's turn (or any turn the screen does not stream), opened
// as one in the turn on screen is. Each once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeTaskNotices, makeWorkWatch, renderRecordNotice, renderTaskNotice } from '../dist/cli/taskNotices.js';
import { handoffSource, makeHandoffs, makeTurnWatch } from '../dist/cli/handoff.js';
import { makeInboxFeed } from '../dist/cli/commands/interactive.js';

const ESC = '\u001b[2J';
const AGENT = 'https://8080-662aa51b.sandbox-dev.example.io';
const tick = () => new Promise((r) => setTimeout(r, 10));

const question = (id, over = {}) => ({
  id, run: 1, tool: 'raise_question', ends_in: 'needs-input', closes_on: 'answer', at: 1, state: 'open',
  arguments: { headline: `Which plan should I sign up for?${ESC}` }, ...over,
});
const action = (id, over = {}) => ({ ...question(id), tool: 'request_action', arguments: { headline: 'confirm the email' }, ...over });
const report = (id, over = {}) => ({ ...question(id), tool: 'report_complete', ends_in: 'done', closes_on: 'next-run', arguments: { headline: 'signed up' }, ...over });
const task = (over = {}) => ({
  id: 'task-6f1c2d3e-0000-4000-8000-000000000662', state: 'working', reason: null, outcome: [], sealed: null, records: [],
  runs: { count: 1, last: { started_at: 100, records: 0 } }, updated_at: 100, ...over,
});
const ended = (over = {}) => ({ count: 1, last: { started_at: 100, ended_at: 200, end: 'completed', records: 0 }, ...over });
const texts = (list) => list.map((n) => n.text);

test('a question recorded while the task keeps working is said once, with how to answer', () => {
  const n = makeTaskNotices();
  const working = task({ records: [question(1)], outcome: [question(1)] });
  const first = n.update(working, 'recorded');
  assert.equal(first.length, 1);
  assert.equal(first[0].urgent, true, 'the agent waits on the owner: said during a turn too');
  assert.equal(first[0].text, '◆ task task-6f1c2d3e has a question · Which plan should I sign up for? — /answer task-6f1c2d3e · /tasks show task-6f1c2d3e\n');
  // The same record again (the next change of the task, the run's end): quiet.
  assert.deepEqual(n.update(working, 'input'), []);
  assert.deepEqual(n.update({ ...working, state: 'needs-input', runs: ended() }, 'run-ended'), [], 'its run resting on it says nothing new');
  // A second record of the same task is news.
  const more = n.update({ ...working, records: [question(1), action(2)] }, 'recorded');
  assert.deepEqual(texts(more), ['◆ task task-6f1c2d3e needs you to act · confirm the email — /answer task-6f1c2d3e · /tasks show task-6f1c2d3e\n']);
  // A closed record or a report is no question.
  assert.deepEqual(n.update(task({ id: 'task-b', records: [question(1, { state: 'closed' }), report(2)] }), 'recorded'), []);
});

test('a run that ends without a result is said once; one the owner cancelled, or one queued again, is not', () => {
  const n = makeTaskNotices();
  const idle = task({ state: 'idle', runs: ended() });
  assert.deepEqual(texts(n.update(idle, 'run-ended')), ['◆ task task-6f1c2d3e stopped without a result — /tasks show task-6f1c2d3e\n']);
  assert.equal(n.update(idle, 'run-ended')[0], undefined, 'the same run once');
  assert.deepEqual(n.update(idle, 'input'), [], 'only a run\'s end says how it ended');
  // the next run ends the same way: said again
  assert.equal(n.update({ ...idle, runs: ended({ count: 2 }) }, 'run-ended').length, 1);
  assert.deepEqual(n.update(task({ id: 'task-c', state: 'idle', runs: ended({ last: { started_at: 1, ended_at: 2, end: 'cancelled', records: 0 } }) }), 'run-ended'), []);
  assert.deepEqual(n.update(task({ id: 'task-q', state: 'queued', runs: ended() }), 'run-ended'), []);
  // done and failed as before
  assert.deepEqual(texts(n.update(task({ id: 'task-d', state: 'done', outcome: [report(1)], runs: ended() }), 'run-ended')), ['◆ task task-d reports done · signed up — /tasks show task-d\n']);
  assert.deepEqual(texts(n.update(task({ id: 'task-e', state: 'failed', reason: 'error', runs: ended() }), 'run-ended')), ['◆ task task-e failed (error) — /tasks show task-e\n']);
  assert.equal(n.update(task({ id: 'task-f', state: 'done', runs: ended() }), 'run-ended')[0].urgent, false, 'a run\'s end waits for the prompt');
});

test('run ends: interrupted, a state or reason this CLI does not know yet, a stop after a report', () => {
  assert.equal(renderTaskNotice(task({ id: 'task-i', state: 'failed', reason: 'interrupted' })), '◆ task task-i stopped without a result (interrupted: the agent restarted) — /tasks show task-i\n');
  assert.equal(renderTaskNotice(task({ id: 'task-i', state: 'idle', reason: `watchdog${ESC}` })), '◆ task task-i stopped without a result (watchdog) — /tasks show task-i\n');
  assert.equal(renderTaskNotice(task({ id: 'task-i', state: 'failed', reason: 'interrupted', outcome: [report(1)] })), '◆ task task-i stopped (interrupted: the agent restarted) after its report · signed up — /tasks show task-i\n');
  assert.equal(renderTaskNotice(task({ id: 'task-i', state: 'stopped', reason: 'no-outcome' })), '◆ task task-i stopped (no-outcome) — /tasks show task-i\n');
  assert.equal(renderTaskNotice(task({ id: 'task-i', state: 'working' })), null);
  assert.equal(renderTaskNotice(task({ id: 'task-i', state: 'archived' })), null);
  assert.equal(renderRecordNotice({ id: 'task-i' }, question(3, { arguments: {} })), '◆ task task-i has a question — /answer task-i · /tasks show task-i\n');
});

test('the session start says what waits on the owner, not old run ends; a reset catches up on what changed', () => {
  const n = makeTaskNotices();
  const waiting = task({ id: 'task-w', state: 'needs-input', records: [question(1)], runs: ended(), updated_at: 300 });
  const oldIdle = task({ id: 'task-o', state: 'idle', runs: ended(), updated_at: 250 });
  const running = task({ id: 'task-r', state: 'working', updated_at: 290 });
  const start = n.seed([waiting, oldIdle, running]);
  assert.deepEqual(texts(start), [renderRecordNotice(waiting, question(1))]);
  // the agent restarted: its working run comes back failed (interrupted),
  // with no event; the feed resets and the list is read again
  const after = n.catchUp([waiting, oldIdle, { ...running, state: 'failed', reason: 'interrupted', runs: ended(), updated_at: 400 }]);
  assert.deepEqual(texts(after), ['◆ task task-r stopped without a result (interrupted: the agent restarted) — /tasks show task-r\n']);
  assert.deepEqual(n.catchUp([waiting, oldIdle, { ...running, state: 'failed', reason: 'interrupted', runs: ended(), updated_at: 400 }]), [], 'once');
  // a task the feed never told about, created meanwhile
  assert.equal(n.catchUp([task({ id: 'task-n', state: 'idle', runs: ended(), updated_at: 410 })]).length, 1);
  // no list when the feed started: the first one read is the start
  const m = makeTaskNotices();
  assert.deepEqual(texts(m.catchUp([oldIdle, waiting])), [renderRecordNotice(waiting, question(1))]);
});

test('what an older runtime sends under task.updated (an activity) is no task', () => {
  const n = makeTaskNotices();
  assert.deepEqual(n.update({ id: 'bash-1', type: 'command', status: 'completed', change: 'run-ended' }, 'run-ended'), []);
  assert.deepEqual(n.seed([{ id: 'x' }, null, 'task-a']), []);
});

test('where a hand-off came from, as its note names it', () => {
  assert.equal(handoffSource('task-6f1c2d3e-0000-4000-8000-000000000662', 'owner-chat'), 'task task-6f1c2d3e');
  assert.equal(handoffSource('session-sched-1', 'owner-chat'), 'task session-sched-1');
  assert.equal(handoffSource(undefined, 'owner-chat'), undefined, 'the session this window chats in');
  assert.equal(handoffSource('owner-chat', 'sess-a'), 'main session');
  assert.equal(handoffSource('sess-0123456789abcdef0123', 'owner-chat'), 'session sess-01234567');
});

test('the turn watch follows each running turn once, leaves the screen\'s own and finished ones, and stops with the feed', async () => {
  const ac = new AbortController();
  const followed = [];
  const late = [];
  const ends = [];
  const watch = makeTurnWatch({
    signal: ac.signal,
    max: 2,
    skip: (t) => t.trigger === 'user' && (t.session || 'owner-chat') === 'owner-chat',
    follow: (t, sig) => { followed.push(t.id); late.push(!!t.late); return new Promise((resolve) => { ends.push(resolve); sig.addEventListener('abort', resolve); }); },
  });
  watch.saw({ id: 'resp_task1', type: 'turn', status: 'in_progress', session: 'task-a', trigger: 'user' });
  watch.saw({ id: 'resp_task1', type: 'turn', status: 'in_progress', session: 'task-a', trigger: 'user' });
  watch.saw({ id: 'resp_mine', type: 'turn', status: 'in_progress', session: 'owner-chat', trigger: 'user' });
  watch.saw({ id: 'resp_done', type: 'turn', status: 'completed', session: 'task-a' });
  watch.saw({ id: 'bash-1', type: 'command', status: 'in_progress' });
  watch.saw({ id: 'resp_job', status: 'in_progress', trigger: 'job' });
  watch.saw({ id: 'resp_over', status: 'in_progress', session: 'task-b' });
  assert.deepEqual(followed, ['resp_task1', 'resp_job'], 'at most 2 at once');
  ends[0]();
  await tick();
  assert.deepEqual(followed, ['resp_task1', 'resp_job', 'resp_over'], 'the one that waited, once a follow ends');
  assert.deepEqual(late, [false, false, true], 'it ran before it was followed: a replay first');
  watch.saw({ id: 'resp_task1', status: 'in_progress', session: 'task-a' });
  assert.equal(followed.length, 3, 'a finished turn is not followed again');
  watch.saw({ id: 'resp_waits', status: 'in_progress', session: 'task-c' });
  ac.abort();
  await tick();
  assert.deepEqual(watch.following(), []);
  watch.saw({ id: 'resp_late', status: 'in_progress', session: 'task-a' });
  assert.equal(followed.length, 3, 'nothing after the feed stops, the one waiting neither');
});

/** A fake 0g-harness client: the test drives its feed, its turns' streams and its lists. */
function fakeClient({ tasks = () => [], running = () => [] } = {}) {
  const calls = { listTasks: 0, activities: [], follows: [] };
  const turns = new Map(); // id → { activity(label, detail), end() }
  let push;
  const client = {
    inbox: async () => ({ data: [], unread: 0, read_through: 0, cursor: 20 }),
    ackInbox: async () => ({ read_through: 0, unread: 0 }),
    listTasks: async () => { calls.listTasks++; return tasks(); },
    activities: async (opts) => { calls.activities.push(opts); return running(); },
    followTask: async function* (id, opts) {
      calls.follows.push(id);
      let end;
      const over = new Promise((r) => { end = r; });
      turns.set(id, { activity: (label, detail) => opts.onActivity?.(label, detail), end });
      opts.signal.addEventListener('abort', end);
      await over;
    },
    events: async function* (opts) {
      const queue = [];
      let wake;
      push = (e) => { queue.push(e); wake?.(); };
      opts.signal.addEventListener('abort', () => wake?.());
      while (!opts.signal.aborted) {
        if (!queue.length) await new Promise((r) => (wake = r));
        while (queue.length && !opts.signal.aborted) yield queue.shift();
      }
    },
  };
  return { client, calls, turns, push: (e) => push(e) };
}

let callN = 0;
const handoffResult = (tool, text) => ({ tool, callId: `call_${++callN}`, result: { text, chars: text.length, is_error: false } });
// The browser service's own words (sealed/images/harness/browser/src/owner.mjs, tools.mjs).
const AWAY_HOW = (link) => `Your owner is not on the standby page right now: ask them in a needs-input question to open this link (it stays the same for every hand-off, so they can keep it open): ${link}`;
const HERE_HOW = 'Your owner has the standby page open, and it rang there: do not ask them; call browser_wait (again while it says it is still with them).';
const PAUSED = 'Your browser tools are paused meanwhile; when it is done, take a fresh browser_snapshot. If your owner leaves it untouched for 5 minutes, it comes back to you. Never try a human check yourself.';
const fullNotice = (reason, how) => [`The whole browser is on your owner's standby page (${reason}).`, how, PAUSED].join('\n');
const stillWith = (link, open) => `Still with your owner.\nStandby link: ${link} (${open ? 'open' : 'not open'} on your owner's side now).\nThe whole-browser hand-off on platform.lakera.ai is with your owner now (they have not touched it yet); 4 min left. Call browser_wait to wait for it.`;
const handedBack = (link) => `Standby link: ${link} (open on your owner's side now).\nThe whole-browser hand-off on platform.lakera.ai was handed back by your owner (Done) 12 s ago; the browser is yours. Take a snapshot to see where the page is.`;

test('a message that waits for the owner\'s tool servers says so in the window that sent it', async () => {
  const notes = [];
  const f = fakeClient();
  const work = makeWorkWatch({
    notify: (text, urgent) => notes.push([text, urgent]),
    ownSession: () => 'owner-chat',
    agentUrl: () => AGENT,
    handoffs: { saw: () => {}, settle: () => {} },
  });
  makeInboxFeed(() => {}, work).follow(f.client);
  await tick();
  const waits = (seq, more, time = Date.now()) => f.push({ type: 'turn.waiting', seq, time, data: { id: `resp_${seq}`, type: 'turn', status: 'queued', session: 'owner-chat', trigger: 'user', waits_for: ['mail'], ...more } });
  waits(21, {});
  await tick();
  assert.deepEqual(notes, [['\n… waiting for your tool server mail to start (a minute at most; after that the agent answers without it)\n', true]], 'said while the turn runs');
  waits(22, { waits_for: ['mail', 'no\u001b[2Jtes'] });
  await tick();
  assert.equal(notes.length, 2);
  assert.match(notes[1][0], /your tool servers mail, no[^\u001b]*tes to start \(a minute at most; after that the agent answers without them\)/);
  waits(23, { session: 'task-6f1c2d3e-0000-4000-8000-000000000662' });
  waits(24, { trigger: 'job' });
  waits(25, { waits_for: [] });
  waits(26, { waits_for: 'mail' });
  waits(27, {}, Date.now() - 600_000);
  await tick();
  assert.equal(notes.length, 2, 'another session, the agent\'s own turns, nobody to wait for, and one long past say nothing');
});

test('a hand-off in a task\'s turn is said, named for the task, and opens its standby page; the screen\'s own turns are left to it', async () => {
  const opened = [];
  const notes = [];
  const f = fakeClient({ running: () => [{ id: 'resp_already', type: 'turn', status: 'in_progress', session: 'task-older', trigger: 'user', actor: 'agent', label: '', created_at: 1 }] });
  const work = makeWorkWatch({
    notify: (text, urgent) => notes.push([text, urgent]),
    ownSession: () => 'owner-chat',
    agentUrl: () => AGENT,
    // the hand-off record as the session has it, with the browser opener stubbed
    handoffs: makeHandoffs({ open: (cmd, args) => opened.push([cmd, ...args]), how: () => ['open', []] }),
    replayQuietMs: 20,
  });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  assert.deepEqual(f.calls.activities, [{ status: 'in_progress', limit: 50 }]);
  assert.deepEqual(f.calls.follows, ['resp_already'], 'a turn running when the session starts is followed too');

  f.push({ type: 'turn.started', seq: 21, time: Date.now(), data: { id: 'resp_t1', type: 'turn', status: 'in_progress', session: 'task-6f1c2d3e-0000-4000-8000-000000000662', trigger: 'user' } });
  f.push({ type: 'turn.started', seq: 22, time: Date.now(), data: { id: 'resp_mine', type: 'turn', status: 'in_progress', session: 'owner-chat', trigger: 'user' } });
  await tick();
  assert.deepEqual(f.calls.follows, ['resp_already', 'resp_t1'], 'the owner\'s own turn here is the screen\'s');

  const link = `${AGENT}/api/browser-live?t=StandbyTok3n`;
  const t1 = f.turns.get('resp_t1');
  t1.activity('tool/call browser_snapshot', { tool: 'mcp__browser__browser_snapshot', callId: 'c0' });
  t1.activity('tool/result mcp__browser__browser_handoff', handoffResult('mcp__browser__browser_handoff', fullNotice('Sign up at Lakera with your account, then press Done', AWAY_HOW(link))));
  t1.activity('tool/result mcp__browser__browser_wait', handoffResult('mcp__browser__browser_wait', stillWith(link, true)));
  assert.deepEqual(opened, [['open', link]], 'opened once');
  assert.equal(notes.length, 1);
  assert.equal(notes[0][1], true, 'said during a turn too');
  assert.equal(notes[0][0], `\n⚑ the agent needs you (task task-6f1c2d3e): it hands you its whole browser: Sign up at Lakera with your account, then press Done — its standby page is open in your browser; do what it asks there, or press Not now to skip\n  ${link}\n`);
  // the task's next turn waits on the same hand-off: nothing new
  t1.end();
  f.push({ type: 'turn.started', seq: 23, time: Date.now(), data: { id: 'resp_t2', type: 'turn', status: 'in_progress', session: 'task-6f1c2d3e-0000-4000-8000-000000000662', trigger: 'job' } });
  await tick();
  f.turns.get('resp_t2').activity('tool/result browser_wait', handoffResult('mcp__browser__browser_wait', stillWith(link, true)));
  assert.equal(opened.length, 1);
  assert.equal(notes.length, 1);
  // ... and its next hand-off on the same link is said again (2026-12-07: three in 25 minutes)
  f.turns.get('resp_t2').activity('tool/result browser_wait', handoffResult('mcp__browser__browser_wait', handedBack(link)));
  f.turns.get('resp_t2').activity('tool/result browser_handoff', handoffResult('mcp__browser__browser_handoff', fullNotice('Fill in the onboarding form, then press Done', AWAY_HOW(link))));
  assert.equal(notes.length, 2);
  assert.match(notes[1][0], /\(task task-6f1c2d3e\): it hands you its whole browser: Fill in the onboarding form, then press Done — its standby page is open in your browser/);
  assert.deepEqual(opened, [['open', link], ['open', link]], 'the owner was not on the page: opened again');

  feed.stop();
  await tick();
});

test('a turn found running replays quietly: only the hand-off still live is said, once', async () => {
  const opened = [];
  const notes = [];
  const link = `${AGENT}/api/browser-live?t=ReplayTok3n`;
  const running = (id) => [{ id, type: 'turn', status: 'in_progress', session: 'task-replay', trigger: 'user', actor: 'agent', label: '', created_at: 1 }];
  for (const [id, replay, said] of [
    ['resp_over', [fullNotice('Log in', AWAY_HOW(link)), handedBack(link)], 0],
    ['resp_live', [fullNotice('Log in', AWAY_HOW(link)), handedBack(link), fullNotice('Pay the invoice', AWAY_HOW(link)), stillWith(link, false)], 1],
  ]) {
    notes.length = 0;
    const f = fakeClient({ running: () => running(id) });
    const work = makeWorkWatch({
      notify: (text) => notes.push(text), ownSession: () => 'owner-chat', agentUrl: () => AGENT,
      handoffs: makeHandoffs({ open: (cmd, args) => opened.push([cmd, ...args]), how: () => ['open', []] }), replayQuietMs: 200,
    });
    const feed = makeInboxFeed(() => {}, work);
    feed.follow(f.client);
    await tick();
    for (const text of replay) f.turns.get(id).activity('tool/result', handoffResult(text.startsWith('The whole') ? 'mcp__browser__browser_handoff' : 'mcp__browser__browser_wait', text));
    assert.equal(notes.length, 0, 'nothing while it replays');
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(notes.length, said, id);
    if (said) assert.match(notes[0], /it hands you its whole browser: Pay the invoice — its standby page is open in your browser/);
    feed.stop();
  }
  assert.equal(opened.length, 1);
});

test('after the feed reconnects, a turn it reports late is a replay: one already over says nothing and opens nothing; a hand-off after the replay is said', async () => {
  const opened = [];
  const notes = [];
  const link = `${AGENT}/api/browser-live?t=GapTok3n`;
  const f = fakeClient();
  const work = makeWorkWatch({
    notify: (text) => notes.push(text), ownSession: () => 'owner-chat', agentUrl: () => AGENT,
    handoffs: makeHandoffs({ open: (cmd, args) => opened.push(args.at(-1)), how: () => ['open', []] }), replayQuietMs: 50,
  });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  const started = (seq, id, time) => f.push({ type: 'turn.started', seq, time, data: { id, type: 'turn', status: 'in_progress', session: 'task-gap', trigger: 'user' } });
  // The laptop slept 30 minutes. On waking, the feed resumes from its position
  // and the agent sends what it held back: a turn that handed over the browser
  // and ended 20 minutes ago (the owner was away; the agent asked and stopped),
  // and one that handed over and got it back, still running.
  started(31, 'resp_gone', Date.now() - 20 * 60_000);
  started(32, 'resp_gap', Date.now() - 5 * 60_000);
  f.push({ type: 'turn.completed', seq: 33, time: Date.now() - 19 * 60_000, data: { id: 'resp_gone', type: 'turn', status: 'completed', session: 'task-gap', trigger: 'user' } });
  await tick();
  assert.deepEqual(f.calls.follows, ['resp_gone', 'resp_gap'], 'both are followed');
  const gone = f.turns.get('resp_gone');
  gone.activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Log in, then press Done', AWAY_HOW(link))));
  gone.end();
  const gap = f.turns.get('resp_gap');
  gap.activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Sign up, then press Done', AWAY_HOW(link))));
  gap.activity('tool/result', handoffResult('mcp__browser__browser_wait', handedBack(link)));
  await new Promise((r) => setTimeout(r, 120));
  assert.deepEqual([notes, opened], [[], []], 'what happened while the feed was away is history');
  // live from here: the running turn hands over again
  gap.activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Pay the invoice, then press Done', AWAY_HOW(link))));
  assert.equal(notes.length, 1);
  assert.match(notes[0], /\(task task-gap\): it hands you its whole browser: Pay the invoice, then press Done — its standby page is open in your browser/);
  assert.deepEqual(opened, [link]);
  // a turn the feed reports as it starts is live at once
  started(33, 'resp_new', Date.now());
  await tick();
  f.turns.get('resp_new').activity('tool/result', handoffResult('mcp__browser__browser_wait', handedBack(link)));
  f.turns.get('resp_new').activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Confirm the email, then press Done', AWAY_HOW(link))));
  assert.equal(notes.length, 2, 'said without waiting for a replay');
  assert.deepEqual(opened, [link, link]);
  feed.stop();
  await tick();
});

test('a clock behind the agent\'s does not make a held-back turn look new', async () => {
  const opened = [];
  const notes = [];
  const link = `${AGENT}/api/browser-live?t=SkewTok3n`;
  const f = fakeClient();
  const work = makeWorkWatch({
    notify: (text) => notes.push(text), ownSession: () => 'owner-chat', agentUrl: () => AGENT,
    handoffs: makeHandoffs({ open: (cmd, args) => opened.push(args.at(-1)), how: () => ['open', []] }), replayQuietMs: 50,
  });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  const ahead = 60 * 60_000; // the agent's clock, an hour ahead of this computer's
  f.push({ type: 'schedule.changed', seq: 21, time: Date.now() + ahead, data: { operation: 'create', id: 's1' } });
  f.push({ type: 'turn.started', seq: 41, time: Date.now() + ahead - 20 * 60_000, data: { id: 'resp_old', type: 'turn', status: 'in_progress', session: 'task-gap', trigger: 'user' } });
  f.push({ type: 'turn.completed', seq: 42, time: Date.now() + ahead - 19 * 60_000, data: { id: 'resp_old', type: 'turn', status: 'completed', session: 'task-gap', trigger: 'user' } });
  await tick();
  f.turns.get('resp_old').activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Log in, then press Done', AWAY_HOW(link))));
  f.turns.get('resp_old').end();
  await new Promise((r) => setTimeout(r, 120));
  assert.deepEqual([notes, opened], [[], []]);
  feed.stop();
  await tick();
});

test('a turn reported late that runs on: its stream ending during the replay is decided by whether the feed reported its end first', async () => {
  const opened = [];
  const notes = [];
  const link = `${AGENT}/api/browser-live?t=EndTok3n`;
  const f = fakeClient();
  const work = makeWorkWatch({
    notify: (text) => notes.push(text), ownSession: () => 'owner-chat', agentUrl: () => AGENT,
    handoffs: makeHandoffs({ open: (cmd, args) => opened.push(args.at(-1)), how: () => ['open', []] }), replayQuietMs: 200,
  });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  // Its start reaches the feed 12 s late (a clock ahead does the same). It
  // hands over the browser now, asks, and ends, each step 100 ms apart:
  // all within what would be its replay.
  f.push({ type: 'turn.started', seq: 21, time: Date.now() - 12_000, data: { id: 'resp_live', type: 'turn', status: 'in_progress', session: 'task-x', trigger: 'user' } });
  await tick();
  const t = f.turns.get('resp_live');
  t.activity('tool/result browser_handoff', handoffResult('mcp__browser__browser_handoff', fullNotice('Log in, then press Done', AWAY_HOW(link))));
  await wait(100);
  t.activity('tool/call raise_question', { tool: 'raise_question', callId: 'q1' });
  t.activity('tool/result raise_question', { tool: 'raise_question', callId: 'q1', result: { text: 'asked', chars: 5, is_error: false } });
  await wait(100);
  t.end();
  f.push({ type: 'turn.completed', seq: 22, time: Date.now(), data: { id: 'resp_live', type: 'turn', status: 'completed', session: 'task-x', trigger: 'user' } });
  await tick();
  assert.equal(notes.length, 1, 'it ended while followed: said');
  assert.match(notes[0], /\(task task-x\): it hands you its whole browser: Log in, then press Done — its standby page is open in your browser/);
  assert.deepEqual(opened, [link]);
  // Only a result keeps a replay going: thinking does not.
  f.push({ type: 'turn.started', seq: 23, time: Date.now() - 12_000, data: { id: 'resp_think', type: 'turn', status: 'in_progress', session: 'task-y', trigger: 'user' } });
  await tick();
  const u = f.turns.get('resp_think');
  for (let i = 0; i < 6; i++) { u.activity('thinking'); await wait(50); }
  u.activity('tool/result browser_handoff', handoffResult('mcp__browser__browser_handoff', fullNotice('Pay the invoice, then press Done', AWAY_HOW(link))));
  assert.equal(notes.length, 2, 'live by then: said at once');
  feed.stop();
  await tick();
});

test('held-back starts beyond the follow slots wait, and are followed as a replay when a slot frees', async () => {
  const notes = [];
  const link = `${AGENT}/api/browser-live?t=SlotTok3n`;
  const f = fakeClient();
  const work = makeWorkWatch({
    notify: (text) => notes.push(text), ownSession: () => 'owner-chat', agentUrl: () => AGENT,
    handoffs: makeHandoffs({ open: () => {}, how: () => ['open', []] }), replayQuietMs: 50, maxTurns: 2,
  });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  for (let i = 1; i <= 3; i++) f.push({ type: 'turn.started', seq: 30 + i, time: Date.now() - (60 - i) * 60_000, data: { id: `resp_${i}`, type: 'turn', status: 'in_progress', session: `task-${i}`, trigger: 'job' } });
  f.push({ type: 'turn.completed', seq: 34, time: Date.now() - 50 * 60_000, data: { id: 'resp_1', type: 'turn', status: 'completed', session: 'task-1', trigger: 'job' } });
  f.push({ type: 'turn.completed', seq: 35, time: Date.now() - 50 * 60_000, data: { id: 'resp_2', type: 'turn', status: 'completed', session: 'task-2', trigger: 'job' } });
  await tick();
  assert.deepEqual(f.calls.follows, ['resp_1', 'resp_2']);
  f.turns.get('resp_1').end();
  f.turns.get('resp_2').end();
  await tick();
  assert.deepEqual(f.calls.follows, ['resp_1', 'resp_2', 'resp_3'], 'the third, still running, once a slot frees');
  const t3 = f.turns.get('resp_3');
  t3.activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Log in, then press Done', AWAY_HOW(link))));
  t3.activity('tool/result', handoffResult('mcp__browser__browser_wait', handedBack(link)));
  await new Promise((r) => setTimeout(r, 100));
  assert.deepEqual(notes, [], 'what it did before is its replay');
  t3.activity('tool/result', handoffResult('mcp__browser__browser_handoff', fullNotice('Pay the invoice, then press Done', AWAY_HOW(link))));
  assert.equal(notes.length, 1);
  assert.match(notes[0], /\(task task-3\): it hands you its whole browser: Pay the invoice/);
  feed.stop();
  await tick();
});

test('task notices ride the session\'s feed: a question while working once, a run without a result once; a reset reads the list again', async () => {
  let list = [task({ id: 'task-old', state: 'idle', runs: ended(), updated_at: 50 })];
  const f = fakeClient({ tasks: () => list });
  const notes = [];
  const work = makeWorkWatch({ notify: (text, urgent) => notes.push([text, urgent]), ownSession: () => 'owner-chat', agentUrl: () => AGENT, handoffs: { saw() {}, settle() {} } });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  assert.equal(f.calls.listTasks, 1);
  assert.deepEqual(notes, [], 'an old run end is not news');

  const working = task({ records: [question(1)], outcome: [question(1)], updated_at: 120 });
  f.push({ type: 'task.updated', seq: 21, time: 0, data: { ...working, change: 'recorded' } });
  f.push({ type: 'task.updated', seq: 22, time: 0, data: { ...working, change: 'recorded' } });
  await tick();
  assert.equal(notes.length, 1);
  assert.match(notes[0][0], /^\n◆ task task-6f1c2d3e has a question · Which plan should I sign up for\? — \/answer task-6f1c2d3e · \/tasks show task-6f1c2d3e\n$/);
  assert.equal(notes[0][1], true);

  f.push({ type: 'task.updated', seq: 23, time: 0, data: { ...task({ id: 'task-x', state: 'idle', runs: ended() }), change: 'run-ended' } });
  f.push({ type: 'task.updated', seq: 24, time: 0, data: { ...task({ id: 'task-x', state: 'idle', runs: ended() }), change: 'run-ended' } });
  await tick();
  assert.equal(notes.length, 2);
  assert.deepEqual(notes[1], ['\n◆ task task-x stopped without a result — /tasks show task-x\n', false]);

  // the agent restarts: the feed resets; the list says what came of it
  list = [...list, task({ id: 'task-y', state: 'failed', reason: 'interrupted', runs: ended(), updated_at: 500 })];
  f.push({ type: 'reset', seq: 1040, time: 0, data: { cursor: 1040, read_through: 0 } });
  await tick();
  assert.equal(f.calls.listTasks, 2);
  assert.equal(f.calls.activities.length, 2, 'and the running turns');
  assert.equal(notes.length, 3);
  assert.match(notes[2][0], /task-y stopped without a result \(interrupted: the agent restarted\)/);

  // the client changes (/start, /reset): the feed starts again; what was said stays said
  const g = fakeClient({ tasks: () => [working] });
  feed.follow(g.client);
  await tick();
  assert.equal(notes.length, 3);
  feed.stop();
});

test('the session start lists what waits on the owner, at most five lines', async () => {
  const many = Array.from({ length: 7 }, (_, i) => task({ id: `task-w${i}`, state: 'needs-input', records: [question(1)], runs: ended() }));
  const notes = [];
  const work = makeWorkWatch({ notify: (text, urgent) => notes.push([text, urgent]), ownSession: () => 'owner-chat', agentUrl: () => AGENT, handoffs: { saw() {}, settle() {} } });
  const f = fakeClient({ tasks: () => many });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  feed.stop();
  assert.equal(notes.length, 1);
  assert.equal(notes[0][1], false, 'between prompts, like the notices from while you were away');
  const lines = notes[0][0].split('\n').filter(Boolean);
  assert.equal(lines[0], 'tasks waiting on you (7):');
  assert.equal(lines.length, 7);
  assert.equal(lines[6], '  … and 2 more — /tasks');
});
