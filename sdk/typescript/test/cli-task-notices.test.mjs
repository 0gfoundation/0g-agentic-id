// What the agent's background work needs from its owner, said in the session
// (taskNotices.ts): a task's question or action as the agent records it,
// whatever the task's state; a run that stopped without a result; a browser
// hand-off in a task's turn (or any turn the screen does not stream), opened
// as one in the turn on screen is. Each once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeTaskNotices, makeWorkWatch, renderRecordNotice, renderTaskNotice } from '../dist/cli/taskNotices.js';
import { handoffSource, makeTurnWatch, onBrowserHandoff } from '../dist/cli/handoff.js';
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
  assert.equal(first[0].text, '◆ task task-6f1c2d3e has a question · Which plan should I sign up for? — /tasks show task-6f1c2d3e · /tasks input task-6f1c2d3e <answer>\n');
  // The same record again (the next change of the task, the run's end): quiet.
  assert.deepEqual(n.update(working, 'input'), []);
  assert.deepEqual(n.update({ ...working, state: 'needs-input', runs: ended() }, 'run-ended'), [], 'its run resting on it says nothing new');
  // A second record of the same task is news.
  const more = n.update({ ...working, records: [question(1), action(2)] }, 'recorded');
  assert.deepEqual(texts(more), ['◆ task task-6f1c2d3e needs you to act · confirm the email — /tasks show task-6f1c2d3e · /tasks input task-6f1c2d3e <reply>\n']);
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
  assert.equal(renderRecordNotice({ id: 'task-i' }, question(3, { arguments: {} })), '◆ task task-i has a question — /tasks show task-i · /tasks input task-i <answer>\n');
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
  const ends = [];
  const watch = makeTurnWatch({
    signal: ac.signal,
    max: 2,
    skip: (t) => t.trigger === 'user' && (t.session || 'owner-chat') === 'owner-chat',
    follow: (t, sig) => { followed.push(t.id); return new Promise((resolve) => { ends.push(resolve); sig.addEventListener('abort', resolve); }); },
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
  watch.saw({ id: 'resp_task1', status: 'in_progress', session: 'task-a' });
  assert.deepEqual(followed, ['resp_task1', 'resp_job'], 'a finished turn is not followed again');
  ac.abort();
  await tick();
  assert.deepEqual(watch.following(), []);
  watch.saw({ id: 'resp_late', status: 'in_progress', session: 'task-a' });
  assert.equal(followed.length, 2);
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

const handoffResult = (tool, text) => ({ tool, callId: 'c1', result: { text, chars: text.length, is_error: false } });

test('a hand-off in a task\'s turn opens the standby page once, named for the task; the screen\'s own turns are left to it', async () => {
  const opened = [];
  const notes = [];
  const f = fakeClient({ running: () => [{ id: 'resp_already', type: 'turn', status: 'in_progress', session: 'task-older', trigger: 'user', actor: 'agent', label: '', created_at: 1 }] });
  const work = makeWorkWatch({
    notify: (text, urgent) => notes.push([text, urgent]),
    ownSession: () => 'owner-chat',
    agentUrl: () => AGENT,
    // onBrowserHandoff as the session uses it, with the browser opener stubbed
    handoff: (detail, from, note) => onBrowserHandoff(detail, AGENT, note, (cmd, args) => opened.push([cmd, ...args]), ['open', []], from),
  });
  const feed = makeInboxFeed(() => {}, work);
  feed.follow(f.client);
  await tick();
  assert.deepEqual(f.calls.activities, [{ status: 'in_progress', limit: 50 }]);
  assert.deepEqual(f.calls.follows, ['resp_already'], 'a turn running when the session starts is followed too');

  f.push({ type: 'turn.started', seq: 21, time: 0, data: { id: 'resp_t1', type: 'turn', status: 'in_progress', session: 'task-6f1c2d3e-0000-4000-8000-000000000662', trigger: 'user' } });
  f.push({ type: 'turn.started', seq: 22, time: 0, data: { id: 'resp_mine', type: 'turn', status: 'in_progress', session: 'owner-chat', trigger: 'user' } });
  await tick();
  assert.deepEqual(f.calls.follows, ['resp_already', 'resp_t1'], 'the owner\'s own turn here is the screen\'s');

  const link = `${AGENT}/api/browser-live?t=StandbyTok3n`;
  const t1 = f.turns.get('resp_t1');
  t1.activity('tool/call browser_snapshot', { tool: 'mcp__browser__browser_snapshot', callId: 'c0' });
  t1.activity('tool/result mcp__browser__browser_handoff', handoffResult('mcp__browser__browser_handoff', `The whole browser is on your owner's standby page (sign up). ask them to open this link: ${link}`));
  t1.activity('tool/result mcp__browser__browser_wait', handoffResult('mcp__browser__browser_wait', `Still with your owner.\nStandby link: ${link} (not open on your owner's side now).`));
  assert.deepEqual(opened, [['open', link]], 'opened once');
  assert.equal(notes.length, 1);
  assert.equal(notes[0][1], true, 'said during a turn too');
  assert.match(notes[0][0], /^\n⚑ the agent needs you \(task task-6f1c2d3e\): its standby page is open in your browser/);
  assert.ok(notes[0][0].includes(link));
  // the task's next turn reports the same link: not opened again
  t1.end();
  f.push({ type: 'turn.started', seq: 23, time: 0, data: { id: 'resp_t2', type: 'turn', status: 'in_progress', session: 'task-6f1c2d3e-0000-4000-8000-000000000662', trigger: 'job' } });
  await tick();
  f.turns.get('resp_t2').activity('tool/result browser_wait', handoffResult('mcp__browser__browser_wait', `Standby link: ${link}`));
  assert.equal(opened.length, 1);
  assert.equal(notes.length, 1);

  feed.stop();
  await tick();
});

test('task notices ride the session\'s feed: a question while working once, a run without a result once; a reset reads the list again', async () => {
  let list = [task({ id: 'task-old', state: 'idle', runs: ended(), updated_at: 50 })];
  const f = fakeClient({ tasks: () => list });
  const notes = [];
  const work = makeWorkWatch({ notify: (text, urgent) => notes.push([text, urgent]), ownSession: () => 'owner-chat', agentUrl: () => AGENT, handoff: () => {} });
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
  assert.match(notes[0][0], /^\n◆ task task-6f1c2d3e has a question · Which plan should I sign up for\? — \/tasks show task-6f1c2d3e · \/tasks input task-6f1c2d3e <answer>\n$/);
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
  const work = makeWorkWatch({ notify: (text, urgent) => notes.push([text, urgent]), ownSession: () => 'owner-chat', agentUrl: () => AGENT, handoff: () => {} });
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
