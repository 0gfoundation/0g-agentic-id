import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LEAVES_TASK_VIEW, agentCardView, answerText, commitAlert, parsePick, planLines, promptStatus, recordQuestions, renderQuestion, renderTask, renderTaskRecord, workCounts, workRows, planEnded } from '../dist/cli/commands/interactive.js';
import { binaryish, compactToolRows, toolRows } from '../dist/cli/transcript.js';
import { finishedText, makeWaiting, makeWorkWatch, waitsOnOwner } from '../dist/cli/taskNotices.js';

const signup = {
  id: 1, run: 1, tool: 'raise_question', ends_in: 'needs-input', closes_on: 'answer', at: 100, state: 'open',
  arguments: {
    headline: 'How should I handle the Lakera sign-up email step?',
    whyAsking: 'The sign-up needs an email and a code I must read.',
    background: 'A long background the box leaves out.',
    questions: [{
      key: 'email',
      text: 'Signing up needs an email and a verification code. How should I do that part?',
      options: [
        { key: 'agentmail', label: 'Connect AgentMail inbox', consequence: 'I sign up with my own inbox.', recommended: true, recommendationReason: 'hands-off' },
        { key: 'handoff', label: 'You type your work email', consequence: 'I hand you the browser.' },
        { key: 'skip', label: 'Public pages only', consequence: 'No console.' },
      ],
    }],
  },
};

test('the question, short: what it asks and the numbered options, other… last; the why and background stay in /tasks show', () => {
  const lines = renderQuestion(signup);
  assert.deepEqual(lines, [
    '◆ #1 asks you: How should I handle the Lakera sign-up email step?',
    '  Signing up needs an email and a verification code. How should I do that part?',
    '    1. agentmail  Connect AgentMail inbox  (recommended)',
    '    2. handoff    You type your work email',
    '    3. skip       Public pages only',
    '       other…     your own words',
  ]);
  assert.ok(!lines.join('\n').includes('long background'));
});

test('picks: a number or a key is an option, anything else the owner\'s own words', () => {
  const [q] = recordQuestions(signup);
  assert.deepEqual(parsePick(q, '2'), { key: 'email', option: 'handoff' });
  assert.deepEqual(parsePick(q, 'skip'), { key: 'email', option: 'skip' });
  assert.deepEqual(parsePick(q, 'use wei+trials@example.com'), { key: 'email', text: 'use wei+trials@example.com' });
  assert.deepEqual(parsePick(q, '9'), { key: 'email', text: '9' });
  assert.equal(parsePick(q, '  '), null);
  const multi = { key: 'pick', text: 'Which?', multi: true, options: [{ key: 'a', label: 'A', recommended: false }, { key: 'b', label: 'B', recommended: false }] };
  assert.deepEqual(parsePick(multi, '1, b'), { key: 'pick', option: 'a,b' });
  assert.deepEqual(parsePick(multi, 'neither of them'), { key: 'pick', text: 'neither of them' });
});

test('the answer names the record and, per question, the option with its label or the owner\'s words', () => {
  assert.equal(answerText(signup, [{ key: 'email', option: 'handoff' }]), 'Answer to #1 (How should I handle the Lakera sign-up email step?):\n- email: handoff (You type your work email)');
  assert.equal(answerText(signup, [{ key: 'email', text: 'use the trials alias' }]), 'Answer to #1 (How should I handle the Lakera sign-up email step?):\n- email: use the trials alias');
  const action = { ...signup, id: 4, tool: 'request_action', arguments: { headline: 'Confirm the email', steps: [{ key: 's1', text: 'Click the link Lakera sent' }] } };
  assert.deepEqual(recordQuestions(action), [{ key: 'action', text: 'Click the link Lakera sent', multi: false, options: [{ key: 'done', label: 'I did it', recommended: false }] }]);
  assert.equal(answerText(action, [{ key: 'action', option: 'done' }]), 'Answer to #4 (Confirm the email):\ndone (I did it)');
});

test('the task view shows what waits on the owner short; /tasks show keeps it whole', () => {
  const t = { id: 'task-q1', state: 'needs-input', title: 'smoke', reason: null, records: [signup], outcome: [signup], runs: { count: 1 } };
  const compact = renderTask(t, { compact: true }).join('\n');
  assert.match(compact, /1\. agentmail {2}Connect AgentMail inbox {2}\(recommended\)/);
  assert.ok(!compact.includes('long background'));
  assert.match(renderTask(t).join('\n'), /long background/);
});

test('what waits on the owner: open needs-input records, until answered, archived or gone from the list', () => {
  const w = makeWaiting();
  const task = (over) => ({ id: 'task-a', state: 'needs-input', reason: null, outcome: [], sealed: null, records: [signup], runs: { count: 1 }, updated_at: 1, ...over });
  assert.equal(w.set(task()), true);
  assert.equal(w.set(task()), false, 'unchanged');
  assert.deepEqual(w.all().map((x) => [x.task, x.record.id]), [['task-a', 1]]);
  assert.equal(w.set(task({ id: 'task-b', records: [{ ...signup, id: 2, at: 50 }] })), true);
  assert.deepEqual(w.all().map((x) => x.task), ['task-b', 'task-a'], 'oldest first');
  assert.equal(w.set(task({ state: 'working', records: [] })), true, 'answered');
  assert.equal(w.set(task({ id: 'task-b', state: 'archived' })), true);
  assert.deepEqual(w.all(), []);
  w.set(task());
  assert.equal(w.sync([]), true, 'a task gone from the list waits no more');
  assert.equal(waitsOnOwner({ ...signup, state: 'closed' }), false);
  assert.equal(waitsOnOwner({ ...signup, tool: 'report_complete', ends_in: 'done' }), false);
});

test('the work watch keeps what waits on the owner from the feed and says when it changed', async () => {
  let changes = 0;
  const watch = makeWorkWatch({ notify: () => {}, ownSession: () => 'owner-chat', agentUrl: () => undefined, changed: () => { changes++; } });
  const task = { id: 'task-f', state: 'working', reason: null, outcome: [], sealed: null, records: [signup], runs: { count: 1 }, updated_at: 5 };
  const ac = new AbortController();
  const feed = watch.attach({ listTasks: async () => [] }, ac.signal);
  await new Promise((r) => setTimeout(r, 10));
  feed.event({ type: 'task.updated', seq: 1, time: Date.now(), data: { ...task, change: 'recorded' } });
  assert.deepEqual(watch.waiting().map((x) => x.task), ['task-f']);
  assert.equal(changes, 1);
  watch.saw({ ...task, records: [] });
  assert.deepEqual(watch.waiting(), []);
  assert.equal(changes, 2);
  ac.abort();
});

test('the prompt counts the questions waiting first', () => {
  assert.equal(promptStatus({ notices: 2, files: 0, asks: 1 }), ' · 1 question for you (/answer) · 2 notices');
  assert.equal(promptStatus({ notices: 0, files: 1 }), ' · 1 new file');
});

test('in a task being watched, a command that leaves it runs at once; others wait for the turn', () => {
  for (const t of ['/sessions', '/sessions switch 3', '/answer', '/tasks new x', '/quit', '/back']) assert.ok(LEAVES_TASK_VIEW.test(t), t);
  for (const t of ['/steps task-a1', '/files', '/sessionsx', '/help']) assert.ok(!LEAVES_TASK_VIEW.test(t), t);
});

test('the work list: needs you first, then running, finished, the tasks put away (to reopen), sessions; main first among sessions', () => {
  const now = Date.parse('2026-12-11T08:00:00Z');
  const at = (min) => Math.floor((now - min * 60_000) / 1000);
  const task = (over) => ({ id: 'task-x', state: 'working', reason: null, title: 'x', outcome: [], records: [], runs: { count: 1 }, updated_at: at(1), ...over });
  const tasks = [
    task({ id: 'task-done', state: 'done', title: 'lakera note', outcome: [{ id: 2, tool: 'report_complete', ends_in: 'done', state: 'open', arguments: { headline: 'note delivered' } }], updated_at: at(30) }),
    task({ id: 'task-run', title: 'guardrails r12', updated_at: at(2) }),
    task({ id: 'task-ask', state: 'needs-input', title: 'sign-up', records: [signup], updated_at: at(5) }),
    task({ id: 'task-fail', state: 'failed', reason: 'interrupted', title: 'old', updated_at: at(60) }),
    task({ id: 'task-seen', state: 'done', put_away: true, title: 'seen report', updated_at: at(35) }),
    task({ id: 'task-gone', state: 'archived', title: 'r14 report', updated_at: at(40) }),
    ...Array.from({ length: 9 }, (_, i) => task({ id: `task-old${i}`, state: 'archived', title: `old ${i}`, updated_at: at(500 + i) })),
  ];
  const sessions = [{ id: 'session-b', kind: 'session', title: 'notes', state: 'idle', created_at: at(99), updated_at: at(9) }, { id: 'owner-chat', kind: 'owner', title: '', state: 'idle', created_at: 0, updated_at: at(20) }];
  const rows = workRows({ tasks, sessions, running: new Set(['session-b']), steps: new Map([['task-run', 'browser_navigate lakera.ai/pricing']]), here: 'owner-chat', now });
  assert.deepEqual(rows.map((r) => [r.id, r.group]), [['task-ask', 'needs'], ['task-run', 'running'], ['session-b', 'running'], ['task-done', 'finished'], ['task-fail', 'finished'],
    ['task-seen', 'away'], ['task-gone', 'away'], ...Array.from({ length: 6 }, (_, i) => [`task-old${i}`, 'away']), ['owner-chat', 'session']]);
  assert.equal(rows[5].label, '▫ seen report', 'a finished task put away is listed with the tasks put away');
  assert.equal(rows[6].label, '▫ r14 report');
  assert.match(rows[6].detail, /^put away · type to reopen · 40 min ago/);
  assert.equal(rows[0].label, '◆ sign-up');
  assert.match(rows[0].detail, /^asks: How should I handle the Lakera sign-up email step\? · 5 min ago/);
  assert.match(rows[1].detail, /^working · browser_navigate lakera\.ai\/pricing/);
  assert.match(rows[3].detail, /^done · note delivered/);
  assert.match(rows[4].detail, /^failed · the agent restarted/);
  assert.equal(rows[13].label, '○ main (here)');
  assert.equal(workCounts(rows), '1 need you · 2 running · 2 finished');
});

test('tool calls one line each by default; a result that is not text says so', () => {
  const o = { width: 80, colors: false };
  const ok = { tool: 'mcp__browser__browser_navigate', args: '{"url":"https://platform.lakera.ai/pricing"}', result: { text: '### Ran Playwright code\nawait page.goto()', chars: 40, is_error: false } };
  assert.deepEqual(compactToolRows({ ...ok, count: 3 }, o).length, 1);
  assert.match(compactToolRows({ ...ok, count: 3 }, o)[0], /browser_navigate\(.*lakera.*\) ×3$/);
  assert.match(compactToolRows({ ...ok, result: { text: 'Error: HTTP 404\nmore', chars: 20, is_error: true } }, o)[1], /⎿ {2}Error: HTTP 404/);
  const junk = '\uFFFD\u0001\uFFFD'.repeat(50);
  assert.ok(binaryish(junk));
  assert.ok(!binaryish('plain text, 中文 too'));
  assert.match(toolRows({ tool: 'bash', args: '{"command":"curl x"}', result: { text: junk, chars: 62846, is_error: false } }, o).join('\n'), /\[binary 61 KB\]/);
});

test('the card: the agent wallet and the prepaid account named apart; a commit that failed says why and what to do', () => {
  const warn = "agent data not committed to chain: the agent's wallet 0x19d1 has 0.32 OG, about 0.90 OG is needed for its next transaction";
  assert.equal(commitAlert(warn, false), 'changes not saved on chain: the agent wallet has 0.32 OG, its next commit needs about 0.90 OG — /topup (it commits again by itself)');
  assert.match(commitAlert(warn, true), /topped up since — they go on chain at its next try/);
  assert.equal(commitAlert('agent data not committed to chain (5 attempts): upload timed out', false), 'changes not saved on chain (5 tries): upload timed out — it keeps trying');
  assert.equal(commitAlert('disk almost full', false), null);
  const card = { gasWei: 0n, prepaidWei: 186n * 10n ** 17n, runwayMin: 1200 };
  assert.equal(agentCardView({ agentId: '1', phase: 'running', card }).money, 'agent wallet 0 OG · prepaid 18.6 OG ≈ 20 h');
  assert.equal(agentCardView({ agentId: '1', phase: 'running', card, operator: '0x1234567890abcdef1234567890abcdef12345678' }).money, 'agent wallet 0 OG · sandbox paid by operator 0x1234…5678');
});

test('a plan: how far, then the current step and the next ones', () => {
  const plan = { entries: [{ content: 'read', status: 'completed' }, { content: 'search', status: 'completed' }, { content: 'write', status: 'in_progress' }, { content: 'check', status: 'pending' }, { content: 'deliver', status: 'pending' }, { content: 'tidy', status: 'pending' }] };
  assert.deepEqual(planLines(plan, 4), ['plan · 2 of 6 done', '  ☑ search', '  ▶ write', '  ☐ check', '  ☐ deliver']);
  assert.deepEqual(planLines(undefined), []);
  const t0 = Date.parse('2026-12-11T09:12:35Z');
  assert.equal(planLines({ ...plan, updated_at: t0 / 1000 }, 4, t0 + 58 * 60_000)[0], 'plan · 2 of 6 done · updated 58 min ago');
});

test('a report names the outbox files of its run; finished tasks are recapped on entering', () => {
  const rec = { id: 3, run: 1, tool: 'report_complete', ends_in: 'done', closes_on: 'next-run', state: 'open', at: 1, arguments: { headline: 'done it', summary: 's', howVerified: '- x', notDone: [] }, files: [{ name: 'lakera-note.md', bytes: 4096 }] };
  assert.match(renderTaskRecord(rec).join('\n'), /files in the outbox: lakera-note\.md \(4 KB\) — \/files saves them/);
  const done = { id: 'task-d', state: 'done', title: 'lakera note', reason: null, outcome: [rec], records: [], runs: { count: 1 }, updated_at: 2 };
  assert.match(finishedText([done]), /finished, not looked at yet \(1\) — \/tasks:\n {2}✓ lakera note — done it/);
  assert.equal(finishedText([{ ...done, state: 'working' }]), '');
  assert.equal(finishedText([{ ...done, put_away: true }]), '', 'a task put away was looked at');
  const w = makeWaiting();
  w.sync([done]);
  assert.equal(w.finished(), 1);
});

test('a finished task\'s plan is no longer pinned as current', () => {
  for (const st of ['done', 'failed', 'archived']) assert.equal(planEnded(st), true, st);
  for (const st of ['working', 'queued', 'idle', 'needs-input']) assert.equal(planEnded(st), false, st);
});
