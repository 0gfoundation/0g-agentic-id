/**
 * `/merge` in the CLI (docs/clone-merge.md), no network:
 *
 * - the lines a merge prints as it moves step by step, and its end (the
 *   summary, "nothing new", or why it failed); the task the agent merges in
 *   and /tasks named when it reaches merging;
 * - following it: to the end; stopped by Esc (the merge goes on); stopped
 *   when its task waits for the owner's answer; lost when the container no
 *   longer reports it or cannot be read;
 * - `/merge status`'s upstream line (not a clone, a newer version, merged,
 *   never merged, not allowed) and last-merge lines;
 * - the entry notice: only for a clone with a newer version it may merge;
 *   the upstream read kept per agent for the CLI run, a failed read not kept;
 * - failures in plain words with what to type next; a refused start naming
 *   the merge already running;
 * - `/merge status` only reads (runs during a turn); `/merge` waits for it.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  cachedUpstream,
  followMerge,
  mergeEndLines,
  mergeErrorLine,
  mergeInProgressOf,
  mergeStatusLines,
  mergeStepLines,
  rememberUpstream,
  upstreamNotice,
  upstreamStatusLine,
} from '../dist/cli/merge.js';
import { readOnlyCommand } from '../dist/cli/commands/interactive.js';

const st = (state, extra = {}) => ({ mergeId: 'ab12', state, startedAt: 1000, updatedAt: 1000, sourceAgentId: 7n, ...extra });

// ── the lines ──

test('mergeStepLines: one line per step reached; merging names the task and /tasks; the end says how it ended', () => {
  assert.deepEqual(mergeStepLines(st('checking'), null), ['checking on chain that this clone may merge from its upstream…']);
  assert.deepEqual(mergeStepLines(st('pulling'), st('checking')), ["pulling upstream agent 7's current version…"]);
  assert.deepEqual(mergeStepLines(st('pulling'), st('pulling')), [], 'no step moved: nothing to say');
  const merging = st('merging', { taskId: 'task-merge-ab12', units: { auto: 3, agent: 2 } });
  assert.deepEqual(mergeStepLines(merging, st('pulling')), [
    'the agent is merging 2 items as task task-merge-ab12 (3 more items taken as they are) — its questions show up in /tasks',
  ]);
  // The task id arriving after the step: said then, once.
  assert.deepEqual(mergeStepLines(merging, st('merging', { units: { auto: 0, agent: 1 } })).length, 1);
  assert.deepEqual(mergeStepLines(merging, merging), []);
  assert.deepEqual(mergeStepLines(st('merging', { taskId: 't', units: { auto: 1, agent: 1 } }), null), [
    'the agent is merging 1 item as task t (1 more item taken as it is) — its questions show up in /tasks',
  ]);
  assert.deepEqual(mergeStepLines(st('applying'), merging), ['applying the merged content and committing it on chain…']);
  assert.deepEqual(mergeStepLines(st('later-step'), null), ['merge: later-step…'], 'a state this CLI does not know is shown as it is');
});

test('mergeEndLines: the summary and note of a commit, nothing new, the reason of a failure — agent text cleaned', () => {
  assert.deepEqual(mergeEndLines(st('committed', { summary: 'took the new skill\nkept your persona\u001b[31m', note: 'memory has no base.' })), [
    "merged upstream agent 7's version and committed it on chain",
    '  took the new skill',
    '  kept your persona',
    'note: memory has no base.',
  ]);
  assert.deepEqual(mergeEndLines(st('committed', { deferred: ['APPEND_SYSTEM.md'] }))[0],
    "merged upstream agent 7's version and committed it on chain — 1 item left for you, kept as yours for now (the next /merge brings it back)");
  assert.deepEqual(mergeEndLines(st('nothing-new', { summary: "the clone already has source agent 7's current version" })), [
    "nothing new: the clone already has source agent 7's current version",
  ]);
  assert.deepEqual(mergeEndLines(st('nothing-new', { sourceAgentId: undefined })), ["nothing new: this agent already has the upstream's current version"]);
  assert.deepEqual(mergeEndLines(st('failed', { reason: 'merge not allowed: the clone policy of source agent 7 does not let this clone\'s owner merge' })), [
    "merge failed: merge not allowed: the clone policy of source agent 7 does not let this clone's owner merge",
  ]);
  assert.deepEqual(mergeEndLines(st('failed')), ['merge failed: no reason given']);
  assert.deepEqual(mergeEndLines(st('merging')), []);
});

// ── following ──

/** A container whose status reads come from `steps` in turn (an Error throws). */
function container(steps) {
  let i = 0;
  return { read: async () => { const s = steps[Math.min(i++, steps.length - 1)]; if (s instanceof Error) throw s; return s; }, reads: () => i };
}

test('followMerge: every step once, in order, to the end', async () => {
  const printed = [];
  const c = container([st('pulling'), st('pulling'), st('merging', { taskId: 'task-merge-ab12', units: { auto: 0, agent: 1 } }), st('applying'), st('committed', { summary: 'done' })]);
  const end = await followMerge(st('checking'), {
    read: c.read, taskState: async () => 'working', print: (l) => printed.push(l), signal: new AbortController().signal, intervalMs: 1,
  });
  assert.equal(end.how, 'ended');
  assert.equal(end.status.state, 'committed');
  assert.deepEqual(printed, [
    'checking on chain that this clone may merge from its upstream…',
    "pulling upstream agent 7's current version…",
    'the agent is merging 1 item as task task-merge-ab12 — its questions show up in /tasks',
    'applying the merged content and committing it on chain…',
    "merged upstream agent 7's version and committed it on chain",
    '  done',
  ]);
});

test('followMerge: a status that has already ended prints its end and reads nothing', async () => {
  const printed = [];
  const c = container([]);
  const end = await followMerge(st('nothing-new', { summary: 'already current' }), { read: c.read, print: (l) => printed.push(l), signal: new AbortController().signal, intervalMs: 1 });
  assert.equal(end.how, 'ended');
  assert.deepEqual(printed, ['nothing new: already current']);
  assert.equal(c.reads(), 0);
});

test('followMerge: its task waiting for the owner stops the follow, naming the task', async () => {
  const merging = st('merging', { taskId: 'task-merge-ab12' });
  const asked = [];
  const end = await followMerge(st('pulling'), {
    read: container([merging]).read,
    taskState: async (id) => { asked.push(id); return asked.length === 1 ? 'working' : 'needs-input'; },
    print: () => undefined, signal: new AbortController().signal, intervalMs: 1,
  });
  assert.equal(end.how, 'needs-you');
  assert.equal(end.taskId, 'task-merge-ab12');
  assert.deepEqual(asked, ['task-merge-ab12', 'task-merge-ab12']);
});

test('followMerge: Esc stops following, also in the middle of a read; the merge goes on', async () => {
  const ac = new AbortController();
  let release;
  const hung = new Promise((r) => { release = r; });
  const pending = followMerge(st('checking'), { read: () => hung, print: () => undefined, signal: ac.signal, intervalMs: 1 });
  await new Promise((r) => setTimeout(r, 20));
  ac.abort();
  const end = await pending;
  assert.equal(end.how, 'stopped');
  assert.equal(end.status.state, 'checking');
  release(st('pulling'));
  // Aborted before it began: stopped at once.
  const done = new AbortController();
  done.abort();
  assert.equal((await followMerge(st('pulling'), { read: container([st('applying')]).read, print: () => undefined, signal: done.signal, intervalMs: 1 })).how, 'stopped');
});

test('followMerge: lost when the container no longer reports the merge, another one started, or reads keep failing', async () => {
  const opts = (steps) => ({ read: container(steps).read, print: () => undefined, signal: new AbortController().signal, intervalMs: 1 });
  const gone = await followMerge(st('pulling'), opts([null]));
  assert.equal(gone.how, 'lost');
  assert.match(gone.why, /no longer reports it/);
  const other = await followMerge(st('pulling'), opts([st('checking', { mergeId: 'cd34' })]));
  assert.match(other.why, /another merge \(cd34\)/);
  // A failing read or two is waited out; five in a row end the follow.
  const flaky = await followMerge(st('pulling'), opts([new Error('HTTP 502'), new Error('HTTP 502'), st('failed', { reason: 'pull: x' })]));
  assert.equal(flaky.how, 'ended');
  const down = await followMerge(st('pulling'), opts([new Error('fetch failed')]));
  assert.equal(down.how, 'lost');
  assert.match(down.why, /could not be read \(fetch failed\)/);
});

// ── /merge status and the entry notice ──

const info = (extra) => ({ sourceAgentId: 7n, mergeAllowed: true, sourceDigest: '0x01', mergedDigest: '0x02', hasUpdate: true, deferred: 0, ...extra });

test('upstreamStatusLine: not a clone, a newer version, merged, never merged, not allowed', () => {
  assert.equal(upstreamStatusLine({ sourceAgentId: null, mergeAllowed: false, mergedDigest: null, hasUpdate: null, deferred: 0 }, '42'),
    'agent 42 is not a clone — it has no upstream to merge from');
  assert.equal(upstreamStatusLine(info({}), '42'), 'upstream    agent 7 — a newer version is out; /merge takes it in');
  assert.equal(upstreamStatusLine(info({ hasUpdate: false }), '42'), 'upstream    agent 7 — its current version is merged');
  assert.equal(upstreamStatusLine(info({ mergedDigest: null, hasUpdate: null }), '42'), 'upstream    agent 7 — never merged; /merge takes in its current version');
  // Never merged, compared with the version it was cloned from.
  assert.equal(upstreamStatusLine(info({ mergedDigest: null, hasUpdate: false }), '42'), 'upstream    agent 7 — never merged; it still has the version it was cloned from');
  assert.equal(upstreamStatusLine(info({ mergedDigest: null, hasUpdate: true }), '42'),
    'upstream    agent 7 — never merged; a newer version than the one it was cloned from is out; /merge takes it in');
  assert.equal(upstreamStatusLine(info({ mergeAllowed: false }), '42'), 'upstream    agent 7 — its clone policy does not let you merge from it (its owner decides)');
  // A gate that cannot tell (before 1.2.0): the version alone.
  assert.equal(upstreamStatusLine(info({ mergeAllowed: null }), '42'), 'upstream    agent 7 — a newer version is out; /merge takes it in');
  // Units the last merge left for the owner.
  assert.equal(upstreamStatusLine(info({ hasUpdate: false, deferred: 1 }), '42'),
    'upstream    agent 7 — its current version is merged; 1 item from the last merge still waits for your decision; /merge takes them up');
  assert.equal(upstreamStatusLine(info({ deferred: 2 }), '42'),
    'upstream    agent 7 — a newer version is out; 2 items from the last merge still wait for your decision; /merge takes it in');
});

test('mergeStatusLines: a running merge with its task; an ended one with how it ended', () => {
  assert.deepEqual(mergeStatusLines(st('merging', { taskId: 'task-merge-ab12', units: { auto: 3, agent: 2 } }), 1000 + 125), [
    'last merge  running: the agent is merging · started 2m ago · ab12',
    'items       2 for the agent, 3 taken as they are',
    'task        task-merge-ab12 — its questions show up in /tasks; /merge follows the merge',
  ]);
  assert.deepEqual(mergeStatusLines(st('failed', { reason: 'check: rpc down' }), 1000 + 3 * 3600), [
    'last merge  failed · started 3h ago · ab12',
    'merge failed: check: rpc down',
  ]);
});

test('upstreamNotice: one line, only for a clone with a newer version it may merge', () => {
  assert.equal(upstreamNotice(info({})), 'upstream agent 7 has a newer version — type /merge to take it in');
  assert.equal(upstreamNotice(info({ mergeAllowed: null })), 'upstream agent 7 has a newer version — type /merge to take it in');
  assert.equal(upstreamNotice(info({ hasUpdate: false })), null);
  assert.equal(upstreamNotice(info({ mergedDigest: null, hasUpdate: null })), null, 'never merged: unknown, so nothing said');
  assert.equal(upstreamNotice(info({ mergeAllowed: false })), null, 'not allowed: nothing to type');
  assert.equal(upstreamNotice({ sourceAgentId: null, mergeAllowed: null, mergedDigest: null, hasUpdate: null, deferred: 0 }), null);
  // Units the last merge left for the owner, with nothing newer: said too.
  assert.equal(upstreamNotice(info({ hasUpdate: false, deferred: 1 })), "1 item from upstream agent 7's last merge still waits for your decision — type /merge to take it up");
  assert.equal(upstreamNotice(info({ hasUpdate: false, deferred: 3 })), "3 items from upstream agent 7's last merge still wait for your decision — type /merge to take them up");
  assert.equal(upstreamNotice(info({ hasUpdate: false, deferred: 3, mergeAllowed: false })), null);
});

test('cachedUpstream: read once per agent in a CLI run; a failed read is not kept; rememberUpstream replaces or drops it', async () => {
  let reads = 0;
  const read = async () => { reads++; return info({}); };
  const a = await cachedUpstream('att|1', read);
  const b = await cachedUpstream('att|1', read);
  assert.equal(reads, 1);
  assert.equal(a, b);
  await cachedUpstream('att|2', read);
  assert.equal(reads, 2, 'another agent: its own read');

  let fail = true;
  const flaky = async () => { if (fail) throw new Error('rpc down'); return info({ hasUpdate: false }); };
  assert.equal(await cachedUpstream('att|3', flaky), null, 'silent on a read error');
  fail = false;
  assert.equal((await cachedUpstream('att|3', flaky)).hasUpdate, false, 'read again after a failure');

  rememberUpstream('att|1', info({ hasUpdate: false }));
  assert.equal((await cachedUpstream('att|1', read)).hasUpdate, false);
  rememberUpstream('att|1', null);
  await cachedUpstream('att|1', read);
  assert.equal(reads, 3, 'dropped: read again');
});

// ── failures ──

test('mergeErrorLine: the container\'s refusals in plain words, with what to type next', () => {
  const e = (m) => new Error(m);
  assert.equal(
    mergeErrorLine(e('mergeUpstream: HTTP 400: {"code":"unsupported_framework","message":"upstream merge needs the 0g-harness framework; this agent runs openclaw"} '), 'openclaw'),
    'upstream merge needs the 0g-harness framework; this agent runs openclaw',
  );
  assert.equal(mergeErrorLine(e('upstreamMergeStatus: HTTP 404: 404 page not found ')),
    "this agent's runtime predates upstream merge — /reset moves it onto the current one (persona, skills, settings and memory stay)");
  assert.equal(mergeErrorLine(e('mergeUpstream: HTTP 503: upstream merge not ready yet ')), 'not now: upstream merge not ready yet — try again in a moment');
  assert.equal(mergeErrorLine(e('mergeUpstream: HTTP 409: this signed request was already used; sign a fresh one to merge again ')),
    'merge refused: this signed request was already used; sign a fresh one to merge again');
  assert.equal(mergeErrorLine(e('mergeUpstream: HTTP 500: merge failed to start: disk full ')), 'merge failed to start: disk full');
  assert.equal(mergeErrorLine(e('mergeUpstream: HTTP 502: bad gateway')), 'merge failed to start: bad gateway (HTTP 502)');
  assert.equal(mergeErrorLine(e('upstreamMergeStatus: HTTP 401: signature too old ')),
    'merge status could not be read: signature too old (HTTP 401)', 'a status read is not a start');
  assert.equal(mergeErrorLine(e('fetch failed')), 'merge: fetch failed');
  // A chain read's viem error: its short message, not the request dump.
  const viemLike = Object.assign(new Error('HTTP request failed.\n\nURL: http://127.0.0.1/rpc\nRequest body: {}'), { shortMessage: 'HTTP request failed.' });
  assert.equal(mergeErrorLine(viemLike), 'merge: HTTP request failed.');
});

test('mergeInProgressOf: a refused start names the merge already running; other failures name none', () => {
  const body = JSON.stringify({ code: 'merge_in_progress', message: 'an upstream merge is running', merge: { merge_id: 'ab12', state: 'pulling', started_at: 1, updated_at: 2 } });
  assert.deepEqual(mergeInProgressOf(`mergeUpstream: HTTP 409: ${body} `), { mergeId: 'ab12', state: 'pulling', startedAt: 1, updatedAt: 2 });
  assert.equal(mergeInProgressOf('mergeUpstream: HTTP 409: {"error":{"code":"displaced","message":"in use by another client"}}'), null);
  assert.equal(mergeInProgressOf('mergeUpstream: HTTP 409: this signed request was already used'), null);
  assert.equal(mergeInProgressOf(`mergeUpstream: HTTP 500: ${body}`), null);
});

test('/merge status only reads and runs during a turn; /merge waits for the turn to end', () => {
  assert.equal(readOnlyCommand('/merge status'), true);
  assert.equal(readOnlyCommand('/merge'), false);
  assert.equal(readOnlyCommand('/merge now'), false);
});
