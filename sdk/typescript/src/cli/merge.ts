// Upstream merge in the CLI (docs/clone-merge.md): `/merge` starts a merge on
// the session's agent and follows it step by step, `/merge status` shows the
// chain's view of the upstream and the container's last merge, and entering
// a clone's session says when its upstream has a newer version.
import { mergeEnded, mergeStatusOf, type MergeStatus, type UpstreamInfo } from '../UpstreamMerge';
import { cleanCell, cleanStream } from './commands/cells';

/** How often `/merge` reads the merge's status while it follows it. */
export const MERGE_POLL_MS = 3000;

/** Failed status reads in a row after which `/merge` stops following. */
const MAX_READ_FAILURES = 5;

const upstreamName = (st: MergeStatus): string =>
  st.sourceAgentId !== undefined ? `upstream agent ${st.sourceAgentId}` : 'the upstream';

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

/** What the merging step says: the task the agent merges in, and where its questions show. */
function mergingLine(st: MergeStatus): string {
  const units = st.units;
  const what = units ? `${plural(units.agent, 'item')}` : 'what both sides changed';
  const auto = units?.auto ? ` (${plural(units.auto, 'more item')} taken as ${units.auto === 1 ? 'it is' : 'they are'})` : '';
  const task = st.taskId ? ` as task ${cleanCell(st.taskId)}` : '';
  return `the agent is merging ${what}${task}${auto} — its questions show up in /tasks`;
}

/**
 * What a merge's end says: the summary of a commit (the agent's report, or
 * what code did) and what the merge could not use, "nothing new", or why it
 * failed. Exported for the tests.
 */
export function mergeEndLines(st: MergeStatus): string[] {
  switch (st.state) {
    case 'committed': {
      const left = st.deferred?.length ?? 0;
      const lines = [`merged ${upstreamName(st)}'s version and committed it on chain${left ? ` — ${itemCount(left)} left for you, kept as yours for now (the next /merge brings ${left === 1 ? 'it' : 'them'} back)` : ''}`];
      if (st.summary) lines.push(...cleanStream(st.summary).trim().split('\n').map((l) => `  ${l}`));
      if (st.note) lines.push(`note: ${cleanCell(st.note)}`);
      return lines;
    }
    case 'nothing-new':
      return [`nothing new: ${st.summary ? cleanCell(st.summary) : `this agent already has ${upstreamName(st)}'s current version`}`];
    case 'failed':
      return [`merge failed: ${st.reason ? cleanCell(st.reason) : 'no reason given'}`];
    default:
      return [];
  }
}

/**
 * The lines `/merge` prints when a merge's status moves from `prev` (null:
 * the first status seen) to `st`: one per step reached, and the end. A task
 * id that shows up while the merge is already merging is said then.
 * Exported for the tests.
 */
export function mergeStepLines(st: MergeStatus, prev: MergeStatus | null): string[] {
  if (prev && prev.state === st.state) {
    return st.state === 'merging' && st.taskId && !prev.taskId ? [mergingLine(st)] : [];
  }
  switch (st.state) {
    case 'checking': return ['checking on chain that this clone may merge from its upstream…'];
    case 'pulling': return [`pulling ${upstreamName(st)}'s current version…`];
    case 'merging': return [mergingLine(st)];
    case 'applying': return ['applying the merged content and committing it on chain…'];
    case 'committed': case 'nothing-new': case 'failed': return mergeEndLines(st);
    default: return [`merge: ${cleanCell(st.state)}…`];
  }
}

/** A step's name for the line that ticks while `/merge` follows it. */
export function mergeStepWord(st: MergeStatus): string {
  switch (st.state) {
    case 'checking': return 'checking';
    case 'pulling': return 'pulling the upstream version';
    case 'merging': return 'the agent is merging';
    case 'applying': return 'committing';
    default: return cleanCell(st.state);
  }
}

/** A span of seconds, short: 12s, 4m, 3h, 2d. */
function ago(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

/**
 * The chain's view of an agent's upstream, one line for `/merge status`:
 * not a clone, a newer version out, merged, never merged, or a source whose
 * clone policy does not let the owner merge. Exported for the tests.
 */
export function upstreamStatusLine(info: UpstreamInfo, agentId: string): string {
  if (info.sourceAgentId === null) return `agent ${cleanCell(agentId)} is not a clone — it has no upstream to merge from`;
  const head = `upstream    agent ${info.sourceAgentId}`;
  if (info.mergeAllowed === false) return `${head} — its clone policy does not let you merge from it (its owner decides)`;
  // Never merged: the clone is compared with the version it was cloned from.
  if (info.mergedDigest === null && info.hasUpdate === true) return `${head} — never merged; a newer version than the one it was cloned from is out; /merge takes it in`;
  if (info.mergedDigest === null && info.hasUpdate === false) return `${head} — never merged; it still has the version it was cloned from`;
  const left = info.deferred > 0 ? `; ${itemCount(info.deferred)} from the last merge still wait${info.deferred === 1 ? 's' : ''} for your decision` : '';
  if (info.hasUpdate === true) return `${head} — a newer version is out${left}; /merge takes it in`;
  if (info.hasUpdate === false) return `${head} — its current version is merged${left}${left ? '; /merge takes them up' : ''}`;
  return `${head} — never merged; /merge takes in its current version`;
}

/** "1 item", "3 items". */
function itemCount(n: number): string {
  return `${n} item${n === 1 ? '' : 's'}`;
}

/** The container's last merge, for `/merge status`. Exported for the tests. */
export function mergeStatusLines(st: MergeStatus, nowSec: number): string[] {
  const running = !mergeEnded(st.state);
  const lines = [
    `last merge  ${running ? `running: ${mergeStepWord(st)}` : cleanCell(st.state)} · started ${ago(nowSec - st.startedAt)} ago · ${cleanCell(st.mergeId)}`,
  ];
  if (st.units) lines.push(`items       ${st.units.agent} for the agent, ${st.units.auto} taken as they are`);
  if (st.taskId && running) lines.push(`task        ${cleanCell(st.taskId)} — its questions show up in /tasks; /merge follows the merge`);
  if (!running) lines.push(...mergeEndLines(st));
  else if (st.note) lines.push(`note: ${cleanCell(st.note)}`);
  return lines;
}

/**
 * The one-line notice on entering a clone's session when its upstream has a
 * version it has not merged; null otherwise, and when the upstream's clone
 * policy does not let the owner merge. Exported for the tests.
 */
export function upstreamNotice(info: UpstreamInfo): string | null {
  if (info.sourceAgentId === null || info.mergeAllowed === false) return null;
  if (info.hasUpdate === true) return `upstream agent ${info.sourceAgentId} has a newer version — type /merge to take it in`;
  if (info.deferred > 0) {
    return `${itemCount(info.deferred)} from upstream agent ${info.sourceAgentId}'s last merge still wait${info.deferred === 1 ? 's' : ''} for your decision — type /merge to take ${info.deferred === 1 ? 'it' : 'them'} up`;
  }
  return null;
}

/**
 * The running merge a refused start names: the container answers 409
 * `merge_in_progress` with that merge's status under `merge`. Null for any
 * other failure. Exported for the tests.
 */
export function mergeInProgressOf(message: string): MergeStatus | null {
  const m = /^mergeUpstream: HTTP 409: ([\s\S]*)$/.exec(message);
  if (!m) return null;
  try {
    const body = JSON.parse(m[1]) as { code?: unknown; merge?: unknown };
    return body.code === 'merge_in_progress' ? mergeStatusOf(body.merge) : null;
  } catch {
    return null;
  }
}

/**
 * A failed `/merge` or `/merge status` request in plain words, with what to
 * type next. `framework` is the agent's, when known. Exported for the tests.
 * LEGACY(framework-migration): `framework` serves only the unsupported_framework line.
 */
export function mergeErrorLine(e: unknown, framework?: string): string {
  const err = e as { shortMessage?: string; message?: string } | null | undefined;
  const msg = err?.message ?? String(e);
  const m = /^(?:mergeUpstream|upstreamMergeStatus): HTTP (\d+): ([\s\S]*)$/.exec(msg);
  // Anything else (a chain read, the network): viem's short message, never its dump.
  if (!m) return `merge: ${cleanCell((err?.shortMessage ?? msg).split('\n')[0].trim())}`;
  const status = Number(m[1]);
  let why = m[2].trim();
  let code: unknown;
  try {
    const j = JSON.parse(why) as { code?: unknown; message?: unknown; error?: { code?: unknown; message?: unknown } };
    code = j.code ?? j.error?.code;
    const text = j.message ?? j.error?.message;
    if (typeof text === 'string') why = text;
  } catch { /* plain text */ }
  why = cleanCell(why);
  // LEGACY(framework-migration): an agent on a retired framework.
  if (status === 400 && code === 'unsupported_framework') {
    return `upstream merge needs the 0g-harness framework${framework ? `; this agent runs ${cleanCell(framework)}` : ''}`;
  }
  if (status === 404) return "this agent's runtime predates upstream merge — /reset moves it onto the current one (persona, skills, settings and memory stay)";
  if (status === 503) return `not now: ${why || 'the agent is still starting'} — try again in a moment`;
  if (status === 409) return `merge refused: ${why || 'conflict'}`;
  // sealed's own 500 already says so: "merge failed to start: …".
  if (/^merge failed/i.test(why)) return why;
  // Reading the status is not starting a merge.
  if (/^upstreamMergeStatus:/.test(msg)) return `merge status could not be read: ${why || 'no reason given'} (HTTP ${status})`;
  return `merge failed to start: ${why || 'no reason given'} (HTTP ${status})`;
}

/** How following a merge ended. */
export type MergeFollowEnd =
  | { how: 'ended'; status: MergeStatus }
  | { how: 'needs-you'; status: MergeStatus; taskId: string }
  | { how: 'stopped'; status: MergeStatus }
  | { how: 'lost'; status: MergeStatus; why: string };

export interface MergeFollowIO {
  /** The container's current merge status (`GET /_seal/merge`). */
  read(): Promise<MergeStatus | null>;
  /** The merge task's state on 0g-harness (`needs-input`: it waits for the owner). */
  taskState?(taskId: string): Promise<string | null | undefined>;
  print(line: string): void;
  /** Aborted: stop following (the merge goes on). */
  signal: AbortSignal;
  intervalMs?: number;
}

/** Resolves false after `ms`, true at once when `signal` aborts. */
function aborted(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(true);
  return new Promise((resolve) => {
    const done = (v: boolean): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      resolve(v);
    };
    const onAbort = (): void => done(true);
    const timer = setTimeout(() => done(false), ms);
    signal.addEventListener('abort', onAbort);
  });
}

/** `p`, or null once `signal` aborts first (`p`'s own failure still throws). */
async function unlessAborted<T>(p: Promise<T>, signal: AbortSignal): Promise<{ value: T } | null> {
  if (signal.aborted) return null;
  let onAbort = (): void => undefined;
  const stop = new Promise<null>((resolve) => {
    onAbort = () => resolve(null);
    signal.addEventListener('abort', onAbort, { once: true });
  });
  // Settled either way, so a read that fails after the abort is no
  // unhandled rejection.
  const settled = p.then((value) => ({ value }), (error: unknown) => ({ error }));
  try {
    const r = await Promise.race([settled, stop]);
    if (!r) return null;
    if ('error' in r) throw r.error;
    return r;
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

/**
 * Follows a merge from its first status `first` until it ends, printing a
 * line per step ({@link mergeStepLines}). Stops early, the merge going on:
 * when `signal` aborts (Esc), when its task waits for the owner's answer
 * (the owner answers in /tasks), or when its status cannot be read
 * {@link MAX_READ_FAILURES} times in a row or names another merge. Exported
 * for the tests.
 */
export async function followMerge(first: MergeStatus, io: MergeFollowIO): Promise<MergeFollowEnd> {
  const interval = io.intervalMs ?? MERGE_POLL_MS;
  let cur = first;
  for (const l of mergeStepLines(first, null)) io.print(l);
  let failures = 0;
  for (;;) {
    if (mergeEnded(cur.state)) return { how: 'ended', status: cur };
    if (cur.state === 'merging' && cur.taskId && io.taskState) {
      const state = await unlessAborted(io.taskState(cur.taskId).catch(() => null), io.signal);
      if (!state) return { how: 'stopped', status: cur };
      if (state.value === 'needs-input') return { how: 'needs-you', status: cur, taskId: cur.taskId };
    }
    if (await aborted(interval, io.signal)) return { how: 'stopped', status: cur };
    let read: { value: MergeStatus | null } | null;
    try {
      read = await unlessAborted(io.read(), io.signal);
    } catch (e) {
      if (++failures >= MAX_READ_FAILURES) {
        return { how: 'lost', status: cur, why: `its status could not be read (${cleanCell((e as Error)?.message ?? e)})` };
      }
      continue;
    }
    if (!read) return { how: 'stopped', status: cur };
    failures = 0;
    const next = read.value;
    if (!next) return { how: 'lost', status: cur, why: 'the container no longer reports it (a new container starts without it)' };
    if (next.mergeId !== cur.mergeId) return { how: 'lost', status: cur, why: `another merge (${cleanCell(next.mergeId)}) has started since` };
    for (const l of mergeStepLines(next, cur)) io.print(l);
    cur = next;
  }
}

/** What each agent's upstream read gave in this CLI run, by attestor and agent. */
const upstreamSeen = new Map<string, Promise<UpstreamInfo | null>>();

/**
 * The agent's upstream as read once in this CLI run (`read` runs on the
 * first call for `key`); null when the read failed, which is not kept, so a
 * later call reads again. Exported for the tests.
 */
export function cachedUpstream(key: string, read: () => Promise<UpstreamInfo>): Promise<UpstreamInfo | null> {
  let p = upstreamSeen.get(key);
  if (!p) {
    p = read().catch(() => {
      upstreamSeen.delete(key);
      return null;
    });
    upstreamSeen.set(key, p);
  }
  return p;
}

/** Keep `info` as the agent's upstream (a fresh read), or drop it (null: read again next time). */
export function rememberUpstream(key: string, info: UpstreamInfo | null): void {
  if (info) upstreamSeen.set(key, Promise.resolve(info));
  else upstreamSeen.delete(key);
}
