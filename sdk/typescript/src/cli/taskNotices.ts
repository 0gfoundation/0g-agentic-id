// What the agent's background work needs from its owner, said in the session
// as it happens (0g-harness):
//   - a task's question or action (a record that ends in needs-input:
//     raise_question, request_action), once, as the agent records it,
//     whatever the task's state: a run may go on working after it;
//   - how a task's run ended: a report, a failure, or a stop without a
//     result (idle after a run, failed `interrupted` after a restart);
//   - a browser hand-off in any of the agent's turns, opened as one in the
//     turn on screen is (handoff.ts).
// Signals: the agent's live feed the session follows anyway (`task.updated`
// carries a task's open records, `turn.started` each turn and its session),
// the task list and the running turns read once when the feed starts or
// resets, and the stream of each running turn no view on screen streams.
// Nothing is polled.
import type { AgentActivityDetail, AgentClient, AgentEvent, HarnessTaskRecord, HarnessTaskSummary } from '../AgentClient';
import { cleanCell } from './commands/cells';
import { fullResults, handoffSource, makeTurnWatch, onBrowserHandoff, settleHandoff, type HandoffSeen, type WatchedTurn } from './handoff';

/** A task's id as the session shows it: short (a unique start; /tasks takes it). */
const shortId = (id: string): string => {
  const c = cleanCell(id);
  return c.length <= 20 ? c : c.slice(0, 13);
};
const textArg = (v: unknown): string => (typeof v === 'string' ? v : '');
const objArg = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});
const headlineOf = (r: HarnessTaskRecord | undefined): string => (r ? cleanCell(textArg(objArg(r.arguments).headline)) : '');

/** A record the owner answers: an open one that ends in needs-input. Exported for the tests. */
export function waitsOnOwner(r: HarnessTaskRecord | undefined): r is HarnessTaskRecord {
  if (!r || r.state !== 'open') return false;
  return r.ends_in === 'needs-input' || (r.ends_in === undefined && (r.tool === 'raise_question' || r.tool === 'request_action'));
}

/**
 * A task's question or action, as the session prints it the moment the
 * agent records it: its headline and how to answer.
 * Exported for the tests.
 */
export function renderRecordNotice(t: { id: string }, r: HarnessTaskRecord): string {
  const id = shortId(t.id);
  const action = r.tool === 'request_action';
  const what = action ? 'needs you to act' : r.tool === 'raise_question' ? 'has a question' : 'waits on you';
  const headline = headlineOf(r);
  return `◆ task ${id} ${what}${headline ? ` · ${headline}` : ''} — /answer ${id} · /tasks show ${id}\n`;
}

export interface WaitingRecord { task: string; record: HarnessTaskRecord }

export function makeWaiting(): {
  set(t: unknown): boolean;
  sync(tasks: readonly unknown[]): boolean;
  all(): WaitingRecord[];
  finished(): number;
} {
  const open = new Map<string, HarnessTaskRecord[]>();
  const over = new Set<string>();
  const key = (rs: readonly HarnessTaskRecord[]): string => rs.map((r) => r.id).join(',');
  const set = (t: unknown): boolean => {
    if (!isTask(t)) return false;
    const before = key(open.get(t.id) ?? []);
    const now = t.state === 'archived' ? [] : (t.records ?? []).filter(waitsOnOwner);
    if (now.length) open.set(t.id, now);
    else open.delete(t.id);
    const wasOver = over.has(t.id);
    const isOver = (t.state === 'done' || t.state === 'failed') && !now.length && !t.put_away;
    if (isOver) over.add(t.id);
    else over.delete(t.id);
    return before !== key(now) || wasOver !== isOver;
  };
  return {
    set,
    sync(tasks) {
      const listed = new Set(tasks.filter(isTask).map((t) => t.id));
      let changed = false;
      for (const id of [...open.keys()]) if (!listed.has(id)) { open.delete(id); changed = true; }
      for (const id of [...over]) if (!listed.has(id)) { over.delete(id); changed = true; }
      for (const t of tasks) changed = set(t) || changed;
      return changed;
    },
    finished: () => over.size,
    all() {
      const out: WaitingRecord[] = [];
      for (const [task, rs] of open) for (const record of rs) out.push({ task, record });
      return out.sort((a, b) => (a.record.at ?? 0) - (b.record.at ?? 0) || a.record.id - b.record.id);
    },
  };
}

/** Why a run stopped, in words: a reason the CLI does not know is said as it came. */
function reasonText(reason: string): string {
  return reason === 'interrupted' ? 'interrupted: the agent restarted' : reason;
}

/**
 * A task's run ending, as the session prints it: where the task rests and
 * what its last record says. A question or action names how to answer; a
 * run that stopped without a report (idle after the run, failed
 * `interrupted`, or a state or reason this CLI does not know yet) says so.
 * Nothing for a run the owner cancelled, a task that runs again (queued) or
 * one still working. Exported for the tests.
 */
export function renderTaskNotice(t: HarnessTaskSummary): string | null {
  const id = shortId(t.id);
  const outcome = t.outcome ?? [];
  const last = outcome[outcome.length - 1];
  const report = [...outcome].reverse().find((r) => r.ends_in === 'done');
  const reason = t.reason ? cleanCell(t.reason) : '';
  const tail = `— /tasks show ${id}\n`;
  switch (t.state) {
    case 'needs-input': {
      const open = [...(t.records ?? [])].reverse().find(waitsOnOwner) ?? last;
      return open ? renderRecordNotice(t, open) : `◆ task ${id} waits on you ${tail}`;
    }
    case 'done': {
      const h = headlineOf(report ?? last);
      return `◆ task ${id} reports done${h ? ` · ${h}` : ''} ${tail}`;
    }
    case 'failed': {
      if (!reason || reason === 'error') {
        const h = headlineOf(last);
        return `◆ task ${id} failed${reason ? ` (${reason})` : ''}${h ? ` · ${h}` : ''} ${tail}`;
      }
      break;
    }
    case 'idle':
      if (t.runs?.last?.end === 'cancelled') return null;
      break;
    case 'queued': case 'working': case 'archived':
      return null;
    default:
      // A state this CLI does not know: said as it came.
      return `◆ task ${id} ${cleanCell(t.state)}${reason ? ` (${reasonText(reason)})` : ''} ${tail}`;
  }
  // Stopped: idle after its run, or failed for a reason other than an error.
  const why = reason ? ` (${reasonText(reason)})` : '';
  return report
    ? `◆ task ${id} stopped${why} after its report · ${headlineOf(report)} ${tail}`
    : `◆ task ${id} stopped without a result${why} ${tail}`;
}

/** A notice for the owner; `urgent`: the agent waits on them (said during a turn too). */
export interface TaskNotice { text: string; urgent: boolean }

/** What the feed carries under `task.updated` is a task (a runtime from before the activity rename sends its activities under that name too). */
function isTask(t: unknown): t is HarnessTaskSummary {
  const x = t as HarnessTaskSummary | undefined;
  return !!x && typeof x.id === 'string' && typeof x.state === 'string' && Array.isArray(x.records);
}

const runKey = (t: HarnessTaskSummary): string => `${t.id}@${t.runs?.count ?? 0}`;
const runEnded = (t: HarnessTaskSummary): boolean => typeof t.runs?.last?.ended_at === 'number' && t.state !== 'working';

/**
 * Which task notices to print, each once: a record that waits on the owner
 * when it first shows (as the feed reports it, or in the list read when the
 * feed starts), and a run's end when the feed reports it — or, after a
 * reset of the feed, a run that ended since the feed started (the agent
 * restarted: its working runs come back failed `interrupted`, with no event).
 * Run ends from before the feed started are not news. Exported for the tests.
 */
export function makeTaskNotices(): {
  /** The tasks listed when the feed starts: what waits on the owner now. */
  seed(tasks: readonly unknown[]): TaskNotice[];
  /** A task the feed reports (`task.updated`) and what changed. */
  update(t: unknown, change?: string): TaskNotice[];
  /** The tasks listed again after a reset of the feed. */
  catchUp(tasks: readonly unknown[]): TaskNotice[];
} {
  // `<task>#<record>` and `<task>@<run>`: printed (or decided against) once.
  const said = new Set<string>();
  // Run ends there when a feed started, and the latest change it saw (agent clock, s).
  const before = new Set<string>();
  let since = -Infinity;
  let seeded = false;
  const records = (t: HarnessTaskSummary): TaskNotice[] => {
    const out: TaskNotice[] = [];
    for (const r of t.records ?? []) {
      if (!waitsOnOwner(r)) continue;
      const k = `${t.id}#${r.id}`;
      if (said.has(k)) continue;
      said.add(k);
      out.push({ text: renderRecordNotice(t, r), urgent: true });
    }
    return out;
  };
  const runEnd = (t: HarnessTaskSummary): TaskNotice[] => {
    const k = runKey(t);
    if (said.has(k)) return [];
    said.add(k);
    // A run that rests needing the owner was said with its records.
    if (t.state === 'needs-input') return [];
    const text = renderTaskNotice(t);
    return text ? [{ text, urgent: false }] : [];
  };
  const seed = (tasks: readonly unknown[]): TaskNotice[] => {
    seeded = true;
    const out: TaskNotice[] = [];
    for (const t of tasks) {
      if (!isTask(t) || t.state === 'archived') continue;
      if (runEnded(t)) before.add(runKey(t));
      if (typeof t.updated_at === 'number') since = Math.max(since, t.updated_at);
      out.push(...records(t));
    }
    return out;
  };
  return {
    seed,
    update(t, change) {
      if (!isTask(t)) return [];
      return [...records(t), ...(change === 'run-ended' ? runEnd(t) : [])];
    },
    catchUp(tasks) {
      // No list read when the feed started: this one is the start.
      if (!seeded) return seed(tasks);
      const out: TaskNotice[] = [];
      for (const t of tasks) {
        if (!isTask(t) || t.state === 'archived') continue;
        out.push(...records(t));
        if (runEnded(t) && !before.has(runKey(t)) && (t.updated_at ?? 0) >= since) out.push(...runEnd(t));
      }
      return out;
    },
  };
}

export function finishedText(tasks: readonly unknown[], max = 5): string {
  const over = tasks.filter(isTask).filter((t) => (t.state === 'done' || t.state === 'failed') && !t.put_away && !(t.records ?? []).some(waitsOnOwner));
  if (!over.length) return '';
  const line = (t: HarnessTaskSummary & { title?: string }): string => {
    const report = [...(t.outcome ?? [])].reverse().find((r) => r.ends_in === 'done');
    const name = cleanCell(t.title ?? '') || shortId(t.id);
    return `  ${t.state === 'done' ? '✓' : '✗'} ${name} — ${t.state === 'done' ? headlineOf(report) || 'done' : `failed${t.reason ? ` (${reasonText(cleanCell(t.reason))})` : ''}`}\n`;
  };
  return `\nfinished, not looked at yet (${over.length}) — /tasks:\n${over.slice(0, max).map(line).join('')}${over.length > max ? `  … and ${over.length - max} more\n` : ''}`;
}

/** What waited on the owner when the session started: one line each, at most `max`. */
function waitingText(lines: readonly TaskNotice[], max = 5): string {
  if (lines.length === 1) return `\n${lines[0].text}`;
  const shown = lines.slice(0, max).map((l) => `  ${l.text}`).join('');
  return `\ntasks waiting on you (${lines.length}):\n${shown}${lines.length > max ? `  … and ${lines.length - max} more — /tasks\n` : ''}`;
}

function waitsForServersText(turn: Record<string, unknown>, ownSession: string): string {
  const servers = (Array.isArray(turn.waits_for) ? turn.waits_for : []).filter((n): n is string => typeof n === 'string').map(cleanCell).filter(Boolean);
  const session = typeof turn.session === 'string' && turn.session ? turn.session : MAIN_SESSION;
  if (!servers.length || session !== ownSession || turn.trigger !== 'user') return '';
  const [what, without] = servers.length === 1 ? ['your tool server', 'it'] : ['your tool servers', 'them'];
  return `… waiting for ${what} ${servers.join(', ')} to start (a minute at most; after that the agent answers without ${without})`;
}

/** The owner's main session, as the agent names it. */
const MAIN_SESSION = 'owner-chat';
/** A replayed stream comes at once: this long without a result, and it is live. */
const REPLAY_QUIET_MS = 1500;
/** A `turn.started` the feed delivers this long after the agent sent it was
 *  held back while the feed was away (a sleep, a lost connection): the
 *  backlog the agent sends when it reconnects. */
const LATE_MS = 10_000;

/**
 * Watches the agent's background work for the session (see the top of this
 * file). `attach` is called when the session's feed starts on a client and
 * returns what takes that feed's events; what was said stays said across
 * restarts of the feed. `notify` prints a notice (urgent: during a turn too);
 * `ownSession` is the session this window chats in (its owner turns are the
 * screen's); `handoffs` takes a browser tool's result from another turn
 * (onBrowserHandoff and settleHandoff by default: the record the turn on
 * screen uses too). A turn that ran before it was followed — found running
 * when the feed starts, one whose `turn.started` the feed delivers more than
 * `LATE_MS` after the agent sent it (its backlog after a reconnect), or one
 * that waited for a follow — replays what it did first. That replay is held
 * until it is over (no result for `REPLAY_QUIET_MS`), then seen quietly, and
 * the hand-off still live, if any, is said. A turn whose stream ends before
 * that is decided by when it ended: if the feed reported its end before its
 * stream gave anything, it had ended before it was followed, and its replay
 * is history, dropped unread (nothing of it is said or opened); otherwise it
 * ended while followed, and its replay is seen as above. Exported for the tests.
 */
export function makeWorkWatch(o: {
  notify(text: string, urgent: boolean): void;
  ownSession(): string;
  agentUrl(): string | undefined;
  handoffs?: {
    saw(detail: AgentActivityDetail | undefined, agentUrl: string | undefined, note: (line: string) => void, o?: HandoffSeen): void;
    settle(agentUrl: string | undefined, note: (line: string) => void, o?: HandoffSeen): void;
  };
  maxTurns?: number;
  replayQuietMs?: number;
  changed?(): void;
  stepped?(session: string, detail: AgentActivityDetail): void;
  updated?(t: HarnessTaskSummary): void;
  planned?(session: string, entries: unknown): void;
}): {
  attach(client: AgentClient, signal: AbortSignal): { event(e: AgentEvent): void; reset(): void };
  waiting(): WaitingRecord[];
  finished(): number;
  saw(t: unknown): void;
} {
  const notices = makeTaskNotices();
  const open = makeWaiting();
  const changed = (yes: boolean): void => { if (yes) { try { o.changed?.(); } catch { /* the view redraws next time */ } } };
  const handoffs = o.handoffs ?? {
    saw: (detail, agentUrl, note, seen) => onBrowserHandoff(detail, agentUrl, note, undefined, undefined, seen),
    settle: settleHandoff,
  };
  const quietMs = o.replayQuietMs ?? REPLAY_QUIET_MS;
  const say = (list: readonly TaskNotice[]): void => {
    for (const n of list) o.notify(`\n${n.text}`, n.urgent);
  };
  return {
    waiting: () => open.all(),
    finished: () => open.finished(),
    saw: (t) => changed(open.set(t)),
    attach(client, signal) {
      // The turns whose end the feed reported (`turn.completed`, `.failed`, `.cancelled`).
      const ended = new Set<string>();
      const turns = client.followTask
        ? makeTurnWatch({
          signal,
          max: o.maxTurns,
          skip: (t) => t.trigger === 'user' && (t.session || MAIN_SESSION) === o.ownSession(),
          follow: async (t: WatchedTurn, sig) => {
            const seen: HandoffSeen = { turn: t.id };
            const from = handoffSource(t.session, o.ownSession());
            if (from) seen.from = from;
            const full = fullResults(client, t.id);
            if (full) seen.full = full;
            const note = (line: string): void => { if (!sig.aborted) o.notify(`\n${line}\n`, true); };
            // A turn that ran before it was followed: its replayed results, held until the replay is over.
            let replay: AgentActivityDetail[] | null = t.late ? [] : null;
            // Whether the feed had reported its end when its stream first gave something.
            let endedFirst: boolean | null = null;
            let timer: ReturnType<typeof setTimeout> | null = null;
            const settle = (): void => {
              if (timer) clearTimeout(timer);
              timer = null;
              const held = replay;
              replay = null;
              if (!held || sig.aborted) return;
              for (const d of held) handoffs.saw(d, o.agentUrl(), note, { ...seen, quiet: true });
              handoffs.settle(o.agentUrl(), note, seen);
            };
            if (replay) timer = setTimeout(settle, quietMs);
            try {
              // Only its tool results are read: the text is the turn's own business.
              for await (const _ of client.followTask!(t.id, {
                signal: sig,
                onActivity: (_label, detail) => {
                  if (endedFirst === null) endedFirst = ended.has(t.id);
                  if (detail && !replay) { try { o.stepped?.(t.session || MAIN_SESSION, detail); } catch { /* a view's bookkeeping */ } }
                  if (!replay) handoffs.saw(detail, o.agentUrl(), note, seen);
                  else if (detail?.result) {
                    // Only a result keeps the replay going: a replay comes at once.
                    replay.push(detail);
                    if (timer) clearTimeout(timer);
                    timer = setTimeout(settle, quietMs);
                  }
                },
              })) { /* skipped */ }
            } finally {
              // Its stream ended while it still replayed: history if the
              // feed had reported its end before the stream gave anything,
              // else it ended while followed.
              if (replay && endedFirst === false) settle();
              if (timer) clearTimeout(timer);
              timer = null;
              replay = null;
            }
          },
        })
        : null;
      const tasks = (): Promise<unknown[] | null> =>
        client.listTasks ? client.listTasks({ limit: 100 }).catch(() => null) : Promise.resolve(null);
      const running = async (): Promise<void> => {
        if (!turns || !client.activities) return;
        for (const a of await client.activities({ status: 'in_progress', limit: 50 }).catch(() => [])) turns.saw({ ...a, late: true });
      };
      // How long the feed took to deliver an event, by the agent's clock
      // (`time`, when it sent it) and this computer's. Where this computer's
      // runs behind the agent's, the feed's events show by how much (`skew`,
      // negative; 0 otherwise), and that is taken off: a clock behind does not
      // make a backlog look new. (A clock more than LATE_MS ahead makes every
      // start look late: each turn is then followed as a replay first, and
      // what it does is said once its stream has been quiet for
      // REPLAY_QUIET_MS.)
      let skew = 0;
      const delay = (e: AgentEvent): number => {
        const d = Date.now() - e.time;
        if (d < skew) skew = d;
        return d - skew;
      };
      // Caught up beside the feed, not before it: what the feed then says
      // first is not lost, and nothing is said twice.
      void running();
      void tasks().then((list) => {
        if (!list || signal.aborted) return;
        changed(open.sync(list));
        const waiting = notices.seed(list);
        if (waiting.length) o.notify(waitingText(waiting), false);
        const recap = finishedText(list);
        if (recap) o.notify(recap, false);
      });
      return {
        event(e) {
          if (signal.aborted) return;
          const late = delay(e) > LATE_MS;
          if (e.type === 'task.updated') {
            if (isTask(e.data)) { try { o.updated?.(e.data); } catch { /* a view's bookkeeping */ } }
            changed(open.set(e.data));
            say(notices.update(e.data, (e.data as { change?: string }).change));
          }
          else if (e.type === 'plan.updated' && typeof (e.data as { session?: unknown }).session === 'string') {
            try { o.planned?.((e.data as { session: string }).session, (e.data as { entries?: unknown }).entries); } catch { /* a view's bookkeeping */ }
          }
          // A start held back while the feed was away: the turn ran before it is followed.
          else if (e.type === 'turn.started') turns?.saw({ ...(e.data as unknown as WatchedTurn), late });
          else if (e.type === 'turn.waiting' && !late) {
            const said = waitsForServersText(e.data, o.ownSession());
            if (said) o.notify(`\n${said}\n`, true);
          }
          else if (/^turn\.(completed|failed|cancelled)$/.test(e.type) && typeof e.data.id === 'string') {
            ended.add(e.data.id);
            if (ended.size > 500) ended.delete(ended.values().next().value as string);
          }
        },
        reset() {
          // The agent could not serve the feed's position (it restarted):
          // what changed meanwhile is in the lists.
          void tasks().then((list) => {
            if (!list || signal.aborted) return;
            changed(open.sync(list));
            say(notices.catchUp(list));
          });
          void running();
        },
      };
    },
  };
}
