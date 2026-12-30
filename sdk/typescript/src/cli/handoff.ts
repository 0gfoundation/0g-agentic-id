// When the agent hands its browser to the owner — a human check, or the whole
// browser for a login or a payment — its browser tools say so in their
// results, with the owner's standby link. The CLI says each hand-off above
// the prompt and opens that page in this computer's browser when the owner is
// not on it (makeHandoffs), instead of leaving it in the tool output where it
// is easy to miss. A hand-off in a turn the screen does not stream (a task's,
// another session's) is seen by following that turn's own stream
// (makeTurnWatch).
import { spawn } from 'node:child_process';
import type { AgentActivityDetail, AgentClient, AgentStepText } from '../AgentClient';
import { cleanCell } from './commands/cells';

/** A tool of the agent's browser, the MCP server named `browser` in its
 *  settings (others.mcpServers; sealed-browser-mcp in sealed's image), by
 *  its name without the server (`browser_wait`); null for any other tool,
 *  another server's `browser_wait` too. */
export function browserTool(tool: string | undefined): string | null {
  return /^mcp__browser__(browser_[A-Za-z0-9_]+)$/.exec(tool ?? '')?.[1] ?? null;
}

/** sealed's own browser tools (tools.mjs TOOLS): relay.mjs answers them
 *  itself, so it adds nothing to their results. Every other browser tool is
 *  Playwright's, and relay.mjs may add the hand-off notice to its result. */
const SEALED_TOOLS: ReadonlySet<string> = new Set(['browser_owner_link', 'browser_wait', 'browser_handoff', 'browser_handoff_status', 'browser_checks', 'browser_session_save', 'browser_sessions', 'browser_session_delete']);
/** Exported for the tests (they check it against tools.mjs). */
export const SEALED_BROWSER_TOOLS = SEALED_TOOLS;
/** Of those, the ones whose whole result is the browser service's words about hand-offs. */
const HANDOFF_TOOLS = new Set(['browser_handoff', 'browser_wait', 'browser_handoff_status', 'browser_owner_link']);
/** A held tool's whole result (main.mjs locked, owner.mjs lockText), sent as an error. */
const HELD = 'Paused: ';

/** The standby link the browser service gave in `detail`, or null: only in
 *  the result of one of its hand-off tools or of a held tool (never in a
 *  browser action's, which carries the page's text), only the agent's own
 *  standby page (`<agent origin>/api/browser-live?t=…`), so no other address
 *  is ever opened, and not one the live feed's cut may have shortened. */
export function standbyLinkOf(detail: AgentActivityDetail | undefined, agentUrl: string | undefined): string | null {
  const r = detail?.result;
  const tool = browserTool(detail?.tool);
  if (!r?.text || !agentUrl || !tool || !(HANDOFF_TOOLS.has(tool) || r.text.startsWith(HELD))) return null;
  let origin: string;
  try { origin = new URL(agentUrl).origin; } catch { return null; }
  for (const m of r.text.matchAll(/https:\/\/[^\s"'<>()`]+\/api\/browser-live\?t=[A-Za-z0-9_-]+/g)) {
    if (r.truncated && (m.index ?? 0) + m[0].length >= r.text.length) continue;
    let u: URL;
    try { u = new URL(m[0]); } catch { continue; }
    if (u.origin === origin && u.pathname === '/api/browser-live' && [...u.searchParams.keys()].join() === 't') return u.toString();
  }
  return null;
}

/** Reads a tool call's whole result by its call id: the raw text, or null
 *  where it cannot be read whole. */
export type FullResult = (callId: string) => Promise<string | null>;
/** The most a step's text holds (0g-harness STEP_TEXT_MAX). */
const STEP_TEXT_MAX = 65536;

/**
 * A turn's tool results read whole from its steps (0g-harness `GET
 * /v1/activities/{id}/steps`), raw as the agent got them; undefined without
 * that route or a turn. A result longer than the steps give, or not in them
 * after three reads 0.7 s apart, is null.
 */
export function fullResults(client: Pick<AgentClient, 'activitySteps'> | undefined, turn: string | null | undefined, gapMs = 700): FullResult | undefined {
  if (!client?.activitySteps || !turn) return undefined;
  const read = (): Promise<Awaited<ReturnType<NonNullable<AgentClient['activitySteps']>>> | null> => new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), 15_000);
    t.unref?.();
    client.activitySteps!(turn, { maxChars: STEP_TEXT_MAX }).then(resolve, () => resolve(null)).finally(() => clearTimeout(t));
  });
  return async (callId) => {
    for (let tries = 0; tries < 3; tries++) {
      if (tries) await new Promise((r) => setTimeout(r, gapMs));
      const call = (await read())?.steps?.flatMap((st) => st.tool_calls ?? []).find((c) => c.call_id === callId);
      if (call?.result) return call.result.truncated ? null : call.result.text;
    }
    return null;
  };
}

/** How a link is opened on this platform (`open`, `xdg-open`, `start`), or
 *  null where nobody can see a browser here (no terminal, an SSH session, CI). */
export function opener(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, tty = !!process.stdout.isTTY): [string, string[]] | null {
  if (!tty || env.SSH_CONNECTION || env.SSH_TTY || env.CI) return null;
  if (platform === 'darwin') return ['open', []];
  if (platform === 'win32') return ['cmd', ['/c', 'start', '""']];
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return ['xdg-open', []];
  return null;
}

type Open = (cmd: string, args: string[]) => void;
const spawnOpen: Open = (cmd, args) => { spawn(cmd, args, { stdio: 'ignore', detached: true }).on('error', () => {}).unref(); };

/** Opens a web page in the browser that this person always uses. False: nobody can see one here. */
export function openPage(url: string, how = opener(), open = spawnOpen): boolean {
  // `start` is a shell's, and a shell would run what follows an `&`.
  if (!how || !url.startsWith('https://') || (how[0] === 'cmd' && /[&|<>^"]/.test(url))) return false;
  open(how[0], [...how[1], url]);
  return true;
}

// What the browser service (sealed/images/harness/browser: owner.mjs,
// tools.mjs, auto.mjs, relay.mjs) writes into its tools' results, read here:
//   a hand-off starting: its notice (owner.mjs noticeFor), a head line ("The
//     whole browser is on your owner's standby page (<reason>).", "HUMAN
//     CHECK: <host> is showing a <provider> …"), how the owner is reached and
//     a closing line ("Your browser tools are paused meanwhile; …"). It is
//     browser_handoff's whole result, and the end of a Playwright tool's
//     result for a check handed over during that action (relay.mjs adds it as
//     the result's last block, after Playwright's output): once per hand-off;
//   one live: a held tool's whole result ("Paused: …", an error),
//     browser_wait and browser_handoff_status ("Still with your owner.", "…
//     is with your owner now"): as often as the agent calls them;
//   none live: "… the browser is yours.", "Nothing is handed over";
//   whether the owner is on the standby page: "Your owner is not on the
//     standby page right now", "(not open on your owner's side now)" or
//     "Your owner has the standby page open", "(open on your owner's side
//     now)", "(they are on it)".
// Only those words are read: the rest of a Playwright tool's result is the
// page's own (its title, text, console), which can say anything.
const STARTS = /The whole browser is on your owner's standby page \(|HUMAN CHECK: \S+ is showing/;
const LIVE = /Still with your owner\.|is with your owner now|^Paused: /;
const NONE = /the browser is yours\.|Nothing is handed over/;
const AWAY = /Your owner is not on the standby page right now|not open on your owner's side now|Your owner does not have it open now|Ask your owner to open \S+ \(needs-input\) if you have not/;
const HERE = /Your owner has the standby page open|\(open on your owner's side now\)|Your owner has it open now|\(they are on it\)/;
/** A hand-off lasts up to 20 minutes on the browser's side. */
const HANDOFF_MS = 21 * 60_000;

/** How the notice's head line starts (noticeFor). */
const HEAD_STARTS = ['HUMAN CHECK: ', "The whole browser is on your owner's standby page ("];
/** A notice is shorter than this (its host, provider, reason and link at their longest). */
const NOTICE_MAX = 4000;
/** The notice, word for word as noticeFor writes it, as the last block of a whole result. */
const NOTICE_AT_END = new RegExp(`\\n(${[
  /(?:HUMAN CHECK: \S+ is showing a [^\n\r]+? "are you human" check, which only a person may answer\. It is on your owner's standby page box-only: they see and can click just that box, nothing else of this browser\.|The whole browser is on your owner's standby page \([^\n\r]+\)\.)/.source,
  /(?:Your owner has the standby page open, and it rang there: do not ask them; call browser_wait \(again while it says it is still with them\)\.|Your owner is not on the standby page right now: ask them in a needs-input question to open this link \(it stays the same for every hand-off, so they can keep it open\): https:\/\/\S+\/api\/browser-live\?t=[A-Za-z0-9_-]+)/.source,
  /Your browser tools are paused meanwhile; when it is done, take a fresh browser_snapshot\. If your owner leaves it untouched for \d+ minutes, it comes back to you\. Never try a human check yourself\./.source,
].join('\\n')})$`);

/**
 * Whether a Playwright tool's result, as the live feed gives it (its first
 * 500 characters, each line cleaned), may end in the hand-off notice: a line
 * among its last three starts as a notice's head does (in a cut result, the
 * last line may hold only the head's first characters), no further from the
 * whole result's end than a notice is long. Only then is the whole result read.
 */
function mayEndInNotice(r: AgentStepText): boolean {
  const lines = r.text.split('\n');
  let at = 0;
  const offsets = lines.map((line) => { const o = at; at += line.length + 1; return o; });
  for (let i = Math.max(0, lines.length - 3); i < lines.length; i++) {
    const line = lines[i];
    const cutHere = r.truncated === true && i === lines.length - 1 && line.length > 0;
    if (HEAD_STARTS.some((h) => line.startsWith(h) || (cutHere && h.startsWith(line))) && r.chars - offsets[i] < NOTICE_MAX) return true;
  }
  return false;
}

/** The hand-off notice ending a Playwright tool's whole, raw result (relay.mjs
 *  adds it as the last block), or null: word for word, preceded by a line
 *  break and followed by nothing. */
export function noticeAtEnd(raw: string): string | null {
  return NOTICE_AT_END.exec(raw)?.[1] ?? null;
}

/** What the owner is handed, in words, from the result's text. */
function handedOver(text: string): string {
  const cut = (s: string): string => { const c = cleanCell(s).trim(); return c.length > 200 ? `${c.slice(0, 199)}…` : c; };
  const full = /(?:The whole browser is on your owner's standby page|Paused: your owner has the whole browser) \(([\s\S]+?)\)\.(?:\s|$)/.exec(text);
  if (full) return `it hands you its whole browser: ${cut(full[1])}`;
  const check = /HUMAN CHECK: (\S+) is showing an? (.+?) "are you human" check/.exec(text)
    ?? /Paused: (\S+) is showing an? (.+?) human check/.exec(text);
  if (check) return `a ${cut(check[2])} human check on ${cut(check[1])}`;
  const live = /The (.+?) check on (\S+) is with your owner now/.exec(text);
  if (live) return `a ${cut(live[1])} human check on ${cut(live[2])}`;
  const fullOn = /The whole-browser hand-off on (\S+) is with your owner now/.exec(text);
  if (fullOn) return `it hands you its whole browser (${cut(fullOn[1])})`;
  return 'it hands you its browser';
}

/** One hand-off as the CLI knows it. `away`: the owner was not on the
 *  standby page as its latest result said (null: not said). */
interface Handoff { what: string; at: number; away: boolean | null; said: boolean; opened: boolean }

/** Where a hand-off's result was seen: `from` names a turn not on screen
 *  (`task task-ab12…`), `turn` its id; `quiet`: a result replayed from before
 *  the CLI followed the turn (only the hand-off still live then is said, by
 *  settle); `full` reads the turn's results whole (fullResults): without it,
 *  a Playwright tool's result is not read for a notice. `open`/`how` replace
 *  this platform's opener (the tests'). */
export interface HandoffSeen {
  from?: string;
  turn?: string;
  quiet?: boolean;
  full?: FullResult;
  open?: Open;
  how?: [string, string[]] | null;
}

/**
 * The agent's browser hand-offs, from what the browser service writes about
 * them in its tools' results in any of the agent's turns: the whole result of
 * its hand-off tools or of a held tool, and the notice that ends a Playwright
 * tool's result, read from the whole result (`full`) when the live feed's
 * first 500 characters show one may end it (mayEndInNotice), taken only word
 * for word (noticeAtEnd), and never for the standby link. What a turn's
 * results say is taken in order: one read whole holds back the turn's later
 * results, and its settle, until it is read. Every new hand-off is said,
 * once, with what is handed over and where it came from; its standby page is
 * opened when its result says the owner is not on it (also for a hand-off on
 * a link opened before: the link stays the same for every hand-off), not
 * when it says they are, and, when it says neither, only if this link was
 * not opened before. A later result of the same
 * hand-off saying the owner is not on the page opens it again, once per
 * hand-off. A result that names no hand-off but gives the link
 * (browser_owner_link: the agent asks the owner to keep the page open) opens
 * it once per link, unless the owner is on it. Only the agent's own standby
 * page, and only where someone can see a browser (opener).
 */
export function makeHandoffs(env: { open?: Open; how?: () => [string, string[]] | null; now?: () => number } = {}): {
  saw(detail: AgentActivityDetail | undefined, agentUrl: string | undefined, note: (line: string) => void, o?: HandoffSeen): void;
  settle(agentUrl: string | undefined, note: (line: string) => void, o?: HandoffSeen): void;
} {
  const now = env.now ?? Date.now;
  // Per agent (its origin): its standby link, the hand-off live now, the
  // results that started one (by turn, call and text: seen once).
  const agents = new Map<string, { link?: string; current: Handoff | null; seen: Set<string> }>();
  const openedLinks = new Set<string>();
  const stateOf = (agentUrl: string | undefined): { link?: string; current: Handoff | null; seen: Set<string> } | null => {
    let origin: string;
    try { origin = new URL(agentUrl ?? '').origin; } catch { return null; }
    let st = agents.get(origin);
    if (!st) { st = { current: null, seen: new Set() }; agents.set(origin, st); }
    if (st.current && now() - st.current.at > HANDOFF_MS) st.current = null;
    return st;
  };
  const opening = (o: HandoffSeen | undefined): { open: Open; how: [string, string[]] | null } => ({
    open: o?.open ?? env.open ?? spawnOpen,
    how: o?.how !== undefined ? o.how : (env.how ?? opener)(),
  });
  /** Open `link` here; false where nobody can see a browser, or it failed. */
  const openLink = (link: string, o: HandoffSeen | undefined): boolean => {
    const { open, how } = opening(o);
    if (!how) return false;
    try { open(how[0], [...how[1], link]); } catch { return false; }
    openedLinks.add(link);
    return true;
  };
  const who = (o: HandoffSeen | undefined, still = false): string => `⚑ the agent ${still ? 'still waits for you' : 'needs you'}${o?.from ? ` (${o.from})` : ''}`;
  const tail = (link: string | undefined): string => (link ? `\n  ${link}` : '');
  // The page names the step: a human check's box, or the whole browser (Done hands it back); Not now skips either.
  const say = (st: { link?: string }, h: Handoff, note: (line: string) => void, o: HandoffSeen | undefined): void => {
    h.said = true;
    const link = st.link;
    const canOpen = !!opening(o).how;
    let how: string;
    if (h.away === false) how = 'you have its standby page open; do what it asks there, or press Not now to skip';
    else if (link && (h.away === true || !openedLinks.has(link)) && openLink(link, o)) { h.opened = true; how = 'its standby page is open in your browser; do what it asks there, or press Not now to skip'; }
    else if (!link) how = 'do what it asks on its standby page, or press Not now to skip';
    else if (!canOpen) how = 'open its standby page and do what it asks there, or press Not now to skip';
    else how = 'it is on its standby page, opened before; do what it asks there, or press Not now to skip';
    note(`${who(o)}: ${h.what} — ${how}${tail(link)}`);
  };
  /** One result, its notice read from `raw` (the whole result) for a Playwright tool. */
  const see = (detail: AgentActivityDetail | undefined, agentUrl: string | undefined, note: (line: string) => void, o: HandoffSeen | undefined, raw: string | null): void => {
    const r = detail?.result;
    const tool = browserTool(detail?.tool);
    if (!r?.text || !tool) return;
    const held = r.text.startsWith(HELD);
    if (r.is_error && !held) return;
    // Only the browser service's own words: never the page's text in a Playwright tool's result.
    const own = HANDOFF_TOOLS.has(tool) || held;
    const text = own ? r.text : raw !== null && !SEALED_TOOLS.has(tool) ? noticeAtEnd(raw) : null;
    if (text === null) return;
    const st = stateOf(agentUrl);
    if (!st) return;
    const link = own ? standbyLinkOf(detail, agentUrl) : null;
    if (link) st.link = link;
    const away = AWAY.test(text) ? true : HERE.test(text) ? false : null;
    if (tool === 'browser_handoff' || STARTS.test(text)) {
      // A hand-off starts: said once, however many ways its result reaches here.
      const key = `${o?.turn ?? ''}|${detail?.callId ?? ''}|${text.slice(0, 200)}`;
      if (st.seen.has(key)) return;
      st.seen.add(key);
      if (st.seen.size > 500) st.seen.delete(st.seen.values().next().value as string);
      st.current = { what: handedOver(text), at: now(), away, said: false, opened: false };
      if (!o?.quiet) say(st, st.current, note, o);
      return;
    }
    if (LIVE.test(text)) {
      // One is live: one whose start was not seen here (its notice cut
      // from a long result, a turn followed late) is said now.
      if (!st.current) st.current = { what: handedOver(text), at: now(), away, said: false, opened: false };
      const h = st.current;
      if (away !== null) h.away = away;
      if (o?.quiet) return;
      if (!h.said) { say(st, h, note, o); return; }
      // The owner left the page while it waits on them: opened again, once.
      if (away === true && !h.opened && st.link) {
        h.opened = true;
        note(openLink(st.link, o)
          ? `${who(o, true)}: ${h.what} — its standby page was not open on your side; it is open again in your browser${tail(st.link)}`
          : `${who(o, true)}: ${h.what} — its standby page is not open on your side; open it and do what it asks there${tail(st.link)}`);
      }
      return;
    }
    if (NONE.test(text)) { st.current = null; return; }
    // No hand-off: the agent asks the owner to keep its page open.
    if (tool === 'browser_owner_link' && link && away !== false && !o?.quiet && !openedLinks.has(link)) {
      note(openLink(link, o)
        ? `${who(o)}: it asks you to keep its standby page open (human checks and hand-offs show up there); it is open in your browser${tail(link)}`
        : `${who(o)}: it asks you to open its standby page and keep it open (human checks and hand-offs show up there)${tail(link)}`);
      openedLinks.add(link);
    }
  };
  // Per turn: the work held back behind a result being read whole.
  const queues = new Map<string, Promise<void>>();
  const inOrder = (o: HandoffSeen | undefined, job: () => void | Promise<void>, wait: boolean): void => {
    const k = o?.turn ?? '';
    const before = queues.get(k);
    if (!before && !wait) { job(); return; }
    const next = (before ?? Promise.resolve()).then(job).catch(() => undefined);
    queues.set(k, next);
    void next.then(() => { if (queues.get(k) === next) queues.delete(k); });
  };
  return {
    saw(detail, agentUrl, note, o) {
      const tool = browserTool(detail?.tool);
      const r = detail?.result;
      if (!tool || !r?.text) return;
      const full = o?.full;
      const callId = detail?.callId;
      if (full && callId && !r.is_error && !SEALED_TOOLS.has(tool) && mayEndInNotice(r)) {
        inOrder(o, async () => see(detail, agentUrl, note, o, await full(callId).catch(() => null)), true);
      } else inOrder(o, () => see(detail, agentUrl, note, o, null), false);
    },
    settle(agentUrl, note, o) {
      inOrder(o, () => {
        const st = stateOf(agentUrl);
        if (st?.current && !st.current.said) say(st, st.current, note, o);
      }, false);
    },
  };
}

/** The session's hand-offs: one record for the turn on screen and the turns followed beside it. */
const shared = makeHandoffs();

/** A browser tool's result in a turn (`detail`): a new hand-off is said and
 *  its standby page opened as makeHandoffs says. `note` writes a line above
 *  the prompt, or in the turn on screen. */
export function onBrowserHandoff(detail: AgentActivityDetail | undefined, agentUrl: string | undefined, note: (line: string) => void,
  open?: Open, how?: [string, string[]] | null, o: HandoffSeen = {}): void {
  shared.saw(detail, agentUrl, note, { ...o, ...(open ? { open } : {}), ...(how !== undefined ? { how } : {}) });
}

/** After a turn's replayed results were seen quietly: the hand-off still live, said. */
export function settleHandoff(agentUrl: string | undefined, note: (line: string) => void, o: HandoffSeen = {}): void {
  shared.settle(agentUrl, note, o);
}

/** The session the owner's main conversation runs in (`main` in the CLI). */
const MAIN_SESSION = 'owner-chat';

/** Where a turn of `session` ran, as a hand-off's note names it: a task's
 *  (`task task-ab12…`; a scheduled task's session is `session-…`), another
 *  of the owner's sessions, or nothing for the session this window chats in. */
export function handoffSource(session: string | undefined, own: string): string | undefined {
  const s = cleanCell(session || MAIN_SESSION);
  if (s === own) return undefined;
  const short = s.length <= 20 ? s : s.slice(0, 13);
  if (/^(task|session)-/.test(s)) return `task ${short}`;
  return s === MAIN_SESSION ? 'main session' : `session ${short}`;
}

/** A turn as the agent's feed (`turn.started`) or activity list names it. */
export interface WatchedTurn {
  id: string;
  type?: string;
  status?: string;
  session?: string;
  trigger?: string;
  /** It ran before it was followed: found running when the feed started,
   *  its `turn.started` held back while the feed was away (taskNotices.ts),
   *  or it waited for a follow. Its stream first replays what it did before. */
  late?: boolean;
}

const TERMINAL = new Set(['completed', 'failed', 'cancelled']);

/**
 * Follows the agent's running turns that no view on this screen streams — a
 * task's, another session's, one the agent opened itself (a reminder, a job
 * notice) — so a browser hand-off in any of them is seen as it happens: each
 * turn's own stream carries its tool results, as the turn on screen's does.
 * `saw` takes a turn from the feed (`turn.started`) or the activity list; a
 * turn is followed once, while it runs, and `signal` ends every follow. The
 * owner's own turns in the session this window chats in are left to the
 * screen (`skip`). At most `max` (8) at once: a turn seen while that many are
 * followed waits (the latest 100) and is followed, as one that ran before it
 * was followed (`late`), when a follow ends.
 */
export function makeTurnWatch(o: {
  follow: (turn: WatchedTurn, signal: AbortSignal) => Promise<void>;
  skip: (turn: WatchedTurn) => boolean;
  signal: AbortSignal;
  max?: number;
}): { saw(turn: WatchedTurn): void; following(): string[] } {
  const max = o.max ?? 8;
  const live = new Set<string>();
  const done = new Set<string>();
  const waiting: WatchedTurn[] = [];
  const start = (turn: WatchedTurn): void => {
    live.add(turn.id);
    o.follow(turn, o.signal).catch(() => undefined).finally(() => {
      live.delete(turn.id);
      // Remembered only so a finished turn is not followed again.
      done.add(turn.id);
      if (done.size > 500) done.delete(done.values().next().value as string);
      while (live.size < max && waiting.length && !o.signal.aborted) {
        const next = waiting.shift() as WatchedTurn;
        if (!live.has(next.id) && !done.has(next.id)) start({ ...next, late: true });
      }
    });
  };
  return {
    saw(turn) {
      if (o.signal.aborted || typeof turn?.id !== 'string' || (turn.type && turn.type !== 'turn') || TERMINAL.has(turn.status ?? '')) return;
      if (live.has(turn.id) || done.has(turn.id) || o.skip(turn)) return;
      if (live.size < max) { start(turn); return; }
      if (waiting.some((w) => w.id === turn.id)) return;
      waiting.push(turn);
      if (waiting.length > 100) waiting.shift();
    },
    following: () => [...live],
  };
}
