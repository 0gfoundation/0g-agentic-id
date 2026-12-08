// When the agent hands its browser to the owner — a human check, or the whole
// browser for a login or a payment — its browser tools say so in their
// results, with the owner's standby link. The CLI says each hand-off above
// the prompt and opens that page in this computer's browser when the owner is
// not on it (makeHandoffs), instead of leaving it in the tool output where it
// is easy to miss. A hand-off in a turn the screen does not stream (a task's,
// another session's) is seen by following that turn's own stream
// (makeTurnWatch).
import { spawn } from 'node:child_process';
import type { AgentActivityDetail } from '../AgentClient';
import { cleanCell } from './commands/cells';
import { toolName } from './transcript';

/** The standby link the agent's browser tool reported in `detail`, or null:
 *  only a browser tool's result, and only the agent's own standby page
 *  (`<agent origin>/api/browser-live?t=…`), so no other address in the
 *  agent's output is ever opened. */
export function standbyLinkOf(detail: AgentActivityDetail | undefined, agentUrl: string | undefined): string | null {
  const text = detail?.result?.text;
  if (!text || !agentUrl || !/^browser_/.test(toolName(detail?.tool))) return null;
  let origin: string;
  try { origin = new URL(agentUrl).origin; } catch { return null; }
  for (const m of text.matchAll(/https:\/\/[^\s"'<>()`]+\/api\/browser-live\?t=[A-Za-z0-9_-]+/g)) {
    let u: URL;
    try { u = new URL(m[0]); } catch { continue; }
    if (u.origin === origin && u.pathname === '/api/browser-live' && [...u.searchParams.keys()].join() === 't') return u.toString();
  }
  return null;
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

// What the browser service (sealed/images/harness/browser: owner.mjs,
// tools.mjs, auto.mjs, relay.mjs) writes into its tools' results, read here:
//   a hand-off starting: its notice (owner.mjs noticeFor), a head line ("The
//     whole browser is on your owner's standby page (<reason>).", "HUMAN
//     CHECK: <host> is showing a <provider> …"), how the owner is reached and
//     a closing line ("Your browser tools are paused meanwhile; …"). It is
//     browser_handoff's whole result, and the last block of a browser
//     action's result for a check handed over during that action (relay.mjs
//     adds it after the action's own output): once per hand-off;
//   one live: a held tool's whole result ("Paused: …"), browser_wait and
//     browser_handoff_status ("Still with your owner.", "… is with your
//     owner now"): as often as the agent calls them;
//   none live: "… the browser is yours.", "Nothing is handed over";
//   whether the owner is on the standby page: "Your owner is not on the
//     standby page right now", "(not open on your owner's side now)" or
//     "Your owner has the standby page open", "(open on your owner's side
//     now)", "(they are on it)".
// Only those words are read (ownerWords): the rest of a browser action's
// result is the page's own (its title, text, console), which can say anything.
const STARTS = /The whole browser is on your owner's standby page \(|HUMAN CHECK: \S+ is showing/;
const LIVE = /Still with your owner\.|is with your owner now|^Paused: /;
const NONE = /the browser is yours\.|Nothing is handed over/;
const AWAY = /Your owner is not on the standby page right now|not open on your owner's side now|Your owner does not have it open now|Ask your owner to open \S+ \(needs-input\) if you have not/;
const HERE = /Your owner has the standby page open|\(open on your owner's side now\)|Your owner has it open now|\(they are on it\)/;
/** A hand-off lasts up to 20 minutes on the browser's side. */
const HANDOFF_MS = 21 * 60_000;

/** The browser service's tools whose whole result is its own words (tools.mjs). */
const OWN_WORDS = new Set(['browser_handoff', 'browser_wait', 'browser_handoff_status', 'browser_owner_link']);
// The notice's lines, as noticeFor writes them.
const NOTICE_HEAD = /^(?:The whole browser is on your owner's standby page \(|HUMAN CHECK: \S+ is showing )/;
const NOTICE_HOW = ['Your owner has the standby page open, and it rang there: ', 'Your owner is not on the standby page right now: '];
const NOTICE_END = 'Your browser tools are paused meanwhile; ';
const NOTICE_LAST = /^Your browser tools are paused meanwhile; when it is done, take a fresh browser_snapshot\. If your owner leaves it untouched for \d+ minutes, it comes back to you\. Never try a human check yourself\.$/;

/**
 * The hand-off notice the browser service adds as the last block of a
 * browser action's result, or null: a line that starts with its head, then
 * only its own lines (how the owner is reached, then its closing line, whole)
 * to the end of the result. In a result cut short (`cut`: the live feed keeps
 * its first 500 characters) they may stop anywhere after the head line. Page
 * text in the action's own output is followed by more of that output, so it
 * does not pass for one.
 */
function appendedNotice(text: string, cut: boolean): string | null {
  const lines = text.split('\n');
  // The head is the third line from the end; the second, in a result cut in its next line.
  for (let i = Math.max(0, lines.length - 3); i < lines.length - 1; i++) {
    if (!NOTICE_HEAD.test(lines[i])) continue;
    const [how, end] = lines.slice(i + 1);
    // A line the cut ended may be shorter than what it starts with.
    const opens = (line: string, start: string, last: boolean): boolean => line.startsWith(start) || (cut && last && start.startsWith(line));
    const howOk = NOTICE_HOW.some((start) => opens(how, start, end === undefined));
    const endOk = end === undefined ? cut : cut ? opens(end, NOTICE_END, true) : NOTICE_LAST.test(end);
    return howOk && endOk ? lines.slice(i).join('\n') : null;
  }
  return null;
}

/** What of a browser tool's result is the browser service's own words about
 *  hand-offs, or null: the whole result of its hand-off tools or of a held
 *  tool ("Paused: …", main.mjs lockText), else the notice it adds at the end
 *  of a browser action's result (appendedNotice). */
function ownerWords(tool: string, r: { text: string; chars?: number; truncated?: true }): string | null {
  if (OWN_WORDS.has(tool) || r.text.startsWith('Paused: ')) return r.text;
  return appendedNotice(r.text, r.truncated === true || (typeof r.chars === 'number' && r.chars > r.text.length));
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
 *  settle). `open`/`how` replace this platform's opener (the tests'). */
export interface HandoffSeen {
  from?: string;
  turn?: string;
  quiet?: boolean;
  open?: Open;
  how?: [string, string[]] | null;
}

/**
 * The agent's browser hand-offs, from what the browser service writes about
 * them in its tools' results (ownerWords) in any of the agent's turns. Every
 * new hand-off is said, once, with what is handed over and where it came
 * from; its standby page is opened when its result says the owner is not on
 * it (also for a hand-off on a link opened before: the link stays the same
 * for every hand-off), not when it says they are, and, when it says neither,
 * only if this link was not opened before. A later result of the same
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
  return {
    saw(detail, agentUrl, note, o) {
      const r = detail?.result;
      const tool = toolName(detail?.tool);
      if (!r?.text || r.is_error || !/^browser_/.test(tool)) return;
      // Only the browser service's own words: never the page's text in an action's result.
      const text = ownerWords(tool, r);
      if (text === null) return;
      const st = stateOf(agentUrl);
      if (!st) return;
      const link = standbyLinkOf({ ...detail, result: { ...r, text } }, agentUrl);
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
    },
    settle(agentUrl, note, o) {
      const st = stateOf(agentUrl);
      if (st?.current && !st.current.said) say(st, st.current, note, o);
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
   *  or its `turn.started` held back while the feed was away (taskNotices.ts).
   *  Its stream first replays what it did before. */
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
 * followed is not followed.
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
  return {
    saw(turn) {
      if (o.signal.aborted || typeof turn?.id !== 'string' || (turn.type && turn.type !== 'turn') || TERMINAL.has(turn.status ?? '')) return;
      if (live.has(turn.id) || done.has(turn.id) || live.size >= max || o.skip(turn)) return;
      live.add(turn.id);
      o.follow(turn, o.signal).catch(() => undefined).finally(() => {
        live.delete(turn.id);
        // Remembered only so a finished turn is not followed again.
        done.add(turn.id);
        if (done.size > 500) done.delete(done.values().next().value as string);
      });
    },
    following: () => [...live],
  };
}
