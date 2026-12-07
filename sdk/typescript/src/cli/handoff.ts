// When the agent hands its browser to the owner — a human check, or the whole
// browser for a login or a payment — its browser tools report the owner's
// standby link. The CLI opens that page in this computer's browser, once per
// link, and says so above the prompt, instead of leaving the link in the tool
// output where it is easy to miss. A hand-off in a turn the screen does not
// stream (a task's, another session's) is seen by following that turn's own
// stream (makeTurnWatch).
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

/** Links opened in this process: a hand-off's link is opened once, however
 *  many of the agent's waits report it. */
const opened = new Set<string>();

/** How a link is opened on this platform (`open`, `xdg-open`, `start`), or
 *  null where nobody can see a browser here (no terminal, an SSH session, CI). */
export function opener(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, tty = !!process.stdout.isTTY): [string, string[]] | null {
  if (!tty || env.SSH_CONNECTION || env.SSH_TTY || env.CI) return null;
  if (platform === 'darwin') return ['open', []];
  if (platform === 'win32') return ['cmd', ['/c', 'start', '""']];
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return ['xdg-open', []];
  return null;
}

/** The agent's browser tool reported a standby link: open it (once) and tell
 *  the owner. `note` writes a line above the prompt. `from` names where the
 *  hand-off came from when that is not the turn on screen (`task task-ab12…`). */
export function onBrowserHandoff(detail: AgentActivityDetail | undefined, agentUrl: string | undefined, note: (line: string) => void,
  open: (cmd: string, args: string[]) => void = (cmd, args) => { spawn(cmd, args, { stdio: 'ignore', detached: true }).on('error', () => {}).unref(); },
  how: [string, string[]] | null = opener(), from?: string): void {
  const link = standbyLinkOf(detail, agentUrl);
  if (!link || opened.has(link)) return;
  opened.add(link);
  if (how) {
    try { open(how[0], [...how[1], link]); } catch { how = null; }
  }
  // The page names the step: a human check's box, or the whole browser (Done hands it back); Not now skips either.
  const who = `⚑ the agent needs you${from ? ` (${from})` : ''}`;
  note(how
    ? `${who}: its standby page is open in your browser; do what it asks there, or press Not now to skip\n  ${link}`
    : `${who}: open its standby page and do what it asks there, or press Not now to skip\n  ${link}`);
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
 * screen (`skip`). At most `max` at once.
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
