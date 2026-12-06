// When the agent hands its browser to the owner — a human check, or the whole
// browser for a login or a payment — its browser tools report the owner's
// standby link. The CLI opens that page in this computer's browser, once per
// link, and says so above the prompt, instead of leaving the link in the tool
// output where it is easy to miss.
import { spawn } from 'node:child_process';
import type { AgentActivityDetail } from '../AgentClient';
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
 *  the owner. `note` writes a line above the prompt. */
export function onBrowserHandoff(detail: AgentActivityDetail | undefined, agentUrl: string | undefined, note: (line: string) => void,
  open: (cmd: string, args: string[]) => void = (cmd, args) => { spawn(cmd, args, { stdio: 'ignore', detached: true }).on('error', () => {}).unref(); },
  how: [string, string[]] | null = opener()): void {
  const link = standbyLinkOf(detail, agentUrl);
  if (!link || opened.has(link)) return;
  opened.add(link);
  if (how) {
    try { open(how[0], [...how[1], link]); } catch { how = null; }
  }
  // The page names the step: a human check's box, or the whole browser (Done hands it back); Not now skips either.
  note(how
    ? `⚑ the agent needs you: its standby page is open in your browser; do what it asks there, or press Not now to skip\n  ${link}`
    : `⚑ the agent needs you: open its standby page and do what it asks there, or press Not now to skip\n  ${link}`);
}
