/**
 * The agent session on a terminal, drawn with Ink and laid out like Claude
 * Code's input area. From the bottom up:
 *
 *   Esc stops · Enter steers · Tab queues                              (footer)
 *   ────────────────────────────────────────────────────────────────
 *   ❯ what the owner is typing█                                         (input)
 *   ────────────────────────────────────────────────────────────────
 *   ⠹ running a command… (14s · Esc to stop)                     (status row)
 *   ❯ a message sent during the turn  queued         (highlighted, waiting)
 *   ╰──────────────────────────────────────────────────────────────╯
 *   │ ⚠ what needs the owner                                       │
 *   │ wallet 0.42 OG · prepaid 18.6 OG ≈ 77 h    2 notices · 1 new file │
 *   ╭─ PM Expert · agent 636 · main ──────────────────── ● running ─╮  (the agent's card)
 *   the reply's line being written                    (the transcript's tail)
 *
 * The card is the agent's (InkContext.card), the session chat goes to named
 * after the agent on its top edge: a session switch changes that name and
 * leaves the rest, an agent switch brings another card. Without one the
 * footer names the agent and its state, and the status row carries the
 * counts.
 *
 * Above all of that the transcript, which scrolls, laid out like Claude
 * Code's (transcript.ts), a blank row between blocks: the owner's messages
 * after `> `, the agent's text after `⏺ ` with its Markdown drawn, each tool
 * call as `⏺ name(…)` with its result under `⎿`, command output, notices.
 *
 * Only the region below the transcript is Ink's: it is redrawn in place.
 * Transcript text is written through Ink's `useStdout().write` (Ink's
 * equivalent of `<Static>` for strings): Ink clears its region, the text is
 * written as it is (an OSC 8 link in it stays a link; Ink's own text layout
 * would cut it up) and the region is drawn again under it. Every row of the
 * region is cut to the terminal's width here, so its height is known and
 * kept below the screen's (Ink clears the whole terminal, scrollback too,
 * when its output is taller than the screen).
 *
 * The region stays at the foot of the screen. Ink draws it where the text
 * ends, so a session starts on a screen of its own (startScreen, clearScreen:
 * what was on the screen goes up into the scrollback, never erased)
 * and the rows each write of text takes are counted from there: while the
 * transcript is shorter than the screen, blank rows at the region's top fill
 * the rest, and when the region gets shorter (a drawer closed) blank rows take
 * the place it gave up, between the transcript and the card. Frames are at least
 * {@link FRAME_MS} apart: Ink renders a change at once only when its last
 * render is more than 32 ms old, and writing transcript text redraws Ink's
 * last frame, which must be the current one.
 *
 * The keys are the shell's (the session's keypress events, readline's own
 * handler set aside meanwhile): {@link InkEditor} edits the line the way
 * readline does and stands in for readline under the shell's line queue
 * (interactive.ts lineQueue), which keeps every rule about steering,
 * queueing, pastes and questions it already has.
 */
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { basename } from 'node:path';
import { cleanCell, cleanStream } from './commands/cells';
import { charCols, completeAt, fitRow, splitRows, wrapText, type TurnView } from './livePrompt';
import type { AgentActivityDetail } from '../AgentClient';
import { MarkdownText, compactToolRows, ownerRows, toolRows, type ToolCallView } from './transcript';
import { elapsedText, pickTurnWord } from './turnWords';

/** The fewest milliseconds between two frames (Ink throttles at 32). */
export const FRAME_MS = 40;
/** The prompt of the owner's message, in the box and in the transcript. */
export const INK_PROMPT = '❯ ';
/** What a message sent during a turn waits for: the agent to read it (Enter), the next turn (Tab, or a command). */
export const WAITING_AGENT = 'waiting for the agent';
export const WAITING_TURN = 'next turn';
/** The lines of a long message of the owner's that the transcript keeps. */
const OWNER_LINES = 8;
/**
 * A new screen, what was on the old one kept in the scrollback: as many new
 * lines as the screen has rows, less one, from where the text ends (the rows
 * that held text scroll off, no more), then the screen erased, the cursor at
 * its top. The scrollback itself is never erased.
 */
export function pushScreen(rows: number | undefined): string {
  return `${'\n'.repeat(Math.max(0, (rows || 24) - 1))}\u001b[H\u001b[J`;
}
/** The fewest terminal rows and columns the view is drawn on (the shell's prompt serves smaller ones). */
export const MIN_ROWS = 12;
export const MIN_COLS = 30;

const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];

// ── loading Ink ──────────────────────────────────────────────────────────────

type El = unknown;
type Props = Record<string, unknown> | null;
/** The parts of React and Ink this view uses. */
export interface InkLib {
  React: { createElement(type: unknown, props?: Props, ...children: unknown[]): El };
  ink: {
    render(tree: El, options: Record<string, unknown>): InkInstance;
    Box: unknown;
    Text: unknown;
    useStdout(): { write(data: string): void };
  };
}
interface InkInstance { rerender(tree: El): void; unmount(): void; clear(): void }

let loading: Promise<InkLib | null> | undefined;
let loadError: string | undefined;

/**
 * Ink and React, or null when they cannot be loaded (then the shell keeps
 * its readline prompt). Ink is an ES module and this package is CommonJS:
 * it is imported with a real dynamic `import()` (TypeScript would turn one
 * written here into `require`, which cannot load Ink's top-level await).
 */
export function loadInk(): Promise<InkLib | null> {
  loading ??= (async () => {
    try {
      const importEsm = new Function('url', 'return import(url)') as (url: string) => Promise<unknown>;
      const ink = (await importEsm(pathToFileURL(require.resolve('ink')).href)) as InkLib['ink'];
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const React = require('react') as InkLib['React'];
      if (typeof ink.render !== 'function' || typeof React.createElement !== 'function') throw new Error('unexpected module shape');
      return { React, ink };
    } catch (e) {
      loadError = cleanCell((e as Error).message ?? String(e)).slice(0, 160);
      return null;
    }
  })();
  return loading;
}

/** Why {@link loadInk} gave null. */
export function inkLoadError(): string | undefined { return loadError; }

// ── the line being edited ────────────────────────────────────────────────────

export type Key = { name?: string; ctrl?: boolean; meta?: boolean; shift?: boolean; sequence?: string };

/** Readline's history size. */
const HISTORY = 30;
/** Readline's crlfDelay: an LF this soon after a CR is the same Enter. */
const CRLF_MS = 100;

/**
 * The line being edited, with readline's keys (Emacs bindings, history with
 * prefix search) and the parts of a readline interface the shell's line
 * queue reads and writes: `line`, `cursor`, `history`, the prompt, and the
 * `line`, `close` and `keypress` events. A `line` event is emitted on Enter
 * (also between a paste's start and end, where the queue collects them),
 * after the line went into the history; `close` on Ctrl-D at an empty line.
 */
export class InkEditor extends EventEmitter {
  readonly terminal = true;
  line = '';
  cursor = 0;
  prevRows = 0;
  history: string[] = [];
  readonly multiHistory = true;
  mayWalk?: () => boolean;
  recalled?: (text: string) => void;
  current?: () => string;
  /** Lines entered meanwhile stay out of the history (a secret is typed). */
  noHistory = false;
  /** Between a bracketed paste's start and end. */
  pasting = false;
  /** Files pasted or dragged in, as the line shows them (`[Image #1]`): the path as it came. */
  readonly chips = new Map<string, { raw: string; path: string }>();
  private shown = '';
  private hist = -1;
  private saved = '';
  private search = '';
  private returnAt = 0;

  /** Called when the prompt changes (a question came up): the view redraws. */
  changed: () => void = () => undefined;
  setPrompt(q: string): void { this.shown = q; this.changed(); }
  getPrompt(): string { return this.shown; }
  /** As readline: the cursor goes to the line's start unless kept. */
  prompt(preserveCursor?: boolean): void { if (!preserveCursor) this.cursor = 0; this.changed(); }

  /** Put text at the cursor. */
  insert(s: string): void {
    this.hist = -1;
    this.line = this.line.slice(0, this.cursor) + s + this.line.slice(this.cursor);
    this.cursor += s.length;
  }

  /** Replace `n` characters before the cursor with `s`. */
  replaceBefore(n: number, s: string): void {
    this.hist = -1;
    const at = Math.max(0, this.cursor - n);
    this.line = this.line.slice(0, at) + s + this.line.slice(this.cursor);
    this.cursor = at + s.length;
  }

  /** One key, as readline handles it on a terminal (Esc, Tab outside a paste and Ctrl-C are the caller's). */
  handle(s: string | undefined, key: Key): void {
    const name = key.name;
    if (name === 'paste-start') { this.pasting = true; return; }
    if (name === 'paste-end') { this.pasting = false; return; }
    if (key.ctrl && !key.meta) {
      switch (name) {
        case 'a': this.cursor = 0; return;
        case 'e': this.cursor = this.line.length; return;
        case 'b': this.move(-1); return;
        case 'f': this.move(1); return;
        case 'h': this.backspace(); return;
        case 'd': if (this.line === '') this.emit('close'); else this.del(); return;
        case 'u': this.hist = -1; this.line = this.line.slice(this.cursor); this.cursor = 0; return;
        case 'k': this.hist = -1; this.line = this.line.slice(0, this.cursor); return;
        case 'w': this.deleteWordLeft(); return;
        case 'p': this.histPrev(); return;
        case 'n': this.histNext(); return;
        case 'left': this.cursor -= this.wordLeft(); return;
        case 'right': this.cursor += this.wordRight(); return;
        default: return;
      }
    }
    if (key.meta) {
      switch (name) {
        case 'b': case 'left': this.cursor -= this.wordLeft(); return;
        case 'f': case 'right': this.cursor += this.wordRight(); return;
        case 'd': this.hist = -1; this.line = this.line.slice(0, this.cursor) + this.line.slice(this.cursor + this.wordRight()); return;
        case 'backspace': this.deleteWordLeft(); return;
        default: return; // Option/Alt+Enter: the line queue's
      }
    }
    switch (name) {
      case 'return': this.returnAt = Date.now(); this.enter(); return;
      case 'enter':
        if (this.returnAt === 0 || Date.now() - this.returnAt > CRLF_MS) this.enter();
        this.returnAt = 0;
        return;
      case 'backspace': this.backspace(); return;
      case 'delete': this.del(); return;
      case 'left': this.move(-1); return;
      case 'right': this.move(1); return;
      case 'home': this.cursor = 0; return;
      case 'end': this.cursor = this.line.length; return;
      case 'up': this.histPrev(); return;
      case 'down': this.histNext(); return;
      case 'tab': this.insert('\t'); return; // inside a paste
      case 'escape': return;
      default:
        // eslint-disable-next-line no-control-regex
        if (s && !/[\u0000-\u001f\u007f]/.test(s)) this.insert(s);
    }
  }

  /** `text` with each file's token (`[Image #1]`) back to its path as it came. */
  expand(text: string): string {
    if (!this.chips.size) return text;
    return text.replace(CHIP, (t) => this.chips.get(t)?.raw ?? t);
  }

  private enter(): void {
    const l = this.expand(this.line);
    if (!this.noHistory && l.trim() && this.history[0] !== l) {
      this.history.unshift(l);
      if (this.history.length > HISTORY) this.history.pop();
    }
    this.hist = -1;
    this.line = '';
    this.cursor = 0;
    this.emit('line', l);
  }

  /** UTF-16 units of the character before (-1) or at (1) the cursor. */
  private charLen(dir: -1 | 1): number {
    const at = dir < 0 ? this.cursor - 1 : this.cursor;
    if (at < 0 || at >= this.line.length) return 0;
    const c = this.line.charCodeAt(at);
    if (dir < 0 && c >= 0xdc00 && c <= 0xdfff && at > 0) return 2;
    if (dir > 0 && c >= 0xd800 && c <= 0xdbff && at + 1 < this.line.length) return 2;
    return 1;
  }

  private move(dir: -1 | 1): void { this.cursor += dir * this.charLen(dir); }

  private backspace(): void {
    const n = this.charLen(-1);
    if (n) this.replaceBefore(n, '');
  }

  private del(): void {
    const n = this.charLen(1);
    if (!n) return;
    this.hist = -1;
    this.line = this.line.slice(0, this.cursor) + this.line.slice(this.cursor + n);
  }

  // Readline's word boundaries (a run of word characters or of other
  // non-space characters, with the spaces next to it), with letters and
  // digits of every script as word characters, not only ASCII ones.
  private wordLeft(): number {
    const before = [...this.line.slice(0, this.cursor)].reverse().join('');
    return (/^\s*(?:[^\p{L}\p{N}_\s]+|[\p{L}\p{N}_]+)?/u.exec(before)?.[0] ?? '').length;
  }

  private wordRight(): number {
    return (/^\s*(?:[^\p{L}\p{N}_\s]+|[\p{L}\p{N}_]+)\s*/u.exec(this.line.slice(this.cursor))?.[0] ?? '').length;
  }

  private deleteWordLeft(): void {
    const n = this.wordLeft();
    if (n) this.replaceBefore(n, '');
  }

  private setLine(l: string): void {
    this.line = l;
    this.cursor = l.length;
  }

  // ↑/↓: older and newer entries starting with what was typed before ↑.
  private histPrev(): void {
    if (this.mayWalk && !this.mayWalk()) return;
    if (this.hist === -1) { this.saved = this.current ? this.current() : this.line; this.search = this.line; }
    for (let i = this.hist + 1; i < this.history.length; i++) {
      const h = this.history[i];
      if (h.startsWith(this.search) && h !== this.line && h !== this.history[this.hist]) { this.hist = i; this.take(h); return; }
    }
  }

  private histNext(): void {
    if (this.hist === -1) return;
    if (this.mayWalk && !this.mayWalk()) return;
    for (let i = this.hist - 1; i >= 0; i--) {
      const h = this.history[i];
      if (h.startsWith(this.search) && h !== this.line && h !== this.history[this.hist]) { this.hist = i; this.take(h); return; }
    }
    this.hist = -1;
    this.take(this.saved);
  }

  private take(text: string): void {
    if (this.recalled) this.recalled(text);
    else this.setLine(text);
  }
}

// ── the screen ───────────────────────────────────────────────────────────────

/** What the shell's line queue answers for the view (interactive.ts Ask). */
export interface InkAsk {
  unwind?(): boolean;
  clearBox?(): boolean;
  held?: { count(): number } | null;
  queued?(): Array<{ text: string }>;
  drafting?(): string[];
  recall?(): boolean;
  queueEdit?(): boolean;
  waiting?(): { kind: string; q: string } | null;
}

/** How the line queue reports an entry it gave a question: the question's kind, its text, the entry. */
export type Echo = (kind: string, q: string, e: { text: string }) => void;

export interface InkScreenOptions<A extends InkAsk> {
  lib: InkLib;
  stdout: NodeJS.WritableStream & { columns?: number; rows?: number; on(ev: 'resize', f: () => void): unknown; off(ev: 'resize', f: () => void): unknown };
  stderr?: NodeJS.WritableStream;
  /** The shell's line queue over the editor; `echo` writes what it gives a question to the transcript. */
  makeAsk(editor: InkEditor, echo: Echo): A;
  /** Tab completion of the text before the cursor (interactive.ts completeLine). */
  complete(before: string): [string[], string];
  /** Ctrl-C and Esc: the shell's own handling. */
  onInterrupt(): void;
  onEscape(): void;
  /** One run of tool calls in plain words ('' when the run had none). */
  summarize(labels: readonly string[]): string;
  /** How the owner's message reads in the transcript (a dropped file's path as its name). */
  ownerText?(text: string): string;
  /** The local files in a line (attach.ts findDroppedFiles): a pasted or dragged-in path
   *  shows as `[Image #1]` in the box and goes as the path. */
  dropped?(line: string): Array<string | { path: string; raw: string }>;
  /** Ctrl-O: the shell opens the agent's files (a drawer, openDrawer). */
  onFiles?(): void;
  /** Styles (colours, dim) on; the cursor is drawn inverted regardless. */
  colors?: boolean;
  patchConsole?: boolean;
  frameMs?: number;
}

/** What the footer and the status row say about the session. */
export interface InkContext {
  /** e.g. `agent 625 · main`. */
  agent(): string;
  /** e.g. `2 notices · 1 new file`, '' for none. */
  counts(): string;
  /** The agent when it is not running, with the way out (`stopped — /start`); '' while it runs. */
  state?(): string;
  /** The agent's card, pinned above the input; null or absent: none. */
  card?(): InkCard | null;
  /** The session chat goes to, named on the card after the agent (`main`, a session's title); absent: none (the manager). */
  session?(): string;
  /** The keys the footer names at an idle prompt; absent: `Tab completes · /help` (an agent's session). */
  keys?(): string;
  /** Files the agent left that are not saved yet: a badge at the footer's right (`⇣ 3`), Ctrl-O opens them. */
  files?(): number;
  /** The commands typed here (`/tasks` in a session, `list` in the manager): the input shows a known one in the command colour. */
  commands?(): readonly string[];
}

/**
 * The agent's card (interactive.ts agentCardView): who the agent is and
 * how it stands, pinned above the input while the transcript scrolls. It is
 * the agent's, not a session's: a session switch leaves it as it is.
 */
export interface InkCard {
  /** e.g. `PM Expert · agent 636` (the session's name follows it, InkContext.session). */
  title: string;
  /** e.g. `running`, `stopped — /start`. */
  status: string;
  /** The status mark's colour. */
  tone: 'ok' | 'warn' | 'bad' | 'idle';
  /** e.g. `wallet 0.42 OG · prepaid 18.6 OG ≈ 77 h`. */
  money: string;
  /** What needs the owner, one line each, without the mark. */
  alerts: readonly string[];
  asks?: readonly string[];
}

/**
 * A list drawn in place of the input (the files the agent left): ↑↓ choose,
 * Enter takes the chosen one, Esc (or Ctrl-C) closes it. The keys go to it
 * alone while it is open.
 */
export interface InkDrawer {
  /** On its top edge, e.g. `files from agent 636`. */
  title: string;
  /** Its keys, on the top edge's right, e.g. `↑↓ · Enter saves · Esc`. */
  hint: string;
  /** The rows: a name, and what follows it on the right. */
  items(): ReadonlyArray<{ label: string; detail?: string }>;
  /** What it says when there are no rows. */
  empty?: string;
  /** On its bottom edge: what is under way or what went wrong; '' for nothing. */
  note?(): string;
  /** Enter on row `i`. */
  pick(i: number): void;
  /** It was closed (Esc, Ctrl-C, or closeDrawer). */
  closed?(): void;
  /** The row chosen when it opens (a default, the one in use); 0 when absent. */
  start?: number;
  /** A row of its own under the top edge (tabs, say), at most `width` columns. */
  header?(width: number): string;
  /**
   * Keys of its own, before the drawer's (↑↓, Enter, Esc): true when taken,
   * or `{ at }` to take it and choose that row (a list that changed under
   * it). `at`: the row chosen now.
   */
  key?(s: string | undefined, key: Key, at: number): boolean | { at: number };
}

/** How long the terminal's size must stay put before the screen is drawn anew. */
const RESIZE_SETTLE_MS = 200;
/** The most transcript text kept for that redraw. */
const SCREEN_TEXT_MAX = 64 * 1024;

/** A file's token in the box: `[Image #1]`, `[File #2]`. */
const CHIP = /\[(?:Image|File) #\d+\]/g;
const IMAGE_FILE = /\.(png|jpe?g|gif|webp)$/i;

/** The most rows a drawer shows at once; it scrolls past that. */
const DRAWER_ROWS = 8;

/** The card's most alert rows; more are counted on the last. */
const CARD_ALERTS = 2;
/** The colour of the card's status mark. */
const CARD_TONE: Record<InkCard['tone'], string> = { ok: 'green', warn: 'yellow', bad: 'red', idle: 'gray' };

const CSI = /\u001b\[[0-?]*[ -/]*[@-~]|\u009b[0-?]*[ -/]*[@-~]/g;
/** An OSC string (a link's start or end): no columns of its own. */
const OSC = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;

/** The width of a row as this file measures it (erring wide). */
function width(text: string): number {
  let w = 0;
  for (const ch of text) w += charCols(ch.codePointAt(0)!);
  return w;
}

/** The screen rows whole lines of transcript text take on a terminal `cols`
 *  wide: one a line, more for one the terminal folds (a link written whole);
 *  escape sequences take none. A last line without its end takes its row too. */
export function textRows(text: string, cols: number): number {
  if (!text) return 0;
  const lines = text.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  let n = 0;
  for (const l of lines) n += Math.max(1, Math.ceil(width(l.replace(OSC, '').replace(CSI, '').replace(/\r/g, '')) / Math.max(1, cols)));
  return n;
}

/**
 * A line in rows of at most `cols` columns, broken between words (a row ends
 * after a space, which is not shown; mid-word only for a word longer than a
 * row). `end`: where the next row starts in the line.
 */
export function wrapRows(line: string, cols: number): Array<{ text: string; end: number }> {
  const rows: Array<{ text: string; end: number }> = [];
  let at = 0;
  while (at < line.length) {
    const rest = line.slice(at);
    const split = splitRows(rest, cols);
    if (split.length === 1) { rows.push({ text: split[0].text, end: line.length }); break; }
    const cut = split[0].end;
    const sp = rest[cut] === ' ' ? cut : rest.lastIndexOf(' ', cut - 1);
    if (sp > 0) {
      rows.push({ text: rest.slice(0, sp).replace(/\t/g, ' ').trimEnd(), end: at + sp + 1 });
      at += sp + 1;
    } else {
      rows.push({ text: split[0].text, end: at + cut });
      at += cut;
    }
  }
  return rows.length ? rows : [{ text: '', end: 0 }];
}

function oneLine(text: string): string {
  const lines = text.split('\n');
  return lines.length > 1 ? `${lines[0]} (+${lines.length - 1} line${lines.length === 2 ? '' : 's'})` : lines[0];
}

/** The mark before the first row of the shell's text under a command, and the indent of its other rows (Claude Code's layout). */
const SYS_MARK = '  ⎿  ';
const SYS_INDENT = '     ';

/**
 * The Ink session view: the transcript's writer, the region below it, and
 * the keys. One per session; {@link close} hands the terminal back.
 */
export class InkScreen<A extends InkAsk = InkAsk> {
  readonly editor = new InkEditor();
  readonly ask: A;
  context: InkContext = { agent: () => '', counts: () => '' };
  /** Transcript text to write with the next frame: whole lines. */
  private pending = '';
  /** The transcript's unfinished line (a reply being written): in the region. */
  private tail = '';
  /** The screen row (from 0) the region starts on, counted from the start of
   *  the session's screen; null before that (the region is drawn where the
   *  text ends, as Ink does). */
  private top: number | null = null;
  /** Written first at the next frame: a new screen (startScreen, clearScreen). */
  private lead = '';
  /** The agent's text being written (reply): its Markdown so far, and its unfinished line. */
  private md: MarkdownText | null = null;
  private mdLine = '';
  /** The transcript's last row written is blank (or the screen is new): a block starts with no blank row before it. */
  private lastBlank = true;
  /**
   * The shell's own text (a command's output, a notice) as Claude Code lays
   * out a command's output: `⎿` before the first line of a run, the rest
   * five columns in. A run lasts while only the shell's text is written, and
   * ends at the owner's next line, the agent's text or a tool call, and when
   * the prompt is back (endRun).
   */
  private sysOn = false;
  /** The first row of the run is still to come (it carries the `⎿`). */
  private sysFirst = false;
  /** The run's own indent, two columns when its first line has them: taken off its lines. */
  private sysStrip = 0;
  /** The last line is a command the owner typed: its output starts right under it. */
  private afterCmd = false;
  /** Every line the owner enters is a command (the manager's view), not only a `/` line. */
  commandLines = false;
  private masked = false;
  private waitStatus: string | null = null;
  private completions: string[] | null = null;
  /** Of the candidates: the one chosen with ↑↓ (-1: none yet), and what was typed that each would replace. */
  private compAt = -1;
  private compSub = '';
  /** The line Esc closed the candidates on: they stay closed until it changes. */
  private listOff: string | null = null;
  /** The files pasted or dragged in so far: the next one's number. */
  private chipN = 0;
  /** Where the paste under way began in the line. */
  private pasteFrom = 0;
  private drawer: InkDrawer | null = null;
  private drawerAt = 0;
  private drawerTop = 0;
  private turnView: InkTurn | null = null;
  private inst: InkInstance | null = null;
  private writeOut: ((s: string) => void) | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private lastFrame = 0;
  private closing = false;
  private hidden = false;
  /** Closed: what is written from now on goes to the terminal as it is. */
  private done = false;
  private settled: Array<() => void> = [];
  private readonly frameMs: number;
  private readonly colors: boolean;
  private readonly h: InkLib['React']['createElement'];
  private readonly Grab: () => null;
  /**
   * A size change: drawn at once (Ink draws too), and once it has stopped
   * for RESIZE_SETTLE_MS, the screen drawn anew (redrawAfterResize).
   */
  private readonly onResize = (): void => {
    this.schedule();
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.resizeTimer = setTimeout(() => this.redrawAfterResize(), RESIZE_SETTLE_MS);
    this.resizeTimer.unref?.();
  };
  private resizeTimer: ReturnType<typeof setTimeout> | null = null;
  /** The terminal's size the screen was last drawn for. */
  private sizeWas = { cols: 0, rows: 0 };
  /** The transcript written on this screen, its last SCREEN_TEXT_MAX characters: drawn again after a resize. */
  private screenText = '';

  /**
   * After the terminal's size changed, a clean screen: the terminal folds the
   * rows already drawn again at the new width, so Ink's region, rubbed out
   * by its old row count, leaves pieces of itself behind. What the screen
   * held goes up into the scrollback (pushScreen; never erased), then the
   * transcript's last screenful is written again and the region at the foot.
   */
  private redrawAfterResize(): void {
    this.resizeTimer = null;
    if (this.done || !this.inst) return;
    const cols = this.o.stdout.columns || 80;
    const rows = this.o.stdout.rows || 24;
    if (cols === this.sizeWas.cols && rows === this.sizeWas.rows) return;
    this.sizeWas = { cols, rows };
    const lines = this.screenText.split('\n');
    const last = lines.pop() ?? '';
    const tail = [...lines.slice(-rows), ...(last ? [last] : [])].join('\n') + (lines.length && !last ? '\n' : '');
    this.screenText = '';
    this.lead = pushScreen(rows);
    this.top = 0;
    this.pending = tail + this.pending;
    this.schedule();
  }

  constructor(private readonly o: InkScreenOptions<A>) {
    this.frameMs = Math.max(FRAME_MS, o.frameMs ?? FRAME_MS);
    this.colors = o.colors ?? true;
    this.h = o.lib.React.createElement.bind(o.lib.React);
    const ink = o.lib.ink;
    // The writer of transcript text, from Ink's stdout context.
    this.Grab = (): null => { this.writeOut = ink.useStdout().write; return null; };
    this.ask = o.makeAsk(this.editor, (kind, q, e) => this.echo(kind, q, e.text));
    this.editor.changed = () => this.schedule();
  }

  /** Draw the region for the first time. */
  mount(): void {
    const { ink } = this.o.lib;
    this.inst = ink.render(this.tree(), {
      stdout: this.o.stdout,
      stderr: this.o.stderr ?? this.o.stdout,
      // Ink never reads the keyboard here: the shell's keypress events come in through key().
      stdin: Object.assign(new PassThrough(), { isTTY: false }),
      exitOnCtrlC: false,
      patchConsole: this.o.patchConsole ?? true,
    });
    this.lastFrame = Date.now();
    this.o.stdout.on('resize', this.onResize);
    this.schedule();
  }

  // ── what the shell writes ──

  /** Text for the transcript, cleaned by the caller (interactive.ts `out`). */
  write(s: string): void {
    if (!s) return;
    // Closed: to the terminal as it is.
    if (this.done) { this.o.stdout.write(s); return; }
    this.endReply();
    const all = this.tail + s;
    const nl = all.lastIndexOf('\n');
    if (nl < 0) {
      this.tail = all;
    } else {
      // Finished lines stay in the scrollback: broken between words, under `⎿`.
      this.sysWrite(all.slice(0, nl + 1));
      this.tail = all.slice(nl + 1);
    }
    this.schedule();
  }

  /** The width text for the transcript is wrapped to: the terminal's, less one. */
  private wrapCols(): number {
    return Math.max(20, (this.o.stdout.columns || 80) - 1);
  }

  /**
   * The shell's own text with escape sequences in it (interactive.ts
   * `term`): an OSC 8 link stays as it is in whole lines; cursor and erase
   * sequences, which would move the region from under Ink, go; a write of
   * nothing but sequences (a terminal reset) is left out.
   */
  raw(s: string): void {
    const text = s.replace(CSI, '').replace(/\r/g, '');
    if (!cleanStream(text)) return;
    if (/\u001b\]/.test(text) && !this.tail && text.endsWith('\n')) {
      this.sysWrite(text, false);
      this.schedule();
      return;
    }
    this.write(cleanStream(text));
  }

  /** A block for the transcript now, after the line being written (printAbovePrompt). */
  print(text: string): void {
    this.breakTail();
    const t = text.replace(CSI, '').replace(/\r/g, '').replace(/^\n+/, '');
    if (!t) return;
    // Broken between words, unless it carries a link (the shell's own sequence).
    this.sysWrite(t.endsWith('\n') ? t : `${t}\n`, !/\u001b/.test(t));
    this.schedule();
  }

  /** The prompt is back: what the shell writes from here on starts a run of its own. */
  endRun(): void {
    this.sysOn = false;
    this.afterCmd = false;
  }

  /**
   * Whole lines of the shell's text (each ending in a newline) into the
   * transcript, under `⎿`: a run starts at its first line with text (after
   * a blank row, unless right under the owner's command); its lines are
   * broken between words to fit beside the mark (`wrap`; not a line that
   * carries a link); a line that starts `error:` or `✗` is red, `⚠` yellow.
   */
  private sysWrite(text: string, wrap = true): void {
    const lines = text.split('\n');
    lines.pop();
    const w = Math.max(20, this.wrapCols() - SYS_INDENT.length);
    for (const line of lines) {
      if (!this.sysOn) {
        if (!line.trim()) continue;
        if (!this.afterCmd) this.gap();
        this.sysOn = true;
        this.sysFirst = true;
        this.afterCmd = false;
        this.sysStrip = line.startsWith('  ') ? 2 : 0;
      }
      const own = this.sysStrip && line.startsWith('  ') ? line.slice(this.sysStrip) : line;
      const rows = own.trim() ? (wrap ? wrapText(own, w).split('\n') : [own]) : [''];
      for (const r of rows) {
        if (!r) { this.pending += '\n'; continue; }
        const lead = this.sysFirst ? (this.colors ? `  \u001b[2m⎿\u001b[22m  ` : SYS_MARK) : SYS_INDENT;
        this.sysFirst = false;
        const tone = !this.colors ? null : /^(error:|✗)/i.test(own) ? '31' : own.startsWith('⚠') ? '33' : null;
        this.pending += tone ? `${lead}\u001b[${tone}m${r}\u001b[39m\n` : `${lead}${r}\n`;
      }
    }
  }

  /** Another kind of text comes into the transcript: the shell's run ends. */
  private otherText(command = false): void {
    this.sysOn = false;
    this.afterCmd = command;
  }

  /** A whole line above the line being written (a turn's note). */
  note(text: string): void {
    this.otherText();
    this.pending += `${/\u001b/.test(text) ? text : wrapText(text, this.wrapCols())}\n`;
    this.schedule();
  }

  /** Lines put between a reply's text (the owner's message read, a line
   *  after it): its next text is marked as the agent's again. */
  breaks = 0;

  /** A whole line after the line being written, which ends there. */
  after(text: string): void {
    this.breakTail();
    this.breaks++;
    this.note(text);
  }

  /** The owner's message in the transcript: `❯ text`, highlighted. `whole`:
   *  every line of it (a conversation read back), not a long one's first. */
  owner(text: string, whole = false): void {
    this.breakTail();
    // A command: a `/` line in a session, any line in the manager (commandLines).
    const command = !whole && !text.includes('\n') && (this.commandLines ? /\S/.test(text) : /^\/\S/.test(text));
    this.otherText(command);
    this.breaks++;
    const shown = this.shownOwner(text);
    // `> ` and the text, each line broken between words; a long one (a big
    // paste): its first lines and how many more. Under it, each file it
    // carries, `⎿  [Image #1] cat.png`, as Claude Code shows them.
    this.gap();
    const files = [...new Set(shown.match(CHIP) ?? [])].map((t) => ({ t, c: this.editor.chips.get(t) })).filter((x) => x.c);
    const fileRows = files.map(({ t, c }, i) => fitRow(`  ${i ? '   ' : '⎿  '}${t} ${cleanCell(basename(c!.path))}`, this.wrapCols()));
    this.putRows([...ownerRows(shown, { width: this.wrapCols(), colors: this.colors, command, ...(whole ? {} : { maxLines: OWNER_LINES }) }), ...fileRows.map((r) => (this.colors ? `\u001b[90m${r}\u001b[0m` : r))]);
    this.schedule();
  }

  /**
   * The agent's text as it streams (InkTurn.reply): after `⏺ `, its
   * Markdown drawn; whole lines go to the transcript, the unfinished one is
   * drawn in the region until it ends. A reply begins with a blank row before
   * it; lines put between (a tool call, a line after it) end it, and the
   * agent's next text begins another.
   */
  reply(s: string): void {
    if (!s) return;
    if (!this.md) {
      const t = s.replace(/^\n+/, '');
      if (!t) return;
      s = t;
      this.breakTail();
      this.otherText();
      this.gap();
      this.md = new MarkdownText({ width: () => this.wrapCols(), colors: this.colors });
      this.mdLine = '';
    }
    const lines = (this.mdLine + s).split('\n');
    this.mdLine = lines.pop()!;
    for (const l of lines) this.putRows(this.md.line(l));
    this.schedule();
  }

  /** The reply being written ends here: its unfinished line, and a table held, go to the transcript. */
  endReply(): void {
    const md = this.md;
    if (!md) return;
    this.md = null;
    if (this.mdLine) this.putRows(md.line(this.mdLine));
    this.mdLine = '';
    this.putRows(md.end());
  }

  /** Rows of a block of their own (a tool call, a reply read back): a blank row before them; the reply being written ends first. */
  block(rows: readonly string[]): void {
    this.breakTail();
    this.otherText();
    this.breaks++;
    this.gap();
    this.putRows(rows);
    this.schedule();
  }

  /** A tool call and what came back (InkTurn): `⏺ name(…)` and `⎿` its result, a block of its own. */
  toolDetail = false;
  private planText: (() => readonly string[]) | null = null;

  setPlan(lines: readonly string[] | (() => readonly string[]) | null): void {
    this.planText = typeof lines === 'function' ? lines : lines && lines.length ? (() => lines) : null;
    this.schedule();
  }

  toolCall(c: ToolCallView & { count?: number }): void {
    const o = { width: this.wrapCols(), colors: this.colors };
    this.block(this.toolDetail ? toolRows(c, o) : compactToolRows(c, o));
  }

  /** The width rows of the transcript are drawn to (the terminal's, less one). */
  rowWidth(): number {
    return this.wrapCols();
  }

  private putRows(rows: readonly string[]): void {
    if (rows.length) this.pending += rows.map((r) => `${r}\n`).join('');
  }

  /** A blank row before a block, unless the transcript ends with one (or the screen is new). */
  private gap(): void {
    const blank = this.pending ? this.pending === '\n' || /\n\n$/.test(this.pending) : this.lastBlank;
    if (!blank) this.pending += '\n';
  }

  /** A dim line (a run of tool calls) after what is written so far. */
  dim(text: string): void {
    this.breakTail();
    this.otherText();
    const [on, off] = this.colors ? ['\u001b[2m', '\u001b[22m'] : ['', ''];
    this.pending += `${on}${fitRow(cleanCell(text), Math.max(20, (this.o.stdout.columns || 80) - 1))}${off}\n`;
    this.schedule();
  }

  /**
   * A new screen: what the screen held goes up into the scrollback (which
   * keeps it: scroll back to read it), the screen starts empty and the region
   * is drawn again at the foot (another session's or agent's conversation is
   * written from the top). At the next frame, through Ink's own writer,
   * which takes the region off first and draws it again after; transcript
   * text not yet written belonged to the old screen and goes with it.
   */
  clearScreen(): void {
    if (this.done || !this.inst) { this.o.stdout.write(pushScreen(this.o.stdout.rows)); return; }
    this.pending = '';
    this.tail = '';
    this.md = null;
    this.mdLine = '';
    this.otherText();
    this.lead = pushScreen(this.o.stdout.rows);
    this.top = 0;
    this.lastBlank = true;
    this.schedule();
  }

  /**
   * The session's first screen, keeping what the shell printed: that goes
   * up into the scrollback (as many new lines as the screen has rows, less
   * one, from where the text ends: the rows that held text scroll off, no
   * more), and the screen starts empty, the region at its foot.
   */
  startScreen(): void {
    if (this.done || !this.inst) return;
    this.endReply();
    this.lead = pushScreen(this.o.stdout.rows);
    this.top = 0;
    this.lastBlank = !this.pending;
    this.schedule();
  }

  /** The line being written ends here. */
  breakTail(): void {
    this.endReply();
    if (!this.tail) return;
    this.sysWrite(`${this.tail}\n`);
    this.tail = '';
  }

  /** A question cancelled with Esc or Ctrl-C (`typed`: what its line held): it stays in the transcript as it was. */
  cancelled(q: string, typed = ''): void {
    this.questionLine(q, this.masked ? '' : typed);
  }

  /** The status row while no turn runs (a wait for the agent to start); null hides it. */
  status(text: string | null): void {
    const t = text === null ? null : cleanCell(text);
    if (t === this.waitStatus) return;
    this.waitStatus = t;
    this.schedule();
  }

  /** Put a drawer in place of the input (another one open is closed first). */
  openDrawer(d: InkDrawer): void {
    if (this.drawer) this.closeDrawer();
    this.drawer = d;
    this.drawerAt = Math.max(0, Math.min(Math.floor(d.start ?? 0), d.items().length - 1));
    this.drawerTop = 0;
    this.completions = null;
    this.schedule();
  }

  /** Close the drawer, if one is open; the input comes back. */
  closeDrawer(): void {
    const d = this.drawer;
    if (!d) return;
    this.drawer = null;
    this.schedule();
    try { d.closed?.(); } catch { /* the drawer is closed either way */ }
  }

  /** Whether a drawer is open. */
  get drawerOpen(): boolean { return !!this.drawer; }

  get typing(): boolean { return !!this.editor.line || !!this.ask.drafting?.().length; }

  fill(text: string): void {
    if (this.drawer) this.closeDrawer();
    const e = this.editor;
    e.line = text;
    e.cursor = text.length;
    this.schedule();
  }

  bell(): void {
    try { this.o.stdout.write('\u0007'); } catch { /* no bell */ }
  }

  /** Put `text` in the box and send it, as if typed and Enter pressed (a row taken from a drawer). */
  submit(text: string): void {
    if (this.drawer) this.closeDrawer();
    const e = this.editor;
    e.line = text;
    e.cursor = text.length;
    this.key('\r', { name: 'return' });
  }

  /** The drawer's keys: its own first (InkDrawer.key); ↑↓ move, Enter takes the row, Esc and Ctrl-C close it. */
  private drawerKey(s: string | undefined, key: Key): void {
    const d = this.drawer!;
    if (d.key && !(key.ctrl && key.name === 'c') && key.name !== 'escape') {
      let r: boolean | { at: number } = false;
      try { r = d.key(s, key, this.drawerAt); } catch { r = true; }
      if (r) {
        if (typeof r === 'object') this.drawerAt = Math.max(0, r.at);
        this.schedule();
        return;
      }
    }
    const n = d.items().length;
    if (key.name === 'escape' || (key.ctrl && key.name === 'c')) { this.closeDrawer(); return; }
    if (key.name === 'tab' && !key.ctrl && n) this.drawerAt = key.shift ? (this.drawerAt <= 0 ? n - 1 : this.drawerAt - 1) : (this.drawerAt + 1) % n;
    else if (key.name === 'up' || (key.ctrl && key.name === 'p')) this.drawerAt = Math.max(0, this.drawerAt - 1);
    else if (key.name === 'down' || (key.ctrl && key.name === 'n')) this.drawerAt = Math.min(Math.max(0, n - 1), this.drawerAt + 1);
    else if ((key.name === 'return' || key.name === 'enter') && n) { try { d.pick(Math.min(this.drawerAt, n - 1)); } catch { /* the drawer says what went wrong */ } }
    this.schedule();
  }

  /** A chat turn's view. `steers`: Enter puts a message into the turn. */
  turn(o: { steered?: () => readonly string[]; steers?: boolean; next?: () => readonly string[] } = {}): InkTurn {
    this.turnView?.end();
    const t = new InkTurn(this, o.steered ?? (() => []), !!o.steers, o.next ?? (() => []));
    this.turnView = t;
    this.completions = null;
    this.schedule();
    return t;
  }

  /** @internal */
  endTurn(t: InkTurn): void {
    if (this.turnView === t) this.turnView = null;
    this.endReply();
    // Tab's candidates were for what was typed during the turn.
    this.completions = null;
    this.schedule();
  }

  /** @internal */
  summarize(labels: readonly string[]): string {
    try { return this.o.summarize(labels); } catch { return ''; }
  }

  /** Ask a secret: what is typed shows as `*` and stays out of the history. */
  async secret<T>(run: () => Promise<T>): Promise<T> {
    this.masked = true;
    this.editor.noHistory = true;
    this.schedule();
    try {
      return await run();
    } finally {
      this.masked = false;
      this.editor.noHistory = false;
      this.schedule();
    }
  }

  /** Something the region shows changed. */
  refresh(): void { this.schedule(); }

  private echo(kind: string, q: string, text: string): void {
    // A bare Enter at the message prompt (a refresh) leaves no line behind.
    if (kind === 'message') { if (text.trim()) this.owner(text); return; }
    this.questionLine(q, this.masked ? '*'.repeat([...text].length) : text);
  }

  private questionLine(q: string, text: string): void {
    this.breakTail();
    this.sysWrite(`${cleanStream(q.replace(/^\n+/, ''))}${cleanStream(text)}\n`);
    this.schedule();
  }

  // ── keys ──

  /** One key of the session (the shell routes every keypress here while the view is up). */
  key(s: string | undefined, key: Key = {}): void {
    if (this.closing) return;
    // An open drawer takes every key.
    if (this.drawer) { this.drawerKey(s, key); return; }
    if (key.ctrl && !key.meta && key.name === 'o' && this.o.onFiles) { this.o.onFiles(); this.schedule(); return; }
    if (key.ctrl && !key.meta && key.name === 't') {
      this.toolDetail = !this.toolDetail;
      this.note(this.toolDetail ? '(tool calls in full from here: what each returned — Ctrl-T for one line each)' : '(tool calls one line each from here — Ctrl-T for what each returned)');
      this.schedule();
      return;
    }
    const e = this.editor;
    const plain = !key.ctrl && !key.meta && !key.shift;
    // The candidates listed under the box (they follow what is typed, see
    // refreshList): ↑↓, Tab and Shift-Tab choose one; Enter takes it, and
    // enters the line when the candidate is whole (no space after it); Esc
    // closes the list until the line changes. With none chosen, Enter enters
    // the line as typed and Tab completes as readline does, then chooses the
    // first. (A lone Esc comes with `meta` set: readline's decoding.)
    if (this.completions && !e.pasting && (!key.meta || key.name === 'escape')) {
      const n = this.completions.length;
      const tab = key.name === 'tab' && !key.ctrl;
      const back = key.name === 'up' || (key.ctrl && key.name === 'p') || (tab && !!key.shift);
      const fwd = key.name === 'down' || (key.ctrl && key.name === 'n') || (tab && !key.shift && this.compAt >= 0);
      if (back || fwd) {
        this.compAt = back ? (this.compAt <= 0 ? n - 1 : this.compAt - 1) : (this.compAt + 1) % n;
        this.schedule();
        return;
      }
      const enter = key.name === 'return' || key.name === 'enter';
      if (enter && this.compAt >= 0) {
        const pick = this.completions[this.compAt];
        this.completions = null;
        this.compAt = -1;
        e.replaceBefore(Math.min(this.compSub.length, e.cursor), pick);
        if (enter && !pick.endsWith(' ')) { this.key('\r', { name: 'return' }); return; }
        this.refreshList();
        this.schedule();
        return;
      }
      if (key.name === 'escape') { this.completions = null; this.compAt = -1; this.listOff = e.line; this.schedule(); return; }
    }
    const lineWas = e.line;
    const cursorWas = e.cursor;
    if (key.name === 'paste-start') this.pasteFrom = e.cursor;
    if (key.ctrl && key.name === 'c') {
      this.completions = null;
      this.compAt = -1;
      e.emit('keypress', s, key);
      this.o.onInterrupt();
      this.schedule();
      return;
    }
    if (key.name === 'tab' && !e.pasting && !key.ctrl && !key.meta) {
      // During a turn Tab queues what is typed for the next turn, unless it
      // is a command, which it completes as at the prompt.
      const command = e.line.trimStart().startsWith('/') && !this.ask.drafting?.().length;
      if (this.turnView && !command) this.ask.queueEdit?.();
      else {
        this.complete();
        // Nothing to fill in, the candidates already listed: Tab chooses the first.
        if (e.line === lineWas && this.completions) this.compAt = 0;
      }
    } else if (key.name === 'backspace' && plain && !e.pasting && e.cursor === 0 && this.ask.unwind?.()) {
      // The line before comes back, joined.
    } else if (key.ctrl && !key.meta && key.name === 'u' && !e.pasting && this.ask.drafting?.().length && this.ask.clearBox?.()) {
      // Ctrl-U on a message of several lines: all of it goes, not only this line.
    } else if (key.name === 'up' && plain && !e.pasting && !this.ask.waiting?.() && e.line === ''
      && !this.ask.drafting?.().length && (this.ask.queued?.().length || this.ask.held?.count())) {
      // ↑ on an empty line while the shell is busy: the newest queued entry, back to edit.
      this.ask.recall?.();
    } else {
      e.handle(s, key);
    }
    // A paste ended (a file dragged in comes as one): the paths in what it put in, to tokens.
    if (key.name === 'paste-end') this.chipFiles(this.pasteFrom <= e.cursor ? this.pasteFrom : 0, e.cursor);
    else if (typeof s === 'string' && s.length > 1 && !key.name && !e.pasting && e.cursor > cursorWas) this.chipFiles(cursorWas, e.cursor);
    // The candidates follow what is typed; ↑↓ that walk the history close them
    // (a line recalled is no word being typed).
    if (key.name === 'up' || key.name === 'down') { this.completions = null; this.compAt = -1; }
    else if (key.name !== 'tab' && (e.line !== lineWas || e.cursor !== cursorWas)) this.refreshList();
    e.emit('keypress', s, key);
    if (key.name === 'escape') this.o.onEscape();
    this.schedule();
  }

  /**
   * The local files in the line as tokens, as Claude Code shows them: a path
   * that names an image `[Image #N]`, another file `[File #N]`, N counting
   * up through the view's life; the editor keeps each path as it came and
   * puts it back when the line is entered (InkEditor.expand). Only in what
   * a paste put in, the line from `from` to `to`: a path typed by hand stays
   * as typed.
   */
  private chipFiles(from: number, to: number): void {
    const e = this.editor;
    const seg = e.line.slice(from, to);
    if (!this.o.dropped || !seg.trim()) return;
    let parts: Array<string | { path: string; raw: string }>;
    try { parts = this.o.dropped(seg); } catch { return; }
    if (!parts.some((p) => typeof p !== 'string')) return;
    const put = parts.map((p) => {
      if (typeof p === 'string') return p;
      const tok = `[${IMAGE_FILE.test(p.path) ? 'Image' : 'File'} #${++this.chipN}]`;
      e.chips.set(tok, { raw: p.raw, path: p.path });
      return tok;
    }).join('');
    const atEnd = e.cursor === to;
    e.line = e.line.slice(0, from) + put + e.line.slice(to);
    e.cursor = atEnd ? from + put.length : Math.min(e.cursor, e.line.length);
  }

  /** `text` with each file's path, as it came, as its token. */
  private chipped(text: string): string {
    let t = text;
    for (const [tok, c] of this.editor.chips) if (t.includes(c.raw)) t = t.split(c.raw).join(tok);
    return t;
  }

  /** The owner's text as the transcript shows it: each file's path as its token, then ownerText. */
  private shownOwner(text: string): string {
    const t = this.chipped(text);
    try { return this.o.ownerText?.(t) ?? t; } catch { return t; }
  }

  /**
   * The candidates for the word being typed, listed under the box as it is
   * typed (none chosen: Enter still enters what was typed): the shell's
   * completer's, those that start with that word, and not when the one left
   * is the word itself. Not on an empty line, at a question, in a message of
   * several lines, during a paste, or on the line Esc closed them on.
   */
  private refreshList(): void {
    const e = this.editor;
    const w = this.ask.waiting?.();
    const before = e.line.slice(0, e.cursor);
    this.compAt = -1;
    if (this.listOff !== null && this.listOff !== e.line) this.listOff = null;
    if (!before.trim() || e.pasting || this.masked || (w && w.kind !== 'message') || this.ask.drafting?.().length || this.listOff !== null) { this.completions = null; return; }
    let hits: string[];
    let sub: string;
    try { [hits, sub] = this.o.complete(before); } catch { this.completions = null; return; }
    sub = sub ?? '';
    hits = (hits ?? []).filter((c) => !!c && c.startsWith(sub));
    if (!hits.length || hits.every((c) => c.trimEnd() === sub.trimEnd())) { this.completions = null; return; }
    this.completions = hits;
    this.compSub = sub;
  }

  // As readline: the candidates' common start is filled in; when it adds
  // nothing, the candidates are listed under the box.
  private complete(): void {
    const e = this.editor;
    const r = completeAt(e.line, e.cursor, (before) => this.o.complete(before));
    if (r.line !== e.line) e.replaceBefore(e.cursor, r.line.slice(0, r.cursor));
    if (r.list) {
      // What each candidate replaces: the part of the word typed so far; only
      // the candidates that start with it (readline's list shows them all).
      try { this.compSub = this.o.complete(e.line.slice(0, e.cursor))[1] ?? ''; } catch { this.compSub = ''; }
      const fit = r.list.filter((c) => !!c && c.startsWith(this.compSub));
      this.completions = fit.length ? fit : null;
      this.compAt = -1;
    }
  }

  // ── frames ──

  /** @internal Redraw at the next frame. */
  schedule(): void {
    if (this.done) {
      const t = this.pending + this.tail;
      this.pending = '';
      this.tail = '';
      if (t) this.o.stdout.write(t);
      return;
    }
    if (this.timer || !this.inst || this.hidden) return;
    const wait = Math.max(0, this.lastFrame + this.frameMs - Date.now());
    this.timer = setTimeout(() => this.frame(), wait);
  }

  /** Resolves once nothing is due: what was pending is on the screen, no
   *  frame waits, and a frame's time has passed (Ink's own 32 ms window), so
   *  the screen is the last frame (tests). */
  async settle(): Promise<void> {
    for (let i = 0; i < 25; i++) {
      if (this.timer) await new Promise<void>((r) => this.settled.push(r));
      await new Promise((r) => setTimeout(r, this.frameMs));
      if (!this.timer) return;
    }
  }

  private frame(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (!this.inst) return;
    this.lastFrame = Date.now();
    const { tree, commit } = this.layout();
    const body = this.pending + commit;
    const text = this.lead + body;
    // The transcript of this screen, for a redraw after a resize (a new screen starts it again).
    if (this.lead) this.screenText = '';
    if (body) this.screenText = (this.screenText + body).slice(-SCREEN_TEXT_MAX);
    if (!this.sizeWas.cols) this.sizeWas = { cols: this.o.stdout.columns || 80, rows: this.o.stdout.rows || 24 };
    if (body) this.lastBlank = body === '\n' || /\n\n$/.test(body);
    this.lead = '';
    this.pending = '';
    try {
      this.inst.rerender(tree);
      if (text) (this.writeOut ?? ((t: string) => this.o.stdout.write(t)))(text);
    } catch {
      // Ink failed to draw: the text still reaches the terminal.
      if (text) this.o.stdout.write(text);
    }
    for (const r of this.settled.splice(0)) r();
  }

  private tree(rows: El[] = []): El {
    return this.h(this.o.lib.ink.Box, { flexDirection: 'column' }, this.h(this.Grab), ...rows);
  }

  private text(props: Props, ...children: unknown[]): El {
    const p: Record<string, unknown> = { ...(props ?? {}) };
    if (!this.colors) for (const k of ['color', 'backgroundColor', 'dimColor']) delete p[k];
    return this.h(this.o.lib.ink.Text, p, ...children);
  }

  /** The region's rows, bottom part first measured, and the tail rows that no longer fit (to the transcript). */
  private layout(): { tree: El; commit: string } {
    if (this.hidden) {
      // Closing: the shell's line being written ends, under `⎿` as the rest.
      if (this.tail) this.sysWrite(`${this.tail}\n`);
      this.tail = '';
      return { tree: this.tree(), commit: '' };
    }
    const cols = Math.max(20, (this.o.stdout.columns || 80) - 1);
    const height = Math.max(MIN_ROWS, this.o.stdout.rows || 24);
    const turn = this.turnView;
    const w = this.ask.waiting?.() ?? null;

    // What was sent during the turn and waits: inserted into it (for the
    // agent to read at its next step), or for the next turn.
    const waiting: Array<{ text: string; how: string }> = [
      ...(turn ? turn.steered().map((text) => ({ text, how: WAITING_AGENT })) : []),
      ...(this.ask.queued?.() ?? []).map((q) => ({ text: q.text, how: WAITING_TURN })),
      // Taken by the agent as a new message: it waits for its own turn.
      ...(turn ? turn.next().map((text) => ({ text, how: WAITING_TURN })) : []),
    ];
    const shownWaiting = waiting.length > 4 ? [...waiting.slice(0, 3), { text: '', how: `… and ${waiting.length - 3} more` }] : waiting;
    const named = (t: string): string => this.shownOwner(t);
    let waitRows = shownWaiting.map(({ text, how }) => {
      if (!text) return this.text({ dimColor: true }, `  ${how}`);
      const main = fitRow(`${INK_PROMPT}${cleanCell(oneLine(named(text)))} `, Math.max(8, cols - how.length - 2));
      return this.text(null, this.text({ backgroundColor: 'gray' }, main), this.text({ dimColor: true }, ` ${how}`));
    });

    // The agent's card, pinned above the input when the session has one: the
    // counts go on it then, the session's name after the agent's.
    const card = this.context.card?.() ?? null;
    const session = card ? cleanCell(this.context.session?.() ?? '') : '';
    // The status row: what the agent does (or what is awaited), and what waits for the owner.
    const counts = this.context.counts();
    const left = turn ? turn.statusLine() : this.waitStatus;
    const rowCounts = card ? '' : counts;
    let statusRow: El | null = null;
    if (left || rowCounts) {
      const room = Math.max(4, cols - (rowCounts ? width(rowCounts) + 2 : 0));
      // The spinner and what the agent does, in the accent colour; the times after them dim.
      const shown = left ? fitRow(left, room) : '';
      const m = turn ? /^(\S+ [^(]*…)([\s\S]*)$/.exec(shown) : null;
      statusRow = this.h(this.o.lib.ink.Box, { width: cols, justifyContent: 'space-between' },
        m ? this.text(null, this.text({ color: 'magenta' }, m[1]), this.text({ dimColor: true }, m[2])) : this.text(null, shown),
        this.text({ color: 'yellow' }, rowCounts ? fitRow(rowCounts, cols - 1) : ''));
    }
    let cardRows: El[] = card ? this.cardRows(card, session, counts, cols) : [];
    let planText: readonly string[] = [];
    try { planText = this.planText ? this.planText() : []; } catch { planText = []; }
    let planRows: El[] = planText.map((l, i) => this.text(i === 0 ? { dimColor: true } : null, fitRow(cleanCell(l), cols)));

    // The input: the message's earlier lines, then the line with the cursor.
    const draft = this.ask.drafting?.() ?? [];
    const asking = w && w.kind !== 'message';
    const first = asking ? cleanCell(w!.q.replace(/^\n+/, '')).trimStart() : INK_PROMPT;
    let draftShown = draft.length > 4 ? [draft[0], `(${draft.length - 3} more lines)`, ...draft.slice(-2)] : draft;
    const lineRows = this.lineRows(draft.length ? '  ' : first, cols, Math.max(1, height - 14));

    const back = !w && waiting.some((x) => x.how === WAITING_TURN) ? ' · ↑ edits queued' : '';
    // Esc first: on a narrow screen what is cut is the end.
    const hint = this.completions
      ? (this.compAt >= 0 ? 'Enter takes it · Esc closes' : '↑↓ chooses · Esc closes')
      : turn
      ? `Esc stops · ${turn.steers ? 'Enter steers · Tab queues' : 'Enter queues'}${back}`
      : asking ? 'Esc cancels' : w ? (this.context.keys?.() || 'Tab completes · /help') : back.slice(3);
    // While a wait is on the status row (a start, a reset), it says the phase.
    const state = this.waitStatus ? '' : this.context.state?.() ?? '';
    // With the card up it says who the agent is, the session and how it
    // stands; the footer, the keys alone (a blank row while none apply, so the
    // region keeps its height).
    const footer = (card ? [hint] : [this.context.agent(), state, hint]).filter(Boolean).join(' · ');
    // Files waiting: a badge at its right, as Claude Code shows its background tasks.
    const files = this.context.files?.() ?? 0;
    const badge = files > 0 ? ` ⇣ ${files} ` : '';
    const keysRoom = Math.max(4, cols - (badge ? width(badge) + 1 : 0));
    let footerRow: El | null = badge
      ? this.h(this.o.lib.ink.Box, { width: cols, justifyContent: 'space-between' },
        this.text({ dimColor: true }, footer ? fitRow(`${footer} · Ctrl-O files`, keysRoom) : ' '),
        this.text({ backgroundColor: 'magenta', color: 'white' }, badge))
      : footer || card ? this.text({ dimColor: true }, footer ? fitRow(footer, cols) : ' ') : null;
    let compRows: El[] = this.completions ? this.candidateRows(this.completions, cols, this.compAt) : [];
    const rule = this.text({ dimColor: true }, '─'.repeat(cols));
    // An open drawer stands in for the input and its rules.
    const drawerRows = this.drawer ? this.drawerRows(this.drawer, cols, Math.max(1, Math.min(DRAWER_ROWS, height - 10))) : null;
    if (drawerRows) compRows = [];
    const count = (): number => cardRows.length + planRows.length + waitRows.length + (statusRow ? 1 : 0) + (drawerRows ? drawerRows.length : 2 + draftShown.length + lineRows.length) + (footerRow ? 1 : 0) + compRows.length;
    // A short screen: the least needed goes first, so the region stays below the screen's height.
    const budget = height - 2;
    if (count() > budget) planRows = planRows.slice(0, 2);
    if (count() > budget) planRows = [];
    if (count() > budget) compRows = compRows.slice(0, 1);
    if (count() > budget) compRows = [];
    if (count() > budget) waitRows = waitRows.slice(-1);
    if (count() > budget) draftShown = draftShown.length ? [`(${draft.length} earlier lines)`] : [];
    if (card && count() > budget) cardRows = [this.cardLine(card, session, counts, cols)];
    if (count() > budget) footerRow = null;
    if (count() > budget) statusRow = null;
    if (count() > budget) cardRows = [];
    const inputRows: El[] = [
      ...draftShown.map((d, i) => this.text(null, fitRow(`${i === 0 ? first : '  '}${cleanCell(this.chipped(d))}`, cols))),
      ...lineRows,
    ];
    const below: El[] = [
      ...cardRows,
      ...planRows,
      ...waitRows,
      ...(statusRow ? [statusRow] : []),
      ...(drawerRows ?? [rule, ...inputRows, rule]),
      ...(footerRow ? [footerRow] : []),
      ...compRows,
    ];

    // The tail in what is left of the screen, wrapped between words; past
    // that, its first rows go to the transcript as they are shown.
    let commit = '';
    const room = Math.max(0, height - 1 - below.length);
    let tailRows: string[];
    if (this.md) {
      // The reply's unfinished line drawn as it stands, a table being held
      // above it; taller than the room, the table is drawn for good, then the
      // line's first rows go to the transcript and the rest goes on under them.
      let held = this.md.held();
      let part = this.mdLine ? this.md.partial(this.mdLine) : { rows: [], hang: 0 };
      if (held.length && held.length + part.rows.length > room) {
        commit += this.md.end().map((r) => `${r}\n`).join('');
        held = [];
        part = this.mdLine ? this.md.partial(this.mdLine) : { rows: [], hang: 0 };
      }
      if (part.rows.length > room) {
        const k = part.rows.length - room;
        commit += part.rows.slice(0, k).map((r) => `${r.text}\n`).join('');
        this.mdLine = this.mdLine.slice(part.rows[k - 1].end).replace(/^ +/, '');
        this.md.cut(part.hang);
        part = { rows: part.rows.slice(k), hang: part.hang };
      }
      tailRows = [...held, ...part.rows.map((r) => r.text)];
    } else {
      // The shell's line being written, laid out as it will be under `⎿`.
      let wrapped = this.tail ? wrapRows(this.tail, Math.max(20, cols - SYS_INDENT.length)) : [];
      if (wrapped.length > room) {
        const head = wrapped.slice(0, wrapped.length - room);
        this.sysWrite(head.map((r) => `${r.text}\n`).join(''), false);
        this.tail = this.tail.slice(head[head.length - 1].end);
        wrapped = wrapped.slice(head.length);
      }
      tailRows = wrapped.map((r, i) => `${i === 0 && !(this.sysOn && !this.sysFirst) ? SYS_MARK : SYS_INDENT}${r.text}`);
    }
    const rows = [...tailRows.map((t) => this.text(null, t)), ...below];

    // At the foot of the screen: the text this frame writes moves the region
    // down by its rows; blank rows at its top fill what is left above the
    // cursor's row, the screen's last. Taller than that, the screen scrolls
    // and the region ends at the foot by itself.
    let pad = 0;
    if (this.top !== null) {
      const at = this.top + textRows(this.pending + commit, this.o.stdout.columns || 80);
      pad = Math.max(0, height - 1 - at - rows.length);
      this.top = Math.max(0, Math.min(at, height - 1 - rows.length - pad));
    }
    return { tree: this.tree([...(pad ? [this.h(this.o.lib.ink.Box, { height: pad })] : []), ...rows]), commit };
  }

  /** The drawer as rows: a frame with its title and keys on the top edge, at most `max` rows of it (the chosen one highlighted, scrolled into view), its note on the bottom edge. */
  private drawerRows(d: InkDrawer, cols: number, max: number): El[] {
    const dim = { dimColor: true };
    const inner = cols - 4;
    const items = d.items();
    if (this.drawerAt > items.length - 1) this.drawerAt = Math.max(0, items.length - 1);
    if (this.drawerAt < this.drawerTop) this.drawerTop = this.drawerAt;
    if (this.drawerAt >= this.drawerTop + max) this.drawerTop = this.drawerAt - max + 1;
    this.drawerTop = Math.max(0, Math.min(this.drawerTop, Math.max(0, items.length - max)));
    const edge = (left: string, right: string, open: string, close: string): El => {
      let l = cleanCell(left);
      const r = right ? ` ${cleanCell(right)} ` : '';
      const room = Math.max(4, cols - width(r) - width(open) - width(close) - 3);
      if (width(l) > room) l = fitRow(l, room);
      const lead = l ? `${open}─ ` : `${open}─`;
      const fill = Math.max(1, cols - width(lead) - width(l) - (l ? 1 : 0) - width(r) - width(close));
      return this.text(null, this.text(dim, lead), this.text({ bold: true }, l), this.text(dim, `${l ? ' ' : ''}${'─'.repeat(fill)}`), r ? this.text(dim, r) : '', this.text(dim, close));
    };
    const rows: El[] = [edge(d.title, d.hint, '╭', '╮')];
    if (d.header) {
      let h = '';
      try { h = fitRow(cleanCell(d.header(inner)), inner); } catch { /* none */ }
      rows.push(this.text(null, this.text(dim, '│ '), this.text({ bold: true }, h), ' '.repeat(Math.max(0, inner - width(h))), this.text(dim, ' │')));
    }
    if (!items.length && d.empty !== '') {
      const t = fitRow(cleanCell(d.empty ?? '(nothing here)'), inner);
      rows.push(this.text(null, this.text(dim, '│ '), this.text(dim, t), ' '.repeat(Math.max(0, inner - width(t))), this.text(dim, ' │')));
    }
    items.slice(this.drawerTop, this.drawerTop + max).forEach((it, k) => {
      const i = this.drawerTop + k;
      const chosen = i === this.drawerAt;
      const detail = it.detail ? cleanCell(it.detail) : '';
      const room = Math.max(4, inner - 2 - (detail ? width(detail) + 2 : 0));
      const label = fitRow(cleanCell(it.label), room);
      const body = `${chosen ? '▸ ' : '  '}${label}${' '.repeat(Math.max(0, inner - 2 - width(label) - width(detail)))}${detail}`;
      rows.push(this.text(null, this.text(dim, '│ '), this.text(chosen ? { inverse: true } : null, fitRow(body, inner)), ' '.repeat(Math.max(0, inner - width(body))), this.text(dim, ' │')));
    });
    const more = items.length > max ? `${this.drawerTop + 1}–${Math.min(items.length, this.drawerTop + max)} of ${items.length}` : '';
    const note = [d.note?.() ?? '', more].filter(Boolean).join(' · ');
    rows.push(edge(note, '', '╰', '╯'));
    return rows;
  }

  /**
   * The agent's card as rows: a frame with the agent, the session and the
   * agent's status on the top edge, the money and the counts in it, then what
   * needs the owner. Every row is `cols` wide, so the region's height stays
   * known. Too long a top edge cuts the agent's name first: the session's is
   * kept, cut only past half the room.
   */
  private cardRows(card: InkCard, session: string, counts: string, cols: number): El[] {
    const dim = { dimColor: true };
    const inner = cols - 4;
    let status = cleanCell(card.status);
    if (width(status) > cols - 20) status = fitRow(status, Math.max(4, cols - 20));
    const right = ` ● ${status} ─╮`;
    // `╭─ ` before the title, a space and at least one `─` after it.
    const roomForTitle = Math.max(4, cols - width(right) - 5);
    let title = cleanCell(card.title);
    let sess = session;
    if (sess && width(sess) > Math.max(4, Math.floor(roomForTitle / 2) - 3)) sess = fitRow(sess, Math.max(4, Math.floor(roomForTitle / 2) - 3));
    const titleRoom = sess ? Math.max(4, roomForTitle - width(sess) - 3) : roomForTitle;
    if (width(title) > titleRoom) title = fitRow(title, titleRoom);
    const named = sess ? `${title} · ${sess}` : title;
    const fill = Math.max(1, cols - width(`╭─ ${named} `) - width(right));
    const top = this.text(null,
      this.text(dim, '╭─ '), this.text({ bold: true }, title), ...(sess ? [this.text(dim, ' · '), sess] : []), this.text(dim, ` ${'─'.repeat(fill)}`),
      this.text({ color: CARD_TONE[card.tone] }, ' ●'), ` ${status}`, this.text(dim, ' ─╮'));
    const row = (parts: unknown[], used: number): El => this.text(null, this.text(dim, '│ '), ...parts, ' '.repeat(Math.max(0, inner - used)), this.text(dim, ' │'));
    const money = cleanCell(card.money);
    let moneyRow: El;
    if (counts && width(money) + 2 + width(counts) <= inner) {
      moneyRow = row([money, ' '.repeat(inner - width(money) - width(counts)), this.text({ color: 'yellow' }, counts)], inner);
    } else {
      const t = fitRow(counts ? `${money} · ${counts}` : money, inner);
      moneyRow = row([t], width(t));
    }
    const asks = (card.asks ?? []).map((a) => cleanCell(a)).filter(Boolean);
    const asksShown = asks.length > CARD_ALERTS ? [...asks.slice(0, CARD_ALERTS - 1), `… and ${asks.length - CARD_ALERTS + 1} more — /answer takes the oldest`] : asks;
    const askRows = asksShown.map((a) => {
      const t = fitRow(`◆ ${a}`, inner);
      return row([this.text({ color: 'magenta', bold: true }, t)], width(t));
    });
    const alerts = card.alerts.map((a) => cleanCell(a)).filter(Boolean);
    const shown = alerts.length > CARD_ALERTS ? [...alerts.slice(0, CARD_ALERTS - 1), `… and ${alerts.length - CARD_ALERTS + 1} more`] : alerts;
    const alertRows = shown.map((a) => {
      const t = fitRow(`⚠ ${a}`, inner);
      return row([this.text({ color: 'yellow' }, t)], width(t));
    });
    return [top, moneyRow, ...askRows, ...alertRows, this.text(dim, `╰${'─'.repeat(cols - 2)}╯`)];
  }

  /** The card in one row, for a short screen. */
  private cardLine(card: InkCard, session: string, counts: string, cols: number): El {
    const parts = [card.title, session, card.status, card.money, ...(card.asks?.length ? [`◆ ${card.asks[0]}`] : []), ...(card.alerts.length ? [`⚠ ${card.alerts[0]}`] : []), ...(counts ? [counts] : [])]
      .map((p) => cleanCell(p)).filter(Boolean);
    return this.text(null, this.text({ color: CARD_TONE[card.tone] }, '● '), fitRow(parts.join(' · '), cols - 2));
  }

  /**
   * Tab's candidates in columns, at most three rows; when more than fit, the
   * last cell says how many are not shown. `at`: the one chosen with ↑↓,
   * inverted, its page shown.
   */
  private candidateRows(list: readonly string[], cols: number, at = -1): El[] {
    const items = list.map((c) => fitRow(cleanCell(c) || ' ', cols));
    const colW = Math.min(cols, Math.max(...items.map(width)) + 2);
    const per = Math.max(1, Math.floor(cols / colW));
    const over = items.length > per * 3;
    const page = over ? Math.max(1, per * 3 - 1) : items.length;
    const start = at >= 0 ? Math.floor(at / page) * page : 0;
    const win = items.slice(start, start + page);
    const dim = { dimColor: true };
    const rows: Array<Array<{ text: string; hi: boolean }>> = [];
    win.forEach((c, k) => { (rows[Math.floor(k / per)] ??= []).push({ text: c, hi: start + k === at }); });
    if (over) (rows[Math.min(2, Math.floor(win.length / per))] ??= []).push({ text: `… +${items.length - win.length} more`, hi: false });
    return rows.map((cells) => {
      let used = 0;
      const parts: El[] = [];
      cells.forEach((c, k) => {
        const last = k === cells.length - 1;
        const t = fitRow(c.text, Math.max(1, cols - used));
        const pad = last ? '' : ' '.repeat(Math.max(0, Math.min(colW, cols - used) - width(t)));
        if (used >= cols) return;
        parts.push(c.hi ? this.text({ inverse: true }, t) : this.text(dim, t));
        if (pad) parts.push(this.text(dim, pad));
        used += width(t) + pad.length;
      });
      return this.text(null, ...parts);
    });
  }

  /** The line being edited after `prefix`, in rows, the cursor inverted; at most `max` rows, around the cursor. */
  private lineRows(prefix: string, cols: number, max: number): El[] {
    const e = this.editor;
    // The owner's own text, one display unit per UTF-16 unit, so the cursor's offset holds.
    // eslint-disable-next-line no-control-regex
    const safe = (t: string): string => t.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\p{Cf}/gu, (m) => ' '.repeat(m.length));
    const pre = cleanCell(prefix);
    const disp = pre + (this.masked ? '*'.repeat([...e.line].length) : safe(e.line));
    const at = pre.length + (this.masked ? [...e.line.slice(0, e.cursor)].length : e.cursor);
    const rows: Array<{ start: number; end: number }> = [];
    const row = (end: number): void => { rows.push({ start: rows[rows.length - 1]?.end ?? 0, end }); };
    // A question wider than the terminal breaks between its words, what is typed where the row is full.
    let asked = 0;
    while (width(pre.slice(asked)) > cols) {
      const full = asked + splitRows(pre.slice(asked), cols)[0].end;
      const gap = pre.lastIndexOf(' ', full - 1) + 1;
      asked = gap > asked ? gap : full;
      row(asked);
    }
    for (const r of splitRows(disp.slice(asked), cols)) row(asked + r.end);
    const last = rows[rows.length - 1];
    if (at >= disp.length && width(disp.slice(last.start)) + 1 > cols) rows.push({ start: disp.length, end: disp.length });
    let cur = rows.findIndex((r) => at >= r.start && at < r.end);
    if (cur < 0) cur = rows.length - 1;
    const from = Math.max(0, Math.min(cur - max + 1, rows.length - max));
    const word = /^\S+/.exec(e.line)?.[0] ?? '';
    const known = this.colors && !this.masked && prefix === INK_PROMPT && !!word && (this.context.commands?.() ?? []).some((c) => c.trim() === word);
    const hs = known ? pre.length : -1;
    const he = known ? pre.length + word.length : -1;
    const part = (a: number, b: number): Array<El | string> => {
      if (a >= b) return [];
      if (he <= a || hs >= b) return [disp.slice(a, b)];
      return [
        ...(a < hs ? [disp.slice(a, hs)] : []),
        this.text({ color: 'cyan', bold: true }, disp.slice(Math.max(a, hs), Math.min(b, he))),
        ...(he < b ? [disp.slice(he, b)] : []),
      ];
    };
    return rows.slice(from, from + max).map((r, i) => {
      if (from + i !== cur) return this.text(null, ...part(r.start, r.end));
      const ch = at < disp.length ? String.fromCodePoint(disp.codePointAt(at)!) : ' ';
      return this.text(null, ...part(r.start, at), this.h(this.o.lib.ink.Text, { inverse: true }, ch), ...part(at + ch.length, r.end));
    });
  }

  // ── leaving ──

  /** Take the region off the screen now, without waiting for a frame (the process is ending). */
  closeNow(): void {
    if (this.done || !this.inst) return;
    this.closing = true;
    this.endReply();
    this.hidden = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.o.stdout.off('resize', this.onResize);
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    try {
      this.inst.clear();
      if (this.tail) this.sysWrite(`${this.tail}\n`);
      if (this.pending) this.o.stdout.write(this.pending);
      this.pending = '';
      this.tail = '';
      this.inst.unmount();
    } catch { /* the process is ending */ }
    this.inst = null;
    this.done = true;
  }

  /** Take the region off the screen and give the terminal back; what is pending is written first. */
  async close(): Promise<void> {
    if (this.closing) return;
    this.closing = true;
    this.turnView?.end();
    this.endReply();
    this.o.stdout.off('resize', this.onResize);
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    if (!this.inst) { this.done = true; this.schedule(); return; }
    // No other frame from here: the last one hides the region and writes
    // what is pending, drawn at once (more than Ink's 32 ms after the one
    // before), so unmounting has nothing left to draw.
    this.hidden = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const wait = this.lastFrame + this.frameMs - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    this.frame();
    try {
      this.inst.clear();
      this.inst.unmount();
    } catch { /* the terminal is the shell's again either way */ }
    this.inst = null;
    this.done = true;
  }
}

/**
 * A chat turn under the Ink view: the reply goes to the transcript as
 * Markdown after `⏺ ` (its unfinished line drawn just above the region), the
 * status row says what the agent does, and each tool call goes to the
 * transcript once its result comes, `⏺ name(…)` with the result under `⎿`
 * (0g-harness says which call a result is of). Tool calls a framework reports
 * by name alone become one dim line when the turn ends.
 */
export class InkTurn implements TurnView {
  readonly live = true;
  /** Added to the status line's time (interactive.ts paintStatus). */
  readonly stopHint = ' · Esc to stop';
  private statusText: string | null = null;
  /** Every activity label of the turn (the status row's summary). */
  private labels: string[] = [];
  /** Tool calls reported by name alone (the dim line at the end). */
  private unshown: string[] = [];
  /** Tool calls under way, by id: written when their result comes. */
  private readonly calls = new Map<string, ToolCallView>();
  private group: (ToolCallView & { count: number }) | null = null;
  private stepCount = 0;
  private helpers = 0;
  private ended = false;
  private spin = 0;
  private readonly t0 = Date.now();
  /** This turn's word (turnWords.ts), and its output tokens so far. */
  readonly word = pickTurnWord();
  private tokenText = '';
  private readonly tick: ReturnType<typeof setInterval>;

  constructor(private readonly screen: InkScreen, readonly steered: () => readonly string[], readonly steers: boolean, readonly next: () => readonly string[] = () => []) {
    this.tick = setInterval(() => { this.spin++; screen.refresh(); }, 1000);
    this.tick.unref?.();
  }

  write(s: string): void {
    if (this.ended) return;
    const t = cleanStream(s);
    if (!t) return;
    this.flushGroup();
    this.screen.write(t);
  }

  /** The agent's text: Markdown after `⏺ ` (InkScreen.reply). */
  reply(s: string): void {
    if (this.ended) return;
    const t = cleanStream(s);
    if (!t) return;
    this.flushGroup();
    this.screen.reply(t);
  }

  note(text: string): void {
    if (this.ended) { this.screen.write(cleanStream(text)); return; }
    const t = cleanStream(text).replace(/^\n+/, '').replace(/\n+$/, '');
    if (!t) return;
    this.flushGroup();
    this.screen.note(t);
  }

  /** A line after what the reply has written so far: its line ends there. */
  after(text: string): void {
    if (this.ended) { this.screen.write(cleanStream(text)); return; }
    const t = cleanStream(text).replace(/^\n+/, '').replace(/\n+$/, '');
    if (t) this.screen.after(t);
  }

  /** Lines that came between the reply's text (TurnView.breaks). */
  get breaks(): number { return this.screen.breaks; }

  tokens(text: string): void {
    if (text === this.tokenText) return;
    this.tokenText = text;
    this.screen.refresh();
  }

  status(text: string | null): void {
    const t = text === null ? null : cleanCell(text);
    if (t === this.statusText) return;
    this.statusText = t;
    this.screen.refresh();
  }

  /** An activity label as the stream reports it ("tool/call bash", "thinking"), and what the agent says of it. */
  activity(label: string, detail?: AgentActivityDetail): void {
    if (this.ended) return;
    this.labels.push(label);
    const l = label.trim();
    const id = detail?.callId;
    if (id && /^tool\/call\b/.test(l)) {
      const tool = detail?.tool ?? /^tool\/call\s+(\S+)/.exec(l)?.[1];
      if (tool === 'subagent') this.helpers++;
      this.calls.set(id, { tool, args: detail?.arguments?.text });
    } else if (id && /^tool\/result\b/.test(l) && this.calls.has(id)) {
      const c = this.calls.get(id)!;
      this.calls.delete(id);
      this.stepCount++;
      this.written({ ...c, result: detail?.result ?? null });
    } else if (/^tool\/call\s+\S/.test(l) || /tool_execution_start\s*[—-]\s*\S/.test(l)) {
      this.unshown.push(label);
    }
    this.screen.refresh();
  }

  refresh(): void { this.screen.refresh(); }

  end(): void {
    if (this.ended) return;
    this.closeRun();
    this.ended = true;
    clearInterval(this.tick);
    this.screen.endTurn(this);
  }

  /** The status row's text: the turn's own status, or how long it has been replying. */
  statusLine(): string {
    if (this.statusText) return this.statusText;
    const summary = this.screen.summarize(this.labels);
    const steps = this.steps();
    return `${SPIN[this.spin % SPIN.length]} ${summary ? `${summary} · ` : ''}${this.word}… (${elapsedText(Date.now() - this.t0)}${steps ? ` · ${steps}` : ''}${this.tokenText ? ` · ${this.tokenText}` : ''}${this.stopHint})`;
  }

  private written(c: ToolCallView): void {
    if (this.screen.toolDetail || c.result?.is_error) {
      this.flushGroup();
      this.screen.toolCall(c);
      return;
    }
    if (this.group && this.group.tool === c.tool) {
      this.group = { ...c, count: this.group.count + 1 };
      return;
    }
    this.flushGroup();
    this.group = { ...c, count: 1 };
  }

  private flushGroup(): void {
    const g = this.group;
    this.group = null;
    if (g) this.screen.toolCall(g);
  }

  steps(): string {
    const parts = [this.stepCount ? `${this.stepCount} step${this.stepCount === 1 ? '' : 's'}` : '', this.helpers ? `${this.helpers} subagent${this.helpers === 1 ? '' : 's'}` : ''].filter(Boolean);
    return parts.join(' · ');
  }

  private closeRun(): void {
    this.flushGroup();
    // Calls whose result never came (the turn stopped): written without one.
    for (const c of this.calls.values()) this.screen.toolCall({ ...c, result: null });
    this.calls.clear();
    this.labels = [];
    if (!this.unshown.length) return;
    const sum = this.screen.summarize(this.unshown);
    this.unshown = [];
    if (sum) this.screen.dim(`· ${sum}`);
  }
}

/** Mount the view (throws when Ink cannot draw). */
export function openInkScreen<A extends InkAsk>(o: InkScreenOptions<A>): InkScreen<A> {
  const screen = new InkScreen(o);
  screen.mount();
  return screen;
}
