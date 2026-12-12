// The conversation as the Ink view writes it, laid out like Claude Code's
// transcript: the owner's messages after a gray `> `; the agent's text after
// `⏺ `, its Markdown drawn (headings, lists, quotes, code blocks, tables,
// rules; bold, italic, code, strikethrough, links); each tool call as
// `⏺ name(what it works on)`, the first lines of its result under `⎿`.
//
// A reply is drawn line by line as it is written (MarkdownText), so it can
// stream: a whole line is drawn for good, an unfinished one is drawn as it
// stands (partial) and again once it ends; a table is held until it ends, so
// its columns can be measured. Every row is at most the width given; SGR
// sequences are in it only when colors are on. The text is the agent's: the
// caller cleans it (cleanStream) first.
import type { AgentStepText } from '../AgentClient';
import { cleanCell, cleanStream } from './commands/cells';
import { charCols, fitRow, wrapProse } from './livePrompt';
import { toolTarget } from './steps';

/** The mark of the agent's text and of a tool call. */
export const REPLY_MARK = '⏺ ';
/** The mark of the owner's messages. */
export const OWNER_MARK = '> ';
/** Lines of a tool call's result shown under it. */
export const RESULT_LINES = 3;

/** SGR parameters of the styles used. */
const ST = { bold: '1', italic: '3', underline: '4', strike: '9', red: '31', green: '32', blue: '34', code: '36', gray: '90' } as const;

/** One character as drawn: its columns, its style (SGR parameters), and where in the line's source the text after it starts. */
interface Cell { ch: string; w: number; st: string; end: number }

const PUNCT = /[!-/:-@[-`{-~]/;
const WORD = /[\p{L}\p{N}]/u;
const SPACE = /\s/;

function paint(text: string, code: string, colors: boolean): string {
  return colors && code && text ? `\u001b[${code}m${text}\u001b[0m` : text;
}

/** The style of codes, once each, in order. */
function style(codes: readonly string[]): string {
  return [...new Set(codes)].join(';');
}

/** Where a run of exactly `n` of `ch` starts at or after `from`, or -1. */
function runAt(src: string, from: number, ch: string, n: number): number {
  for (let j = src.indexOf(ch, from); j >= 0; j = src.indexOf(ch, j + 1)) {
    let k = 0;
    while (src[j + k] === ch) k++;
    if (k === n) return j;
    j += k - 1;
  }
  return -1;
}

/** Where an emphasis run of exactly `k` of `c` closes at or after `from` (after text, not escaped, `_` not inside a word), or -1. */
function closeOf(src: string, from: number, c: string, k: number): number {
  for (let j = runAt(src, from, c, k); j >= 0; j = runAt(src, j + k, c, k)) {
    if (SPACE.test(src[j - 1])) continue;
    // An escaped mark is text.
    let bs = 0;
    while (src[j - 1 - bs] === '\\') bs++;
    if (bs % 2) continue;
    if (c === '_' && src[j + k] !== undefined && WORD.test(src[j + k])) continue;
    return j;
  }
  return -1;
}

/**
 * The cells of inline Markdown `src` (which starts at `at` in its line),
 * appended to `out`: `**bold**` `__bold__` `*italic*` `_italic_` `` `code` ``
 * `~~strike~~` `[text](url)` `<url>` and `\` escapes. What does not close is
 * text as written.
 */
function inline(src: string, at: number, codes: readonly string[], out: Cell[]): void {
  const st = style(codes);
  const push = (ch: string, end: number, s = st): void => {
    if (ch === '\t') { out.push({ ch: ' ', w: 1, st: s, end }); return; }
    out.push({ ch, w: charCols(ch.codePointAt(0)!), st: s, end });
  };
  // The span's last character ends after its closing mark.
  const closeAt = (from: number, end: number): void => { if (out.length > from) out[out.length - 1].end = end; };
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '\\' && i + 1 < src.length && PUNCT.test(src[i + 1])) {
      push(src[i + 1], at + i + 2);
      i += 2;
      continue;
    }
    if (c === '`') {
      let n = 1;
      while (src[i + n] === '`') n++;
      const j = runAt(src, i + n, '`', n);
      if (j > i + n) {
        let body = src.slice(i + n, j);
        let skip = 0;
        if (body.length > 2 && body.startsWith(' ') && body.endsWith(' ')) { body = body.slice(1, -1); skip = 1; }
        const from = out.length;
        const cs = style([...codes, ST.code]);
        for (let k = 0; k < body.length; k++) push(body[k], at + i + n + skip + k + 1, cs);
        closeAt(from, at + j + n);
        i = j + n;
        continue;
      }
      for (let k = 0; k < n; k++) push('`', at + i + k + 1);
      i += n;
      continue;
    }
    if (c === '*' || c === '_' || c === '~') {
      let r = 1;
      while (src[i + r] === c) r++;
      // `~~` strikes; one, two or three of `*` / `_`: italic, bold, both.
      const k = c === '~' ? (r === 2 ? 2 : 0) : r <= 3 ? r : 0;
      const prev = src[i - 1];
      const next = src[i + r];
      // Opens only before text, and `_` not inside a word.
      if (k > 0 && next !== undefined && !SPACE.test(next) && !(c === '_' && prev !== undefined && WORD.test(prev))) {
        const j = closeOf(src, i + k + 1, c, k);
        if (j > 0) {
          const add = c === '~' ? [ST.strike] : k === 3 ? [ST.bold, ST.italic] : k === 2 ? [ST.bold] : [ST.italic];
          const from = out.length;
          inline(src.slice(i + k, j), at + i + k, [...codes, ...add], out);
          closeAt(from, at + j + k);
          i = j + k;
          continue;
        }
      }
      for (let q = 0; q < r; q++) push(c, at + i + q + 1);
      i += r;
      continue;
    }
    if (c === '[') {
      const close = src.indexOf('](', i + 1);
      const end = close > i ? src.indexOf(')', close + 2) : -1;
      if (close > i + 1 && end > close + 2 && !src.slice(i + 1, close).includes('[')) {
        const label = src.slice(i + 1, close);
        const url = src.slice(close + 2, end).trim().split(/\s+/)[0];
        const from = out.length;
        inline(label, at + i + 1, [...codes, ST.blue, ST.underline], out);
        if (url && url !== label) for (const ch of ` (${url})`) push(ch, at + end, style([...codes, ST.gray]));
        closeAt(from, at + end + 1);
        i = end + 1;
        continue;
      }
    }
    if (c === '<') {
      const m = /^<((?:https?|mailto):[^\s<>]+)>/.exec(src.slice(i));
      if (m) {
        const from = out.length;
        for (let k = 0; k < m[1].length; k++) push(m[1][k], at + i + k + 2, style([...codes, ST.blue, ST.underline]));
        closeAt(from, at + i + m[0].length);
        i += m[0].length;
        continue;
      }
    }
    const cp = src.codePointAt(i)!;
    const ch = String.fromCodePoint(cp);
    push(ch, at + i + ch.length);
    i += ch.length;
  }
}

function cellsOf(src: string, codes: readonly string[] = [], at = 0): Cell[] {
  const out: Cell[] = [];
  inline(src, at, codes, out);
  return out;
}

/** Cells for `text` as it stands (a marker, a bar), each ending at `end`. */
function fixed(text: string, st: string, end: number): Cell[] {
  return [...text].map((ch) => ({ ch, w: charCols(ch.codePointAt(0)!), st, end }));
}

/** Where a row of cells may break: after its last space (dropped) or before a wide character. */
function lastBreak(row: readonly Cell[]): { cut: number; next: number } | null {
  for (let k = row.length - 1; k > 0; k--) {
    if (row[k].ch === ' ') return { cut: k, next: k + 1 };
    if (row[k].w === 2) return { cut: k, next: k };
  }
  return null;
}

/**
 * Cells in rows of at most `width` columns, broken between words (mid-word
 * only for a word longer than a row; before or after a wide character
 * anywhere); a row after the first starts `hang` columns in. `keep`: spaces
 * stay at the start of a row (code).
 */
function wrap(cells: readonly Cell[], width: number, hang = 0, keep = false): Cell[][] {
  const rows: Cell[][] = [];
  let row: Cell[] = [];
  let w = 0;
  const room = (): number => Math.max(4, rows.length ? width - hang : width);
  for (const c of cells) {
    // Each pass ends a row; what is carried is shorter than what was there.
    while (row.length && w + c.w > room()) {
      const b = keep ? null : lastBreak(row);
      rows.push(b ? row.slice(0, b.cut) : row);
      row = b ? row.slice(b.next) : [];
      if (!keep) while (row.length && row[0].ch === ' ') row.shift();
      w = row.reduce((n, x) => n + x.w, 0);
    }
    if (!keep && c.ch === ' ' && !row.length && rows.length) continue;
    row.push(c);
    w += c.w;
  }
  if (row.length || !rows.length) rows.push(row);
  return hang ? rows.map((r, k) => (k ? [...fixed(' '.repeat(hang), '', r[0]?.end ?? 0), ...r] : r)) : rows;
}

/** A row of cells as text: each run of one style in its SGR, when colors are on. */
function draw(row: readonly Cell[], colors: boolean): string {
  let s = '';
  let cur = '';
  for (const c of row) {
    if (colors && c.st !== cur) {
      if (cur) s += '\u001b[0m';
      cur = c.st;
      if (cur) s += `\u001b[${cur}m`;
    }
    s += c.ch;
  }
  if (colors && cur) s += '\u001b[0m';
  return s.replace(/ +$/, '');
}

const FENCE = /^\s{0,3}(`{3,}|~{3,})(.*)$/;
const TABLE_ROW = /^\s{0,3}\|.*\|\s*$/;
const TABLE_SEP = /^\s{0,3}\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/;
const HEADING = /^\s{0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$/;
const RULE = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/;
const QUOTE = /^\s{0,3}>\s?(.*)$/;
const LIST = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;

/** A table row's cells, split at the bars that are not escaped. */
function tableCells(row: string): string[] {
  const t = row.trim().replace(/^\|/, '').replace(/\|$/, '');
  const cells: string[] = [];
  let cur = '';
  for (let i = 0; i < t.length; i++) {
    if (t[i] === '\\' && t[i + 1] === '|') { cur += '|'; i++; continue; }
    if (t[i] === '|') { cells.push(cur.trim()); cur = ''; continue; }
    cur += t[i];
  }
  cells.push(cur.trim());
  return cells;
}

/** Column widths that fit `room`: each column its natural width, the widest cut first. */
function fitColumns(natural: readonly number[], room: number): number[] {
  if (natural.reduce((a, b) => a + b, 0) <= room) return [...natural];
  const out = natural.map(() => 0);
  let left = room;
  const order = natural.map((w, i) => [w, i] as const).sort((a, b) => a[0] - b[0]);
  order.forEach(([w, i], k) => {
    const share = Math.max(1, Math.floor(left / (order.length - k)));
    out[i] = Math.min(w, share);
    left -= out[i];
  });
  return out;
}

/** The rows of a line not yet ended, as drawn now: each row's text and where in the line the text after it starts. */
export interface PartialRows { rows: Array<{ text: string; end: number }>; hang: number }

/**
 * The agent's text as Markdown, line by line, as the transcript shows it:
 * the first row after `⏺ `, every other one under it. Blank lines between
 * blocks are kept, one at most, none before the first row.
 */
export class MarkdownText {
  private fence: { ch: string; n: number } | null = null;
  private table: string[] = [];
  private started = false;
  private blank = false;
  /** The rest of a line the view cut (its first rows went out): it goes on at this indent. */
  private cont: number | null = null;

  constructor(private readonly o: { width: () => number; colors: boolean; mark?: string }) {}

  private get inner(): number { return Math.max(10, this.o.width() - 2); }

  /** Content rows as written: the reply's first after the mark, the rest two columns in. */
  private out(rows: readonly string[]): string[] {
    if (rows.length) this.blank = false;
    return rows.map((r) => {
      if (r === '') return '';
      const p = this.started ? '  ' : (this.o.mark ?? REPLY_MARK);
      this.started = true;
      return `${p}${r}`;
    });
  }

  /** A line's cells and the indent of its further rows (a list item's text, a quote's bar). */
  private layout(s: string): { cells: Cell[]; hang: number; keep?: boolean } {
    const colors = this.o.colors;
    if (this.fence) {
      // Code: two columns in, as written (tabs as four spaces), in the code colour.
      const code = [...s.replace(/\t/g, '    ')].map((ch, k) => ({ ch, w: charCols(ch.codePointAt(0)!), st: ST.code, end: k + 1 }));
      return { cells: [...fixed('  ', '', 0), ...code], hang: 2, keep: true };
    }
    if (this.cont !== null) return { cells: [...fixed(' '.repeat(this.cont), '', 0), ...cellsOf(s)], hang: this.cont };
    let m = HEADING.exec(s);
    if (m) return { cells: cellsOf(m[2], [ST.bold], s.indexOf(m[2])), hang: 0 };
    if (RULE.test(s)) return { cells: fixed('─'.repeat(Math.min(this.inner, 40)), colors ? ST.gray : '', s.length), hang: 0 };
    m = QUOTE.exec(s);
    if (m) return { cells: [...fixed('│ ', ST.gray, s.length - m[1].length), ...cellsOf(m[1], [ST.italic], s.length - m[1].length)], hang: 2 };
    m = LIST.exec(s);
    if (m) {
      const indent = Math.min(m[1].replace(/\t/g, '  ').length, 8);
      const mark = /^[-*+]$/.test(m[2]) ? '•' : m[2];
      const at = s.length - m[3].length;
      return { cells: [...fixed(`${' '.repeat(indent)}${mark} `, '', at), ...cellsOf(m[3], [], at)], hang: indent + mark.length + 1 };
    }
    return { cells: cellsOf(s), hang: 0 };
  }

  /** A whole line: the rows to write (none while a table is held, or for a fence). */
  line(src: string): string[] {
    const s = src.replace(/\r$/, '');
    if (this.fence) {
      const f = FENCE.exec(s);
      if (f && f[1][0] === this.fence.ch && f[1].length >= this.fence.n && !f[2].trim()) { this.fence = null; return []; }
      return this.out(this.rowsOf(s));
    }
    if (this.table.length) {
      if (TABLE_ROW.test(s)) { this.table.push(s); return []; }
      return [...this.endTable(), ...this.line(s)];
    }
    if (this.cont !== null) {
      const rows = this.rowsOf(s);
      this.cont = null;
      return this.out(rows);
    }
    const f = FENCE.exec(s);
    if (f) { this.fence = { ch: f[1][0], n: f[1].length }; return []; }
    if (TABLE_ROW.test(s)) { this.table.push(s); return []; }
    if (!s.trim()) {
      if (!this.started || this.blank) return [];
      this.blank = true;
      return [''];
    }
    return this.out(this.rowsOf(s));
  }

  private rowsOf(s: string): string[] {
    const l = this.layout(s);
    return wrap(l.cells, this.inner, l.hang, l.keep).map((r) => draw(r, this.o.colors));
  }

  /** The text ends: a table being held is written. */
  end(): string[] {
    return this.endTable();
  }

  /** Prefixes for rows not written yet: the mark on the first when the reply has none out, else two columns. */
  private marks(): () => string {
    let first = !this.started;
    return () => { const p = first ? (this.o.mark ?? REPLY_MARK) : '  '; first = false; return p; };
  }

  /** The lines of a table being written, as they stand (the view shows them until it ends). */
  held(): string[] {
    const mark = this.marks();
    return this.table.flatMap((l) => wrap(fixed(l.trim(), '', 0), this.inner, 0, true).map((r) => `${mark()}${draw(r, false)}`));
  }

  /** A line not yet ended, as it would be drawn if it ended now; nothing changes here. */
  partial(src: string): PartialRows {
    const mark = this.marks();
    if (this.table.length) mark();
    if (!this.fence && this.cont === null && (this.table.length || TABLE_ROW.test(src) || FENCE.test(src))) {
      return { rows: wrap(fixed(src, '', src.length), this.inner, 0, true).map((r) => ({ text: `${mark()}${draw(r, false)}`, end: src.length })), hang: 0 };
    }
    if (!src.trim() && !this.fence) return { rows: [], hang: 0 };
    const l = this.layout(src);
    return {
      rows: wrap(l.cells, this.inner, l.hang, l.keep).map((r) => ({ text: `${mark()}${draw(r, this.o.colors)}`, end: r.length ? r[r.length - 1].end : 0 })),
      hang: l.hang,
    };
  }

  /** The view wrote the first rows of an unfinished line (partial): the rest of it goes on at `hang`. */
  cut(hang: number): void {
    this.started = true;
    this.blank = false;
    if (!this.fence) this.cont = hang;
  }

  /** A held table drawn: columns measured, cut to the width when too wide; not a table, its lines as text. */
  private endTable(): string[] {
    const lines = this.table;
    this.table = [];
    if (!lines.length) return [];
    if (lines.length < 2 || !TABLE_SEP.test(lines[1])) return lines.flatMap((l) => this.out(this.rowsOf(l)));
    const aligns = tableCells(lines[1]).map((c) => (/^:-+:$/.test(c) ? 'c' : /-:$/.test(c) ? 'r' : 'l'));
    const raw = [tableCells(lines[0]), ...lines.slice(2).map(tableCells)];
    const n = Math.max(...raw.map((r) => r.length));
    const grid = raw.map((r, ri) => Array.from({ length: n }, (_, i) => cellsOf(r[i] ?? '', ri === 0 ? [ST.bold] : [])));
    const natural = Array.from({ length: n }, (_, i) => Math.max(1, ...grid.map((r) => r[i].reduce((a, c) => a + c.w, 0))));
    const room = this.inner - 3 * (n - 1);
    if (room < n * 3) return lines.flatMap((l) => this.out(this.rowsOf(l)));
    const widths = fitColumns(natural, room);
    const bar = paint(' │ ', ST.gray, this.o.colors);
    const pad = (text: string, w: number, used: number, a: string): string => {
      const gap = Math.max(0, w - used);
      if (a === 'r') return `${' '.repeat(gap)}${text}`;
      if (a === 'c') return `${' '.repeat(Math.floor(gap / 2))}${text}${' '.repeat(gap - Math.floor(gap / 2))}`;
      return `${text}${' '.repeat(gap)}`;
    };
    const rows: string[] = [];
    grid.forEach((r, ri) => {
      const cols = r.map((cells, i) => wrap(cells, widths[i]));
      const height = Math.max(...cols.map((c) => c.length));
      for (let k = 0; k < height; k++) {
        rows.push(cols.map((c, i) => {
          const cell = c[k] ?? [];
          return pad(draw(cell, this.o.colors), widths[i], cell.reduce((a, x) => a + x.w, 0), aligns[i] ?? 'l');
        }).join(bar).replace(/ +$/, ''));
      }
      if (ri === 0) rows.push(paint(widths.map((w) => '─'.repeat(w)).join('─┼─'), ST.gray, this.o.colors));
    });
    return this.out(rows);
  }
}

/** The agent's text, whole, as the transcript shows it (a conversation read back). */
export function replyRows(text: string, o: { width: number; colors: boolean }): string[] {
  const md = new MarkdownText({ width: () => o.width, colors: o.colors });
  const rows = [...cleanStream(text).split('\n').flatMap((l) => md.line(l)), ...md.end()];
  while (rows.length && rows[rows.length - 1] === '') rows.pop();
  return rows;
}

/** The owner's message as the transcript shows it: `> ` (gray), the text under it. `maxLines`: a long one's first lines and how many more. */
export function ownerRows(text: string, o: { width: number; colors: boolean; maxLines?: number; command?: boolean }): string[] {
  let lines = cleanStream(text).split('\n');
  if (o.maxLines && lines.length > o.maxLines + 2) lines = [...lines.slice(0, o.maxLines), `… (+${lines.length - o.maxLines} more lines)`];
  const rows = lines.flatMap((l) => wrapProse(l, Math.max(18, o.width - 2)));
  // A command the owner typed: its name stands out from a message (bold cyan).
  return rows.map((l, i) => `${i ? '  ' : paint(OWNER_MARK, ST.gray, o.colors)}${i === 0 && o.command ? l.replace(/^\S+/, (w) => paint(w, `${ST.bold};${ST.code}`, o.colors)) : l}`.replace(/ +$/, ''));
}

/** A tool call as the transcript shows it: its tool, what it works on, its result (null: none came). */
export interface ToolCallView {
  tool?: string;
  /** Its arguments as the agent wrote them (JSON, maybe cut off). */
  args?: string;
  result?: (AgentStepText & { is_error: boolean }) | null;
}

/** A tool's name as shown: an MCP tool's without its server (`mcp__browser__browser_navigate` → `browser_navigate`). */
export function toolName(tool: string | undefined): string {
  const t = cleanCell(tool ?? '');
  return /^mcp__.+?__(.+)$/.exec(t)?.[1] ?? (t || 'tool');
}

/**
 * A tool call: `⏺ name(what it works on)` (green; red when it failed; gray
 * without a result), then the first lines of what came back under `⎿`, and
 * how much more there is.
 */
export function binaryish(text: string): boolean {
  let n = 0;
  let bad = 0;
  for (const ch of text.slice(0, 4000)) {
    n++;
    const c = ch.codePointAt(0)!;
    if (c === 0xfffd || (c < 32 && c !== 9 && c !== 10 && c !== 13)) bad++;
  }
  return n > 0 && bad / n > 0.1;
}

export function compactToolRows(c: ToolCallView & { count?: number }, o: { width: number; colors: boolean }): string[] {
  const width = Math.max(20, o.width);
  const name = toolName(c.tool);
  const target = toolTarget(c.tool, c.args);
  const r = c.result;
  const tone = !r ? ST.gray : r.is_error ? ST.red : ST.green;
  const times = c.count && c.count > 1 ? ` ×${c.count}` : '';
  const head = fitRow(`${target ? `${name}(${target})` : name}${times}`, width - 2);
  const rows = [`${paint('⏺', tone, o.colors)} ${paint(head.slice(0, name.length), ST.bold, o.colors)}${head.slice(name.length)}`];
  if (r && r.is_error) {
    const first = cleanStream(r.text).split('\n').map((l) => l.trim()).find(Boolean) ?? 'failed';
    rows.push(`  ⎿  ${paint(fitRow(binaryish(r.text) ? 'failed' : first, width - 5), ST.red, o.colors)}`);
  }
  return rows;
}

export function toolRows(c: ToolCallView, o: { width: number; colors: boolean }): string[] {
  const width = Math.max(20, o.width);
  const name = toolName(c.tool);
  const target = toolTarget(c.tool, c.args);
  const r = c.result;
  const tone = !r ? ST.gray : r.is_error ? ST.red : ST.green;
  const head = fitRow(target ? `${name}(${target})` : name, width - 2);
  const rows = [`${paint('⏺', tone, o.colors)} ${paint(head.slice(0, name.length), ST.bold, o.colors)}${head.slice(name.length)}`];
  const under = (lines: readonly string[], code: string): void => {
    lines.forEach((l, i) => rows.push(`${i ? '     ' : '  ⎿  '}${paint(fitRow(l, width - 5), code, o.colors)}`));
  };
  if (!r) { under(['(no result)'], ST.gray); return rows; }
  const lines = cleanStream(r.text).replace(/^\s*\n/, '').replace(/\s+$/, '').split('\n');
  if (!r.is_error && /^read$/.test(c.tool ?? '')) {
    under([r.truncated ? `Read ${r.chars.toLocaleString('en-US')} characters` : `Read ${lines.length} line${lines.length === 1 ? '' : 's'}`], '');
    return rows;
  }
  if (!r.text.trim()) { under([r.is_error ? '(failed, no output)' : '(no output)'], ST.gray); return rows; }
  if (binaryish(r.text)) { under([`[binary ${Math.max(1, Math.round(r.chars / 1024))} KB]`], ST.gray); return rows; }
  const shown = lines.slice(0, RESULT_LINES);
  under(shown, r.is_error ? ST.red : '');
  const more = lines.length - shown.length;
  if (r.truncated) rows.push(`     ${paint(`… (${r.chars.toLocaleString('en-US')} characters in all)`, ST.gray, o.colors)}`);
  else if (more > 0) rows.push(`     ${paint(`… +${more} line${more === 1 ? '' : 's'}`, ST.gray, o.colors)}`);
  return rows;
}
