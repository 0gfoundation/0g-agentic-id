// The transcript as the Ink view and a conversation read back draw it
// (transcript.ts), the way Claude Code lays out its own: the owner's messages
// after `> `, the agent's text after `⏺ ` with its Markdown drawn, each tool
// call as `⏺ name(what it works on)` with its result under `⎿`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MarkdownText, ownerRows, replyRows, toolName, toolRows } from '../dist/cli/transcript.js';

const plain = { width: 60, colors: false };
const SGR = (codes, text) => `\u001b[${codes}m${text}\u001b[0m`;

test('a reply: ⏺ on its first row, the rest two columns in; Markdown marks drawn, not shown', () => {
  const rows = replyRows([
    '',
    'Here is **the plan** for _today_, with `npm test`.',
    '',
    '',
    '## Steps',
    '- read the [docs](https://example.com/docs) first',
    '- a long item that goes on and on and on until it has to wrap onto another row',
    '  1. nested',
    '> a quote',
    '---',
    'done ~~maybe~~.',
    '',
  ].join('\n'), plain);
  assert.deepEqual(rows, [
    '⏺ Here is the plan for today, with npm test.',
    '',
    '  Steps',
    '  • read the docs (https://example.com/docs) first',
    '  • a long item that goes on and on and on until it has to',
    '    wrap onto another row',
    '    1. nested',
    '  │ a quote',
    `  ${'─'.repeat(40)}`,
    '  done maybe.',
  ]);
});

test('inline styles as SGR when colors are on: bold, italic, both, code, strike, link', () => {
  const [row] = replyRows('**b** *i* ***bi*** `c` ~~s~~ [t](u)', { width: 80, colors: true });
  assert.equal(row, `⏺ ${SGR('1', 'b')} ${SGR('3', 'i')} ${SGR('1;3', 'bi')} ${SGR('36', 'c')} ${SGR('9', 's')} ${SGR('34;4', 't')}${SGR('90', ' (u)')}`);
});

test('what does not close is text as written; escapes; `_` inside a word; no endless loop on a lone mark', () => {
  assert.deepEqual(replyRows('a*b, 2 * 3 * 4, snake_case_name, \\*not\\*, **open, `tick', plain),
    ['⏺ a*b, 2 * 3 * 4, snake_case_name, *not*, **open, `tick']);
  assert.deepEqual(replyRows('<https://x.io/a> and __bold__', plain), ['⏺ https://x.io/a and bold']);
});

test('code: fences not shown, the lines as written, two columns in, spaces kept', () => {
  assert.deepEqual(replyRows('Run:\n```bash\nnpm test -- --grep "a  b"\n  indented\n```\nok', plain),
    ['⏺ Run:', '    npm test -- --grep "a  b"', '      indented', '  ok']);
});

test('a table: columns measured, the header rule, alignment; too wide, columns cut and cells wrapped; no separator, text', () => {
  const rows = replyRows('| name | size | note |\n|---|---:|:---:|\n| a.txt | 4 B | ok |\n| 中文.md | 12 KB | fine |', plain);
  assert.deepEqual(rows, [
    '⏺ name    │  size │ note',
    '  ────────┼───────┼─────',
    '  a.txt   │   4 B │  ok',
    '  中文.md │ 12 KB │ fine',
  ]);
  const wide = replyRows(`| a | b |\n|---|---|\n| ${'word '.repeat(12)}| x |`, { width: 30, colors: false });
  assert.ok(wide.every((r) => [...r].length <= 30), wide.join('\n'));
  assert.ok(wide.length > 3, 'the long cell wraps');
  assert.deepEqual(replyRows('| just | pipes |', plain), ['⏺ | just | pipes |']);
});

test('streaming: a line not ended is drawn as it stands, with where each row ends; cut, the rest goes on under it', () => {
  const md = new MarkdownText({ width: () => 30, colors: false });
  const src = '- one two three four five six seven eight nine';
  const p = md.partial(src);
  // 30 columns, two of them the mark's: 28 for the item.
  assert.deepEqual(p.rows.map((r) => r.text), ['⏺ • one two three four five', '    six seven eight nine']);
  assert.equal(p.hang, 2);
  assert.equal(src.slice(p.rows[0].end).trimStart(), 'six seven eight nine');
  // The view wrote the first row: the rest is the same item's.
  md.cut(p.hang);
  assert.deepEqual(md.line(src.slice(p.rows[0].end).trimStart()), ['    six seven eight nine']);
  // A table is held until it ends; meanwhile it shows as written.
  assert.deepEqual(md.line('| a | b |'), []);
  assert.deepEqual(md.held(), ['  | a | b |']);
  assert.deepEqual(md.line('|---|---|'), []);
  assert.deepEqual(md.line('after'), ['  a │ b', '  ──┼──', '  after']);
});

test('a tool call: ⏺ name(what it works on), the first lines of its result under ⎿, how many more', () => {
  const bash = toolRows({ tool: 'bash', args: JSON.stringify({ command: 'npm test' }), result: { text: '\nline 1\nline 2\nline 3\nline 4\nline 5\n', chars: 40, is_error: false } }, plain);
  assert.deepEqual(bash, ['⏺ bash(npm test)', '  ⎿  line 1', '     line 2', '     line 3', '     … +2 lines']);
  assert.deepEqual(toolRows({ tool: 'mcp__browser__browser_navigate', args: '{"url":"https://example.com"}', result: { text: 'Example Domain', chars: 14, is_error: false } }, plain),
    ['⏺ browser_navigate(https://example.com)', '  ⎿  Example Domain']);
  assert.deepEqual(toolRows({ tool: 'read', args: '{"path":"/a.md"}', result: { text: 'a\nb', chars: 3, is_error: false } }, plain), ['⏺ read(/a.md)', '  ⎿  Read 2 lines']);
  assert.deepEqual(toolRows({ tool: 'bash', args: '{"command":"cat big"}', result: { text: 'x\ny', chars: 9000, truncated: true, is_error: false } }, plain),
    ['⏺ bash(cat big)', '  ⎿  x', '     y', '     … (9,000 characters in all)']);
  assert.deepEqual(toolRows({ tool: 'browser_snapshot', result: null }, plain), ['⏺ browser_snapshot', '  ⎿  (no result)']);
  assert.deepEqual(toolRows({ tool: 'bash', args: '{"command":"true"}', result: { text: '', chars: 0, is_error: false } }, plain), ['⏺ bash(true)', '  ⎿  (no output)']);
  // Green when it worked, red when it failed, gray without a result.
  const ok = toolRows({ tool: 'bash', args: '{"command":"x"}', result: { text: 'y', chars: 1, is_error: false } }, { width: 60, colors: true });
  assert.equal(ok[0], `${SGR('32', '⏺')} ${SGR('1', 'bash')}(x)`);
  const bad = toolRows({ tool: 'bash', args: '{"command":"x"}', result: { text: 'boom', chars: 4, is_error: true } }, { width: 60, colors: true });
  assert.deepEqual(bad, [`${SGR('31', '⏺')} ${SGR('1', 'bash')}(x)`, `  ⎿  ${SGR('31', 'boom')}`]);
  assert.equal(toolName('mcp__a_b__c_d'), 'c_d');
  assert.equal(toolName(undefined), 'tool');
});

test('the owner\'s message: `> ` (gray), its rows under it; a long one cut to its first lines', () => {
  assert.deepEqual(ownerRows('find three sandboxes\nand rank them', plain), ['> find three sandboxes', '  and rank them']);
  assert.equal(ownerRows('hi', { width: 60, colors: true })[0], `${SGR('90', '> ')}hi`);
  // A command the owner typed: its name bold cyan, its arguments plain.
  assert.equal(ownerRows('/settings model=glm-5.3', { width: 60, colors: true, command: true })[0], `${SGR('90', '> ')}${SGR('1;36', '/settings')} model=glm-5.3`);
  assert.equal(ownerRows('/settings', { width: 60, colors: false, command: true })[0], '> /settings');
  const long = Array.from({ length: 20 }, (_, i) => `l${i}`).join('\n');
  const rows = ownerRows(long, { ...plain, maxLines: 8 });
  assert.equal(rows.length, 9);
  assert.equal(rows[8], '  … (+12 more lines)');
});
