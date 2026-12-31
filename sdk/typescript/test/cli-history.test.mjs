// A session's conversation as the shell prints it on entering an agent and
// on the new screen of a session switch: read back whole, page by page; a
// rule naming the session, every message whole. And the agent's card, pinned
// above the input: its status, its money, what needs the owner.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CONVERSATION_MAX, MAIN_SESSION, agentCardView, cardOg, conversationRows, failedRows, forgetAgentConversations, forgetConversation, readConversation, readConversationKept, readOnlyCommand, runwayText } from '../dist/cli/commands/interactive.js';

const NOW = 1_800_000_000_000;
const OG = 10n ** 18n;
const long = Array.from({ length: 14 }, (_, i) => `line ${i + 1}`).join('\n');

test('read back: page by page from the newest, oldest first, up to the most; null from an older runtime', async () => {
  const all = Array.from({ length: 450 }, (_, i) => ({ seq: i * 2, role: i % 2 ? 'assistant' : 'user', text: `m${i}`, chars: 2 }));
  const asked = [];
  const c = {
    sessionMessages: async (id, o) => {
      asked.push({ id, ...o });
      const older = all.filter((m) => o.before === undefined || m.seq < o.before);
      const data = older.slice(-o.limit);
      return { session: id, has_more: older.length > data.length, data };
    },
  };
  const conv = await readConversation(c, 'owner-chat');
  assert.equal(conv.data.length, 450);
  assert.equal(conv.capped, false);
  assert.deepEqual(conv.data.map((m) => m.text), all.map((m) => m.text));
  // The tool calls too.
  assert.deepEqual(asked.map((a) => [a.limit, a.before, a.maxChars, a.tools]), [[200, undefined, 65536, true], [200, 500, 65536, true], [200, 100, 65536, true]]);
  const capped = await readConversation(c, 'owner-chat', 300);
  assert.equal(capped.data.length, 300);
  assert.equal(capped.capped, true);
  assert.equal(capped.data.at(-1).text, 'm449');
  assert.equal(CONVERSATION_MAX, 2000);
  assert.equal(await readConversation({ sessionMessages: async () => null }, 'owner-chat'), null);
});

test('a conversation seen before: only its newest part is read again and joined on; a gap, a mismatch or a cleared one is read whole', async () => {
  let all = Array.from({ length: 300 }, (_, i) => ({ seq: i * 2, role: i % 2 ? 'assistant' : 'user', text: `m${i}`, chars: 2 }));
  const asked = [];
  const c = {
    sessionMessages: async (id, o) => {
      asked.push(o.limit);
      const older = all.filter((m) => o.before === undefined || m.seq < o.before);
      const data = older.slice(-o.limit);
      return { session: id, has_more: older.length > data.length, data };
    },
  };
  const key = 'agent-1:task-a';
  forgetConversation(key);
  const first = await readConversationKept(c, key, 'task-a');
  assert.equal(first.data.length, 300);
  assert.deepEqual(asked, [200, 200]);
  all = [...all, ...Array.from({ length: 5 }, (_, i) => ({ seq: 600 + i * 2, role: 'assistant', text: `new${i}`, chars: 4 }))];
  all[299] = { ...all[299], text: 'm299 with its result' };
  asked.length = 0;
  const again = await readConversationKept(c, key, 'task-a');
  assert.deepEqual(asked, [40], 'one short read');
  assert.equal(again.data.length, 305);
  assert.equal(again.data.at(-1).text, 'new4');
  assert.equal(again.data[299].text, 'm299 with its result', 'the newest part is taken as read now');
  all = [...all, ...Array.from({ length: 60 }, (_, i) => ({ seq: 700 + i * 2, role: 'user', text: `gap${i}`, chars: 4 }))];
  asked.length = 0;
  const gap = await readConversationKept(c, key, 'task-a');
  assert.deepEqual(asked, [40, 200, 200], 'the newest part does not reach what was kept: read whole');
  assert.equal(gap.data.length, 365);
  all = [{ seq: 2, role: 'user', text: 'after clear', chars: 11 }];
  asked.length = 0;
  const cleared = await readConversationKept(c, key, 'task-a');
  assert.deepEqual(asked, [40]);
  assert.deepEqual(cleared.data.map((m) => m.text), ['after clear']);
});

test('rows: a rule with the session, how many and when; the owner\'s messages and the answers whole', () => {
  const rows = conversationRows({ capped: false, data: [
    { seq: 5, role: 'user', at: NOW / 1000 - 600, text: 'find three sandboxes', chars: 20 },
    { seq: 9, role: 'assistant', at: NOW / 1000 - 540, text: long, chars: 120 },
    { seq: 11, role: 'user', at: NOW / 1000 - 60, text: 'a\nb\nc\nd\ne', chars: 9, images: 2 },
    { seq: 13, role: 'assistant', at: NOW / 1000 - 300, text: 'cut\n\n', chars: 9000, truncated: true },
  ] }, { title: MAIN_SESSION, width: 60, nowMs: NOW });
  assert.match(rows[0].text, /^── main · 4 messages · last 5 min ago ─+$/);
  assert.equal(rows[0].text.length, 60);
  assert.deepEqual(rows.slice(1).map((r) => [r.kind, r.text]), [
    ['owner', 'find three sandboxes'],
    ['answer', long],
    ['owner', 'a\nb\nc\nd\ne [2 images]'],
    ['answer', 'cut\n… (9000 characters in all)'],
  ]);
});

test('rows: older ones left said; nothing said yet; a rule alone when it cannot be read; the agent\'s text cannot restyle the terminal', () => {
  const capped = conversationRows({ capped: true, data: [{ seq: 1, role: 'user', text: 'x', chars: 1 }] }, { title: 'notes', width: Infinity, nowMs: NOW });
  assert.equal(capped[0].text, '── notes · 1+ message ──');
  assert.deepEqual(capped[1], { kind: 'note', text: '(earlier messages not shown: only the last 1)' });
  assert.deepEqual(conversationRows({ capped: false, data: [] }, { title: '周计划', width: Infinity, nowMs: NOW }), [{ kind: 'rule', text: '── 周计划 · nothing said yet ──' }]);
  assert.deepEqual(conversationRows(null, { title: MAIN_SESSION, width: Infinity, nowMs: NOW }), [{ kind: 'rule', text: '── main ──' }]);
  const rows = conversationRows({ capped: false, data: [{ seq: 1, role: 'assistant', text: 'ok \u001b[2J\u001b]0;title\u0007done', chars: 30 }] }, { title: MAIN_SESSION, width: 80, nowMs: NOW });
  assert.ok(rows.every((r) => !/[\u001b\u0007]/.test(r.text)));
});

test('rows: tool calls where they were made, not counted as messages', () => {
  const rows = conversationRows({ capped: false, data: [
    { seq: 1, role: 'user', text: 'run the tests', chars: 13 },
    { seq: 2, role: 'tool', text: '', chars: 0, tool: 'bash', arguments: { text: '{"command":"npm test"}', chars: 22 }, result: { text: 'ok', chars: 2, is_error: false } },
    { seq: 3, role: 'tool', text: '', chars: 0, tool: 'read', arguments: { text: '{"path":"a"}', chars: 12 } },
    { seq: 4, role: 'assistant', text: 'All pass.', chars: 9 },
  ] }, { title: MAIN_SESSION, width: Infinity, nowMs: NOW });
  assert.equal(rows[0].text, '── main · 2 messages ──');
  assert.deepEqual(rows.slice(1).map((r) => r.kind), ['owner', 'tool', 'tool', 'answer']);
  assert.deepEqual(rows[2].call, { tool: 'bash', args: '{"command":"npm test"}', result: { text: 'ok', chars: 2, is_error: false } });
  assert.deepEqual(rows[3].call, { tool: 'read', args: '{"path":"a"}', result: null });
  assert.deepEqual(conversationRows({ capped: false, data: [rows[2].call && { seq: 2, role: 'tool', text: '', chars: 0, tool: 'bash' }] }, { title: MAIN_SESSION, width: Infinity, nowMs: NOW }),
    [{ kind: 'rule', text: '── main · nothing said yet ──' }]);
});

test('rows: a failed turn said where it ended, after the message it left unanswered; an answered one, or one far off in time, not', () => {
  const ERR = '502: {"code":"upstream_error","message":"upstream request to router-api.0g.ai failed"}';
  const rows = conversationRows({ capped: false, data: [
    { seq: 7, role: 'user', at: 1000, turn: 1, text: '?', chars: 1 },
    { seq: 9, role: 'tool', at: 1003, turn: 1, text: '', chars: 0, tool: 'bash', arguments: { text: '{"command":"ls"}', chars: 16 } },
    { seq: 34, role: 'user', at: 1020, turn: 2, text: 'what now', chars: 8 },
    { seq: 40, role: 'assistant', at: 1025, turn: 2, text: 'This.', chars: 5 },
    { seq: 57, role: 'user', at: 1040, turn: 3, text: '?', chars: 1 },
  ] }, { title: 'card test', width: Infinity, nowMs: NOW, failed: [
    { at: 1041, error: ERR }, { at: 1001, error: ERR }, { at: 1021, error: 'chat: boom' }, { at: 5000, error: 'later' },
  ] });
  assert.deepEqual(rows.slice(1).map((r) => r.kind), ['owner', 'tool', 'failed', 'owner', 'answer', 'owner', 'failed']);
  assert.equal(rows[3].text, 'the model service failed — try again in a moment');
  assert.deepEqual(failedRows(rows[3].text, { width: 40, colors: false }), ['⏺ the model service failed — try again', '  in a moment']);
  assert.equal(failedRows('x', { width: 40, colors: true })[0], '\u001b[31m⏺\u001b[0m \u001b[31mx\u001b[0m');
});

test('/history is gone: entering and switching print the whole conversation', () => {
  assert.equal(readOnlyCommand('/history'), false);
});

test('the card\'s amounts: short OG, runway in a word', () => {
  assert.equal(cardOg(0n), '0 OG');
  assert.equal(cardOg(10n ** 14n), '<0.001 OG');
  assert.equal(cardOg(42n * 10n ** 15n), '0.042 OG');
  assert.equal(cardOg(186n * 10n ** 17n), '18.6 OG');
  assert.equal(cardOg(250n * OG), '250 OG');
  assert.equal(cardOg(100n * OG), '100 OG');
  assert.equal(runwayText(45), '45 min');
  assert.equal(runwayText(20 * 60), '20 h');
  assert.equal(runwayText(77 * 60), '3 d');
  assert.equal(runwayText(12 * 1440), '12 d');
});

test('the card: status, money, and what needs the owner — one line for a warning about the wallet that is low', () => {
  const base = { agentId: '636', phase: 'running', card: { name: 'PM Expert', gasWei: 0n, prepaidWei: 186n * 10n ** 17n, runwayMin: 20 * 60 } };
  const warn = 'agent data not committed to chain: the agent\'s wallet 0x19d1 has 0.00 OG, about 0.90 OG is needed for its next transaction';
  let v = agentCardView({ ...base, card: { ...base.card, warning: warn } });
  assert.deepEqual(v, {
    title: 'PM Expert · agent 636', status: 'running', tone: 'ok',
    money: 'agent wallet 0 OG · prepaid 18.6 OG ≈ 20 h',
    alerts: ['changes not saved on chain: the agent wallet has 0.00 OG, its next commit needs about 0.90 OG — /topup (it commits again by itself)'],
  });
  // Topped up since the report: it clears at the next commit.
  v = agentCardView({ ...base, card: { ...base.card, gasWei: 2n * OG, warning: warn } });
  assert.deepEqual(v.alerts, ['changes not saved on chain yet: topped up since — they go on chain at its next try']);
  // Low with no report; a report about something else beside a low wallet.
  assert.deepEqual(agentCardView(base).alerts, ['agent wallet low — its uploads to 0G Storage may fail; /topup']);
  assert.deepEqual(agentCardView({ ...base, card: { ...base.card, warning: 'disk almost full' } }).alerts, ['disk almost full', 'agent wallet low — its uploads to 0G Storage may fail; /topup']);
  // Stopped, out of reach, nothing read yet.
  v = agentCardView({ agentId: '7', phase: 'stopped', stale: true });
  assert.deepEqual(v, { title: 'agent 7', status: 'stopped — /start', tone: 'idle', money: 'balances not read yet', alerts: ['attestor unreachable'] });
  assert.equal(agentCardView({ agentId: '7', phase: 'failed', failure: 'boot timed out' }).status, 'failed — /reset · boot timed out');
  assert.equal(agentCardView({ agentId: '7', phase: 'failed', failure: 'boot timed out' }).tone, 'bad');
});

test('/clear and /reset forget every kept conversation of that agent, and only of that agent', async () => {
  const all = Array.from({ length: 50 }, (_, i) => ({ seq: i * 2, role: i % 2 ? 'assistant' : 'user', text: `m${i}`, chars: 2 }))
  const asked = []
  const c = { sessionMessages: async (id, o) => { asked.push(o.limit); const older = all.filter((m) => o.before === undefined || m.seq < o.before); const data = older.slice(-o.limit); return { session: id, has_more: older.length > data.length, data } } }
  for (const key of ['5:owner-chat', '5:task-a', '51:owner-chat']) { forgetConversation(key); await readConversationKept(c, key, key.split(':')[1]) }
  forgetAgentConversations('5')
  asked.length = 0
  await readConversationKept(c, '51:owner-chat', 'owner-chat')
  assert.deepEqual(asked, [40], 'agent 51 keeps its copy')
  asked.length = 0
  await readConversationKept(c, '5:owner-chat', 'owner-chat')
  assert.deepEqual(asked, [200], 'agent 5 reads whole again')
})
