// The owner's sessions on the SDK client (0g-harness, kind `sessions`):
// present only on a declared route with a way to authenticate; each method
// hits its route and session ids are checked before they reach a URL.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { makeAgentClient } from '../dist/AgentClient.js';

const HARNESS = [
  { prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false },
  { prefix: '/v1/sessions', kind: 'sessions', auth: 'bearer', signed: false },
];
const CHAT_ONLY = [{ prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false }];

test('sessions: only on a declared sessions route, with a way to authenticate', () => {
  assert.equal(typeof makeAgentClient({ base: 'http://x', services: [], routes: HARNESS, token: 't' }).promptSession, 'function');
  assert.equal(makeAgentClient({ base: 'http://x', services: [], routes: CHAT_ONLY, token: 't' }).sessions, undefined);
  assert.equal(makeAgentClient({ base: 'http://x', services: [], routes: HARNESS }).sessions, undefined);
});

test('sessions: list, create, one, prompt, cancel hit their routes', async () => {
  const seen = [];
  const row = { id: 'sess-a1', object: 'session', kind: 'session', title: 'research\u001b[2J', state: 'idle', created_at: 1, updated_at: 2 };
  const srv = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : undefined });
      res.writeHead(req.url === '/v1/sessions' && req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' });
      if (req.url === '/v1/sessions' && req.method === 'GET') return res.end(JSON.stringify({ object: 'list', data: [row] }));
      if (req.url.endsWith('/prompt')) return res.end(JSON.stringify({ merged: false, id: 'resp_9', session: 'sess-a1' }));
      if (req.url.endsWith('/cancel')) return res.end(JSON.stringify({ cancelled: 'resp_9', session: 'sess-a1' }));
      return res.end(JSON.stringify(row));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const c = makeAgentClient({ base: `http://127.0.0.1:${srv.address().port}`, services: [], routes: HARNESS, token: 't' });
    const list = await c.sessions();
    assert.equal(list[0].id, 'sess-a1');
    assert.ok(!list[0].title.includes('\u001b'), 'titles are cleaned for the terminal');
    assert.equal((await c.createSession({ title: 'x', fork: 'owner-chat' })).id, 'sess-a1');
    assert.equal((await c.session('sess-a1')).id, 'sess-a1');
    assert.deepEqual(await c.promptSession('sess-a1', 'hi', { mode: 'steer' }), { merged: false, id: 'resp_9', session: 'sess-a1' });
    assert.deepEqual(await c.cancelSession('sess-a1'), { cancelled: 'resp_9', session: 'sess-a1' });
    assert.deepEqual(seen.map((x) => [x.method, x.url]), [
      ['GET', '/v1/sessions'], ['POST', '/v1/sessions'], ['GET', '/v1/sessions/sess-a1'],
      ['POST', '/v1/sessions/sess-a1/prompt'], ['POST', '/v1/sessions/sess-a1/cancel'],
    ]);
    assert.deepEqual(seen[1].body, { title: 'x', fork: 'owner-chat' });
    assert.deepEqual(seen[3].body, { text: 'hi', mode: 'steer' });
    assert.throws(() => c.promptSession('../activities', 'x'), /not a session id/);
  } finally {
    srv.closeAllConnections?.(); srv.close();
  }
});

test('sessionMessages: a page of the conversation, cleaned for the terminal with line breaks kept; null from a runtime without the route', async () => {
  const seen = [];
  const srv = createServer((req, res) => {
    seen.push(req.url);
    if (req.url.startsWith('/v1/sessions/sess-old/')) { res.writeHead(404, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ error: { message: 'no route for GET /v1/sessions/sess-old/messages' } })); }
    // An older sealed: the path is not among the endpoints it forwards (Go's NotFound).
    if (req.url.startsWith('/v1/sessions/sess-oldsealed/')) { res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }); return res.end('404 page not found\n'); }
    if (req.url.startsWith('/v1/sessions/sess-gone/')) { res.writeHead(404, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ error: { message: 'no session sess-gone', code: 'not_found' } })); }
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.includes('tools=1')) {
      return res.end(JSON.stringify({ object: 'list', session: 'owner-chat', has_more: false, data: [
        { seq: 6, role: 'tool', at: 1700000003, turn: 1, tool: 'mcp__browser__browser_navigate\u001b[2J', arguments: { text: '{"url":"https://e.com"}', chars: 22 }, result: { text: 'Example\r\nDomain\u001b[31m', chars: 15, truncated: true, is_error: false } },
        { seq: 7, role: 'tool', turn: 1, tool: 'bash', arguments: { text: '{"command":"false"}', chars: 19 }, result: { text: 'exit 1', chars: 6, is_error: true } },
        { seq: 8, role: 'tool', turn: 1, tool: 'bash', arguments: { text: '{"command":"sleep 9"}', chars: 21 } },
      ] }));
    }
    res.end(JSON.stringify({ object: 'list', session: 'owner-chat', has_more: true, data: [
      { seq: 5, role: 'user', at: 1700000001, turn: 1, text: 'find\u001b[31m three\r\nsandboxes', chars: 22 },
      { seq: 10, role: 'assistant', at: 1700000009, turn: 1, text: 'E2B\nDaytona\u0007', chars: 12 },
      { seq: 11, role: 'system', text: 'not a message' },
    ] }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const c = makeAgentClient({ base: `http://127.0.0.1:${srv.address().port}`, services: [], routes: HARNESS, token: 't' });
    const page = await c.sessionMessages('owner-chat', { limit: 6, before: 40, maxChars: 100 });
    assert.equal(page.session, 'owner-chat');
    assert.equal(page.has_more, true);
    assert.deepEqual(page.data.map((m) => [m.seq, m.role, m.text]), [[5, 'user', 'find three\nsandboxes'], [10, 'assistant', 'E2B\nDaytona ']]);
    assert.equal(seen[0], '/v1/sessions/owner-chat/messages?limit=6&before=40&max_chars=100');
    // With tools: each call where it was made, its fields cleaned; a call with no result yet has none.
    const tools = await c.sessionMessages('owner-chat', { tools: true });
    assert.equal(seen[1], '/v1/sessions/owner-chat/messages?tools=1');
    assert.deepEqual(tools.data, [
      { seq: 6, role: 'tool', text: '', chars: 0, at: 1700000003, turn: 1, tool: 'mcp__browser__browser_navigate', arguments: { text: '{"url":"https://e.com"}', chars: 22 }, result: { text: 'Example\nDomain', chars: 15, truncated: true, is_error: false } },
      { seq: 7, role: 'tool', text: '', chars: 0, turn: 1, tool: 'bash', arguments: { text: '{"command":"false"}', chars: 19 }, result: { text: 'exit 1', chars: 6, is_error: true } },
      { seq: 8, role: 'tool', text: '', chars: 0, turn: 1, tool: 'bash', arguments: { text: '{"command":"sleep 9"}', chars: 21 } },
    ]);
    assert.equal(await c.sessionMessages('sess-old'), null);
    assert.equal(await c.sessionMessages('sess-oldsealed'), null);
    await assert.rejects(c.sessionMessages('sess-gone'), /HTTP 404: .*no session/);
    await assert.rejects(async () => c.sessionMessages('../x'), /not a session id/);
  } finally {
    srv.closeAllConnections?.(); srv.close();
  }
});
