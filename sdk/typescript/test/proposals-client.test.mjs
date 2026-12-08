// Skill proposals on the SDK client (0g-harness, kind `proposals`): present
// only when declared and with the owner token, each method hits its route,
// and the CLI renders a proposal with the agent's text cleaned for the
// terminal.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { makeAgentClient } from '../dist/AgentClient.js';
import { readOnlyCommand, renderProposal, renderProposalTable } from '../dist/cli/commands/interactive.js';
import { HARNESS_ONLY_KEYS } from '../dist/cli/settings.js';

const ROUTES = [
  { prefix: '/v1/', kind: 'chat', auth: 'bearer', signed: false },
  { prefix: '/v1/proposals', kind: 'proposals', auth: 'bearer', signed: false },
];
const ESC = '\u001b[2J';

const summary = (over = {}) => ({ id: 'p-k3x9a2m1', state: 'pending', task: 'task-p-k3x9a2m1', auto: false, skills: [{ name: 'research', change: 'changed' }, { name: 'gate', change: 'added', trial: 'loaded' }], basis: 5, created_at: 1000, ...over });
const full = (over = {}) => ({ ...summary(), object: 'proposal', effect: `List pricing tiers${ESC}\nThree jobs missed them.`, diff: '--- a/skills/research/SKILL.md\n+++ b/skills/research/SKILL.md\n@@\n-Write.\n+List every tier.\n', notes: [], problems: [], basis: [{ id: 'e-1', outcome: 'failed', skills: ['research'], lesson: 'List pricing tiers first.' }], ...over });

test('proposals: only with the kind and the owner token', () => {
  assert.equal(typeof makeAgentClient({ base: 'http://x', services: [], routes: ROUTES, token: 't' }).listProposals, 'function');
  assert.equal(makeAgentClient({ base: 'http://x', services: [], routes: ROUTES }).listProposals, undefined);
  assert.equal(makeAgentClient({ base: 'http://x', services: [], routes: ROUTES.slice(0, 1), token: 't' }).listProposals, undefined);
});

test('proposals: list, get, approve one or several, reject and revert hit their routes', async () => {
  const seen = [];
  const srv = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : undefined, auth: req.headers.authorization });
      const json = (status, o) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (req.url === '/v1/proposals' && req.method === 'GET') return json(200, { object: 'list', data: [summary()], auto_apply: true, staged: 3 });
      if (req.url === '/v1/proposals/approve') return json(200, { object: 'list', data: [full({ state: 'applied' }), full({ id: 'p-zzzzzz1', state: 'applied' })] });
      if (req.url.endsWith('/approve')) return json(200, full({ state: 'applied' }));
      if (req.url.endsWith('/reject')) return json(200, full({ state: 'rejected' }));
      if (req.url.endsWith('/revert')) return json(409, { error: { message: 'the live skill research changed since', code: 'changed' } });
      return json(200, full());
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const c = makeAgentClient({ base: `http://127.0.0.1:${srv.address().port}`, services: [], routes: ROUTES, token: 'owner-token' });
    assert.deepEqual(await c.listProposals(), { proposals: [summary()], autoApply: true, staged: 3 });
    assert.equal((await c.getProposal('p-k3x9a2m1')).object, 'proposal');
    assert.equal((await c.approveProposals(['p-k3x9a2m1']))[0].state, 'applied');
    assert.equal((await c.approveProposals(['p-k3x9a2m1', 'p-zzzzzz1'])).length, 2);
    assert.equal((await c.rejectProposal('p-k3x9a2m1')).state, 'rejected');
    await assert.rejects(c.revertProposal('p-k3x9a2m1'), /HTTP 409: .*the live skill research changed/);
    await assert.rejects(c.getProposal('../tasks'), /not a proposal id/);
    assert.deepEqual(seen.map((x) => `${x.method} ${x.url}`), [
      'GET /v1/proposals', 'GET /v1/proposals/p-k3x9a2m1', 'POST /v1/proposals/p-k3x9a2m1/approve', 'POST /v1/proposals/approve',
      'POST /v1/proposals/p-k3x9a2m1/reject', 'POST /v1/proposals/p-k3x9a2m1/revert',
    ]);
    assert.deepEqual(seen[3].body, { ids: ['p-k3x9a2m1', 'p-zzzzzz1'] });
    assert.ok(seen.every((x) => x.auth === 'Bearer owner-token'));
  } finally { await new Promise((r) => srv.close(r)); }
});

test('proposals: the CLI list and show, cleaned for the terminal; reading them runs during a turn', () => {
  const rows = renderProposalTable([summary(), summary({ id: 'p-aaaaaa1', state: 'applied', auto: true, skills: [{ name: 'notes.md', change: 'removed' }] })], 1000 * 1000 + 60_000);
  assert.match(rows[0], /ID\s+STATE\s+BASIS\s+AGE\s+SKILLS/);
  assert.match(rows[1], /p-k3x9a2m1\s+pending\s+5 jobs\s+.*~research \+gate/);
  assert.match(rows[2], /applied \(auto\).*-notes\.md/);
  const shown = renderProposal(full()).join('\n');
  assert.ok(!shown.includes('\u001b'), 'escape sequences are cleaned');
  assert.match(shown, /proposal p-k3x9a2m1 — pending/);
  assert.match(shown, /skills: research changed, gate added \(plugin loaded\)/);
  assert.match(shown, /- failed: List pricing tiers first\./);
  assert.match(shown, /\+List every tier\./);
  assert.match(shown, /\/proposals approve p-k3x9a2m1 · reject p-k3x9a2m1/);
  assert.match(renderProposal(full({ state: 'applied' })).join('\n'), /\/proposals revert p-k3x9a2m1 puts it back/);
  assert.equal(readOnlyCommand('/proposals'), true);
  assert.equal(readOnlyCommand('/proposals show p-k3x9a2m1'), true);
  assert.equal(readOnlyCommand('/proposals approve p-k3x9a2m1'), false);
  assert.ok(HARNESS_ONLY_KEYS.includes('skillProposalsAutoApply'));
});
