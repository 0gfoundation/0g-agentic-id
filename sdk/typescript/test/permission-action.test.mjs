import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'permission-action-xdg'));

/**
 * the permission is asked for the action that is about to happen —
 * `create` for deploy, reset and retry, `start` for the start of an
 * existing sandbox. A grant that names only the other action does not
 * pass. The question and the signature stay the same (all four actions).
 */

const askOf = (replies) => {
  const asked = [];
  return { asked, ask: async (q) => { asked.push(q); return replies.length ? replies.shift() : ''; } };
};

const grantOf = (actions, nowSec) => ({ owner: '0x' + 'aa'.repeat(20), grantee: '0x' + 'ee'.repeat(20), actions, valid_until: nowSec + 86400, created_at: 1 });

test('a start needs a grant that names start; one that names only create does not pass', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const nowSec = Math.floor(Date.now() / 1000);
  const allowed = [];
  const ag = { sandboxGrant: { status: async () => ({ grantee: '0x' + 'ee'.repeat(20), grant: grantOf(['create'], nowSec) }), allow: async (o) => { allowed.push(o); } } };
  const { ask, asked } = askOf(['30']);
  assert.equal(await ensureAccountPermission({ ag, ask, say: () => {} }, 'start'), true);
  assert.equal(allowed.length, 1, 'the missing permission was asked for and given');
  assert.deepEqual(allowed[0].actions, ['create', 'start', 'stop', 'delete'], 'the signature still covers all four actions');
  assert.ok(asked.some((q) => q.includes('for how many days')), 'the days question is the same');
});

test('a create needs a grant that names create; one that names only start does not pass', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const nowSec = Math.floor(Date.now() / 1000);
  const allowed = [];
  const ag = { sandboxGrant: { status: async () => ({ grantee: '0x' + 'ee'.repeat(20), grant: grantOf(['start', 'stop', 'delete'], nowSec) }), allow: async (o) => { allowed.push(o); } } };
  const { ask } = askOf(['30']);
  assert.equal(await ensureAccountPermission({ ag, ask, say: () => {} }, 'create'), true);
  assert.equal(allowed.length, 1, 'the missing permission was asked for and given');
  assert.deepEqual(allowed[0].actions, ['create', 'start', 'stop', 'delete']);
});

test('a living grant that names the needed action asks nothing, on both actions', async () => {
  const { ensureAccountPermission } = await import('../dist/cli/payFrom.js');
  const nowSec = Math.floor(Date.now() / 1000);
  for (const action of ['create', 'start']) {
    const ag = { sandboxGrant: { status: async () => ({ grantee: '0x' + 'ee'.repeat(20), grant: grantOf(['create', 'start', 'stop', 'delete'], nowSec) }), allow: async () => { throw new Error('not asked'); } } };
    assert.equal(await ensureAccountPermission({ ag, ask: async () => { throw new Error('not asked'); }, say: () => {} }, action), true);
  }
});
