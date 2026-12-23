import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'z11-cover-xdg'));

/**
 * Z11: one check, one place — grantCoversAction says whether a grant covers
 * an action now, for every caller (the SDK's preflights and the CLI's
 * permission question). A grant that has ended, has no end, names another
 * action, carries no list of actions, or is null, covers nothing.
 */

const { grantCoversAction } = await import('../dist/SandboxGrant.js');

const now = Math.floor(Date.now() / 1000);

test('table: what covers an action', () => {
  assert.equal(typeof grantCoversAction, 'function', 'the one check exists, exported from SandboxGrant');
  const living = { owner: 'o', grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: now + 3600, created_at: 1 };
  assert.equal(grantCoversAction({ grantee: 'g', grant: living }, 'create', now), true, 'a living grant naming the action covers it');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, valid_until: now - 1 } }, 'create', now), false, 'a grant that has ended covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, valid_until: undefined } }, 'create', now), false, 'a grant with no end covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: living }, 'delete', now), true);
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, actions: ['start', 'stop', 'delete'] } }, 'create', now), false, 'a wrong action covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, actions: 'create' } }, 'create', now), false, 'actions that is no list covers nothing');
  assert.equal(grantCoversAction({ grantee: 'g', grant: { ...living, actions: null } }, 'create', now), false);
  assert.equal(grantCoversAction({ grantee: 'g', grant: null }, 'create', now), false, 'no grant covers nothing');
  assert.equal(grantCoversAction(null, 'create', now), false);
  const endsNow = { ...living, valid_until: now };
  assert.equal(grantCoversAction({ grantee: 'g', grant: endsNow }, 'create', now), false, 'ending exactly now is not living');
});
