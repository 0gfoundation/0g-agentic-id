import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.XDG_CONFIG_HOME ??= '/tmp/z3-answers-xdg';

const { SandboxSellerError, AccountRefusedError, accountAnswerOf } = await import('../dist/SandboxSeller.js');

/**
 * Z3: an answer that is JSON but no object is "none of them" — the plain
 * error of before — never a TypeError out of the error path.
 */

const grantMissing = () => new Error('no grant');

test('a body that is JSON but no object is none of them', () => {
  for (const text of ['null', '[]', '"x"', '3', '{"error":null}', '{"error":"x"}']) {
    assert.equal(accountAnswerOf(503, text, grantMissing), null, text);
    assert.equal(accountAnswerOf(402, text, grantMissing), null, text);
  }
});

test('a real typed answer is still mapped, unchanged', () => {
  const seller = accountAnswerOf(503, JSON.stringify({ error: { code: 'sandbox_broker_unavailable', message: 'away' } }), grantMissing);
  assert.ok(seller instanceof SandboxSellerError);
  assert.equal(seller.message, 'away');
  const refused = accountAnswerOf(402, JSON.stringify({ error: { code: 'account_refused', message: 'no funds' }, reason: 'no_funds' }), grantMissing);
  assert.ok(refused instanceof AccountRefusedError);
  const missing = accountAnswerOf(402, JSON.stringify({ error: { code: 'sandbox_grant_missing', message: 'no create' }, action: 'create', way: 'account' }), (action, payFrom, message) => new Error(message));
  assert.match(missing.message, /no create/);
});
