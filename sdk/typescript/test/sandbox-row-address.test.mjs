import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'sandbox-row-address-xdg'));

/**
 * the address of a sandbox at another provider comes from the public
 * row's own preview_urls — the row GET /deployment/:seal_id now carries for
 * an account-way agent — before the owner's placement; only http: and https:
 * addresses count; both ways, with and without a card.
 */

const { agentUrlOf } = await import('../dist/cli/payFrom.js');

const CARD = { agent_card: { url: 'https://card.example/hello' } };

test('the public row of the account way carries its own address, no card needed', () => {
  const row = { sandbox_id: 'sb-1', sandbox_way: 'account', preview_urls: { '8080': 'https://row.example' } };
  assert.equal(agentUrlOf(row, null), 'https://row.example');
  assert.equal(agentUrlOf({ ...row, ...CARD }, null), 'https://card.example', 'the card still wins over the preview');
});

test('the row\'s preview address wins over the owner placement\'s', () => {
  const row = {
    sandbox_id: 'sb-1', sandbox_way: 'account',
    preview_urls: { '8080': 'https://row.example' },
    placement: { payer: '0x' + 'aa'.repeat(20), preview_urls: { '8080': 'https://placed.example' } },
  };
  assert.equal(agentUrlOf(row, null), 'https://row.example');
});

test('the owner placement still answers when the row carries nothing, deposit way included', () => {
  const placed = { sandbox_id: 'sb-1', sandbox_way: 'account', placement: { preview_urls: { '8080': 'https://placed.example' } } };
  assert.equal(agentUrlOf(placed, null), 'https://placed.example');
  const deposit = { sandbox_id: 'sb-1', sandbox_way: 'deposit' };
  assert.equal(agentUrlOf(deposit, null), null, 'no proxy, nothing self-assembled on the deposit way');
  assert.equal(agentUrlOf(deposit, 'proxy.example'), 'https://8080-sb-1.proxy.example');
});

test('only http and https addresses count', () => {
  for (const bad of ['ftp://row.example', '//row.example', 'javascript:alert(1)', '']) {
    const row = { sandbox_id: 'sb-1', sandbox_way: 'account', preview_urls: { '8080': bad } };
    assert.equal(agentUrlOf(row, null), null, bad);
    const placed = { ...row, placement: { preview_urls: { '8080': bad } } };
    assert.equal(agentUrlOf(placed, null), null, `placement: ${bad}`);
  }
  assert.equal(agentUrlOf({ sandbox_id: 'sb-1', sandbox_way: 'account', preview_urls: { '8080': 'http://row.example' } }, null), 'http://row.example');
});
