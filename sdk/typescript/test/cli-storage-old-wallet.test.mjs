import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'old-wallet-xdg'));

test('an agent on the old storage: its wallet pays only the uploads, AgentDNA the chain since 0.7.0', async () => {
  const { walletPaysLine } = await import('../dist/cli/commands/interactive.js');
  assert.equal(
    walletPaysLine(undefined),
    'agent — its own wallet, pays only the uploads to 0G Storage\n',
  );
});

test('a card in force keeps its sentence of the wallet needing none of it', async () => {
  const { walletPaysLine } = await import('../dist/cli/commands/interactive.js');
  assert.equal(
    walletPaysLine(false),
    'agent — its own wallet; from its first start with an allowance, its saves need none of it: the allowance pays the storage, AgentDNA the chain\n',
  );
});

test('the low-wallet line of a run on the old storage names the uploads, not the commits', async () => {
  const { agentCardView } = await import('../dist/cli/commands/interactive.js');
  const OG = 10n ** 18n;
  const low = agentCardView({ agentId: '893', phase: 'running', card: { gasWei: OG / 1000n } }).alerts;
  assert.deepEqual(low, ['agent wallet low — its uploads to 0G Storage may fail; /topup']);
  const card = agentCardView({ agentId: '893', phase: 'running', card: { gasWei: OG / 1000n, walletPaysSaves: false } }).alerts;
  assert.deepEqual(card, [], 'a card that pays warns of no low wallet');
});
