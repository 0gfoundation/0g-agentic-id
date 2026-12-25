import { getAddress, isAddress, type Address, type Hash } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { createOperatorRecord } from '../../DelegationRecords';
import { OPERATOR_ALLOWED } from '../../Delegations';
import { buildClient } from '../sdk';
import { CliError } from '../errors';
import { emitOk, note, print } from '../envelope';
import { requireAttestorUrl, requirePrivateKey } from '../env';
import { parseAgentRef } from '../ref';
import { cleanCell } from './cells';
import { resolveSealId } from './settings';
import type { CommandContext } from '../types';

const USAGE = '0g-agentdna operator issue <holder> --agents <id,…> --permissions <name,…> [--expires <days>] · operator list · operator revoke <id> · operator revoke all';
const ID = /^0x[0-9a-fA-F]{64}$/;
const DAY = 86400;

function usage(message: string): CliError {
  return new CliError('BAD_FLAG', message, { remedy: USAGE });
}

const list = (value: string | undefined): string[] => (value ?? '').split(',').map((s) => s.trim()).filter(Boolean);

export async function run(ctx: CommandContext): Promise<void> {
  const [verb, arg, ...extra] = ctx.positionals;
  if (verb === 'issue') return issue(ctx, arg, extra);
  if (verb === 'list') {
    if (arg !== undefined) throw usage('operator list takes no argument');
    return listed(ctx);
  }
  if (verb === 'revoke') return revoke(ctx, arg, extra);
  throw new CliError('BAD_FLAG', `operator needs issue, list or revoke (got "${cleanCell(verb ?? '')}")`, { remedy: USAGE });
}

async function issue(ctx: CommandContext, holder: string | undefined, extra: string[]): Promise<void> {
  if (extra.length > 0) throw usage('operator issue takes one argument, the platform\'s wallet address');
  if (!holder || !isAddress(holder) || /^0x0{40}$/i.test(holder)) {
    throw usage('operator issue needs the platform\'s wallet address: operator issue <holder> --agents … --permissions …');
  }
  const agents = list(ctx.flags.agents);
  if (agents.length === 0) throw usage('--agents names at least one agent: a decimal agentId or a 0x… sealId, several separated by commas');
  const permissions = list(ctx.flags.permissions);
  if (permissions.length === 0) throw usage(`--permissions names at least one of ${OPERATOR_ALLOWED.join(', ')}`);
  const outside = permissions.filter((p) => !(OPERATOR_ALLOWED as readonly string[]).includes(p));
  if (outside.length > 0) {
    throw new CliError('BAD_FLAG', `--permissions takes only ${OPERATOR_ALLOWED.join(', ')}; not ${outside.map((p) => `"${cleanCell(p)}"`).join(', ')} (an operator record never carries credentials)`, { remedy: USAGE });
  }
  const now = Math.floor(Date.now() / 1000);
  let expiresAt: number | undefined;
  if (ctx.flags.expires !== undefined) {
    const days = Number(ctx.flags.expires);
    if (!Number.isSafeInteger(days) || days <= 0 || days > 36500) throw usage('--expires is a whole number of days (up to 36500)');
    expiresAt = now + days * DAY;
  }
  const ag = await buildClient(ctx.env, { withWallet: true });
  const seals: Hash[] = [];
  for (const raw of agents) seals.push(await resolveSealId(ag, parseAgentRef(raw), raw));
  const account = privateKeyToAccount(requirePrivateKey(ctx.env));
  const out = await createOperatorRecord({
    attestorUrl: requireAttestorUrl(ctx.env),
    walletClient: { signTypedData: (args) => account.signTypedData(args as Parameters<typeof account.signTypedData>[0]) },
    owner: account.address as Address,
    domain: ag.delegations.domain(),
    holder: getAddress(holder),
    agents: seals,
    permissions,
    now,
    ...(expiresAt === undefined ? {} : { expiresAt }),
  });
  if (ctx.json) {
    emitOk({ record: out.record, signature: out.signature });
    return;
  }
  note(`operator record ${out.record.id} was signed once and registered; hand this one object to the platform:`);
  print(JSON.stringify({ record: out.record, signature: out.signature }));
}

const rowOf = (r: { record: { id: `0x${string}`; holder: Address; agents: readonly `0x${string}`[]; permissions: readonly string[]; issued_at: number; expires_at: number }; state: string; revokedAt?: number }) => ({
  id: r.record.id,
  holder: r.record.holder,
  agents: [...r.record.agents],
  permissions: [...r.record.permissions],
  issued_at: r.record.issued_at,
  expires_at: r.record.expires_at,
  state: r.state,
  revoked_at: r.revokedAt ?? null,
});

async function listed(ctx: CommandContext): Promise<void> {
  const ag = await buildClient(ctx.env, { withWallet: true });
  const rows = (await ag.delegations.list()).filter((r) => r.record.kind === 'operator').map(rowOf);
  if (ctx.json) {
    emitOk(rows);
    return;
  }
  if (rows.length === 0) {
    print('(no operator records)');
    return;
  }
  for (const r of rows) {
    const when = r.expires_at === 0 ? 'no expiry' : `expires ${new Date(r.expires_at * 1000).toISOString()}`;
    print(`${r.id}  ${r.state.padEnd(7)}  holder ${cleanCell(r.holder)}  ${r.agents.length} agent${r.agents.length === 1 ? '' : 's'}  ${cleanCell(r.permissions.join(','))}  ${when}${r.revoked_at === null ? '' : `  revoked ${new Date(r.revoked_at * 1000).toISOString()}`}`);
  }
}

async function revoke(ctx: CommandContext, id: string | undefined, extra: string[]): Promise<void> {
  if (extra.length > 0) throw usage('operator revoke takes one argument: the record\'s id, or all');
  if (id === 'all') {
    const ag = await buildClient(ctx.env, { withWallet: true });
    await ag.delegations.revokeAll({ kind: 'operator' });
    if (ctx.json) emitOk({ kind: 'operator', revoked: true });
    else print('revoked every operator record you issued');
    return;
  }
  if (!id || !ID.test(id)) throw usage('operator revoke needs the record\'s id: operator revoke <id> (0x…, 32 bytes; operator list shows it) — or all, for every operator record you issued');
  const ag = await buildClient(ctx.env, { withWallet: true });
  const mine = await ag.delegations.list();
  const known = mine.some((r) => r.record.id.toLowerCase() === id.toLowerCase());
  await ag.delegations.revoke(id as `0x${string}`);
  if (ctx.json) {
    emitOk({ id, revoked: true });
    return;
  }
  if (known) print(`revoked operator record ${id}`);
  else print('not registered with the attestor; revoked, so it can never act');
}
