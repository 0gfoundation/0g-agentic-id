/**
 * @file status.ts
 * @description `0g-agentdna status <agent>` — one agent's full picture
 * (spec v0.03 §3.2): all three coordinates (agentId / sealId / agentSeal),
 * phase, and the FOLDED failure reason (`--json` also carries the container
 * url, which the human output leaves out). `<agent>` is a decimal agentId
 * or a 0x… sealId; the command resolves the other coordinates from chain +
 * the attestor listing.
 *
 * Failure folding: the public /deployments listing withholds failure reasons
 * (owner-only since #64). When phase=failed and a wallet is configured, this
 * command silently does the owner-signed listing to surface the reason —
 * the step that otherwise requires a hand-written signing script.
 */

import type { Address, Hash } from 'viem';
import type { AgenticID } from '../../AgenticID';
import { buildClient } from '../sdk';
import { CliError, cmdStep, shellTo } from '../errors';
import { explainError } from '../plain';
import { cleanCell } from './cells';
import { emitOk, note, print } from '../envelope';
import { parseAgentRef } from '../ref';
import { accountPhasePrice } from '../payFrom';
import { dataMovedOf, whereDecides } from '../storage';
import { storageWatchWords } from '../storageWords';
import type { CommandContext } from '../types';

const ZERO_ADDR = '0x0000000000000000000000000000000000000000';
const ZERO_HASH = `0x${'0'.repeat(64)}`;

/** The status payload — field names are part of the output contract. */
interface StatusData {
  agentId: bigint | null;
  sealId: Hash | null;
  agentSeal: Address | null;
  owner: Address | null;
  phase: string | null;
  url: string | null;
  name: string | null;
  createdAt: string | null;
  failureReason: string | null;
  /** Present only when phase=failed: the recommended recovery action. */
  hint?: string;
  payFrom: '0g-account' | 'deposit' | null;
  refused: { request: string; reason: string } | null;
  price: string | null;
}

type Row = Awaited<ReturnType<AgenticID['agent']['listDeployments']>>[number];

export async function run(ctx: CommandContext): Promise<void> {
  let ref = parseAgentRef(ctx.positionals[0]);
  const ag = await buildClient(ctx.env);

  // A truncated sealId (as printed by `list`) resolves against the listing —
  // unique prefix or bust.
  if (ref.kind === 'sealPrefix') {
    const prefix = ref.prefix;
    const rows = await ag.agent.listDeployments();
    const hits = rows.filter((r) => r.sealId?.toLowerCase().startsWith(prefix));
    if (hits.length !== 1) {
      throw new CliError(
        hits.length ? 'BAD_AGENT_REF' : 'AGENT_NOT_FOUND',
        hits.length
          ? `"${ctx.positionals[0]}" matches ${hits.length} agents — add more hex chars`
          : `agent ${cleanCell(ctx.positionals[0])} does not exist on this attestor`,
        { remedy: `${cmdStep('list')} shows the agents here` },
      );
    }
    ref = { kind: 'sealId', sealId: hits[0].sealId as Hash };
  }

  // — resolve the coordinate pair (either direction) —
  let agentId: bigint | null = null;
  let sealId: Hash | null = null;
  if (ref.kind === 'agentId') {
    agentId = ref.agentId;
    // ownerOf is the existence oracle: ERC-721 reverts for unknown tokens.
    try {
      await ag.agent.ownerOf(agentId);
    } catch {
      throw new CliError('AGENT_NOT_FOUND', `agent ${agentId} does not exist on this attestor's chain`, {
        remedy: `${cmdStep('list')} shows the agents here`,
      });
    }
    try {
      const s = await ag.agent.getSealId(agentId);
      sealId = s === ZERO_HASH ? null : s;
    } catch {
      sealId = null; // non-seal-bound agent — chain-only picture below
    }
  } else {
    sealId = ref.sealId;
    try {
      const id = await ag.agent.getAgentIdBySealId(sealId);
      agentId = id === 0n ? null : id; // 0 = accepted but not minted yet
    } catch {
      agentId = null;
    }
  }

  // — attestor deployment row (by sealId), public tier first —
  let row: Row | undefined;
  if (sealId) {
    const bySeal = (rows: Row[]): Row | undefined =>
      rows.find((r) => r.sealId.toLowerCase() === sealId!.toLowerCase());
    try {
      row = bySeal(await ag.agent.listDeployments());
    } catch (e) {
      note(`attestor listing unavailable (${explainError(e).message}) — chain-only view`);
    }

    // Not minted AND no deployment row → the sealId leads nowhere.
    if (!row && agentId === null) {
      throw new CliError('AGENT_NOT_FOUND', `seal ${sealId} has no deployment and no minted agent`, {
        remedy: `${cmdStep('list')} shows the agents here`,
      });
    }

    // — failure folding: owner-tier reason when the public one is withheld —
    if (row && row.phase === 'failed' && !row.lastProvisionError) {
      if (ctx.env.privateKey) {
        try {
          row = bySeal(await ag.agent.listMyDeployments()) ?? row;
        } catch (e) {
          note(`could not fetch the owner-tier failure reason (${explainError(e).message})`);
        }
      } else {
        note(`the failure reason is owner-only: ${shellTo('login', 'save your owner key')} (or set AGENTIC_PRIVATE_KEY), then look again`);
      }
    }
  }

  // — chain-side fields for a minted agent —
  let owner: Address | null = row?.owner ?? null;
  let agentSeal: Address | null = null;
  if (agentId !== null) {
    try {
      owner = await ag.agent.ownerOf(agentId);
    } catch { /* keep row owner */ }
    try {
      const s = await ag.agent.getAgentSeal(agentId);
      agentSeal = s === ZERO_ADDR ? null : s;
    } catch { /* stays null */ }
  }

  let payFrom: StatusData['payFrom'] = null;
  if (sealId) {
    try { payFrom = (await ag.agent.deployment(sealId)).payFrom; } catch { payFrom = null; }
  }

  const data: StatusData = {
    agentId: agentId ?? row?.agentId ?? null,
    sealId,
    agentSeal,
    owner,
    phase: row?.phase ?? null,
    url: row?.url ?? null,
    name: row?.name ?? null,
    createdAt: row?.createdAt ?? null,
    failureReason: row?.lastProvisionError ?? null,
    payFrom,
    refused: row?.lastRefused ? { request: row.lastRefused.request, reason: row.lastRefused.reason } : null,
    price: accountPhasePrice(row?.phase ?? '', row?.placement?.hourlyMicros, row?.placement?.stoppedHourlyMicros, row?.placement?.payer),
  };
  const storageWatch = row?.storage
    ? storageWatchWords({
        id: String(data.agentId ?? `0x${(sealId ?? row.sealId).slice(2, 12)}`),
        state: row.storage.state,
        endsAt: row.storage.endsAt,
        needed: whereDecides(row.storage.state) ? await dataMovedOf(ag, row.sealId) : undefined,
      })
    : null;

  if (data.phase === 'failed') {
    // retry preserves the minted identity; a redeploy would orphan it.
    data.hint = `${shellTo(`retry ${agentId ?? data.agentId ?? `0x${(sealId ?? '').slice(2, 12)}`}`, 'recover it under the same on-chain identity')} — do not redeploy`;
  }

  if (ctx.json) {
    emitOk(data);
    return;
  }
  // An 11-column label: the 66-character sealId line fits 80 columns.
  const show = (v: unknown): string => (v === null || v === undefined ? '—' : String(v));
  print(`agentId:   ${show(data.agentId)}`);
  print(`sealId:    ${show(data.sealId)}`);
  print(`agentSeal: ${show(data.agentSeal)}`);
  print(`owner:     ${show(data.owner)}`);
  print(`phase:     ${show(data.phase)}`);
  if (data.payFrom === '0g-account') print(`paid by:   0G account`);
  print(`name:      ${show(data.name)}`);
  print(`createdAt: ${show(data.createdAt)}`);
  if (storageWatch) print(`storage:   ⚠ ${storageWatch}`);
  print(`failure:   ${show(data.failureReason)}`);
  if (data.refused) print(`refused:   the last ${data.refused.request} was refused: ${data.refused.reason}`);
  if (data.price) print(`price:     ${data.price}`);
  if (data.hint) print(`hint:      ${data.hint}`);
}
