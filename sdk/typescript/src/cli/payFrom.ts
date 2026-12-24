/**
 * @file payFrom.ts
 * @description The 0G account way of the CLI: the one question a deploy asks,
 * the permission it takes (a grant, never a deposit), and the pieces the
 * balance and the address views need so the two ways never mix.
 */

import type { SandboxPayFrom } from '../context';
import { grantCoversAction } from '../SandboxGrant';

export const PAY_FROM_QUESTION = 'pay for the sandbox from: 1) 0G account  2) sandbox deposit';
export const ACCOUNT_PERMISSION_LEAD =
  'this lets AgentDNA create, start, stop and delete sandboxes paid by this 0G account, until the grant ends or is revoked';
export const GRANT_DAYS_QUESTION = 'for how many days? (1–366) [Enter cancels]: ';

export function payFromQuestion(lastAnswer: SandboxPayFrom | null): string {
  const hint = lastAnswer === '0g-account' ? 'Enter = 0G account' : lastAnswer === 'deposit' ? 'Enter = sandbox deposit' : 'Enter cancels';
  return `${PAY_FROM_QUESTION} [${hint}]: `;
}

export function parsePayArg(arg: string | undefined): SandboxPayFrom | null {
  if (arg === undefined || arg === '') return null;
  const m = /^pay=(0g-account|deposit)$/.exec(arg);
  if (!m) throw new Error(`pay= takes '0g-account' or 'deposit', not '${arg}'`);
  return m[1] as SandboxPayFrom;
}

/** Days → validUntil. A grant on the account way always ends, at most 366
 *  days ahead. */
export function accountDaysToValidUntil(days: number, nowSec: number): number {
  if (!Number.isSafeInteger(days) || days < 1 || days > 366) {
    throw new Error(`days must be 1–366, got ${String(days)}`);
  }
  return nowSec + days * 86400;
}

export async function pickPayFrom(
  io: { ask: (q: string) => Promise<string>; say: (text: string) => void },
  lastAnswer: SandboxPayFrom | null,
): Promise<SandboxPayFrom | null> {
  const answer = (await io.ask(payFromQuestion(lastAnswer))).trim();
  if (/^1$/.test(answer) || /account/i.test(answer)) return '0g-account';
  if (/^2$/.test(answer) || /deposit/i.test(answer)) return 'deposit';
  if (!answer) {
    if (lastAnswer) return lastAnswer;
    return null;
  }
  throw new Error(`answer 1 (0G account) or 2 (sandbox deposit), not '${answer}'`);
}

export interface AccountPermissionIo {
  ag: {
    sandboxGrant: {
      status(owner?: unknown, opts?: { payFrom?: SandboxPayFrom }): Promise<{
        grantee: string;
        grant: { actions?: string[]; valid_until: number } | null;
      }>;
      allow(opts?: { actions?: ('create' | 'start' | 'stop' | 'delete')[]; validUntil?: number; payFrom?: SandboxPayFrom }): Promise<void>;
    };
  };
  ask: (q: string) => Promise<string>;
  say: (text: string) => void;
  ownerAddress?: string;
  nowSec?: number;
}

export async function ensureAccountPermission(io: AccountPermissionIo, action: 'create' | 'start' = 'create'): Promise<boolean> {
  const status = await io.ag.sandboxGrant.status(io.ownerAddress ?? undefined, { payFrom: '0g-account' });
  const nowSec = io.nowSec ?? Math.floor(Date.now() / 1000);
  if (grantCoversAction(status, action, nowSec)) return true;
  io.say(`${ACCOUNT_PERMISSION_LEAD}. Who pays: this wallet's 0G account.\n`);
  for (;;) {
    const answer = (await io.ask(GRANT_DAYS_QUESTION)).trim();
    if (!answer) return false;
    const days = Number(answer);
    try {
      const validUntil = accountDaysToValidUntil(days, nowSec);
      await io.ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create', 'start', 'stop', 'delete'], validUntil });
      return true;
    } catch (e) {
      io.say(`  ${(e as Error).message}\n`);
    }
  }
}

/** The balance view of the two ways: only the deposit-way agents burn the
 *  prepaid balance; the account-way ones are listed in one line. */
export function burnAndRunway(
  rows: Array<{ phase: string; payFrom: SandboxPayFrom | null }>,
  costPerMinWei: bigint,
  spendableWei: bigint | null,
): { depositRunning: number; accountRunning: number; burnPerMin: bigint; runway: number | null } {
  const running = rows.filter((r) => r.phase === 'running');
  const accountRunning = running.filter((r) => r.payFrom === '0g-account').length;
  const depositRunning = running.length - accountRunning;
  const burnPerMin = costPerMinWei * BigInt(depositRunning);
  const runway = burnPerMin > 0n && spendableWei != null ? Number(spendableWei / burnPerMin) : null;
  return { depositRunning, accountRunning, burnPerMin, runway };
}

/** A container's address. The proxy self-assembly is the deposit way's
 *  fallback only: on the account way the address is what the attestor (or
 *  the owner's placement row) says, or nothing. */
export function agentUrlOf(
  d: {
    url?: string | null;
    agent_card?: { url?: string } | null;
    sandbox_id?: string | null;
    sandbox_way?: string | null;
    preview_urls?: Record<string, unknown> | null;
    placement?: { preview_urls?: Record<string, unknown> } | null;
  },
  proxy: string | null,
): string | null {
  const previewOf = (m: Record<string, unknown> | null | undefined): string | null => {
    const u = m?.['8080'];
    return typeof u === 'string' && /^https?:\/\//.test(u) ? u : null;
  };
  const cardBase = d.agent_card?.url?.replace(/\/hello$/, '');
  const preview = previewOf(d.preview_urls) ?? previewOf(d.placement?.preview_urls);
  const assembly = d.sandbox_id && proxy && d.sandbox_way !== 'account'
    ? proxy.includes(':')
      ? `http://8080-${d.sandbox_id}.${proxy}`
      : `https://8080-${d.sandbox_id}.${proxy}`
    : null;
  return d.url ?? cardBase ?? preview ?? assembly ?? null;
}

export function usdPerHour(micros: number): string {
  const m = Math.max(0, Math.floor(micros));
  if (m === 0) return '$0.00/h';
  if (m >= 1_000_000) return `$${(Math.ceil(m / 10_000) / 100).toFixed(2)}/h`;
  const decimals = Math.max(2, 6 - ((/0*$/.exec(String(m)) ?? [''])[0].length));
  return `$${(m / 1_000_000).toFixed(decimals)}/h`;
}

export function accountPriceLine(offer: { hourlyMicros: number | null; stoppedHourlyMicros: number | null }, limitMicros: number): string {
  const parts = [`${usdPerHour(offer.hourlyMicros ?? 0)} while it runs`];
  if (offer.stoppedHourlyMicros !== null) parts.push(`${usdPerHour(offer.stoppedHourlyMicros)} while it is stopped`);
  return `0G account: ${parts.join(', ')}. You sign for at most ${usdPerHour(limitMicros)}.`;
}

const shortAccount = (a: string): string => (a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);

export function accountPhasePrice(
  phase: string,
  hourlyMicros: number | null | undefined,
  stoppedHourlyMicros: number | null | undefined,
  payer: string | null | undefined,
): string | null {
  if (!payer) return null;
  if (phase === 'running' && hourlyMicros != null) {
    return `${usdPerHour(hourlyMicros)} from the 0G account ${shortAccount(payer)}`;
  }
  if (phase === 'stopped' && stoppedHourlyMicros != null) {
    return `${usdPerHour(stoppedHourlyMicros)} for its disk from the 0G account ${shortAccount(payer)}`;
  }
  return null;
}

export function accountAgentsPriceLine(
  rows: Array<{ phase: string; payFrom: import('../context').SandboxPayFrom | null; placement: { hourlyMicros: number | null; stoppedHourlyMicros: number | null } | null }>,
): string | null {
  const mine = rows.filter((r) => r.payFrom === '0g-account' && r.placement);
  if (!mine.length) return null;
  const running = mine.filter((r) => r.phase === 'running').length;
  let sum = 0;
  let unknown = 0;
  for (const r of mine) {
    const price = r.phase === 'running' ? r.placement!.hourlyMicros : r.phase === 'stopped' ? r.placement!.stoppedHourlyMicros : null;
    if (price == null) unknown += 1;
    else sum += price;
  }
  const together = `from a 0G account ${mine.length} ${mine.length === 1 ? 'agent' : 'agents'}, ${running} running — ${usdPerHour(sum)} together`;
  return `${together}${unknown ? `, ${unknown} at a price not known` : ''}, paid there, not here`;
}
