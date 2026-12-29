/**
 * @file payFrom.ts
 * @description The 0G account way of the CLI: the one question a deploy asks,
 * the permission it takes (a grant, never a deposit), and the pieces the
 * balance and the address views need so the two ways never mix.
 */

import type { SandboxPayFrom } from '../context';
import { grantCoversAction } from '../SandboxGrant';

export const ACCOUNT_PERMISSION_LEAD =
  'this lets AgentDNA create, start, stop and delete sandboxes paid by this 0G account, until the grant ends or is revoked';
export const GRANT_DAYS_QUESTION = 'for how many days? (1–366) [Enter cancels]: ';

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
  unknownKey?: () => Promise<boolean>;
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
    let validUntil: number;
    try {
      validUntil = accountDaysToValidUntil(days, nowSec);
    } catch (e) {
      io.say(`  ${(e as Error).message}\n`);
      continue;
    }
    try {
      await io.ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create', 'start', 'stop', 'delete'], validUntil });
      return true;
    } catch (e) {
      const refused = e as { name?: string; reason?: string; message?: string };
      if (refused.reason === 'unknown_key') {
        if (!io.unknownKey) throw e;
        if (await io.unknownKey()) continue;
        return false;
      }
      throw e;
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

/** All the digits a whole number of micro-dollars has, two at least. */
const digits = (micros: number): string => (micros / 1_000_000).toFixed(6).replace(/0{1,4}$/, '');

/** A price, never rounded down: to the cent from a dollar on, below it as it is. */
export function price(micros: number): string {
  const m = Math.max(0, Math.floor(micros));
  return `$${m >= 1_000_000 ? (Math.ceil(m / 10_000) / 100).toFixed(2) : digits(m)}`;
}

export const usdPerHour = (micros: number): string => `${price(micros)}/h`;

/** A sum of money: to the cent, less than a cent as it is. A debt keeps its minus. */
export function dollars(micros: number): string {
  return `$${Math.abs(micros) < 10_000 ? digits(micros) : (micros / 1_000_000).toFixed(2)}`;
}

/** How long a sum lasts at an hourly price. */
export function lastsWords(micros: number, hourlyMicros: number): string {
  const minutes = (Math.max(0, micros) / hourlyMicros) * 60;
  if (minutes < 1) return 'less than a minute';
  const [n, unit] = minutes < 60 ? [minutes, 'minute'] : minutes < 48 * 60 ? [minutes / 60, 'hour'] : [minutes / 1440, 'day'];
  return `about ${Math.round(n)} ${unit}${Math.round(n) === 1 ? '' : 's'}`;
}

/** What has to be left before the broker starts one more sandbox: ten minutes of it, and of those that run already where
 *  the wallet sees the whole account. A limit of the wallet's own is not used by the others. */
export function neededToStart(account: { balanceMicros: number | null; runningHourlyMicros: number }, hourlyMicros: number): number {
  return Math.ceil((hourlyMicros + (account.balanceMicros !== null ? account.runningHourlyMicros : 0)) / 6);
}

export function accountPriceLine(offer: { hourlyMicros: number | null; stoppedHourlyMicros: number | null }, limitMicros: number): string {
  const parts = [`${usdPerHour(offer.hourlyMicros ?? 0)} while it runs`];
  if (offer.stoppedHourlyMicros !== null) parts.push(`${usdPerHour(offer.stoppedHourlyMicros)} while it is stopped`);
  return `0G account: ${parts.join(', ')}. You sign for at most ${usdPerHour(limitMicros)}.`;
}

/** An address or an account's id in one short word. */
export const shortId = (a: string): string => (a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);

const MIN_DEPOSIT_OG_WEI = 10n ** 17n;

export function ogWei(wei: bigint): string {
  const n = Number(wei) / 1e18;
  return `${(Math.abs(n) >= 100 ? n.toFixed(1) : Math.abs(n) >= 1 ? n.toFixed(2).replace(/0$/, '') : n.toFixed(3).replace(/0+$/, '').replace(/\.$/, ''))} OG`;
}

export interface WhoPaysReads {
  account: { serve: boolean; reason: string; balanceMicros: number | null; leftMicros: number | null; keyId?: string | null } | null | 'unreadable';
  hourlyMicros: number | null;
  stoppedHourlyMicros: number | null;
  perHourWei: bigint | null;
  depositWei: bigint | null;
  walletWei: bigint | null;
  lastPayFrom: SandboxPayFrom | null;
}

export interface WhoPaysAg {
  sandboxOffer(): Promise<{ hourlyMicros: number | null; stoppedHourlyMicros: number | null }>;
  sandboxAccount(): Promise<import('../SandboxAccount').SandboxAccount | null>;
  nativeBalance(): Promise<bigint>;
  agent: { estimateCosts(): Promise<{ costPerMinWei: bigint }> };
  depositBalance?(): Promise<bigint | null>;
}

/** What `read` answers, or `late` when it fails or takes longer than the limit. */
export async function within<T, L>(limitMs: number, read: Promise<T>, late: L): Promise<T | L> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<L>((resolve) => { timer = setTimeout(() => resolve(late), limitMs); });
  try {
    return await Promise.race([read.catch(() => late), limit]);
  } finally {
    clearTimeout(timer);
  }
}

/** The prices and the balances of both ways, asked for at the same time; what does not come within the limit is left out. */
export async function readWhoPays(ag: WhoPaysAg, lastPayFrom: SandboxPayFrom | null, limitMs = 5000): Promise<WhoPaysReads> {
  const [account, offer, costs, walletWei, depositWei] = await Promise.all([
    within(limitMs, ag.sandboxAccount(), 'unreadable' as const),
    within(limitMs, ag.sandboxOffer(), null),
    within(limitMs, ag.agent.estimateCosts(), null),
    within(limitMs, ag.nativeBalance(), null),
    within(limitMs, ag.depositBalance?.() ?? Promise.resolve(null), null),
  ]);
  return {
    account,
    hourlyMicros: offer?.hourlyMicros ?? null,
    stoppedHourlyMicros: offer?.stoppedHourlyMicros ?? null,
    perHourWei: costs && costs.costPerMinWei > 0n ? costs.costPerMinWei * 60n : null,
    depositWei,
    walletWei,
    lastPayFrom,
  };
}

/** Null: its money could not be read. */
export function canPayNow(way: SandboxPayFrom, reads: Pick<WhoPaysReads, 'account' | 'depositWei'>): boolean | null {
  if (way === '0g-account') return reads.account === 'unreadable' ? null : reads.account !== null && reads.account.serve;
  return reads.depositWei === null ? null : reads.depositWei >= MIN_DEPOSIT_OG_WEI;
}

/** The way of last time, unless it cannot pay and the other one can. */
export function enterPayFrom(reads: WhoPaysReads): SandboxPayFrom {
  const way = reads.lastPayFrom ?? '0g-account';
  const other = way === 'deposit' ? '0g-account' : 'deposit';
  const can = canPayNow(way, reads);
  return canPayNow(other, reads) && (can === false || (can === null && !reads.lastPayFrom)) ? other : way;
}

export function whoPaysWays(reads: WhoPaysReads): string {
  const pad = (s: string, w: number) => (s.length >= w ? s : `${s}${' '.repeat(w - s.length)}`);
  const accYours = reads.account === 'unreadable'
    ? 'yours: could not be read'
    : reads.account === null
      ? 'yours: none yet, opened in a minute'
      : reads.account.balanceMicros !== null
        ? `yours: ${dollars(reads.account.balanceMicros)}`
        : reads.account.leftMicros !== null
          ? `yours to spend: ${dollars(reads.account.leftMicros)}`
          : '';
  const accPrices: string[] = [];
  if (reads.hourlyMicros !== null) accPrices.push(`${price(reads.hourlyMicros)} an hour`);
  if (reads.stoppedHourlyMicros !== null) accPrices.push(`${price(reads.stoppedHourlyMicros)} while stopped`);
  const accName = `${pad('0G account', 13)}${pad('US dollars, by the minute', 36)}${pad(accPrices.join(', '), accPrices.length ? 42 : 0)}${accYours}`;
  const depBalances = [`yours: ${reads.depositWei !== null ? ogWei(reads.depositWei) : 'could not be read'}`, (reads.walletWei !== null ? `wallet ${ogWei(reads.walletWei)}` : '')].filter(Boolean).join(', ');
  const depPrice = reads.perHourWei !== null ? `${ogWei(reads.perHourWei)} an hour` : '';
  const depName = `${pad('deposit', 13)}${pad('OG, paid in advance to the provider', 36)}${pad(depPrice, depPrice ? 42 : 0)}${depBalances}`;
  return `who pays for its sandbox?\n  1) ${accName}\n  2) ${depName}\n`;
}

/** Asks until the answer is a way. */
export async function pickPayFrom(io: { ask: (q: string) => Promise<string>; say: (text: string) => void }, reads: WhoPaysReads): Promise<SandboxPayFrom> {
  const enter = enterPayFrom(reads);
  // A terminal asks on one line, so the ways are said before.
  io.say(whoPaysWays(reads));
  for (;;) {
    const answer = (await io.ask(`1 or 2? [Enter = ${enter === '0g-account' ? '0G account' : 'sandbox deposit'}]: `)).trim();
    if (!answer) return enter;
    if (answer === '1' || /account/i.test(answer)) return '0g-account';
    if (answer === '2' || /deposit/i.test(answer)) return 'deposit';
    io.say('answer 1 (0G account) or 2 (sandbox deposit)\n');
  }
}

/** What helps: money, whoever ends that another account pays, or nothing here. */
export interface ReasonWords { lead: string; next: 'topup' | 'sponsor' | 'end' }

export function noServeWords(p: { reason: string; resetsAt?: number | null; sponsored?: boolean }, words: (unixSeconds: number) => string = (s) => String(s)): ReasonWords {
  const tail = p.resetsAt ? `, free again on ${words(p.resetsAt)}` : '';
  switch (p.reason) {
    case 'no_funds': return p.sponsored
      ? { lead: 'the 0G account that pays for this one is empty', next: 'sponsor' }
      : { lead: 'this 0G account is empty', next: 'topup' };
    // As long as it has not ended, the account's own money is not used.
    case 'sponsor_ending': return { lead: 'whoever pays for this account has stopped, and nothing new starts until that has ended', next: 'sponsor' };
    case 'account_budget': case 'principal_budget': case 'key_budget':
      return { lead: `a spending limit of this 0G account is used up${tail}`, next: 'end' };
    case 'sponsor_cap':
      return { lead: `whoever pays for this account has set a monthly limit, and it is used up${tail}`, next: 'sponsor' };
    case 'closed': return { lead: 'this 0G account is closed', next: 'end' };
    default: return { lead: `the account service refuses this account (${p.reason || 'no reason given'})`, next: 'end' };
  }
}

export function accountPhasePrice(
  phase: string,
  hourlyMicros: number | null | undefined,
  stoppedHourlyMicros: number | null | undefined,
  payer: string | null | undefined,
): string | null {
  if (!payer) return null;
  if (phase === 'running' && hourlyMicros != null) {
    return `${usdPerHour(hourlyMicros)} from the 0G account ${shortId(payer)}`;
  }
  if (phase === 'stopped' && stoppedHourlyMicros != null) {
    return `${usdPerHour(stoppedHourlyMicros)} for its disk from the 0G account ${shortId(payer)}`;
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
    const price = r.phase === 'stopped' ? r.placement!.stoppedHourlyMicros : r.placement!.hourlyMicros;
    if (price == null) unknown += 1;
    else sum += price;
  }
  const together = `from a 0G account ${mine.length} ${mine.length === 1 ? 'agent' : 'agents'}, ${running} running — ${usdPerHour(sum)} together`;
  return `${together}${unknown ? `, ${unknown} at a price not known` : ''}, paid there, not here`;
}
