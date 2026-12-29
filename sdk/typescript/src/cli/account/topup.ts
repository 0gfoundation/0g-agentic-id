import { randomBytes } from '../../secretEnv';
import type { SandboxAccount } from '../../SandboxAccount';
import { AccountService, AccountServiceError, type AccountServiceWallet } from './service';
import type { AccountServiceAt } from './cards';

export interface TopUpIo {
  ask: (q: string) => Promise<string>;
  say: (text: string) => void;
  ag: { sandboxAccount(): Promise<SandboxAccount | null> };
  wallet: AccountServiceWallet;
  service: AccountServiceAt;
  chainId: number;
  openUrl: (url: string) => Promise<void> | void;
  hourlyMicros?: number;
  stopSignal?: AbortSignal;
  pollMs?: number;
  payWaitMs?: number;
  serveWaitMs?: number;
}

const MIN_ADD_MICROS = 500_000;
const MAX_ADD_MICROS = 10_000_000_000;
const MONEY_QUESTION = 'add how many dollars? (0.50–10,000) [Enter cancels]: ';
const STILL_WAITING = 'waiting for the payment… Esc stops waiting\n';
const GOES_ON = 'the payment goes on without me: `account` shows it when it is there\n';
const OWNER_ONLY = 'an owner of this account has to add the money\n';

const dollars = (micros: number): string => `$${(micros / 1_000_000).toFixed(2)}`;

function parseDollars(input: string | number): number {
  if (typeof input === 'number') return Math.round(input);
  const t = input.trim();
  if (!/^\d{1,7}(?:\.\d{1,2})?$/.test(t)) throw new Error('type dollars, e.g. 20 or 20.50');
  const micros = Math.round(parseFloat(t) * 1_000_000);
  if (micros < MIN_ADD_MICROS) throw new Error('it is below $0.50');
  if (micros > MAX_ADD_MICROS) throw new Error('it is above $10,000');
  if (micros % 10_000 !== 0) throw new Error('dollars have at most two decimals');
  return micros;
}

interface Timing {
  now(): number;
  pollMs: number;
  payWaitMs: number;
  serveWaitMs: number;
}

async function pause(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return;
  await new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
  });
}

function runwayWords(micros: number, hourlyMicros: number): string {
  if (hourlyMicros <= 0) return '';
  const hours = micros / hourlyMicros;
  if (hours < 1) return `${Math.round(hours * 60)} minutes for this agent`;
  if (hours < 48) return `about ${Math.round(hours)} hours for this agent`;
  return `about ${Math.round(hours / 24)} days for this agent`;
}

async function announcePaid(io: TopUpIo, addedMicros: number, t: Timing): Promise<void> {
  const deadline = t.now() + t.serveWaitMs;
  let account = await io.ag.sandboxAccount().catch(() => null);
  while ((account === null || !account.serve) && t.now() + t.pollMs <= deadline && !io.stopSignal?.aborted) {
    await pause(t.pollMs, io.stopSignal);
    account = await io.ag.sandboxAccount().catch(() => null);
  }
  const has = account?.balanceMicros ?? account?.leftMicros ?? null;
  const hourly = account && account.runningHourlyMicros > 0 ? account.runningHourlyMicros : (io.hourlyMicros ?? 0);
  const forThis = account ? runwayWords(account.leftMicros ?? account.balanceMicros ?? 0, hourly) : '';
  io.say(`${dollars(addedMicros)} added${has !== null ? `; the account has ${dollars(has)}` : ''}${forThis ? `, ${forThis}` : ''}\n`);
}

export async function topUp(io: TopUpIo, o: { accountId: string; session?: string; suggestMicros?: number }): Promise<'paid' | 'later' | 'cancelled'> {
  const t: Timing = {
    now: () => Date.now(),
    pollMs: io.pollMs ?? 3000,
    payWaitMs: io.payWaitMs ?? 30 * 60_000,
    serveWaitMs: io.serveWaitMs ?? 60_000,
  };
  let amountMicros: number;
  if (o.suggestMicros !== undefined && o.suggestMicros !== null) {
    amountMicros = Math.round(o.suggestMicros);
  } else {
    for (;;) {
      const answer = (await io.ask(MONEY_QUESTION)).trim();
      if (!answer) return 'cancelled';
      try {
        amountMicros = parseDollars(answer);
        break;
      } catch (e) {
        io.say(`  ${(e as Error).message}\n`);
      }
    }
  }

  const svc = new AccountService(io.service.url, { wallet: io.wallet });
  const session = o.session ?? await svc.signIn(io.service.signinDomain, io.chainId);
  const idem = Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, '0')).join('');

  let page: { id: string; url: string };
  try {
    page = await svc.topUp(session, o.accountId, amountMicros, idem);
  } catch (e) {
    if (e instanceof AccountServiceError) {
      if (e.status === 404) {
        io.say(`add money on https://${io.service.signinDomain}, then come back\n`);
        return 'later';
      }
      if (e.status === 403) {
        io.say(OWNER_ONLY);
        return 'cancelled';
      }
      if (e.code === 'bad_answer') throw e;
      io.say(`${e.message}\n`);
      return 'cancelled';
    }
    throw e;
  }

  if (io.stopSignal?.aborted) {
    await io.openUrl(page.url);
    io.say(`pay on Stripe's page: ${page.url}\n`);
    io.say(GOES_ON);
    return 'later';
  }
  await io.openUrl(page.url);
  io.say(`pay on Stripe's page: ${page.url}\n`);
  io.say(STILL_WAITING);

  const paidDeadline = t.now() + t.payWaitMs;
  let paid = false;
  for (;;) {
    if (io.stopSignal?.aborted) break;
    paid = await svc.topUpPaid(session, o.accountId, page.id, { at: t.now() + t.pollMs * 4 }).catch(() => false);
    if (paid || t.now() + t.pollMs > paidDeadline) break;
    await pause(t.pollMs, io.stopSignal);
  }
  if (!paid) {
    io.say(GOES_ON);
    return 'later';
  }
  await announcePaid(io, amountMicros, t);
  return 'paid';
}
