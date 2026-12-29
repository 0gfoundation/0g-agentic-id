/**
 * @file topup.ts
 * @description Money for a 0G account by card: an amount, Stripe's page, and
 * the wait until the account pays.
 */

import type { SandboxAccount } from '../../SandboxAccount';
import { dollars, lastsWords } from '../payFrom';
import type { AccountServiceOnChain } from './cards';
import { type AccountIo, pageAnswers } from './io';
import { AccountService, AccountServiceError } from './service';

export type TopUpOutcome = 'paid' | 'later' | 'cancelled';

export interface TopUpOpts {
  accountId: string;
  /** A sign-in that is there already. */
  session?: string;
  /** Asked for when it is not given. */
  amountMicros?: number;
  /** What the agent costs an hour that the money is for. */
  hourlyMicros?: number | null;
}

const MIN_MICROS = 500_000;
const MAX_MICROS = 10_000_000_000;

/** An amount to add, as typed. Whole cents: a typed amount has two decimals at most. */
export function addedMicros(typed: string): number {
  const text = typed.trim();
  if (!/^\d{1,7}(?:\.\d{1,2})?$/.test(text)) throw new Error('type dollars, e.g. 20 or 20.50');
  const micros = Math.round(Number(text) * 100) * 10_000;
  if (micros < MIN_MICROS) throw new Error('it is below $0.50');
  if (micros > MAX_MICROS) throw new Error('it is above $10,000');
  return micros;
}

/** Null: Enter. */
export async function askDollars(io: Pick<AccountIo, 'ask' | 'say'>, enter: string): Promise<number | null> {
  for (;;) {
    const answer = (await io.ask(`add how many dollars? (0.50–10,000) [${enter}]: `)).trim();
    if (!answer) return null;
    try {
      return addedMicros(answer);
    } catch (e) {
      io.say(`  ${(e as Error).message}\n`);
    }
  }
}

async function pause(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return;
  await new Promise<void>((resolve) => {
    const end = (): void => { clearTimeout(t); signal.removeEventListener('abort', end); resolve(); };
    const t = setTimeout(end, ms);
    signal.addEventListener('abort', end);
  });
}

export async function topUp(io: AccountIo, o: TopUpOpts): Promise<TopUpOutcome> {
  let at: AccountServiceOnChain;
  let session: string;
  let page: { id: string; url: string };
  let amountMicros: number;
  let svc: AccountService;
  try {
    at = await io.accountService();
    const amount = o.amountMicros ?? await askDollars(io, 'Enter cancels');
    if (amount === null) return 'cancelled';
    amountMicros = amount;
    svc = new AccountService(at.service.url, { wallet: io.wallet });
    session = o.session ?? await svc.signIn(at.service.signinDomain, at.chainId);
    page = await svc.topUp(session, o.accountId, amountMicros);
  } catch (e) {
    const status = e instanceof AccountServiceError ? e.status : undefined;
    if (status === 404) return await noCardsHere(io, `https://${at!.service.signinDomain}`);
    io.say(status === 403 ? 'an owner of this account has to add the money\n' : `${(e as Error).message}\n`);
    return 'cancelled';
  }
  io.say(`pay on Stripe's page: ${page.url}\n`);
  await io.openUrl(page.url);
  io.say('waiting for the payment… Esc stops waiting\n');
  const pollMs = io.pollMs ?? 3000;
  const waited = async (signal: AbortSignal): Promise<{ paid: boolean; account: SandboxAccount | null }> => {
    const until = Date.now() + (io.payWaitMs ?? 30 * 60_000);
    let paid = false;
    while (!paid && !signal.aborted && Date.now() < until) {
      paid = await svc.topUpPaid(session, o.accountId, page.id, { at: Date.now() + 10_000 }).catch(() => false);
      if (!paid) await pause(pollMs, signal);
    }
    // The money is in the account a moment later than the word that it was paid.
    let account = paid ? await io.ag.sandboxAccount().catch(() => null) : null;
    const serves = Date.now() + (io.serveWaitMs ?? 60_000);
    while (paid && !account?.serve && !signal.aborted && Date.now() < serves) {
      await pause(pollMs, signal);
      account = await io.ag.sandboxAccount().catch(() => null) ?? account;
    }
    return { paid, account };
  };
  const { paid, account } = await (io.interruptible ?? ((wait) => wait(new AbortController().signal)))(waited);
  if (!paid) {
    io.say('the payment goes on without me: `account` shows it when it is there\n');
    return 'later';
  }
  const has = account?.balanceMicros ?? account?.leftMicros ?? null;
  const lasts = has !== null && o.hourlyMicros ? lastsWords(has, o.hourlyMicros) : null;
  io.say(`${dollars(amountMicros)} added${has !== null ? `; the account has ${dollars(has)}` : ''}${lasts ? `, ${lasts} for this agent` : ''}\n`);
  return 'paid';
}

async function noCardsHere(io: AccountIo, page: string): Promise<TopUpOutcome> {
  io.say(await (io.pageAnswers ?? pageAnswers)(page)
    ? `add money on ${page}, then come back\n`
    : 'this account service takes no cards: money is added where the account is managed\n');
  return 'later';
}
