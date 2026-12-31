/**
 * @file topup.ts
 * @description Money for a 0G account by card: an amount, Stripe's page, and
 * the wait until the account pays.
 */

import type { SandboxAccount } from '../../SandboxAccount';
import { dollars, lastsWords, shortId } from '../payFrom';
import type { AccountServiceOnChain } from './cards';
import { type AccountIo, pageAnswers } from './io';
import { AccountService, AccountServiceError, SLOW_LINE } from './service';
import { OPENED, saysYes } from './setup';

export interface TopUpOpts {
  /** The account as it was read last. */
  account: SandboxAccount;
  /** A sign-in to it that is there already. */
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

/** The account with the money in it. 'later': it is paid, or can be, and is not there yet. */
export async function topUp(io: AccountIo, o: TopUpOpts): Promise<SandboxAccount | 'later' | 'cancelled'> {
  const before = o.account;
  const { accountId } = before;
  const itsOwner = (why = ''): 'cancelled' => {
    io.say(`${why}an owner of 0G account ${shortId(accountId)} has to add the money\n`);
    return 'cancelled';
  };
  const failed = (e: unknown): 'cancelled' => { io.say(`${(e as Error).message}\n`); return 'cancelled'; };
  let at: AccountServiceOnChain;
  try {
    at = await io.accountService();
  } catch (e) {
    return failed(e);
  }
  // The broker found the account by the key that this wallet is. Whom the wallet signs in as, only its owner knows.
  if (before.keyId !== null
    && !saysYes(await io.ask(`this wallet is an access key of 0G account ${shortId(accountId)}, and only an owner adds money. Is the account yours, and does this wallet sign in to it? [y/N]: `))) return itsOwner();
  if (before.sponsored) io.say('another account pays for this one: money that you add is used once that has ended\n');
  const amountMicros = o.amountMicros ?? await askDollars(io, 'Enter cancels');
  if (amountMicros === null) return 'cancelled';
  const svc = new AccountService(at.service.url, { wallet: io.wallet, slow: () => io.say(`${SLOW_LINE}\n`) });
  let session: string;
  try {
    const signedIn = o.session !== undefined ? { session: o.session, created: false } : await svc.signIn(at.service.signinDomain, at.chainId);
    if (signedIn.created) return itsOwner(`${OPENED}, and it is another one than ${shortId(accountId)}\n`);
    ({ session } = signedIn);
  } catch (e) {
    return failed(e);
  }
  let page: { id: string; url: string };
  try {
    page = await svc.topUp(session, accountId, amountMicros);
  } catch (e) {
    const status = e instanceof AccountServiceError ? e.status : undefined;
    if (status === 403) return itsOwner();
    if (status !== 404) return failed(e);
    const signedInTo = await svc.accounts(session).catch(() => null);
    if (signedInTo && !signedInTo.some((a) => a.id === accountId)) return itsOwner(`this wallet signs in to another 0G account than ${shortId(accountId)}\n`);
    return await noCardsHere(io, `https://${at.service.signinDomain}`);
  }
  io.say(`pay on Stripe's page: ${page.url}\n`);
  await io.openUrl(page.url);
  io.say('waiting for the payment… Esc stops waiting\n');
  const pollMs = io.pollMs ?? 3000;
  // The money is in the account a moment later than the word that it was paid.
  const waited = async (signal: AbortSignal): Promise<{ paid: boolean; account: SandboxAccount | null }> => {
    const until = Date.now() + (io.payWaitMs ?? 30 * 60_000);
    let paid = false;
    while (!paid && !signal.aborted && Date.now() < until) {
      paid = await svc.topUpPaid(session, accountId, page.id, { at: Date.now() + 10_000 }).catch(() => false);
      if (!paid) await pause(pollMs, signal);
    }
    const shows = Date.now() + (io.serveWaitMs ?? 60_000);
    while (paid && !signal.aborted) {
      const account = await io.ag.sandboxAccount().catch(() => null);
      if (account && hasMore(account, before)) return { paid, account };
      if (Date.now() >= shows) break;
      await pause(pollMs, signal);
    }
    return { paid, account: null };
  };
  const { paid, account } = await (io.interruptible ?? ((wait) => wait(new AbortController().signal)))(waited);
  if (!account) {
    io.say(paid
      ? `${dollars(amountMicros)} is paid and on its way: \`account\` shows it when it is there\n`
      : 'the payment goes on without me: `account` shows it when it is there\n');
    return 'later';
  }
  const has = account.balanceMicros;
  const lasts = has !== null && o.hourlyMicros ? lastsWords(has, o.hourlyMicros) : null;
  io.say(`${dollars(amountMicros)} added${has !== null ? `; the account has ${dollars(has)}` : ''}${lasts ? `, ${lasts} for this agent` : ''}\n`);
  return account;
}

/** Whether the money that was paid shows. A balance that this wallet may not see is told by the account paying; one that
 *  another account pays for shows nothing at all. */
function hasMore(now: SandboxAccount, before: SandboxAccount): boolean {
  if (before.balanceMicros !== null && now.balanceMicros !== null) return now.balanceMicros > before.balanceMicros;
  return now.serve || before.sponsored;
}

async function noCardsHere(io: AccountIo, page: string): Promise<'later'> {
  io.say(await (io.pageAnswers ?? pageAnswers)(page)
    ? `add money on ${page}, then come back\n`
    : 'this account service takes no cards: money is added where the account is managed\n');
  return 'later';
}
