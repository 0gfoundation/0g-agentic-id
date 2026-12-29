/**
 * @file wizard.ts
 * @description Before a sandbox is ordered from a 0G account: can the account
 * pay for it, and what helps when it cannot.
 */

import type { SandboxAccount } from '../../SandboxAccount';
import { momentWords } from '../moment';
import { dollars, lastsWords, noServeWords } from '../payFrom';
import type { AccountIo } from './io';
import type { Behind } from './setup';
import { askDollars, topUp } from './topup';

/** The account as it is when the sandbox can be ordered; null when it cannot, which was said. */
export async function accountWaySteps(
  io: AccountIo,
  behind: Extract<Behind, { kind: 'account' }>,
  price: number | null | Promise<number | null>,
): Promise<SandboxAccount | null> {
  const { account, session } = behind;
  const hourlyMicros = await price;
  const to = { accountId: account.accountId, ...(session !== undefined ? { session } : {}), hourlyMicros };
  const has = account.balanceMicros ?? account.leftMicros;
  if (account.serve) {
    if (has === null || !hourlyMicros || has >= hourlyMicros) return account;
    io.say(`${dollars(has)} is little: ${lastsWords(has, hourlyMicros)} for this agent\n`);
    const amountMicros = await askDollars(io, `Enter goes on with ${dollars(has)}`);
    if (amountMicros === null || (await topUp(io, { ...to, amountMicros })) !== 'paid') return account;
    return await io.ag.sandboxAccount().catch(() => null) ?? account;
  }
  const refused = (a: SandboxAccount): { lead: string; next: 'topup' | 'end' } => noServeWords(a, momentWords);
  io.say(`${refused(account).lead}\n`);
  if (refused(account).next !== 'topup' || (await topUp(io, to)) !== 'paid') return null;
  const now = await io.ag.sandboxAccount().catch(() => null) ?? account;
  if (now.serve) return now;
  io.say(`${refused(now).lead}\n`);
  return null;
}
