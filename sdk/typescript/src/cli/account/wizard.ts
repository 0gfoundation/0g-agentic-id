/**
 * @file wizard.ts
 * @description Before a sandbox is ordered from a 0G account: can the account
 * pay for it, and what helps when it cannot.
 */

import type { SandboxAccount } from '../../SandboxAccount';
import { momentWords } from '../moment';
import { dollars, lastsWords, neededToStart, noServeWords, type ReasonWords } from '../payFrom';
import type { AccountIo } from './io';
import type { Behind } from './setup';
import { askDollars, topUp } from './topup';

const SPONSOR_ENDS = 'an owner of this account can end that at 0G Account; then the account\'s own money pays\n';

/** The account as it is when the sandbox can be ordered; null when it cannot, which was said. */
export async function accountWaySteps(
  io: AccountIo,
  behind: Extract<Behind, { kind: 'account' }>,
  price: number | null | Promise<number | null>,
): Promise<SandboxAccount | null> {
  const hourlyMicros = await price;
  const { session } = behind;
  const add = (account: SandboxAccount, amountMicros?: number): ReturnType<typeof topUp> => topUp(io, {
    account, hourlyMicros, ...(session !== undefined ? { session } : {}), ...(amountMicros !== undefined ? { amountMicros } : {}),
  });
  let { account } = behind;
  // Looked at anew after each payment.
  for (let added = false; ; added = true) {
    let now: Awaited<ReturnType<typeof add>> = 'cancelled';
    const refused = refusal(account, hourlyMicros);
    if (refused) {
      io.say(`${refused.lead}\n`);
      if (refused.next === 'sponsor') io.say(SPONSOR_ENDS);
      if (refused.next === 'topup') now = await add(account);
      if (typeof now === 'string') return null;
    } else {
      const has = account.balanceMicros ?? account.leftMicros;
      if (added || has === null || !hourlyMicros || has >= hourlyMicros) return account;
      io.say(`${dollars(has)} is little: ${lastsWords(has, hourlyMicros)} for this agent\n`);
      if (account.balanceMicros === null) return account;
      const amountMicros = await askDollars(io, `Enter goes on with ${dollars(has)}`);
      if (amountMicros !== null) now = await add(account, amountMicros);
      if (typeof now === 'string') return account;
    }
    account = now;
  }
}

/** Why no sandbox can be ordered now, and what helps. Where the wallet does not see the balance, what is left is a limit
 *  that somebody set: money does not raise it. */
function refusal(account: SandboxAccount, hourlyMicros: number | null): ReasonWords | null {
  if (!account.serve) return noServeWords(account, momentWords);
  const { leftMicros: left, balanceMicros: balance } = account;
  if (!hourlyMicros || left === null || left >= neededToStart(account, hourlyMicros)) return null;
  if (balance === null) {
    const lead = `this wallet may spend ${dollars(left)} more: too little to start this agent`;
    return account.sponsored ? { lead: `another account pays for this one, and ${lead}`, next: 'sponsor' } : { lead, next: 'end' };
  }
  return { lead: `sandboxes may use ${dollars(left)} of the account's ${dollars(balance)} now: too little to start this agent`, next: 'topup' };
}
