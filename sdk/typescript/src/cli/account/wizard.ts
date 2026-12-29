import type { SandboxAccount } from '../../SandboxAccount';
import { noServeWords, priceMicros } from '../payFrom';
import { momentWords } from '../moment';
import type { Behind } from './setup';
import { topUp } from './topup';
import type { TopUpIo } from './topup';
import type { AccountServiceWallet } from './service';
import type { AccountServiceAt } from './cards';

export interface AccountWayIo {
  ag: { sandboxAccount(): Promise<SandboxAccount | null> };
  ask: (q: string) => Promise<string>;
  say: (text: string) => void;
  wallet: AccountServiceWallet;
  service: AccountServiceAt;
  chainId: number;
  openUrl: (url: string) => Promise<void> | void;
  now?: () => number;
  settleMs?: number;
  stopSignal?: AbortSignal;
  pollMs?: number;
  payWaitMs?: number;
  serveWaitMs?: number;
}

export function topUpIoOf(io: AccountWayIo, hourlyMicros?: number | null): TopUpIo {
  return {
    ag: io.ag,
    ask: io.ask,
    say: io.say,
    wallet: io.wallet,
    service: io.service,
    chainId: io.chainId,
    openUrl: io.openUrl,
    ...(hourlyMicros != null ? { hourlyMicros } : {}),
    ...(io.stopSignal ? { stopSignal: io.stopSignal } : {}),
    ...(io.pollMs !== undefined ? { pollMs: io.pollMs } : {}),
    ...(io.payWaitMs !== undefined ? { payWaitMs: io.payWaitMs } : {}),
    ...(io.serveWaitMs !== undefined ? { serveWaitMs: io.serveWaitMs } : {}),
  };
}

function littleWords(leftMicros: number, hourlyMicros: number): string {
  const minutes = (leftMicros / hourlyMicros) * 60;
  const forThis = minutes < 60 ? `${Math.round(minutes)} minutes for this agent`
    : minutes < 2880 ? `about ${Math.round(minutes / 60)} hours for this agent`
      : `about ${Math.round(minutes / 1440)} days for this agent`;
  return `${priceMicros(leftMicros)} is little: ${forThis}`;
}

export async function accountWaySteps(io: AccountWayIo, p: { begin: Behind; hourlyMicros?: number | null; readHourly?: () => Promise<number | null> }): Promise<SandboxAccount | null> {
  if (p.begin.kind !== 'account') return null;
  const begin = p.begin.account;
  if (!begin.serve) {
    const beginWords = noServeWords({ reason: begin.reason, resetsAt: begin.resetsAt }, momentWords);
    io.say(`${beginWords.lead}\n`);
    if (beginWords.next !== 'topup') return null;
    const outcome = await topUp(topUpIoOf(io, p.hourlyMicros), { accountId: begin.accountId });
    if (outcome !== 'paid') return null;
    const again = await io.ag.sandboxAccount().catch(() => null);
    if (again === null || !again.serve) {
      io.say(`${noServeWords({ reason: again?.reason ?? begin.reason, resetsAt: again?.resetsAt ?? null }, momentWords).lead}\n`);
      return null;
    }
    return again;
  }
  const hourly = await (async () => {
    if (p.hourlyMicros != null) return p.hourlyMicros;
    if (!begin.serve) return null;
    return p.readHourly ? await p.readHourly() : null;
  })();
  if (begin.leftMicros !== null && hourly !== null && hourly > 0 && begin.leftMicros < hourly) {
    io.say(`${littleWords(begin.leftMicros, hourly)}\n`);
    const wants = (await io.ask('add money by card now, or Enter goes on with what is there? [Enter goes on]: ')).trim().toLowerCase();
    if (wants === 'y' || wants === 'yes') {
      await topUp(topUpIoOf(io, hourly), { accountId: begin.accountId });
    }
  }
  return begin;
}
