/**
 * @file io.ts
 * @description What the questions about a 0G account need of the command line.
 */

import type { SandboxAccount } from '../../SandboxAccount';
import type { AccountServiceOnChain } from './cards';
import type { AccountServiceWallet } from './service';

export interface AccountIo {
  ag: { sandboxAccount(): Promise<SandboxAccount | null> };
  ask: (q: string) => Promise<string>;
  say: (text: string) => void;
  wallet: AccountServiceWallet;
  /** The account service of the attestor's network: looked up when something has to be signed there, so an account
   *  that is there and has money needs none. */
  accountService: () => Promise<AccountServiceOnChain>;
  openUrl: (url: string) => Promise<void> | void;
  /** Runs a wait that Esc ends. */
  interruptible?: <T>(wait: (signal: AbortSignal) => Promise<T>) => Promise<T>;
  /** The rest is for the tests. */
  pageAnswers?: (url: string) => Promise<boolean>;
  settleMs?: number;
  pollMs?: number;
  payWaitMs?: number;
  serveWaitMs?: number;
}

/** Whether a web page is up. Any answer but a server's error counts. */
export async function pageAnswers(url: string, limitMs = 4000): Promise<boolean> {
  try {
    const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(limitMs) });
    await res.body?.cancel();
    return res.status < 500;
  } catch {
    return false;
  }
}
