import type { SandboxAccount } from '../../SandboxAccount';
import { AccountService, type AccountServiceWallet, AccountServiceError } from './service';
import type { AccountServiceAt } from './cards';

export type Behind =
  | { kind: 'account'; account: SandboxAccount; session?: string }
  | { kind: 'none' }
  | { kind: 'unreadable' };

export interface SetupIo {
  ag: { sandboxAccount(): Promise<SandboxAccount | null> };
  ask: (q: string) => Promise<string>;
  say: (text: string) => void;
  wallet: AccountServiceWallet;
  service: AccountServiceAt;
  chainId: number;
  now?: () => number;
  settleMs?: number;
}

const QUESTION =
  'this wallet has no 0G account yet. A 0G account pays in US dollars, by the minute, for sandboxes and for what agents keep.\n' +
  '  1) I have one that I sign in to with an e-mail address: add this wallet to it\n' +
  '  2) I have one that I sign in to with Google or GitHub\n' +
  '  3) I have none: open one with this wallet\n';

const shortWallet = (a: string): string => (a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);

async function behindAgain(io: SetupIo): Promise<SandboxAccount | null> {
  let read = await io.ag.sandboxAccount().catch(() => null);
  if (read !== null) return read;
  await new Promise((r) => setTimeout(r, io.settleMs ?? 3000));
  read = await io.ag.sandboxAccount().catch(() => null);
  return read;
}

async function settleBehind(io: SetupIo, session?: string): Promise<Behind> {
  const account = await behindAgain(io);
  if (account !== null) return session !== undefined ? { kind: 'account', account, session } : { kind: 'account', account };
  io.say('the account is there, but the sandbox broker does not see it yet: try again in a minute\n');
  return { kind: 'none' };
}

async function emailAccount(io: SetupIo): Promise<Behind> {
  const svc = new AccountService(io.service.url, { wallet: io.wallet, ...(io.now ? { now: io.now } : {}) });
  for (;;) {
    const address = (await io.ask('e-mail address [Enter cancels]: ')).trim();
    if (!address) return { kind: 'none' };
    if (!address.includes('@')) { io.say('an e-mail address has an @ in it — try again\n'); continue; }
    try {
      await svc.emailStart(address);
    } catch (e) {
      if (e instanceof AccountServiceError && (e.code === 'rate_limited' || e.code === 'locked_out')) {
        io.say('too many codes for now: try again in a few minutes\n');
        return { kind: 'none' };
      }
      io.say(`${(e as Error).message} — try again\n`);
      continue;
    }
    io.say(`a code is on its way to ${address}\n`);
    let session: string | undefined;
    for (let tries = 3; tries > 0; tries--) {
      const code = (await io.ask('code [Enter cancels]: ')).trim();
      if (!code) return { kind: 'none' };
      try {
        const verified = await svc.emailVerify(address, code);
        session = verified.session;
        if (verified.created) io.say(`there was no account for ${address} yet: one is open now\n`);
        break;
      } catch (e) {
        if (e instanceof AccountServiceError && (e.code === 'rate_limited' || e.code === 'locked_out')) {
          io.say('too many codes for now: try again in a few minutes\n');
          return { kind: 'none' };
        }
        if (tries > 1) { io.say(`that code is not right (${tries - 1} ${tries - 1 === 1 ? 'try' : 'tries'} left)\n`); continue; }
        io.say('that code is not right\n');
      }
    }
    if (session === undefined) return { kind: 'none' };
    try {
      await svc.bindWallet(session, io.service.signinDomain, io.chainId);
    } catch (e) {
      if (e instanceof AccountServiceError && e.code === 'login_taken') {
        io.say('this wallet signs in to another 0G account already; a wallet can be in one only\n');
        return { kind: 'none' };
      }
      io.say(`${(e as Error).message} — nothing was bound\n`);
      return { kind: 'none' };
    }
    return settleBehind(io, session);
  }
}

async function googleOrGithub(io: SetupIo): Promise<Behind> {
  io.say(`open https://${io.service.signinDomain}, sign in as you always do, add the wallet ${shortWallet(io.wallet.account.address)} under "Logins", then come back\n`);
  const answer = (await io.ask('press Enter when it is done [q cancels]: ')).trim().toLowerCase();
  if (answer === 'q' || answer === 'quit') return { kind: 'none' };
  return settleBehind(io);
}

async function openAccount(io: SetupIo): Promise<Behind> {
  io.say(`opening a 0G account for ${shortWallet(io.wallet.account.address)}\n`);
  const svc = new AccountService(io.service.url, { wallet: io.wallet, ...(io.now ? { now: io.now } : {}) });
  let session: string;
  try {
    session = await svc.signIn(io.service.signinDomain, io.chainId);
  } catch (e) {
    io.say(`${(e as Error).message} — no account was opened\n`);
    return { kind: 'none' };
  }
  const address = (await io.ask('an e-mail address for notices about its money [Enter skips]: ')).trim();
  if (address.includes('@')) {
    try {
      await svc.emailBindStart(session, address);
      io.say(`a code is on its way to ${address}\n`);
      for (let tries = 3; tries > 0; tries--) {
        const code = (await io.ask('code [Enter skips]: ')).trim();
        if (!code) break;
        try {
          await svc.emailBind(session, address, code);
          break;
        } catch (e) {
          if (e instanceof AccountServiceError && e.code === 'login_taken') {
            io.say('that address has a 0G account of its own; this wallet\'s new one goes without it\n');
            break;
          }
          if (tries > 1) { io.say(`that code is not right (${tries - 1} ${tries - 1 === 1 ? 'try' : 'tries'} left)\n`); continue; }
          io.say('that code is not right\n');
          break;
        }
      }
    } catch (e) {
      if (e instanceof AccountServiceError && e.code === 'login_taken') {
        io.say('that address has a 0G account of its own; this wallet\'s new one goes without it\n');
      } else if (e instanceof AccountServiceError && (e.code === 'rate_limited' || e.code === 'locked_out')) {
        io.say('too many codes for now: try again in a few minutes\n');
      } else {
        io.say(`${(e as Error).message} — the account goes without it\n`);
      }
    }
  }
  return settleBehind(io, session);
}

export async function accountBehind(io: SetupIo, opts: { ask: boolean }): Promise<Behind> {
  let read: SandboxAccount | null;
  try {
    read = await io.ag.sandboxAccount();
  } catch {
    return { kind: 'unreadable' };
  }
  if (read !== null) return { kind: 'account', account: read };
  if (!opts.ask) return { kind: 'none' };
  for (;;) {
    const answer = (await io.ask(`${QUESTION}[Enter cancels]: `)).trim();
    if (!answer) return { kind: 'none' };
    if (answer === '1') return emailAccount(io);
    if (answer === '2') return googleOrGithub(io);
    if (answer === '3') return openAccount(io);
    io.say('answer 1, 2 or 3\n');
  }
}
