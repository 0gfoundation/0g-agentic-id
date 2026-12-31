/**
 * @file setup.ts
 * @description From a wallet to a 0G account: which one stands behind it, and
 * the questions of somebody who has none. Nothing is opened, bound or signed
 * before an answer that says so.
 *
 * The first sign-in with a wallet opens an account for it. So before every
 * other sign-in somebody looks whether there is one (signsInToAccount), and
 * where nobody can tell, the question that leads to it says so (MAY_OPEN).
 */

import type { SandboxAccount } from '../../SandboxAccount';
import { shortId } from '../payFrom';
import type { AccountServiceOnChain } from './cards';
import { type AccountIo, pageAnswers } from './io';
import { AccountService, AccountServiceError, SLOW_LINE } from './service';

export type Behind =
  | { kind: 'account'; account: SandboxAccount; session?: string }
  | { kind: 'none' }
  | { kind: 'unreadable' };

const NONE: Behind = { kind: 'none' };
const TRIES = 3;

const CHOICES =
  'this wallet has no 0G account yet. A 0G account pays in US dollars, by the minute, for sandboxes and for what agents keep.\n' +
  '  1) I have one that I sign in to with an e-mail address: add this wallet to it\n' +
  '  2) I have one that I sign in to with Google or GitHub\n' +
  '  3) I have none: open one with this wallet\n';
const NOT_RIGHT = 'that code is not right';
const TOO_MANY = 'too many codes for now: try again in a few minutes\n';

export const MAY_OPEN = 'if this wallet has no 0G account yet, signing in opens one';
export const OPENED = 'this wallet had no 0G account: one is open now';

export const saysYes = (answer: string): boolean => /^y(es)?$/i.test(answer.trim());
const wordsOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const codeOf = (e: unknown): string => (e instanceof AccountServiceError ? e.code : '');
const tooMany = (e: unknown): boolean => ['rate_limited', 'locked_out'].includes(codeOf(e));

/** The broker asks the account service anew each time: one more look, a moment later. */
async function settled(io: AccountIo, session?: string): Promise<Behind> {
  for (const wait of [0, io.settleMs ?? 3000]) {
    if (wait) await new Promise((r) => setTimeout(r, wait));
    const account = await io.ag.sandboxAccount().catch(() => null);
    if (account !== null) return { kind: 'account', account, ...(session !== undefined ? { session } : {}) };
  }
  io.say('the account is there, but the sandbox broker does not see it yet: try again in a minute\n');
  return NONE;
}

async function askAddress(io: AccountIo, question: string): Promise<string> {
  for (;;) {
    const address = (await io.ask(question)).trim();
    if (!address || address.includes('@')) return address;
    io.say('an e-mail address has an @ in it — try again\n');
  }
}

/** Asks for the code that was sent, until `check` takes it. Only a wrong code costs a try. Null: Enter, or no way
 *  on, which was said. */
async function askCode<T>(io: AccountIo, question: string, check: (code: string) => Promise<T>, refused: (e: unknown) => string): Promise<{ value: T } | null> {
  for (let left = TRIES; ;) {
    const code = (await io.ask(question)).trim();
    if (!code) return null;
    try {
      return { value: await check(code) };
    } catch (e) {
      if (tooMany(e)) { io.say(TOO_MANY); return null; }
      if (codeOf(e) === 'bad_code') {
        left -= 1;
        io.say(left ? `${NOT_RIGHT} (${left} ${left === 1 ? 'try' : 'tries'} left)\n` : `${NOT_RIGHT}\n`);
        if (!left) return null;
        continue;
      }
      if (codeOf(e) === 'no_answer') { io.say(`${wordsOf(e)}: type the code again\n`); continue; }
      io.say(refused(e));
      return null;
    }
  }
}

/** Null: the address had no account and the wallet is not to join the new one, so the choices stand again. */
async function emailAccount(io: AccountIo, svc: AccountService, at: AccountServiceOnChain): Promise<Behind | null> {
  let address: string;
  for (;;) {
    address = await askAddress(io, 'e-mail address [Enter cancels]: ');
    if (!address) return NONE;
    try {
      await svc.emailStart(address);
      break;
    } catch (e) {
      if (tooMany(e)) { io.say(TOO_MANY); return NONE; }
      io.say(`${wordsOf(e)}\n`);
    }
  }
  io.say(`a code is on its way to ${address}\n`);
  const verified = await askCode(io, 'code [Enter cancels]: ', (code) => svc.emailVerify(address, code), (e) => `${wordsOf(e)}\n`);
  if (!verified) return NONE;
  const { session, created } = verified.value;
  // A slip of the pen, or an account that this address does not belong to: a wallet that joined the wrong one would be tied to it.
  if (created && !saysYes(await io.ask(`there was no 0G account for ${address}: one is open now. Add this wallet to it? [y/N]: `))) return null;
  try {
    await svc.bindWallet(session, at.service.signinDomain, at.chainId);
  } catch (e) {
    io.say(codeOf(e) === 'login_taken'
      ? 'this wallet signs in to another 0G account already; a wallet can be in one only\n'
      : `${wordsOf(e)} — nothing was bound\n`);
    return NONE;
  }
  return settled(io, session);
}

/** Google and GitHub sign in on the account's web page only. What takes this wallet from here is an e-mail address,
 *  which such an account can have too. Null: the page is not there, ask again. */
async function googleOrGithub(io: AccountIo, svc: AccountService, at: AccountServiceOnChain): Promise<Behind | null> {
  const page = `https://${at.service.signinDomain}`;
  if (!(await (io.pageAnswers ?? pageAnswers)(page))) {
    io.say(`${page} does not answer now. An account that has an e-mail address too can take this wallet with 1.\n`);
    return null;
  }
  io.say(`open ${page}, sign in as you always do and add an e-mail address under "Logins", then come back\n`);
  if (/^q(uit)?$/i.test((await io.ask('press Enter when it is done [q cancels]: ')).trim())) return NONE;
  const account = await io.ag.sandboxAccount().catch(() => null);
  return account !== null ? { kind: 'account', account } : emailAccount(io, svc, at);
}

async function openAccount(io: AccountIo, svc: AccountService, at: AccountServiceOnChain): Promise<Behind> {
  io.say(`opening a 0G account for ${shortId(io.wallet.account.address)}\n`);
  let session: string;
  try {
    ({ session } = await svc.signIn(at.service.signinDomain, at.chainId));
  } catch (e) {
    io.say(`${wordsOf(e)} — no account was opened\n`);
    return NONE;
  }
  await addressForNotices(io, svc, session);
  return settled(io, session);
}

async function addressForNotices(io: AccountIo, svc: AccountService, session: string): Promise<void> {
  const without = (e: unknown): string => (codeOf(e) === 'login_taken'
    ? 'that address has a 0G account of its own; this wallet\'s new one goes without it\n'
    : `${wordsOf(e)} — the account goes without it\n`);
  const address = await askAddress(io, 'an e-mail address for notices about its money [Enter skips]: ');
  if (!address) return;
  try {
    await svc.emailBindStart(session, address);
  } catch (e) {
    io.say(tooMany(e) ? TOO_MANY : without(e));
    return;
  }
  io.say(`a code is on its way to ${address}\n`);
  await askCode(io, 'code [Enter skips]: ', (code) => svc.emailBind(session, address, code), without);
}

export async function accountBehind(io: AccountIo, opts: { ask: boolean }): Promise<Behind> {
  let account: SandboxAccount | null;
  try {
    account = await io.ag.sandboxAccount();
  } catch {
    return { kind: 'unreadable' };
  }
  if (account !== null) return { kind: 'account', account };
  if (!opts.ask) return NONE;
  let at: AccountServiceOnChain;
  try {
    at = await io.accountService();
  } catch (e) {
    io.say(`this wallet has no 0G account yet, and ${wordsOf(e)}\n`);
    return NONE;
  }
  const svc = new AccountService(at.service.url, { wallet: io.wallet, slow: () => io.say(`${SLOW_LINE}\n`) });
  // A terminal asks on one line, so the choices are said before.
  io.say(CHOICES);
  for (;;) {
    const answer = (await io.ask('1, 2 or 3? [Enter cancels]: ')).trim();
    if (!answer) return NONE;
    if (answer === '3') return openAccount(io, svc, at);
    if (answer === '1' || answer === '2') {
      const behind = await (answer === '1' ? emailAccount : googleOrGithub)(io, svc, at);
      if (behind) return behind;
      continue;
    }
    io.say('answer 1, 2 or 3\n');
  }
}

/** Before a wallet signs in: whether it has an account that it signs in to. 'unsure' where nobody here can tell, also for
 *  an access key, whose account may be somebody else's. Null: it has none, and none was wanted. */
export async function signsInToAccount(io: AccountIo): Promise<'yes' | 'unsure' | null> {
  const behind = await accountBehind(io, { ask: true });
  if (behind.kind === 'none') return null;
  return behind.kind === 'account' && behind.account.keyId === null ? 'yes' : 'unsure';
}
