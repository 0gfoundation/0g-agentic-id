import { getAddress } from 'viem';

import { randomBytes } from '../../secretEnv';
import { cleanCell } from '../commands/cells';

export class AccountServiceError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
    this.name = 'AccountServiceError';
  }
}

export interface AccountServiceWallet {
  account: { address: string };
  signMessage(args: { message: string }): Promise<string>;
}

export interface AccountRow {
  id: string;
  kind: string;
  name: string;
  status: string;
  role: string;
  principalId: string;
}

export interface Sponsorship {
  id: string;
  sponsorId: string;
  beneficiaryId: string;
  products: string[];
  capMicros: number;
  status: string;
  cause: string;
  createdAt: number;
  acceptedAt: number;
  endsAt: number;
  expiresAt: number;
}

export interface ProductBalance {
  product: string;
  spendableMicros: number;
  debtMicros: number;
  liveMicros: number;
  recurringMicros: number;
  runwaySecs: number | null;
  readAt: number;
  linked: boolean;
}

const MAX_ANSWER_BYTES = 1024 * 1024;

export function walletSigninMessage(p: { domain: string; address: string; nonce: string; issuedAt: string; chainId: number }): string {
  return `${p.domain} wants you to sign in with your Ethereum account:\n${getAddress(p.address)}\n\n` +
    `Sign in to 0G Account.\n\nURI: https://${p.domain}\nVersion: 1\nChain ID: ${p.chainId}\nNonce: ${p.nonce}\nIssued At: ${p.issuedAt}`;
}

function issuedAtOf(now: () => number): string {
  return new Date(now()).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function badAnswer(status: number, what: string): AccountServiceError {
  return new AccountServiceError(status, 'bad_answer', `the account service answered ${what}`);
}

function intOf(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function sponsorshipOf(row: unknown): Sponsorship {
  const r = (row ?? {}) as Record<string, unknown>;
  return {
    id: String(r.id ?? ''),
    sponsorId: String(r.sponsor_id ?? ''),
    beneficiaryId: String(r.beneficiary_id ?? ''),
    products: Array.isArray(r.products) ? (r.products as unknown[]).map(String) : [],
    capMicros: intOf(r.cap_micros),
    status: String(r.status ?? ''),
    cause: String(r.cause ?? ''),
    createdAt: intOf(r.created_at),
    acceptedAt: intOf(r.accepted_at),
    endsAt: intOf(r.ends_at),
    expiresAt: intOf(r.expires_at),
  };
}

export interface AccountServiceOpts {
  wallet: AccountServiceWallet;
  now?: () => number;
  /** How long a sign-in or a binding may take in all, the wallet's own time not counted. */
  signInLimitMs?: number;
  /** Told once, when a request has gone `slowAfterMs` (4 s) without an answer. */
  slow?: () => void;
  slowAfterMs?: number;
}

/** What to say while the service does not answer. */
export const SLOW_LINE = 'no answer from the 0G account service yet — can this network reach it, or does it need a proxy? still trying…';

export class AccountService {
  private saidSlow = false;

  constructor(private readonly base: string, private readonly opts: AccountServiceOpts) {}

  private url(path: string): string {
    return `${this.base.replace(/\/$/, '')}${path}`;
  }

  /** One request of the account service. `change` rides an idempotency key
   *  that a retry sends again unchanged; nothing follows a redirect; an
   *  answer is refused above 1 MiB; a session never reaches an error. */
  private async call(
    path: string,
    method: 'GET' | 'POST' | 'PATCH',
    body: Record<string, unknown> | undefined,
    session: string | null,
    change: boolean,
    once: boolean = false,
    deadline?: { at: number },
  ): Promise<unknown> {
    const ATTEMPT_COUNT = once ? 1 : 3;
    let idem: string | undefined;
    if (change) idem = Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, '0')).join('');
    let lastErr: unknown;
    for (let attempt = 0; attempt < ATTEMPT_COUNT; attempt++) {
      if (deadline !== undefined && Date.now() >= deadline.at) {
        throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
      }
      if (attempt > 0) {
        const waitMs = deadline === undefined ? 500 * 2 ** (attempt - 1) : Math.min(500 * 2 ** (attempt - 1), Math.max(0, deadline.at - Date.now()));
        await new Promise((r) => setTimeout(r, waitMs));
      }
      let res: Response;
      const slow = setTimeout(() => { if (!this.saidSlow) { this.saidSlow = true; this.opts.slow?.(); } }, this.opts.slowAfterMs ?? 4_000);
      try {
        res = await fetch(this.url(path), {
          method,
          redirect: 'error',
          headers: {
            ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
            ...(session !== null ? { authorization: `Bearer ${session}` } : {}),
            ...(idem !== undefined ? { 'idempotency-key': idem } : {}),
          },
          ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
          signal: deadline !== undefined
            ? AbortSignal.any([AbortSignal.timeout(10_000), AbortSignal.timeout(Math.max(0, deadline.at - Date.now()))])
            : AbortSignal.timeout(10_000),
        });
      } catch (e) {
        lastErr = e;
        continue;
      } finally {
        clearTimeout(slow);
      }
      let text: string;
      try {
        text = await res.text();
      } catch (e) {
        lastErr = e;
        continue;
      }
      if (new TextEncoder().encode(text).length > MAX_ANSWER_BYTES) {
        throw badAnswer(res.status, 'more than 1 MiB');
      }
      if (res.ok) {
        if (!text) return {};
        try {
          return JSON.parse(text);
        } catch {
          throw badAnswer(res.status, 'no JSON');
        }
      }
      if (once && res.status >= 500) {
        throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
      }
      const refusal = this.refusal(res.status, text);
      if (refusal instanceof AccountServiceError && refusal.status === 409 && refusal.code === 'idempotency_in_progress') {
        lastErr = refusal;
        continue;
      }
      if (res.status < 500) throw refusal;
      lastErr = refusal;
    }
    if (lastErr instanceof AccountServiceError) throw lastErr;
    throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
  }

  private refusal(status: number, text: string): Error {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return new AccountServiceError(status, 'bad_answer', `the account service refused with HTTP ${status}`);
    }
    const row = (parsed ?? {}) as { error?: { code?: unknown; message?: unknown } };
    const code = row.error && typeof row.error.code === 'string' ? row.error.code : 'bad_answer';
    // Its words are printed: one line, without what a terminal would obey.
    const message = row.error && typeof row.error.message === 'string' ? cleanCell(row.error.message).trim().slice(0, 300) : '';
    return new AccountServiceError(status, code, message || `the account service refused with HTTP ${status}`);
  }

  private rowsOf<T>(answer: unknown, key: string, map: (row: unknown) => T): T[] {
    const rows = (answer ?? {}) as Record<string, unknown>;
    if (!Array.isArray(rows[key])) throw badAnswer(200, `no ${key} list`);
    return (rows[key] as unknown[]).map(map);
  }

  /** Sends a sign-in text that the wallet has signed; when no answer comes,
   *  once more with a new one. It has its own limit when the caller has none. */
  private async withWallet(
    path: string,
    body: Record<string, unknown>,
    session: string | null,
    domain: string,
    chainId: number,
    deadline: { at: number } = { at: Date.now() + (this.opts.signInLimitMs ?? 30_000) },
  ): Promise<unknown> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const nonceAnswer = await this.call('/v1/auth/wallet/nonce', 'POST', undefined, null, false, false, deadline) as { nonce?: unknown };
      if (typeof nonceAnswer.nonce !== 'string' || !nonceAnswer.nonce) throw badAnswer(200, 'no nonce');
      const message = walletSigninMessage({
        domain, address: this.opts.wallet.account.address, nonce: nonceAnswer.nonce,
        issuedAt: issuedAtOf(this.opts.now ?? (() => Date.now())), chainId,
      });
      const askedAt = Date.now();
      const signature = await this.opts.wallet.signMessage({ message });
      deadline.at += Date.now() - askedAt;
      try {
        return await this.call(path, 'POST', { ...body, message, signature }, session, false, true, deadline);
      } catch (e) {
        if (attempt === 0 && e instanceof AccountServiceError && e.status === 0 && e.code === 'no_answer') continue;
        throw e;
      }
    }
    throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
  }

  /** The first sign-in with a wallet opens an account for it: `created` says that this was one. */
  async signIn(domain: string, chainId: number, deadline?: { at: number }): Promise<{ session: string; created: boolean }> {
    const verified = await this.withWallet('/v1/auth/wallet/verify', {}, null, domain, chainId, deadline) as { session?: unknown; created?: unknown };
    if (typeof verified.session !== 'string' || !verified.session) throw badAnswer(200, 'no session');
    return { session: verified.session, created: verified.created === true };
  }

  /** Makes the wallet a login of the user that is signed in. */
  async bindWallet(session: string, domain: string, chainId: number): Promise<void> {
    await this.withWallet('/v1/me/logins', { kind: 'wallet' }, session, domain, chainId);
  }

  async emailStart(address: string): Promise<void> {
    await this.call('/v1/auth/email/start', 'POST', { address }, null, false, true);
  }

  async emailVerify(address: string, code: string): Promise<{ session: string; created: boolean }> {
    const answer = await this.call('/v1/auth/email/verify', 'POST', { address, code }, null, false, true) as { session?: unknown; created?: unknown };
    if (typeof answer.session !== 'string' || !answer.session) throw badAnswer(200, 'no session');
    if (typeof answer.created !== 'boolean') throw badAnswer(200, 'no created');
    return { session: answer.session, created: answer.created };
  }

  async emailBindStart(session: string, address: string): Promise<void> {
    await this.call('/v1/me/logins/email/start', 'POST', { address }, session, false, true);
  }

  async emailBind(session: string, address: string, code: string): Promise<void> {
    await this.call('/v1/me/logins', 'POST', { kind: 'email', address, code }, session, false, true);
  }

  /** A payment by card: Stripe's page for it. */
  async topUp(session: string, accountId: string, amountMicros: number): Promise<{ id: string; url: string }> {
    const answer = await this.call(`/v1/accounts/${encodeURIComponent(accountId)}/topups`, 'POST', { amount_micros: amountMicros }, session, true) as { id?: unknown; url?: unknown };
    if (typeof answer.id !== 'string' || !answer.id) throw badAnswer(200, 'no top-up id');
    if (typeof answer.url !== 'string' || !answer.url) throw badAnswer(200, 'no checkout url');
    let checkout: URL;
    try {
      checkout = new URL(answer.url);
    } catch {
      throw badAnswer(200, 'a checkout url that is not one');
    }
    if (checkout.protocol !== 'https:' || checkout.hostname !== 'checkout.stripe.com') {
      throw badAnswer(200, `a checkout url that is not Stripe's (${checkout.protocol}//${checkout.hostname})`);
    }
    return { id: answer.id, url: checkout.href };
  }

  async topUpPaid(session: string, accountId: string, topUpId: string, deadline?: { at: number }): Promise<boolean> {
    const answer = await this.call(`/v1/accounts/${encodeURIComponent(accountId)}/topups/${encodeURIComponent(topUpId)}`, 'GET', undefined, session, false, false, deadline) as { paid?: unknown };
    if (typeof answer.paid !== 'boolean') throw badAnswer(200, 'nothing about the payment');
    return answer.paid;
  }

  async accounts(session: string, deadline?: { at: number }): Promise<AccountRow[]> {
    const answer = await this.call('/v1/accounts', 'GET', undefined, session, false, false, deadline);
    return this.rowsOf(answer, 'accounts', (row) => {
      const r = (row ?? {}) as Record<string, unknown>;
      return {
        id: String(r.id ?? ''),
        kind: String(r.kind ?? ''),
        name: String(r.name ?? ''),
        status: String(r.status ?? ''),
        role: String(r.role ?? ''),
        principalId: String(r.principal_id ?? ''),
      };
    });
  }

  async balance(session: string, accountId: string, deadline?: { at: number }): Promise<ProductBalance[]> {
    const answer = await this.call(`/v1/accounts/${encodeURIComponent(accountId)}/balance`, 'GET', undefined, session, false, false, deadline);
    return this.rowsOf(answer, 'balances', (row) => {
      const r = (row ?? {}) as Record<string, unknown>;
      return {
        product: String(r.product ?? ''),
        spendableMicros: intOf(r.spendable_micros),
        debtMicros: intOf(r.debt_micros),
        liveMicros: intOf(r.live_micros),
        recurringMicros: intOf(r.recurring_micros),
        runwaySecs: r.runway_secs == null ? null : intOf(r.runway_secs),
        readAt: intOf(r.read_at),
        linked: r.linked === true,
      };
    });
  }

  async sponsorships(session: string, accountId: string, deadline?: { at: number }): Promise<Sponsorship[]> {
    const answer = await this.call(`/v1/accounts/${encodeURIComponent(accountId)}/sponsorships`, 'GET', undefined, session, false, false, deadline);
    return this.rowsOf(answer, 'sponsorships', sponsorshipOf);
  }

  async offer(session: string, p: { sponsorId: string; beneficiaryId: string; capMicros: number }, deadline?: { at: number }): Promise<Sponsorship> {
    const answer = await this.call('/v1/sponsorships', 'POST', {
      sponsor_id: p.sponsorId,
      beneficiary_id: p.beneficiaryId,
      products: ['storage'],
      cap_micros: p.capMicros,
    }, session, true, false, deadline) as { sponsorship?: unknown };
    const row = (answer ?? {}) as Record<string, unknown>;
    if (!row.sponsorship || typeof row.sponsorship !== 'object' || typeof (row.sponsorship as Record<string, unknown>).id !== 'string' || !(row.sponsorship as Record<string, unknown>).id) {
      throw badAnswer(201, 'no sponsorship with an id');
    }
    return sponsorshipOf(row.sponsorship);
  }

  async withdraw(session: string, sponsorshipId: string, deadline?: { at: number }): Promise<void> {
    await this.call(`/v1/sponsorships/${encodeURIComponent(sponsorshipId)}/withdraw`, 'POST', undefined, session, true, false, deadline);
  }

  async changeCap(session: string, sponsorshipId: string, capMicros: number, deadline?: { at: number }): Promise<void> {
    await this.call(`/v1/sponsorships/${encodeURIComponent(sponsorshipId)}`, 'PATCH', { cap_micros: capMicros }, session, true, false, deadline);
  }
}
