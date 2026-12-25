import { getAddress } from 'viem';

import { randomBytes } from './secretEnv';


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
}

export class AccountService {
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
    deadlineMs?: number,
  ): Promise<unknown> {
    const ATTEMPT_COUNT = once ? 1 : 3;
    let idem: string | undefined;
    if (change) idem = Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, '0')).join('');
    let lastErr: unknown;
    for (let attempt = 0; attempt < ATTEMPT_COUNT; attempt++) {
      if (attempt > 0) {
        if (deadlineMs !== undefined && Date.now() >= deadlineMs) {
          throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
        }
        const waitMs = deadlineMs === undefined ? 500 * 2 ** (attempt - 1) : Math.min(500 * 2 ** (attempt - 1), Math.max(0, deadlineMs - Date.now()));
        await new Promise((r) => setTimeout(r, waitMs));
      }
      if (deadlineMs !== undefined && Date.now() >= deadlineMs) {
        throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
      }
      let res: Response;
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
          signal: deadlineMs !== undefined
            ? AbortSignal.any([AbortSignal.timeout(10_000), AbortSignal.timeout(Math.max(0, deadlineMs - Date.now()))])
            : AbortSignal.timeout(10_000),
        });
      } catch (e) {
        lastErr = e;
        continue;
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
    const message = row.error && typeof row.error.message === 'string' ? row.error.message : `the account service refused with HTTP ${status}`;
    return new AccountServiceError(status, code, message);
  }

  private rowsOf<T>(answer: unknown, key: string, map: (row: unknown) => T): T[] {
    const rows = (answer ?? {}) as Record<string, unknown>;
    if (!Array.isArray(rows[key])) throw badAnswer(200, `no ${key} list`);
    return (rows[key] as unknown[]).map(map);
  }

  async signIn(domain: string, chainId: number, deadlineMs?: number): Promise<string> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const nonceAnswer = await this.call('/v1/auth/wallet/nonce', 'POST', undefined, null, false, false, deadlineMs) as { nonce?: unknown };
      if (typeof nonceAnswer.nonce !== 'string' || !nonceAnswer.nonce) throw badAnswer(200, 'no nonce');
      const message = walletSigninMessage({
        domain, address: this.opts.wallet.account.address, nonce: nonceAnswer.nonce,
        issuedAt: issuedAtOf(this.opts.now ?? (() => Date.now())), chainId,
      });
      const signature = await this.opts.wallet.signMessage({ message });
      try {
        const verified = await this.call('/v1/auth/wallet/verify', 'POST', { message, signature }, null, false, true, deadlineMs) as { session?: unknown };
        if (typeof verified.session !== 'string' || !verified.session) throw badAnswer(200, 'no session');
        return verified.session;
      } catch (e) {
        if (attempt === 0 && e instanceof AccountServiceError && e.status === 0 && e.code === 'no_answer') continue;
        throw e;
      }
    }
    throw new AccountServiceError(0, 'no_answer', 'the 0G account service did not answer');
  }

  async accounts(session: string, deadlineMs?: number): Promise<AccountRow[]> {
    const answer = await this.call('/v1/accounts', 'GET', undefined, session, false, false, deadlineMs);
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

  async balance(session: string, accountId: string, deadlineMs?: number): Promise<ProductBalance[]> {
    const answer = await this.call(`/v1/accounts/${encodeURIComponent(accountId)}/balance`, 'GET', undefined, session, false, false, deadlineMs);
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

  async sponsorships(session: string, accountId: string, deadlineMs?: number): Promise<Sponsorship[]> {
    const answer = await this.call(`/v1/accounts/${encodeURIComponent(accountId)}/sponsorships`, 'GET', undefined, session, false, false, deadlineMs);
    return this.rowsOf(answer, 'sponsorships', sponsorshipOf);
  }

  async offer(session: string, p: { sponsorId: string; beneficiaryId: string; capMicros: number }, deadlineMs?: number): Promise<Sponsorship> {
    const answer = await this.call('/v1/sponsorships', 'POST', {
      sponsor_id: p.sponsorId,
      beneficiary_id: p.beneficiaryId,
      products: ['storage'],
      cap_micros: p.capMicros,
    }, session, true, false, deadlineMs) as { sponsorship?: unknown };
    const row = (answer ?? {}) as Record<string, unknown>;
    if (!row.sponsorship || typeof row.sponsorship !== 'object' || typeof (row.sponsorship as Record<string, unknown>).id !== 'string' || !(row.sponsorship as Record<string, unknown>).id) {
      throw badAnswer(201, 'no sponsorship with an id');
    }
    return sponsorshipOf(row.sponsorship);
  }

  async withdraw(session: string, sponsorshipId: string, deadlineMs?: number): Promise<void> {
    await this.call(`/v1/sponsorships/${encodeURIComponent(sponsorshipId)}/withdraw`, 'POST', undefined, session, true, false, deadlineMs);
  }

  async changeCap(session: string, sponsorshipId: string, capMicros: number, deadlineMs?: number): Promise<void> {
    await this.call(`/v1/sponsorships/${encodeURIComponent(sponsorshipId)}`, 'PATCH', { cap_micros: capMicros }, session, true, false, deadlineMs);
  }
}
