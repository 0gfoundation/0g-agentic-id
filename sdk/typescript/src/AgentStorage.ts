import {
  holderSigns,
  requireDelegatedAgent,
  requireDelegatedPermission,
  requireRequestSigner,
  recordHeaders,
  type Ctx,
} from './context';
import { AccountService, type AccountRow, type AccountServiceWallet, type Sponsorship } from './AccountService';

export const STORAGE_AUTH_DOMAIN = 'AgenticID.Storage.v1';

export const STORAGE_STATES = ['none', 'waiting', 'active', 'other', 'ending', 'unpaid'] as const;

export type CardState = typeof STORAGE_STATES[number] | (string & {});

export interface StorageOffer {
  id: string;
  sponsorId: string;
  capMicros: number;
  expiresAt: number;
}

export interface AgentStorageStatus {
  account: string | null;
  state: CardState;
  capMicros: number | null;
  usedMicros: number | null;
  heldBytes: number | null;
  maxBytes: number | null;
  paidUntil: number | null;
  keptUntil: number | null;
  offers: StorageOffer[] | null;
  needed: boolean | null;
}

export interface StorageConfig {
  relayer?: string;
  chain_id?: number;
  account_url?: string;
  signin_domain?: string;
  card_micros?: number;
  confirm_url?: string | null;
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function storageAuthMessage(sealId: string, unixSeconds: number, what: string): string {
  return `${STORAGE_AUTH_DOMAIN}:${sealId.toLowerCase()}:${unixSeconds}:${what}`;
}

const num = (v: unknown): number | null => {
  if (v == null) return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

export function agentStorageOf(body: unknown): AgentStorageStatus {
  if (!body || typeof body !== 'object' || Array.isArray(body) || typeof (body as Record<string, unknown>).state !== 'string') {
    throw new AgentStorageError('bad_answer', 'the attestor answered no storage state');
  }
  const b = body as Record<string, unknown>;
  const offers = Array.isArray(b.offers)
    ? b.offers.map((o) => {
        const row = (o ?? {}) as Record<string, unknown>;
        return {
          id: String(row.id ?? ''),
          sponsorId: String(row.sponsor_id ?? ''),
          capMicros: num(row.cap_micros) ?? 0,
          expiresAt: num(row.expires_at) ?? 0,
        };
      })
    : null;
  return {
    account: str(b.account),
    state: b.state as CardState,
    capMicros: num(b.cap_micros),
    usedMicros: num(b.used_micros),
    heldBytes: num(b.held_bytes),
    maxBytes: num(b.max_bytes),
    paidUntil: num(b.paid_until),
    keptUntil: num(b.kept_until),
    offers,
    needed: typeof b.needed === 'boolean' ? b.needed : null,
  };
}

/** One row of a deployment listing: `storage` as /deployments carries it, or null. */
export type StorageRowOfDeployment = { state: CardState; capMicros: number | null; endsAt: number | null };

export function storageOfRow(v: unknown): StorageRowOfDeployment | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const b = v as Record<string, unknown>;
  if (typeof b.state !== 'string') return null;
  return { state: b.state, capMicros: num(b.cap_micros), endsAt: num(b.ends_at) };
}

export class StorageCardMissingError extends Error {
  readonly code = 'storage_card_missing';
  constructor(readonly state: CardState, message: string) {
    super(message);
    this.name = 'StorageCardMissingError';
  }
}

export class StorageRefusedError extends Error {
  readonly code = 'storage_refused';
  constructor(readonly reason: string, readonly resetsAt: number | null, readonly whose: string, message: string) {
    super(message);
    this.name = 'StorageRefusedError';
  }
}

export class AgentStorageError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'AgentStorageError';
  }
}

export class StorageCardRefusedError extends Error {
  readonly code = 'card_refused';
  constructor(readonly reason: string, readonly storage: AgentStorageStatus | null, message: string) {
    super(message);
    this.name = 'StorageCardRefusedError';
  }
}

function refusalBody(text: string): { code: string | null; message: string; row: Record<string, unknown> } | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const row = parsed as Record<string, unknown>;
  const err = (row.error ?? {}) as { code?: unknown; message?: unknown };
  if (typeof err.code !== 'string') return { code: null, message: text.slice(0, 300), row };
  return {
    code: err.code,
    message: typeof err.message === 'string' ? err.message : String(err.code),
    row,
  };
}

/** The refusal of any storage route (and of /start, /reset, /retry carrying a
 *  storage answer) as its error class; null when the body is none of them. */
export function storageAnswerOf(status: number, text: string): Error | null {
  const parsed = refusalBody(text);
  if (!parsed) return null;
  const row = parsed.row;
  if (parsed.code === 'storage_card_missing' && status === 402) {
    const state = (row.state ?? null) as unknown;
    return new StorageCardMissingError(typeof state === 'string' ? state : 'none', parsed.message);
  }
  if (parsed.code === 'storage_refused' && status === 402) {
    return new StorageRefusedError(
      typeof row.reason === 'string' ? row.reason : '',
      row.resets_at == null ? null : num(row.resets_at),
      typeof row.whose === 'string' ? row.whose : 'own',
      parsed.message,
    );
  }
  if (parsed.code === 'card_refused' && status === 409) {
    return new StorageCardRefusedError(
      typeof row.reason === 'string' ? row.reason : '',
      Object.prototype.hasOwnProperty.call(row, 'storage') && row.storage != null ? agentStorageOf(row.storage) : null,
      parsed.message,
    );
  }
  const other: Record<string, number> = {
    wallet_signature_needed: 403,
    no_such_offer: 404,
    storage_busy: 409,
    storage_not_ready: 503,
    storage_unavailable: 503,
    storage_off: 404,
  };
  if (parsed.code && other[parsed.code] === status) {
    return new AgentStorageError(parsed.code, parsed.message);
  }
  if (status === 404 && !parsed.code) {
    return new AgentStorageError('storage_off', parsed.message);
  }
  return null;
}

function parseRefusal(routePath: string, what: string, status: number, text: string): Error {
  const typed = storageAnswerOf(status, text);
  if (typed) return typed;
  const parsed = refusalBody(text);
  const sentence = parsed?.code ? parsed.message : text.slice(0, 300);
  return new Error(`storage ${what}: ${routePath} HTTP ${status} ${sentence}`);
}

export class AgentStorage {
  private readonly busyRetryMs: number;
  private readonly busyLimitMs: number;
  private readonly wholeLimitMs: number;

  constructor(private readonly ctx: Ctx, timing: { busyRetryMs?: number; busyLimitMs?: number; wholeLimitMs?: number } = {}) {
    this.busyRetryMs = timing.busyRetryMs ?? 2_000;
    this.busyLimitMs = timing.busyLimitMs ?? 30_000;
    this.wholeLimitMs = timing.wholeLimitMs ?? WHOLE_LIMIT_MS;
  }

  private serviceInUse(user?: GiverAccountServiceOpts): GiverAccountServiceOpts | undefined {
    const own = user ?? (this.ctx as { accountService?: GiverAccountServiceOpts }).accountService;
    return own ?? (this.ctx.chain?.id != null ? KNOWNS[this.ctx.chain.id] : undefined);
  }

  private url(path: string): string {
    if (!this.ctx.attestorUrl) throw new Error('attestorUrl is required for storage');
    return `${this.ctx.attestorUrl.replace(/\/$/, '')}${path}`;
  }

  /** The one place an owner's storage request is signed and sent. */
  private async request(
    sealId: `0x${string}`,
    what: string,
    route: { method: 'GET' | 'POST'; path: string; body?: Record<string, unknown>; timeoutMs: number },
    deadline?: { at: number },
    held?: { message?: string; signature?: string },
  ): Promise<AgentStorageStatus> {
    requireDelegatedAgent(this.ctx, sealId, `storage ${what}`);
    requireDelegatedPermission(this.ctx, 'settings', `storage ${what}`);
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const unixOf = (m: string) => Number(m.split(':')[2]);
    let message: string;
    let signature: string;
    if (held?.message && held.signature && Math.floor(Date.now() / 1000) - unixOf(held.message) <= SIGN_FRESH_SECS) {
      message = held.message;
      signature = held.signature;
    } else {
      message = storageAuthMessage(sealId, Math.floor(Date.now() / 1000), what);
      const signedAt = Date.now();
      signature = await walletClient.signMessage({ account, message });
      if (deadline) deadline.at += Date.now() - signedAt;
      if (held) {
        held.message = message;
        held.signature = signature;
      }
    }
    const payload = route.body === undefined ? undefined : JSON.stringify(route.body);
    const ATTEMPTS = 3;
    let lastErr: unknown;
    for (let i = 0; i < ATTEMPTS; i++) {
      if (i > 0) {
        if (deadline !== undefined && Date.now() >= deadline.at) break;
        const waitMs = deadline === undefined ? 500 * 2 ** (i - 1) : Math.min(500 * 2 ** (i - 1), Math.max(0, deadline.at - Date.now()));
        await new Promise((r) => setTimeout(r, waitMs));
      }
      if (deadline !== undefined && Date.now() >= deadline.at) break;
      let res: Response;
      try {
        res = await fetch(this.url(route.path), {
          method: route.method,
          headers: {
            ...(payload ? { 'content-type': 'application/json' } : {}),
            'X-Auth-Message': message,
            'X-Auth-Signature': signature,
            ...recordHeaders(this.ctx),
          },
          ...(payload ? { body: payload } : {}),
          signal: combinedSignal(route.timeoutMs, deadline),
        });
      } catch (e) {
        lastErr = e;
        continue;
      }
      const text = await res.text().catch(() => '');
      if (res.ok) return agentStorageOf(safeJson(text));
      const refusal = parseRefusal(route.path, what, res.status, text);
      if (res.status < 500) throw refusal;
      lastErr = refusal;
    }
    if (lastErr === undefined) {
      throw new Error('the attestor did not answer in time; `storage status` says what became of it');
    }
    throw lastErr;
  }

  async status(sealId: `0x${string}`): Promise<AgentStorageStatus> {
    return this.request(sealId, 'read', { method: 'GET', path: `/storage/account?seal_id=${sealId.toLowerCase()}`, timeoutMs: 15_000 });
  }

  async open(sealId: `0x${string}`): Promise<AgentStorageStatus> {
    return this.request(sealId, 'open', { method: 'POST', path: '/storage/account', body: { seal_id: sealId.toLowerCase() }, timeoutMs: 40_000 });
  }

  async accept(sealId: `0x${string}`, offerId: string): Promise<AgentStorageStatus> {
    return this.request(sealId, `accept-${offerId}`, {
      method: 'POST',
      path: '/storage/account/accept',
      body: { seal_id: sealId.toLowerCase(), sponsorship: offerId },
      timeoutMs: 40_000,
    });
  }

  private async acceptWithRetry(sealId: `0x${string}`, offerId: string, deadline: { at: number }): Promise<AgentStorageStatus> {
    let busyUntil: number | undefined;
    const held: { message?: string; signature?: string } = {};
    for (;;) {
      try {
        return await this.request(sealId, `accept-${offerId}`, {
          method: 'POST',
          path: '/storage/account/accept',
          body: { seal_id: sealId.toLowerCase(), sponsorship: offerId },
          timeoutMs: 40_000,
        }, deadline, held);
      } catch (e) {
        if (!(e instanceof AgentStorageError) || e.code !== 'storage_busy') throw e;
        busyUntil ??= Date.now() + this.busyLimitMs;
        if (Date.now() + this.busyRetryMs >= Math.min(busyUntil, deadline.at)) throw e;
        await new Promise((r) => setTimeout(r, this.busyRetryMs));
      }
    }
  }

  /** The wallet that gives the card and the account service it signs in at;
   *  refuses whatever would sign for nothing. */
  private async giverOf(opts: Pick<GiveCardOpts, 'giver' | 'accountService'>): Promise<{
    cfg: { card_micros?: number | null }; service: StorageAccountService; wallet: GiverWallet;
  }> {
    if (inBrowser()) {
      throw new Error('the account service takes a sign-in only for its own console; giveCard runs in Node, not in a browser');
    }
    if (holderSigns(this.ctx) && !opts.giver) {
      throw new Error('a login cannot sign in at the account service; name the giver, the wallet whose 0G account pays');
    }
    const settings = await this.ctx.attestorConfig();
    if (!settings) throw new Error('the attestor could not be reached; nothing was signed');
    const cfg = settings.storage ?? null;
    if (!cfg) throw new Error('this attestor does not take cards for storage');
    const service = this.serviceInUse(opts.accountService);
    if (!service) {
      throw new Error(`no 0G account service is known for chain ${String(this.ctx.chain?.id)}; pass accountService { url, signinDomain }`);
    }
    if (cfg.account_url && !sameService(cfg.account_url, service.url)) {
      throw new Error(
        `the attestor takes cards given through the 0G account service ${cfg.account_url}, ` +
          `but this call would sign in at ${service.url}; nothing was signed`,
      );
    }
    if (opts.giver) return { cfg, service, wallet: opts.giver };
    const own = this.ctx as { walletClient?: { signMessage(a: { message: string }): Promise<string> }; account?: { address: string } };
    if (!own.walletClient || !own.account) {
      throw new Error('giveCard needs the owner wallet (or a named giver) to sign in at the account service');
    }
    const account = own.account;
    const walletClient = own.walletClient;
    return { cfg, service, wallet: { account, signMessage: (a) => walletClient.signMessage(a) } };
  }

  private async signInAt(service: StorageAccountService, wallet: GiverWallet, from: string | undefined, deadline: { at: number }): Promise<GiverSignIn> {
    const svc = new AccountService(service.url, { wallet: withDeadline(wallet, deadline) });
    const session = await svc.signIn(service.signinDomain, this.ctx.chain?.id ?? 16602, deadline);
    const payer = await giverAccountsOf(svc, session, from, deadline);
    return { url: service.url, address: wallet.account.address, session, accountId: payer.id };
  }

  /** Signs the giver in at the 0G account service ahead of a giveCard, for a
   *  card that has to be there soon after a deploy: a sign-in needs no agent.
   *  Hand the promise to giveCard as `signedIn`; what failed here, or does not
   *  fit there, is done again, so it may fail unseen until then. */
  signInGiver(opts: Pick<GiveCardOpts, 'giver' | 'from' | 'accountService'> = {}): Promise<GiverSignIn> {
    const signing = this.giverOf(opts)
      .then(({ service, wallet }) => this.signInAt(service, wallet, opts.from, { at: Date.now() + this.wholeLimitMs }));
    signing.catch(() => undefined);
    return signing;
  }

  async giveCard(sealId: `0x${string}`, opts: GiveCardOpts = {}): Promise<AgentStorageStatus> {
    const deadline = { at: Date.now() + this.wholeLimitMs };
    const signedIn = Promise.resolve(opts.signedIn).catch(() => undefined);
    const { cfg, service, wallet } = await this.giverOf(opts);
    const cap = opts.capMicros ?? cfg.card_micros ?? 1_000_000;
    if (!Number.isSafeInteger(cap) || cap <= 0) {
      throw new Error(`capMicros must be a whole number above 0, got ${String(opts.capMicros)}`);
    }
    const step = opts.onStep;
    step?.('read');
    let s = await this.request(sealId, 'read', { method: 'GET', path: `/storage/account?seal_id=${sealId.toLowerCase()}`, timeoutMs: 15_000 }, deadline);
    if (!s.account) {
      s = await this.request(sealId, 'open', { method: 'POST', path: '/storage/account', body: { seal_id: sealId.toLowerCase() }, timeoutMs: 40_000 }, deadline);
      if (!s.account) throw new Error('the attestor answered no storage account');
    }
    step?.('signin');
    const ahead = await signedIn;
    const fits = ahead && ahead.url === service.url && ahead.address.toLowerCase() === wallet.account.address.toLowerCase()
      && (opts.from === undefined || opts.from === ahead.accountId);
    const { session, accountId: payer } = fits ? ahead : await this.signInAt(service, wallet, opts.from, deadline);
    const svc = new AccountService(service.url, { wallet });
    const beneficiary = s.account;
    const [cards, balances] = await Promise.all([
      svc.sponsorships(session, payer, deadline),
      svc.balance(session, payer, deadline),
    ]);
    const mineLive = cards.find((c) => c.status === 'active' && forStorage(c, beneficiary));
    if (s.state === 'active' && mineLive) {
      if (mineLive.capMicros === cap) return s;
      step?.('change', { fromMicros: mineLive.capMicros, toMicros: cap });
      await svc.changeCap(session, mineLive.id, cap, deadline);
      return await this.request(sealId, 'read', { method: 'GET', path: `/storage/account?seal_id=${sealId.toLowerCase()}`, timeoutMs: 15_000 }, deadline);
    }
    const payingBalance = balances.find((b) => b.product === 'storage');
    if (!payingBalance || payingBalance.spendableMicros <= 0) {
      throw new StorageCardRefusedError('sponsor_unfunded', s, 'the 0G account that pays for this storage has nothing spendable');
    }
    const replacing = s.state === 'other' || s.state === 'ending' || (s.state === 'active' && !mineLive);
    if (replacing && payingBalance.runwaySecs !== null && payingBalance.runwaySecs < RUNWAY_SECS_WHEN_REPLACING) {
      throw new StorageCardRefusedError(
        'runway', s,
        `the old card is given up on the way, so the 0G account that pays has to last seven days; its runway is ${payingBalance.runwaySecs}s`,
      );
    }
    step?.('offer');
    const offerId = await offerTheCard(svc, session, payer, beneficiary, cap, deadline, cards);
    step?.('accept');
    return await this.acceptWithRetry(sealId, offerId, deadline);
  }
}

const KNOWNS: Record<number, { url: string; signinDomain: string }> = {
  16602: { url: 'https://galileo-account-server.0g.ai', signinDomain: 'galileo-account.0g.ai' },
};

export interface StorageAccountService {
  url: string;
  signinDomain: string;
}

export interface GiverAccountServiceOpts {
  url: string;
  signinDomain: string;
}

export type GiverWallet = AccountServiceWallet;

export interface GiveCardOpts {
  capMicros?: number;
  from?: string;
  giver?: GiverWallet;
  accountService?: GiverAccountServiceOpts;
  /** A sign-in that is on its way already (signInGiver). */
  signedIn?: GiverSignIn | Promise<GiverSignIn>;
  onStep?: (step: 'read' | 'signin' | 'change' | 'offer' | 'accept', detail?: { fromMicros: number; toMicros: number }) => void;
}

/** A giver signed in at the 0G account service (signInGiver): kept in memory,
 *  for the next giveCard. */
export interface GiverSignIn {
  readonly url: string;
  readonly address: string;
  readonly session: string;
  readonly accountId: string;
}

export interface OfferStorageCardOpts {
  account: string;
  capMicros: number;
  giver: GiverWallet;
  from?: string;
  chainId: number;
  accountService?: GiverAccountServiceOpts;
}

const RUNWAY_SECS_WHEN_REPLACING = 7 * 86400;
const SIGN_FRESH_SECS = 240;

function inBrowser(): boolean {
  return (globalThis as { window?: unknown }).window !== undefined;
}

const WHOLE_LIMIT_MS = 60_000;

function combinedSignal(timeoutMs: number, deadline: { at: number } | undefined): AbortSignal {
  const own = AbortSignal.timeout(timeoutMs);
  if (deadline === undefined) return own;
  const any = (AbortSignal as { any?: (signals: AbortSignal[]) => AbortSignal }).any;
  if (any) return any([own, AbortSignal.timeout(Math.max(0, deadline.at - Date.now()))]);
  const controller = new AbortController();
  const abort = () => controller.abort();
  own.addEventListener('abort', abort);
  AbortSignal.timeout(Math.max(0, deadline.at - Date.now())).addEventListener('abort', abort);
  return controller.signal;
}

function sameService(a: string, b: string): boolean {
  const strip = (u: string) => u.trim().replace(/\/+$/, '').toLowerCase();
  return strip(a) === strip(b);
}

function walletForGiver(giver: GiverWallet | undefined): AccountServiceWallet {
  if (!giver || !giver.account?.address || typeof giver.signMessage !== 'function') {
    throw new Error('giver must be a wallet (an `account` with its address and `signMessage`)');
  }
  return giver;
}

async function giverAccountsOf(svc: AccountService, session: string, from: string | undefined, deadline?: { at: number }): Promise<AccountRow> {
  const rows = await svc.accounts(session, deadline);
  const chosen = from !== undefined
    ? rows.find((r) => r.id === from)
    : rows.find((r) => r.kind === 'personal' && r.role === 'owner');
  if (!chosen) {
    throw new Error(from !== undefined
      ? `the 0G account ${from} is not one of this wallet's accounts`
      : 'this wallet has no personal 0G account to pay from');
  }
  if (chosen.status !== 'active' || chosen.role !== 'owner') {
    throw new Error(`the 0G account ${chosen.id} is ${chosen.status}, role ${chosen.role}; a card can only be given from an active account of an owner`);
  }
  return chosen;
}

function withDeadline(wallet: GiverWallet, deadline: { at: number }): GiverWallet {
  return {
    account: wallet.account,
    signMessage: async (args) => {
      const started = Date.now();
      try {
        return await wallet.signMessage(args);
      } finally {
        deadline.at += Date.now() - started;
      }
    },
  };
}

function forStorage(card: Sponsorship, beneficiary: string): boolean {
  return card.beneficiaryId === beneficiary && card.products.includes('storage');
}

async function openOfferOf(svc: AccountService, session: string, payer: string, beneficiary: string, deadline?: { at: number }): Promise<Sponsorship | undefined> {
  const cards = await svc.sponsorships(session, payer, deadline);
  return cards.find((c) => c.status === 'offered' && forStorage(c, beneficiary));
}

async function offerTheCard(
  svc: AccountService,
  session: string,
  payer: string,
  beneficiary: string,
  capMicros: number,
  deadline?: { at: number },
  cards?: Sponsorship[],
): Promise<string> {
  const open = cards
    ? cards.find((c) => c.status === 'offered' && forStorage(c, beneficiary))
    : await openOfferOf(svc, session, payer, beneficiary, deadline);
  if (open) {
    if (open.capMicros === capMicros) return open.id;
    await svc.withdraw(session, open.id, deadline);
  }
  try {
    return (await svc.offer(session, { sponsorId: payer, beneficiaryId: beneficiary, capMicros }, deadline)).id;
  } catch (e) {
    if ((e as { status?: number; code?: string }).status !== 409 || (e as { code?: string }).code !== 'offer_pending') throw e;
    const again = await openOfferOf(svc, session, payer, beneficiary, deadline);
    if (!again || !forStorage(again, beneficiary)) throw e;
    if (again.capMicros === capMicros) return again.id;
    await svc.withdraw(session, again.id, deadline);
    return (await svc.offer(session, { sponsorId: payer, beneficiaryId: beneficiary, capMicros }, deadline)).id;
  }
}

/** The offer alone, for whoever pays for somebody else's agent: signs in with
 *  the giver's wallet at the account service, offers a storage card to
 *  `account`, and answers the offer's id. Nothing is accepted here. */
export async function offerStorageCard(p: OfferStorageCardOpts): Promise<{ offerId: string }> {
  if (inBrowser()) {
    throw new Error('the account service takes a sign-in only for its own console; offerStorageCard runs in Node, not in a browser');
  }
  const service = p.accountService ?? KNOWNS[p.chainId];
  if (!service) {
    throw new Error(`no 0G account service is known for chain ${p.chainId}; pass accountService { url, signinDomain }`);
  }
  if (!p.account) throw new Error('offerStorageCard: account is required');
  if (!Number.isSafeInteger(p.capMicros) || p.capMicros <= 0) {
    throw new Error(`capMicros must be a whole number above 0, got ${String(p.capMicros)}`);
  }
  const deadline = { at: Date.now() + WHOLE_LIMIT_MS };
  const svc = new AccountService(service.url, { wallet: withDeadline(walletForGiver(p.giver), deadline) });
  const session = await svc.signIn(service.signinDomain, p.chainId, deadline);
  const payer = await giverAccountsOf(svc, session, p.from, deadline);
  return { offerId: await offerTheCard(svc, session, payer.id, p.account, p.capMicros, deadline) };
}
