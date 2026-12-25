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

  constructor(private readonly ctx: Ctx, timing: { busyRetryMs?: number; busyLimitMs?: number } = {}) {
    this.busyRetryMs = timing.busyRetryMs ?? 2_000;
    this.busyLimitMs = timing.busyLimitMs ?? 30_000;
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
  ): Promise<AgentStorageStatus> {
    requireDelegatedAgent(this.ctx, sealId, `storage ${what}`);
    requireDelegatedPermission(this.ctx, 'settings', `storage ${what}`);
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const message = storageAuthMessage(sealId, Math.floor(Date.now() / 1000), what);
    const signature = await walletClient.signMessage({ account, message });
    const payload = route.body === undefined ? undefined : JSON.stringify(route.body);
    const ATTEMPTS = 3;
    let lastErr: unknown;
    for (let i = 0; i < ATTEMPTS; i++) {
      if (i > 0) await new Promise((r) => setTimeout(r, 500 * 2 ** (i - 1)));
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
          signal: AbortSignal.timeout(route.timeoutMs),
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

  private async acceptWithRetry(sealId: `0x${string}`, offerId: string): Promise<AgentStorageStatus> {
    const deadline = Date.now() + this.busyLimitMs;
    for (;;) {
      try {
        return await this.accept(sealId, offerId);
      } catch (e) {
        if (!(e instanceof AgentStorageError) || e.code !== 'storage_busy') throw e;
        if (Date.now() + this.busyRetryMs >= deadline) throw e;
        await new Promise((r) => setTimeout(r, this.busyRetryMs));
      }
    }
  }

  async giveCard(sealId: `0x${string}`, opts: GiveCardOpts = {}): Promise<AgentStorageStatus> {
    if (inBrowser()) {
      throw new Error('the account service takes a sign-in only for its own console; giveCard runs in Node, not in a browser');
    }
    if (holderSigns(this.ctx) && !opts.giver) {
      throw new Error('a login cannot sign in at the account service; name the giver, the wallet whose 0G account pays');
    }
    const cfg = (await this.ctx.attestorConfig?.())?.storage ?? null;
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
    const cap = opts.capMicros ?? cfg.card_micros ?? 1_000_000;
    if (!Number.isSafeInteger(cap) || cap <= 0) {
      throw new Error(`capMicros must be a whole number above 0, got ${String(opts.capMicros)}`);
    }
    let wallet: GiverWallet | undefined = opts.giver;
    if (!wallet) {
      const own = this.ctx as { walletClient?: { signMessage(a: { message: string }): Promise<string> }; account?: { address: string } };
      if (!own.walletClient || !own.account) {
        throw new Error('giveCard needs the owner wallet (or a named giver) to sign in at the account service');
      }
      const account = own.account;
      const walletClient = own.walletClient;
      wallet = { account, signMessage: (a) => walletClient.signMessage(a) };
    }
    let s = await this.status(sealId);
    if (!s.account) {
      s = await this.open(sealId);
      if (!s.account) throw new Error('the attestor answered no storage account');
    }
    const svc = new AccountService(service.url, { wallet: walletForGiver(wallet) });
    const session = await svc.signIn(service.signinDomain, this.ctx.chain?.id ?? 16602);
    const payer = await giverAccountsOf(svc, session, opts.from);
    const beneficiary = s.account;
    const [cards, balances] = await Promise.all([svc.sponsorships(session, payer.id), svc.balance(session, payer.id)]);
    const mineLive = cards.find((c) => c.status === 'active' && c.beneficiaryId === beneficiary);
    if (s.state === 'active' && mineLive) {
      if (mineLive.capMicros === cap) return s;
      await svc.changeCap(session, mineLive.id, cap);
      return s;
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
    const offerId = await offerTheCard(svc, session, payer, beneficiary, cap, cards);
    return await this.acceptWithRetry(sealId, offerId);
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

function inBrowser(): boolean {
  return (globalThis as { window?: unknown }).window !== undefined;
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

async function giverAccountsOf(svc: AccountService, session: string, from: string | undefined): Promise<AccountRow> {
  const rows = await svc.accounts(session);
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

async function openOfferOf(svc: AccountService, session: string, payer: string, beneficiary: string): Promise<Sponsorship | undefined> {
  const cards = await svc.sponsorships(session, payer);
  return cards.find((c) => c.status === 'offered' && c.beneficiaryId === beneficiary);
}

async function offerTheCard(
  svc: AccountService,
  session: string,
  payer: AccountRow,
  beneficiary: string,
  capMicros: number,
  cards?: Sponsorship[],
): Promise<string> {
  const open = cards
    ? cards.find((c) => c.status === 'offered' && c.beneficiaryId === beneficiary)
    : await openOfferOf(svc, session, payer.id, beneficiary);
  if (open) {
    if (open.capMicros === capMicros) return open.id;
    await svc.withdraw(session, open.id);
  }
  try {
    return (await svc.offer(session, { sponsorId: payer.id, beneficiaryId: beneficiary, capMicros })).id;
  } catch (e) {
    if ((e as { status?: number; code?: string }).status !== 409 || (e as { code?: string }).code !== 'offer_pending') throw e;
    return await openOfferOf(svc, session, payer.id, beneficiary).then((again) => {
      if (!again) throw e;
      if (again.capMicros === capMicros) return again.id;
      return svc.withdraw(session, again.id).then(() => svc.offer(session, { sponsorId: payer.id, beneficiaryId: beneficiary, capMicros })).then((o) => o.id);
    });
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
  const svc = new AccountService(service.url, { wallet: walletForGiver(p.giver) });
  const session = await svc.signIn(service.signinDomain, p.chainId);
  const payer = await giverAccountsOf(svc, session, p.from);
  return { offerId: await offerTheCard(svc, session, payer, p.account, p.capMicros) };
}
