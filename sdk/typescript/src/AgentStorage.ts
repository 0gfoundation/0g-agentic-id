import {
  requireDelegatedAgent,
  requireDelegatedPermission,
  requireRequestSigner,
  recordHeaders,
  type Ctx,
} from './context';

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
  const b = (body ?? {}) as Record<string, unknown>;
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
    state: typeof b.state === 'string' ? b.state : 'none',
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
export type StorageRowOfDeployment = { state: CardState; capMicros: number; endsAt: number };

export function storageOfRow(v: unknown): StorageRowOfDeployment | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const b = v as Record<string, unknown>;
  if (typeof b.state !== 'string') return null;
  return { state: b.state, capMicros: num(b.cap_micros) ?? 0, endsAt: num(b.ends_at) ?? 0 };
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
  constructor(readonly reason: string, readonly storage: AgentStorageStatus, message: string) {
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
      Object.prototype.hasOwnProperty.call(row, 'storage') ? agentStorageOf(row.storage) : agentStorageOf(null),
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

function parseRefusal(status: number, text: string): Error {
  const typed = storageAnswerOf(status, text);
  if (typed) return typed;
  return new AgentStorageError('storage_off', `the attestor refused: HTTP ${status} ${text.slice(0, 300)}`);
}

export class AgentStorage {
  constructor(private readonly ctx: Ctx) {}

  private url(path: string): string {
    if (!this.ctx.attestorUrl) throw new Error('attestorUrl is required for storage');
    return `${this.ctx.attestorUrl.replace(/\/$/, '')}${path}`;
  }

  /** The one place an owner's storage request is signed and sent. */
  private async request(
    sealId: `0x${string}`,
    what: string,
    route: { method: 'GET' | 'POST'; path: string; body?: Record<string, unknown> },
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
          signal: AbortSignal.timeout(10_000),
        });
      } catch (e) {
        lastErr = e;
        continue;
      }
      const text = await res.text().catch(() => '');
      if (res.ok) return agentStorageOf(JSON.parse(text));
      const refusal = parseRefusal(res.status, text);
      if (res.status < 500) throw refusal;
      lastErr = refusal;
    }
    throw lastErr;
  }

  async status(sealId: `0x${string}`): Promise<AgentStorageStatus> {
    return this.request(sealId, 'read', { method: 'GET', path: `/storage/account?seal_id=${sealId.toLowerCase()}` });
  }

  async open(sealId: `0x${string}`): Promise<AgentStorageStatus> {
    return this.request(sealId, 'open', { method: 'POST', path: '/storage/account', body: { seal_id: sealId.toLowerCase() } });
  }

  async accept(sealId: `0x${string}`, offerId: string): Promise<AgentStorageStatus> {
    return this.request(sealId, `accept-${offerId}`, {
      method: 'POST',
      path: '/storage/account/accept',
      body: { seal_id: sealId.toLowerCase(), sponsorship: offerId },
    });
  }
}
