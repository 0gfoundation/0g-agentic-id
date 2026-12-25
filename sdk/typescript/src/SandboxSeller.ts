import type { SandboxPayFrom } from './context';
import { StorageCardMissingError, StorageRefusedError } from './AgentStorage';

export class SandboxSellerError extends Error {
  readonly code: 'wrong_seller' | 'not_the_payer' | 'sandbox_broker_unavailable';
  constructor(code: SandboxSellerError['code'], message: string) {
    super(message);
    this.name = 'SandboxSellerError';
    this.code = code;
  }
}

export class AccountRefusedError extends Error {
  readonly code = 'account_refused';
  constructor(readonly reason: string, message: string) {
    super(message);
    this.name = 'AccountRefusedError';
  }
}

export function wayOfDepositOrAccount(way: unknown): SandboxPayFrom | null {
  if (way === 'account' || way === '0g-account') return '0g-account';
  if (way === 'deposit') return 'deposit';
  return null;
}

const SELLER_CODES = ['wrong_seller', 'not_the_payer', 'sandbox_broker_unavailable'] as const;

/** The typed answer an attestor that knows of the account way gives, or null
 *  when the body is none of them (an older attestor keeps its plain error). */
export function accountAnswerOf(
  status: number,
  text: string,
  grantMissing: (action: string | null, payFrom: SandboxPayFrom | null, message: string) => Error,
): Error | null {
  let parsed: { error?: { code?: unknown; message?: unknown }; reason?: unknown; way?: unknown; action?: unknown; state?: unknown; resets_at?: unknown; whose?: unknown };
  try {
    parsed = JSON.parse(text) as typeof parsed;
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const code = parsed?.error?.code;
  const message = typeof parsed.error?.message === 'string' ? parsed.error.message : String(code ?? '');
  if (typeof code !== 'string') return null;
  if (code === 'storage_card_missing' && status === 402) {
    return new StorageCardMissingError(typeof parsed.state === 'string' ? parsed.state : 'none', message);
  }
  if (code === 'storage_refused' && status === 402) {
    return new StorageRefusedError(
      typeof parsed.reason === 'string' ? parsed.reason : '',
      parsed.resets_at == null ? null : Number(parsed.resets_at),
      typeof parsed.whose === 'string' ? parsed.whose : 'own',
      message,
    );
  }
  if (code === 'account_refused' && status === 402) {
    return new AccountRefusedError(typeof parsed.reason === 'string' ? parsed.reason : '', message);
  }
  if (code === 'sandbox_grant_missing' && (status === 402 || status === 409)) {
    const action = typeof parsed.action === 'string' ? parsed.action : null;
    return grantMissing(action, wayOfDepositOrAccount(parsed.way), message);
  }
  if ((SELLER_CODES as readonly string[]).includes(code)
    && ((status === 409 && (code === 'wrong_seller' || code === 'not_the_payer')) || status === 503)) {
    return new SandboxSellerError(code as SandboxSellerError['code'], message);
  }
  if (code === 'sandbox_broker_unavailable') {
    return new SandboxSellerError('sandbox_broker_unavailable', message);
  }
  return null;
}

