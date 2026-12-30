import type { Address, Hex, WalletClient } from 'viem';
import { getAddress, sha256, stringToBytes, toHex } from 'viem';
import type { RuntimeBinding } from './Operators';
import type { EIP1193Provider } from './DelegationLogin';
import { b64encode, httpRefusal } from './AttestorClient';
import { SandboxSellerError, accountAnswerOf } from './SandboxSeller';
import { webcrypto } from './webcrypto';

export interface SandboxGrantInfo {
  owner: string;
  grantee: string;
  actions: string[];
  valid_until: number;
  created_at: number;
}

export interface SandboxGrantStatus {
  grantee: string;
  grant: SandboxGrantInfo | null;
}

export interface SandboxEnvelope {
  wallet_address: Address;
  signed_message_b64: string;
  wallet_signature: Hex;
}

export class SandboxGrantUnavailableError extends Error {
  constructor(message = 'this attestor does not accept sandbox grants: GET /config carries no sandbox_grantee') {
    super(message);
    this.name = 'SandboxGrantUnavailableError';
  }
}

export class SandboxGrantMissingError extends Error {
  readonly code = 'sandbox_grant_missing';
  constructor(
    readonly grantee: string,
    readonly action: 'start' | 'stop' | 'reset' | 'create',
    message: string,
    /** The way the call was on when the grant was missing: `'0g-account'`
     *  when the attestor said so (its answer carries `way`), else null. */
    readonly payFrom: import('./context').SandboxPayFrom | null = null,
  ) {
    super(message);
    this.name = 'SandboxGrantMissingError';
  }
}

export function sandboxGrantMissingRefusal(body: string): boolean {
  try {
    const parsed = JSON.parse(body) as { error?: { code?: unknown; message?: unknown } };
    if (parsed?.error?.code === 'sandbox_grant_missing') return true;
    if (typeof parsed?.error?.message === 'string' && parsed.error.message.startsWith('sandbox_grant_missing')) return true;
    return false;
  } catch {
    return body.startsWith('sandbox_grant_missing');
  }
}

export interface SandboxCanonicalInput {
  action: string;
  resourceId: string;
  payload: Record<string, unknown>;
  provider?: string;
  ttlSec: number;
  agenticBinding?: RuntimeBinding;
  now?: number;
  nonce?: string;
  body?: string;
}

function randNonce(): string {
  const buf = webcrypto('AgentDNA SDK').getRandomValues(new Uint8Array(16));
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function sandboxCanonical({
  action,
  resourceId,
  payload,
  provider,
  ttlSec,
  agenticBinding,
  now,
  nonce,
  body,
}: SandboxCanonicalInput): string {
  const expiresAt = (now ?? Math.floor(Date.now() / 1000)) + ttlSec;
  const fixedNonce = nonce ?? randNonce();
  if (body !== undefined) {
    return JSON.stringify({
      action,
      body_sha256: sha256(stringToBytes(body)),
      expires_at: expiresAt,
      nonce: fixedNonce,
      payload,
      ...(provider ? { provider } : {}),
      resource_id: resourceId,
    });
  }
  return JSON.stringify({
    action,
    ...(agenticBinding ? { agentic_id: agenticBinding } : {}),
    expires_at: expiresAt,
    nonce: fixedNonce,
    payload,
    ...(provider ? { provider } : {}),
    resource_id: resourceId,
  });
}

export const SANDBOX_GRANTS_PATH = '/api/grants';
const GRANT_ACTIONS = ['start', 'stop'] as const;
const ACCOUNT_GRANT_ACTIONS = ['create', 'start', 'stop', 'delete'] as const;
const GRANT_TTL_SEC = 180;
const ACCOUNT_GRANT_MAX_SEC = 366 * 86400;

export type AccountGrantAction = 'create' | 'start' | 'stop' | 'delete';
export type AnyGrantAction = 'start' | 'stop' | AccountGrantAction;
export type SandboxPayWay = import('./context').SandboxPayFrom;

export function sandboxGrantBody(actions: readonly ('start' | 'stop')[], validUntil?: number): string;
export function sandboxGrantBody(actions: readonly AccountGrantAction[], validUntil: number): string;
export function sandboxGrantBody(actions: readonly AnyGrantAction[], validUntil = 0): string {
  return JSON.stringify({ actions: [...actions], valid_until: validUntil });
}

export interface GrantSigner {
  attestorUrl: string;
  provider?: EIP1193Provider;
  walletClient?: Pick<WalletClient, 'account' | 'signMessage'>;
  owner?: Address;
  now?: number;
  nonce?: string;
  retryDelayMs?: number;
  relayTimeoutMs?: number;
}

export interface SandboxGrantTarget {
  grantee: Address;
  provider: Address;
}

async function grantConfig(attestorUrl: string, payFrom?: SandboxPayWay): Promise<SandboxGrantTarget> {
  const res = await fetch(`${attestorUrl.replace(/\/$/, '')}/config`, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`GET /config: HTTP ${res.status}`);
  const cfg = await res.json() as {
    sandbox_grantee?: string | null;
    sandbox_provider_addr?: string;
    sandbox_broker?: { app_id?: string; url?: string; signer?: string | null };
  };
  if (!cfg.sandbox_grantee || !isAddressLike(cfg.sandbox_grantee)) throw new SandboxGrantUnavailableError();
  if (payFrom === '0g-account') {
    const signer = cfg.sandbox_broker?.signer;
    if (!signer || !isAddressLike(signer)) {
      throw new SandboxSellerError(
        'sandbox_broker_unavailable',
        'the sandbox broker cannot be reached: GET /config names no app signer to sign for',
      );
    }
    return { grantee: cfg.sandbox_grantee as Address, provider: signer as Address };
  }
  if (!cfg.sandbox_provider_addr || !isAddressLike(cfg.sandbox_provider_addr)) {
    throw new SandboxGrantUnavailableError('GET /config carries no sandbox_provider_addr: a grant message names the sandbox provider');
  }
  return { grantee: cfg.sandbox_grantee as Address, provider: cfg.sandbox_provider_addr as Address };
}

function isAddressLike(value: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(value);
}

function checkGrantActions(actions: readonly AnyGrantAction[], validUntil: number, now: number, payFrom?: SandboxPayWay): void {
  const allowed = payFrom === '0g-account' ? ACCOUNT_GRANT_ACTIONS : GRANT_ACTIONS;
  const setName = payFrom === '0g-account' ? 'create, start, stop or delete' : 'start or stop';
  if (!Array.isArray(actions) || actions.length === 0) throw new Error('a sandbox grant names at least one action');
  const seen = new Set<string>();
  for (const a of actions) {
    if (!(allowed as readonly string[]).includes(a)) throw new Error(`a sandbox grant names ${setName}, not ${JSON.stringify(a)}`);
    if (seen.has(a)) throw new Error(`a sandbox grant names ${a} once`);
    seen.add(a);
  }
  if (payFrom === '0g-account') {
    if (!Number.isSafeInteger(validUntil) || validUntil <= now) {
      throw new Error('a grant on the 0G account always ends: validUntil is a Unix time in the future');
    }
    if (validUntil > now + ACCOUNT_GRANT_MAX_SEC) {
      throw new Error(`a grant ends at most 366 days ahead (got ${Math.floor((validUntil - now) / 86400)} days)`);
    }
    return;
  }
  if (!Number.isSafeInteger(validUntil) || validUntil < 0 || (validUntil !== 0 && validUntil <= now)) {
    throw new Error('a sandbox grant validUntil is 0 (no end) or a Unix time in the future');
  }
}

async function signGrant(
  signer: GrantSigner,
  target: SandboxGrantTarget,
  action: 'grant' | 'revoke',
  actions: readonly AnyGrantAction[] = [],
  validUntil = 0,
  payFrom?: SandboxPayWay,
): Promise<{ envelope: SandboxEnvelope; body: string | undefined; owner: Address }> {
  const now = signer.now ?? Math.floor(Date.now() / 1000);
  if (action === 'grant') checkGrantActions(actions, validUntil, now, payFrom);
  let owner = (signer.owner ?? signer.walletClient?.account?.address) as Address | undefined;
  if (!owner && signer.provider) {
    const accounts = (await signer.provider.request({ method: 'eth_requestAccounts' })) as string[];
    if (!accounts?.length) throw new Error('a sandbox grant: the wallet returned no account');
    owner = accounts[0] as Address;
  }
  if (!owner) throw new Error('a sandbox grant: pass owner, a walletClient with an account, or a provider');
  owner = getAddress(owner);
  if (!signer.walletClient && !signer.provider) throw new Error('a sandbox grant: pass a provider or a walletClient to sign it');
  const body = action === 'grant' ? sandboxGrantBody(actions, validUntil) : undefined;
  const message = sandboxCanonical({
    action: action === 'grant' ? `POST:${SANDBOX_GRANTS_PATH}` : `DELETE:${SANDBOX_GRANTS_PATH}/${target.grantee}`,
    resourceId: target.grantee,
    payload: payFrom === '0g-account' && action === 'grant'
      ? { actions: [...actions], valid_until: validUntil }
      : {},
    provider: target.provider,
    ttlSec: GRANT_TTL_SEC,
    now,
    nonce: signer.nonce,
    body: body ?? '',
  });
  const signature = signer.walletClient
    ? await signer.walletClient.signMessage({ account: signer.walletClient.account ?? owner, message })
    : (await (signer.provider as EIP1193Provider).request({ method: 'personal_sign', params: [toHex(message), owner] })) as Hex;
  return { envelope: { wallet_address: owner, signed_message_b64: b64encode(message), wallet_signature: signature }, body, owner };
}

export const GRANT_RELAY_TIMEOUT_MS = 25_000;
export const GRANT_STATUS_RETRY_DELAY_MS = 2_000;
export const GRANT_STATUS_ATTEMPTS = 3;

export class SandboxGrantUnknownError extends Error {
  constructor(readonly detail: string) {
    super(`no answer came to the change of the 0G account's permission; ${detail}`);
    this.name = 'SandboxGrantUnknownError';
  }
}

async function grantChangeHolds(attestorUrl: string, opts: {
  owner: Address;
  revoke: boolean;
  actions?: readonly AnyGrantAction[];
  validUntil?: number;
  retryDelayMs?: number;
}): Promise<void> {
  let status: SandboxGrantStatus | null = null;
  for (let attempt = 0; attempt < GRANT_STATUS_ATTEMPTS; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, opts.retryDelayMs ?? GRANT_STATUS_RETRY_DELAY_MS));
    try {
      status = await sandboxGrantStatusValue(attestorUrl, opts.owner, '0g-account');
      break;
    } catch {
      status = null;
    }
  }
  if (status === null) {
    throw new SandboxGrantUnknownError('look at it again before you sign');
  }
  const grant = status.grant;
  const holds = opts.revoke
    ? !grant
    : !!grant
      && grant.valid_until === (opts.validUntil ?? 0)
      && (opts.actions ?? []).every((a) => grant.actions?.includes(a));
  if (holds) return;
  throw new SandboxGrantUnknownError(
    grant ? `it now holds one until ${new Date(grant.valid_until * 1000).toISOString()}` : 'it now holds none',
  );
}

async function relayGrant(attestorUrl: string, envelope: SandboxEnvelope, body: string | undefined, opts: {
  revoke: boolean;
  payFrom?: SandboxPayWay;
  owner?: Address;
  actions?: readonly AnyGrantAction[];
  validUntil?: number;
  retryDelayMs?: number;
  relayTimeoutMs?: number;
}): Promise<void> {
  const base = attestorUrl.replace(/\/$/, '');
  const relayAbort = new AbortController();
  const relayTimer = setTimeout(() => relayAbort.abort(), opts.relayTimeoutMs ?? GRANT_RELAY_TIMEOUT_MS);
  let res: Response;
  let bodyRead = true;
  try {
    res = await fetch(`${base}/sandbox-grant`, {
      method: opts.revoke ? 'DELETE' : 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(opts.revoke ? { sandbox_envelope: envelope } : { sandbox_envelope: envelope, body }),
      signal: relayAbort.signal,
    });
  } catch (e) {
    clearTimeout(relayTimer);
    if (opts.payFrom !== '0g-account' || !opts.owner) throw e;
    return grantChangeHolds(base, { owner: opts.owner, revoke: opts.revoke, actions: opts.actions, validUntil: opts.validUntil, retryDelayMs: opts.retryDelayMs });
  }
  const text = await res.text().catch(() => { bodyRead = false; return ''; });
  clearTimeout(relayTimer);
  if (!bodyRead && res.ok && opts.payFrom === '0g-account' && opts.owner) {
    return grantChangeHolds(base, { owner: opts.owner, revoke: opts.revoke, actions: opts.actions, validUntil: opts.validUntil, retryDelayMs: opts.retryDelayMs });
  }
  if (!res.ok) {
    let code: unknown;
    try { code = (JSON.parse(text) as { error?: { code?: unknown } })?.error?.code; } catch { /* a plain body keeps its raw refusal */ }
    if (res.status === 409 && code === 'superseded') {
      throw new SandboxGrantSupersededError();
    }
    if (res.status === 503 && opts.payFrom === '0g-account' && opts.owner) {
      return grantChangeHolds(base, { owner: opts.owner, revoke: opts.revoke, actions: opts.actions, validUntil: opts.validUntil, retryDelayMs: opts.retryDelayMs });
    }
    throw Object.assign(new Error(`/sandbox-grant failed: HTTP ${res.status} ${text}`), { httpStatus: res.status, httpWhat: '/sandbox-grant', httpBody: text });
  }
}

export class SandboxGrantSupersededError extends Error {
  readonly code = 'superseded';
  constructor() {
    super('this wallet has granted or revoked something later; that stays');
    this.name = 'SandboxGrantSupersededError';
  }
}

export function grantCoversAction(
  status: { grant?: { actions?: unknown; valid_until?: unknown } | null } | null,
  action: string,
  nowSec: number,
): boolean {
  const grant = status?.grant;
  if (!grant) return false;
  const validUntil: unknown = grant.valid_until;
  if (typeof validUntil !== 'number' || !Number.isSafeInteger(validUntil) || validUntil <= nowSec) return false;
  const actions: unknown = grant.actions;
  return Array.isArray(actions) && actions.includes(action);
}

export async function sandboxGrantRequest(
  signer: GrantSigner,
  action: 'grant' | 'revoke',
  actions: readonly AnyGrantAction[] = [],
  validUntil = 0,
  payFrom?: SandboxPayWay,
): Promise<void> {
  const target = await grantConfig(signer.attestorUrl, payFrom);
  const signed = await signGrant(signer, target, action, actions, validUntil, payFrom);
  await relayGrant(signer.attestorUrl, signed.envelope, signed.body, {
    revoke: action === 'revoke',
    payFrom,
    owner: signed.owner,
    actions,
    validUntil,
    retryDelayMs: signer.retryDelayMs,
    relayTimeoutMs: signer.relayTimeoutMs,
  });
}

export async function sandboxGrantStatus(
  attestorUrl: string,
  owner: Address,
  payFrom?: SandboxPayWay,
): Promise<SandboxGrantStatus> {
  const status = sandboxGrantStatusValue(attestorUrl, owner, payFrom);
  if (payFrom === '0g-account') {
    status.catch(() => undefined);
    await grantConfig(attestorUrl, payFrom);
  }
  return status;
}

export async function sandboxGrantStatusValue(
  attestorUrl: string,
  owner: Address,
  payFrom?: SandboxPayWay,
): Promise<SandboxGrantStatus> {
  const way = payFrom === '0g-account' ? '&way=account' : '';
  const res = await fetch(`${attestorUrl.replace(/\/$/, '')}/sandbox-grant?owner=${getAddress(owner)}${way}`, {
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    const mapped = accountAnswerOf(res.status, text, (action, way2, message) =>
      new SandboxGrantMissingError('', action as SandboxGrantMissingError['action'], message, way2));
    throw mapped ?? httpRefusal('/sandbox-grant', res.status, text);
  }
  return await res.json() as SandboxGrantStatus;
}

export interface EnsureSandboxGrantOptions {
  attestorUrl: string;
  provider?: EIP1193Provider;
  walletClient?: Pick<WalletClient, 'account' | 'signMessage'>;
  owner?: Address;
  actions?: AnyGrantAction[];
  /** Required on the account way: a grant on it always ends. */
  validUntil?: number;
  now?: number;
  /** `'0g-account'` to ensure the grant at the sandbox broker. */
  payFrom?: SandboxPayWay;
  retryDelayMs?: number;
}

export interface EnsureSandboxGrantResult {
  grantee: Address;
  prompted: boolean;
}

const GRANT_MIN_REMAINING_SEC = 60;

export async function ensureSandboxGrant(opts: EnsureSandboxGrantOptions): Promise<EnsureSandboxGrantResult> {
  const base = opts.attestorUrl.replace(/\/$/, '');
  const target = await grantConfig(base, opts.payFrom);
  const account = opts.payFrom === '0g-account';
  const wanted = opts.actions ?? (account ? ['create', 'start', 'stop', 'delete'] : ['start', 'stop']);
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  checkGrantActions(wanted, opts.validUntil ?? 0, now, opts.payFrom);
  if (account && (opts.validUntil === undefined || !Number.isSafeInteger(opts.validUntil))) {
    throw new Error('ensureSandboxGrant for the 0G account needs validUntil: a grant on the 0G account always ends');
  }
  let owner = (opts.owner ?? opts.walletClient?.account?.address) as Address | undefined;
  if (!owner && opts.provider) {
    const accounts = (await opts.provider.request({ method: 'eth_requestAccounts' })) as string[];
    if (!accounts?.length) throw new Error('ensureSandboxGrant: the wallet returned no account');
    owner = accounts[0] as Address;
  }
  if (!owner) throw new Error('ensureSandboxGrant: pass owner, a walletClient with an account, or a provider');
  owner = getAddress(owner);
  const status = await sandboxGrantStatus(base, owner, opts.payFrom);
  const grant = status.grant;
  const storedLiving = account
    ? !!(grant && Number.isSafeInteger(grant.valid_until) && grant.valid_until > now)
    : !!(grant && (grant.valid_until === 0 || grant.valid_until > now));
  const covering = grant
    && storedLiving
    && wanted.every((a) => grant.actions?.includes(a))
    && (account
      ? grant.valid_until > now + GRANT_MIN_REMAINING_SEC
      : grant.valid_until === 0 || grant.valid_until > now + GRANT_MIN_REMAINING_SEC);
  if (covering) return { grantee: target.grantee, prompted: false };
  if (!opts.walletClient && !opts.provider) {
    throw new Error('ensureSandboxGrant: pass a provider or a walletClient to sign the grant');
  }
  const grantedActions = account
    ? Array.from(new Set([...wanted, ...(storedLiving ? grant?.actions ?? [] : [])])) as AnyGrantAction[]
    : wanted;
  const signed = await signGrant(
    { attestorUrl: base, walletClient: opts.walletClient, provider: opts.provider, owner, now },
    target,
    'grant',
    grantedActions,
    opts.validUntil ?? 0,
    opts.payFrom,
  );
  await relayGrant(base, signed.envelope, signed.body, { revoke: false, payFrom: opts.payFrom, owner, actions: grantedActions, validUntil: opts.validUntil ?? 0, retryDelayMs: opts.retryDelayMs });
  return { grantee: target.grantee, prompted: true };
}
