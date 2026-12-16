/**
 * @file DelegationLogin.ts
 * @description Browser login for the console: the one authorization design
 * (docs/delegations.md), SDK side. Creates a `session` delegation record the
 * owner's wallet signs once, keeps the holder key in the browser, and hands
 * the record + signature + holder key to `new AgentDNA({ delegation })` so
 * every day-to-day call runs under the record without the wallet. Money and
 * ownership still ask the wallet: this module never touches chain writes.
 */

import { getAddress, isAddress } from 'viem';
import type { Address, Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  SESSION_MAX_SECONDS, SESSION_PRESET, delegationTypedData, parseDelegationRecord, verifyDelegationSignature,
} from './Delegations';
import type { DelegationDomain, DelegationRecord } from './Delegations';
import { webcrypto } from './webcrypto';

export interface EIP1193Provider {
  request(args: { method: string; params?: unknown[] | object }): Promise<unknown>;
}

export interface SessionLogin {
  record: DelegationRecord;
  signature: Hex;
  holder: Address;
  holderKey: Hex;
}

export type SessionLoginRefusalCode =
  | 'session_expires_beyond_seven_days'
  | 'outside_session_preset'
  | 'issued_in_future'
  | 'no_account'
  | 'not_owner_signed';

/** What a viem wallet client (or anything shaped like one) must do here. */
export interface TypedDataSigner {
  signTypedData(args: { account?: Address; domain: unknown; types: unknown; primaryType: string; message: unknown }): Promise<Hex>;
}

export class SessionLoginRefusedError extends Error {
  constructor(readonly code: SessionLoginRefusalCode, message: string) {
    super(message);
    this.name = 'SessionLoginRefusedError';
  }
}

export interface CreateSessionLoginOptions {
  /**
   * The owner's wallet: an EIP-1193 provider (window.ethereum, a connector) or
   * a viem wallet client. Asked exactly once, for `eth_requestAccounts` (when
   * `owner` is not passed) and the record's EIP-712 signature.
   */
  provider?: EIP1193Provider;
  /** A viem wallet client able to sign typed data; an alternative to `provider`. */
  walletClient?: TypedDataSigner;
  /** The owner's address; omit to read it from the provider's accounts. */
  owner?: Address;
  domain: DelegationDomain;
  /** Session lifetime in seconds; at most 604800 (7 days). Default 7 days. */
  durationSec?: number;
  /** Fixed by the design: the session preset. Anything else is refused. */
  permissions?: readonly string[];
  /** Seconds since the epoch; defaults to now. Tests pin it. */
  now?: number;
}

function randHex(bytes: number): Hex {
  const buf = webcrypto('AgentDNA SDK').getRandomValues(new Uint8Array(bytes));
  return `0x${Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('')}` as Hex;
}

async function walletSignRecord(
  opts: CreateSessionLoginOptions,
  owner: Address,
  typedData: ReturnType<typeof delegationTypedData>,
): Promise<Hex> {
  if (opts.walletClient) {
    return opts.walletClient.signTypedData({ account: owner, ...typedData });
  }
  if (opts.provider) {
    // EIP-1193 names a JSON string; BigInts go out as decimal strings.
    const wire = JSON.stringify(typedData, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
    return (await opts.provider.request({
      method: 'eth_signTypedData_v4',
      params: [owner, wire],
    })) as Hex;
  }
  throw new SessionLoginRefusedError('no_account', 'a provider or walletClient is required to sign the session record');
}

/**
 * Make the browser a keyholder: a fresh holder key, a `session` record over
 * it (every agent the owner owns, the session preset, expiring within 7
 * days), and the owner's ONE EIP-712 signature over that record. Everything
 * the record allows is checked here BEFORE the wallet is asked, so a bad
 * duration or permission never costs a prompt. The holder key is generated
 * and kept locally; it is never sent anywhere.
 */
export async function createSessionLogin(opts: CreateSessionLoginOptions): Promise<SessionLogin> {
  const presets = opts.permissions ?? SESSION_PRESET;
  if (presets.length === 0) throw new SessionLoginRefusedError('outside_session_preset', 'a session record lists no permissions');
  if (!presets.every((p) => (SESSION_PRESET as readonly string[]).includes(p))) {
    throw new SessionLoginRefusedError(
      'outside_session_preset',
      `a session record carries only the session preset (${SESSION_PRESET.join(', ')}), not ${JSON.stringify(presets)}`,
    );
  }
  const duration = opts.durationSec ?? SESSION_MAX_SECONDS;
  if (!Number.isSafeInteger(duration) || duration <= 0 || duration > SESSION_MAX_SECONDS) {
    throw new SessionLoginRefusedError(
      'session_expires_beyond_seven_days',
      `a session record expires at most ${SESSION_MAX_SECONDS} seconds after it is issued; got ${String(opts.durationSec)}`,
    );
  }
  const issuedAt = opts.now ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(issuedAt) || issuedAt <= 0) throw new SessionLoginRefusedError('issued_in_future', 'issued_at must be unix seconds');
  const holderKey = randHex(32);
  const holderAccount = privateKeyToAccount(holderKey);
  const holder = holderAccount.address;
  let owner: Address;
  if (opts.owner) {
    owner = getAddress(opts.owner);
  } else if (opts.provider) {
    const accounts = (await opts.provider.request({ method: 'eth_requestAccounts' })) as string[];
    if (!Array.isArray(accounts) || !isAddress(accounts[0])) throw new SessionLoginRefusedError('no_account', 'the provider named no account');
    owner = getAddress(accounts[0]);
  } else {
    throw new SessionLoginRefusedError('no_account', 'a provider or walletClient is required to sign the session record');
  }
  const record: DelegationRecord = {
    owner,
    holder,
    kind: 'session',
    agents: [],
    permissions: [...presets],
    expires_at: issuedAt + duration,
    issued_at: issuedAt,
    id: randHex(32),
  };
  const signature = await walletSignRecord(opts, owner, delegationTypedData(record, opts.domain));
  if (typeof signature !== 'string' || !/^0x[0-9a-f]{130}$/i.test(signature)) {
    throw new SessionLoginRefusedError('not_owner_signed', 'the wallet answered a malformed signature');
  }
  const verified = await verifyDelegationSignature(record, signature as Hex, opts.domain);
  if (!verified.allow) throw new SessionLoginRefusedError('not_owner_signed', `the wallet's signature does not recover to the owner (${verified.refusal})`);
  return { record: parseDelegationRecord(record), signature: signature as Hex, holder, holderKey };
}

export interface StoredLogin {
  record: DelegationRecord;
  signature: Hex;
  holderKey: Hex;
}

export interface LoginStore {
  save(login: StoredLogin): void | Promise<void>;
  load(): Promise<StoredLogin | null> | StoredLogin | null;
  clear(): void | Promise<void>;
}

function reviveStoredLogin(value: unknown): StoredLogin {
  const parsed = value as { record?: unknown; signature?: unknown; holderKey?: unknown };
  const record = parseDelegationRecord(parsed.record);
  if (typeof parsed.signature !== 'string' || !/^0x[0-9a-f]{130}$/i.test(parsed.signature)) throw new Error('stored login has no signature');
  if (typeof parsed.holderKey !== 'string' || !/^0x[0-9a-f]{64}$/i.test(parsed.holderKey)) throw new Error('stored login has no holder key');
  const holder = privateKeyToAccount(parsed.holderKey as Hex).address;
  if (getAddress(holder) !== getAddress(record.holder)) throw new Error('stored login does not match its holder key');
  return { record, signature: parsed.signature as Hex, holderKey: parsed.holderKey as Hex };
}

export function memoryLoginStore(): LoginStore {
  let held: unknown = null;
  return {
    save: (login) => { held = login; },
    async load() { return held == null ? null : reviveStoredLogin(held); },
    clear: () => { held = null; },
  };
}

export function localStorageLoginStore(key = 'agentdna.session-login'): LoginStore {
  const store = (): Storage => {
    const s = (globalThis as { localStorage?: Storage }).localStorage;
    if (!s) throw new Error('localStorage is not available; keep the login in an IndexedDB store instead');
    return s;
  };
  return {
    save: (login) => { store().setItem(key, JSON.stringify(login)); },
    load: async () => {
      const raw = store().getItem(key);
      return raw == null ? null : reviveStoredLogin(JSON.parse(raw));
    },
    clear: () => { store().removeItem(key); },
  };
}

/**
 * Sign out of THIS device: revoke the stored record (the call is passed in so
 * this stays free of any client — `() => ag.delegations.revoke(login)`), then
 * forget the holder key regardless of how the revoke went. The revoke of its
 * own record is holder-signed, so no wallet is asked.
 */
export async function signOutThisDevice(store: LoginStore, revoke: (login: StoredLogin) => Promise<unknown>): Promise<void> {
  const login = await store.load();
  if (!login) return;
  try {
    await revoke(login);
  } finally {
    await store.clear();
  }
}

/**
 * Sign out EVERYWHERE: an owner-signed revoke of every session record issued
 * before now (the call is passed in: `() => ag.delegations.revokeSessions()`),
 * then this device's key is forgotten too — its record is gone with the rest.
 */
export async function signOutEverywhere(store: LoginStore, revokeAll: () => Promise<unknown>): Promise<void> {
  try {
    await revokeAll();
  } finally {
    await store.clear();
  }
}
