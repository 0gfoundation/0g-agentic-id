
import { getAddress } from 'viem';
import type { Address, Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  DELEGATION_PERMISSIONS, SESSION_MAX_SECONDS, SESSION_PRESET, delegationTypedData, isDelegationPermission, parseDelegationRecord, verifyDelegationSignature,
} from './Delegations';
import type { DelegationDomain, DelegationRecord } from './Delegations';
import { randHex, recordOwner, registerDelegation, walletSignRecord, type EIP1193Provider, type TypedDataSigner } from './DelegationRecords';

export type { EIP1193Provider, TypedDataSigner } from './DelegationRecords';

export interface SessionLogin {
  record: DelegationRecord;
  signature: Hex;
  holder: Address;
  holderKey: Hex;
  registered: boolean;
}

export type SessionLoginRefusalCode =
  | 'unknown_permission'
  | 'session_expires_beyond_seven_days'
  | 'outside_session_preset'
  | 'issued_in_future'
  | 'no_account'
  | 'not_owner_signed';

export class SessionLoginRefusedError extends Error {
  constructor(readonly code: SessionLoginRefusalCode, message: string) {
    super(message);
    this.name = 'SessionLoginRefusedError';
  }
}

export interface CreateSessionLoginOptions {
  provider?: EIP1193Provider;
  walletClient?: TypedDataSigner;
  owner?: Address;
  domain: DelegationDomain;
  durationSec?: number;
  permissions?: readonly string[];
  now?: number;
  attestorUrl?: string;
}

export async function createSessionLogin(opts: CreateSessionLoginOptions): Promise<SessionLogin> {
  const presets = opts.permissions ?? SESSION_PRESET;
  if (presets.length === 0) throw new SessionLoginRefusedError('outside_session_preset', 'a session record lists no permissions');
  if (!presets.every(isDelegationPermission)) {
    throw new SessionLoginRefusedError(
      'unknown_permission',
      `a session record lists only permission names (${DELEGATION_PERMISSIONS.join(', ')}), not ${JSON.stringify(presets)}`,
    );
  }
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
  const owner = await recordOwner(opts, opts.owner, (why) => {
    throw new SessionLoginRefusedError('no_account', why);
  });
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
  const signature = await walletSignRecord(opts, owner, delegationTypedData(record, opts.domain), 'createSessionLogin');
  if (typeof signature !== 'string' || !/^0x[0-9a-f]{130}$/i.test(signature)) {
    throw new SessionLoginRefusedError('not_owner_signed', 'the wallet answered a malformed signature');
  }
  const verified = await verifyDelegationSignature(record, signature as Hex, opts.domain);
  if (!verified.allow) throw new SessionLoginRefusedError('not_owner_signed', `the wallet's signature does not recover to the owner (${verified.refusal})`);
  let registered = false;
  if (opts.attestorUrl) {
    try {
      await registerDelegation(opts.attestorUrl, record, signature as Hex);
      registered = true;
    } catch (e) {
      if ((e as { httpErrorCode?: unknown }).httpErrorCode !== 'owner_has_no_deployment') throw e;
    }
  }
  return { record: parseDelegationRecord(record), signature: signature as Hex, holder, holderKey, registered };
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
  if (holder.toLowerCase() !== record.holder.toLowerCase()) throw new Error('stored login does not match its holder key');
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

export async function signOutThisDevice(store: LoginStore, revoke: (login: StoredLogin) => Promise<unknown>): Promise<void> {
  const login = await store.load();
  if (!login) return;
  try {
    await revoke(login);
  } finally {
    await store.clear();
  }
}

export async function signOutEverywhere(store: LoginStore, revokeAll: () => Promise<unknown>): Promise<void> {
  try {
    await revokeAll();
  } finally {
    await store.clear();
  }
}
