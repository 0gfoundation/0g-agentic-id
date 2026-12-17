import { getAddress, hashTypedData, isAddress, keccak256, recoverTypedDataAddress, type Address, type Hash, type Hex } from 'viem';
import { OPERATOR_DOMAIN, isOperatorPermission, operatorPermissions } from './Operators';

export const DELEGATION_DOMAIN_NAME = 'AgenticID.Delegation';
export const DELEGATION_DOMAIN_VERSION = '1';
export const DELEGATION_KINDS = ['session', 'operator'] as const;
export type DelegationKind = (typeof DELEGATION_KINDS)[number];
export const SESSION_MAX_SECONDS = 604800;
export const ISSUED_AT_MAX_FUTURE_SECONDS = 300;
export const RECORD_TIMESTAMP_MAX = 9007199254740991;
export const SESSION_PRESET = ['status', 'session', 'logs', 'settings', 'credentials', 'merge', 'start', 'stop'] as const;
export const OPERATOR_ALLOWED = ['start', 'stop', 'status', 'session', 'logs', 'settings', 'merge'] as const;
export const SEALED_TAG_PERMISSIONS: Readonly<Record<string, string>> = {
  '0GSealAuth': 'session',
  '0GSealClaim': 'session',
  '0GSealClear': 'session',
  '0GSealCompact': 'session',
  '0GSealRestart': 'session',
  '0GSealSettings': 'settings',
  '0GSealCredentials': 'credentials',
  '0GSealCredAudit': 'credentials',
  '0GSealCredBrowser': 'credentials',
  '0GSealCredDisconnect': 'credentials',
  '0GSealCredLogin': 'credentials',
  '0GSealCredPending': 'credentials',
  '0GSealCredDecide': 'credentials',
  '0GSealLog': 'logs',
  '0GSealSignatures': 'logs',
  '0GSealMerge': 'merge',
};

export interface DelegationRecord {
  owner: Address;
  holder: Address;
  kind: string;
  agents: readonly Hex[];
  permissions: readonly string[];
  expires_at: number;
  issued_at: number;
  id: Hash;
}

export interface DelegationDomain {
  chainId: number;
  contract: Address;
}

export const DELEGATION_RECORD_HEADER = 'X-Delegation-Record';
export const DELEGATION_SIGNATURE_HEADER = 'X-Delegation-Signature';

export const DELEGATION_REVOKE_TAG = '0GDelegationRevoke';
export const DELEGATION_REVOKE_SESSIONS_TAG = '0GDelegationRevokeSessions';
export const DELEGATION_LIST_TAG = '0GDelegations';

export interface ListedDelegation {
  record: DelegationRecord;
  state: string;
  revokedAt?: number;
}

export function listedDelegationOf(row: unknown): ListedDelegation {
  if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('a delegation row must be an object');
  const r = row as Record<string, unknown>;
  const record = parseDelegationRecord({
    owner: r.owner,
    holder: r.holder,
    kind: r.kind,
    agents: r.agents,
    permissions: r.permissions,
    expires_at: r.expires_at,
    issued_at: r.issued_at,
    id: r.id,
  });
  if (typeof r.state !== 'string' || r.state.length === 0) throw new Error('a delegation row carries no state');
  const revokedAt = r.revoked_at;
  return {
    record,
    state: r.state,
    ...(Number.isSafeInteger(revokedAt) && (revokedAt as number) > 0 ? { revokedAt: revokedAt as number } : {}),
  };
}

const b64of = (bytes: Uint8Array): string => {
  const g = globalThis as { btoa?: (d: string) => string };
  if (typeof g.btoa === 'function') {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return g.btoa(binary);
  }
  return Buffer.from(bytes).toString('base64');
};

const utf8of = (s: string): Uint8Array => {
  const g = globalThis as { atob?: (d: string) => string };
  if (typeof g.atob === 'function') {
    const binary = g.atob(s);
    return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  }
  return new Uint8Array(Buffer.from(s, 'base64'));
};

export function delegationRecordWireB64(record: DelegationRecord): string {
  return b64of(new TextEncoder().encode(JSON.stringify(record)));
}

export function parseDelegationRecordB64(wire: string): DelegationRecord {
  return parseDelegationRecord(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(utf8of(wire))));
}

export function delegationHeaders(d?: { record: DelegationRecord; signature: Hex }): Record<string, string> {
  return d ? { [DELEGATION_RECORD_HEADER]: delegationRecordWireB64(d.record), [DELEGATION_SIGNATURE_HEADER]: d.signature } : {};
}

export const delegationTypes = {
  Delegation: [
    { name: 'owner', type: 'address' },
    { name: 'holder', type: 'address' },
    { name: 'kind', type: 'string' },
    { name: 'agents', type: 'bytes32[]' },
    { name: 'permissions', type: 'string[]' },
    { name: 'expiresAt', type: 'uint64' },
    { name: 'issuedAt', type: 'uint64' },
    { name: 'id', type: 'bytes32' },
  ],
} as const;

export function delegationTypedData(record: DelegationRecord, domain: DelegationDomain) {
  return {
    domain: {
      name: DELEGATION_DOMAIN_NAME,
      version: DELEGATION_DOMAIN_VERSION,
      chainId: domain.chainId,
      verifyingContract: domain.contract,
    },
    primaryType: 'Delegation' as const,
    types: delegationTypes,
    message: {
      owner: record.owner,
      holder: record.holder,
      kind: record.kind,
      agents: [...record.agents],
      permissions: [...record.permissions],
      expiresAt: BigInt(record.expires_at),
      issuedAt: BigInt(record.issued_at),
      id: record.id,
    },
  };
}

export function delegationDigest(record: DelegationRecord, domain: DelegationDomain): Hash {
  return hashTypedData(delegationTypedData(record, domain));
}

export const DELEGATION_REFUSALS = [
  'malformed_record',
  'not_owner_signed',
  'holder_is_agent_seal',
  'unknown_kind',
  'empty_agents_operator',
  'agent_out_of_scope',
  'unknown_permission',
  'outside_session_preset',
  'outside_operator_set',
  'session_expires_beyond_seven_days',
  'issued_in_future',
  'owner_not_live_owner',
  'issued_before_owner',
  'signer_not_holder',
  'expired',
  'revoked',
  'missing_permission',
] as const;
export type DelegationRefusal = (typeof DELEGATION_REFUSALS)[number];

export type DelegationVerdict = { allow: true } | { allow: false; refusal: DelegationRefusal };

const isHash32 = (value: unknown): value is Hash =>
  typeof value === 'string' && /^0x[0-9a-fA-F]{64}$/.test(value);

const RECORD_FIELDS = ['owner', 'holder', 'kind', 'agents', 'permissions', 'expires_at', 'issued_at', 'id'];

function wellFormed(record: DelegationRecord): boolean {
  if (!isAddress(record.owner) || !isAddress(record.holder)) return false;
  if (typeof record.kind !== 'string' || record.kind.length === 0) return false;
  if (!Array.isArray(record.agents) || !record.agents.every(isHash32)) return false;
  if (!Array.isArray(record.permissions) || !record.permissions.every((p) => typeof p === 'string')) return false;
  if (!Number.isSafeInteger(record.expires_at) || record.expires_at < 0) return false;
  if (!Number.isSafeInteger(record.issued_at) || record.issued_at <= 0) return false;
  if (!isHash32(record.id)) return false;
  const keys = Object.keys(record as unknown as Record<string, unknown>);
  if (keys.some((k) => !RECORD_FIELDS.includes(k))) return false;
  return true;
}

export function parseDelegationRecord(value: unknown): DelegationRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('delegation record must be an object');
  const r = value as Record<string, unknown>;
  for (const field of ['owner', 'holder', 'kind', 'agents', 'permissions', 'expires_at', 'issued_at', 'id']) {
    if (!(field in r)) throw new Error(`delegation record is missing ${field}`);
  }
  const record: DelegationRecord = {
    owner: r.owner as Address,
    holder: r.holder as Address,
    kind: r.kind as string,
    agents: r.agents as Hex[],
    permissions: r.permissions as string[],
    expires_at: r.expires_at as number,
    issued_at: r.issued_at as number,
    id: r.id as Hash,
  };
  for (const field of Object.keys(r)) {
    if (!RECORD_FIELDS.includes(field)) {
      throw new Error(`delegation record has unknown field ${field}`);
    }
  }
  if (!wellFormed(record)) throw new Error('delegation record is not well formed');
  return record;
}

export async function verifyDelegationSignature(
  record: DelegationRecord,
  signature: Hex,
  domain: DelegationDomain,
): Promise<DelegationVerdict> {
  if (!wellFormed(record)) return { allow: false, refusal: 'malformed_record' };
  const typedData = delegationTypedData(record, domain);
  let recovered: Address;
  try {
    recovered = await recoverTypedDataAddress({ ...typedData, signature });
  } catch {
    return { allow: false, refusal: 'not_owner_signed' };
  }
  if (getAddress(recovered) !== getAddress(record.owner)) return { allow: false, refusal: 'not_owner_signed' };
  return { allow: true };
}

export function checkDelegationRules(
  record: DelegationRecord,
  signer: Address,
  agentSealId: Hash,
  agentSeal: Address,
  liveOwner: Address,
  ownerSince: number,
  permission: string,
  now: number,
  revoked: (id: Hash) => boolean,
): DelegationVerdict {
  if (!Number.isSafeInteger(ownerSince) || ownerSince < 0) {
    throw new RangeError('ownerSince must be unix seconds, 0 when the agent was never transferred');
  }
  if (!wellFormed(record)) return { allow: false, refusal: 'malformed_record' };
  if (getAddress(record.holder) === getAddress(agentSeal)) return { allow: false, refusal: 'holder_is_agent_seal' };
  const kind = record.kind;
  if (kind !== 'session' && kind !== 'operator') return { allow: false, refusal: 'unknown_kind' };
  if (kind === 'operator' && record.agents.length === 0) return { allow: false, refusal: 'empty_agents_operator' };
  if (record.agents.length > 0 && !record.agents.some((a) => a.toLowerCase() === agentSealId.toLowerCase())) {
    return { allow: false, refusal: 'agent_out_of_scope' };
  }
  if (!record.permissions.every(isOperatorPermission) || !isOperatorPermission(permission)) {
    return { allow: false, refusal: 'unknown_permission' };
  }
  if (kind === 'session' && !record.permissions.every((p) => (SESSION_PRESET as readonly string[]).includes(p))) {
    return { allow: false, refusal: 'outside_session_preset' };
  }
  if (kind === 'operator' && !record.permissions.every((p) => (OPERATOR_ALLOWED as readonly string[]).includes(p))) {
    return { allow: false, refusal: 'outside_operator_set' };
  }
  if (kind === 'session' && (record.expires_at === 0 || record.expires_at > record.issued_at + SESSION_MAX_SECONDS)) {
    return { allow: false, refusal: 'session_expires_beyond_seven_days' };
  }
  if (record.issued_at > now + ISSUED_AT_MAX_FUTURE_SECONDS) return { allow: false, refusal: 'issued_in_future' };
  if (getAddress(record.owner) !== getAddress(liveOwner)) return { allow: false, refusal: 'owner_not_live_owner' };
  if (record.issued_at < ownerSince) return { allow: false, refusal: 'issued_before_owner' };
  if (getAddress(signer) !== getAddress(record.holder)) return { allow: false, refusal: 'signer_not_holder' };
  if (record.expires_at !== 0 && record.expires_at <= now) return { allow: false, refusal: 'expired' };
  if (revoked(record.id)) return { allow: false, refusal: 'revoked' };
  if (!record.permissions.includes(permission)) return { allow: false, refusal: 'missing_permission' };
  return { allow: true };
}

export async function checkDelegation(
  record: DelegationRecord,
  signature: Hex,
  domain: DelegationDomain,
  signer: Address,
  agentSealId: Hash,
  agentSeal: Address,
  liveOwner: Address,
  ownerSince: number,
  permission: string,
  now: number,
  revoked: (id: Hash) => boolean,
): Promise<DelegationVerdict> {
  if (!Number.isSafeInteger(ownerSince) || ownerSince < 0) {
    throw new RangeError('ownerSince must be unix seconds, 0 when the agent was never transferred');
  }
  const verified = await verifyDelegationSignature(record, signature, domain);
  if (!verified.allow) return verified;
  return checkDelegationRules(record, signer, agentSealId, agentSeal, liveOwner, ownerSince, permission, now, revoked);
}

export interface OperatorGrantB64 {
  signedMessageB64: string;
}

export function delegationFromOperatorGrant(
  grant: OperatorGrantB64,
  expect: { chainId: number; contract: Address },
): DelegationRecord {
  const bin = Buffer.from(grant.signedMessageB64, 'base64');
  const bytes = new Uint8Array(bin);
  let d: Record<string, unknown>;
  try {
    d = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as Record<string, unknown>;
  } catch {
    throw new Error('operator grant message is not JSON');
  }
  if (d.domain !== OPERATOR_DOMAIN) throw new Error(`only a ${OPERATOR_DOMAIN} directive converts to a delegation record`);
  if (d.chain_id !== expect.chainId) throw new Error('operator grant is for another chain');
  if (typeof d.contract !== 'string' || !isAddress(d.contract) || getAddress(d.contract) !== getAddress(expect.contract)) {
    throw new Error('operator grant is for another contract');
  }
  if (typeof d.operator !== 'string' || !isAddress(d.operator)) throw new Error('operator grant names no operator');
  const permissions = operatorPermissions(d.permissions as unknown[]);
  return {
    owner: getAddress(d.owner as string),
    holder: getAddress(d.operator),
    kind: 'operator',
    agents: [getAddressSeal(d.seal_id)],
    permissions,
    expires_at: d.expires_at as number,
    issued_at: d.issued_at as number,
    id: keccak256(bytes),
  };
}

function getAddressSeal(value: unknown): Hash {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(value)) throw new Error('operator grant seal_id is not a 32-byte hex');
  return value as Hash;
}
