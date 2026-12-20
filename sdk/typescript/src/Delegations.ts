import { getAddress, hashTypedData, isAddress, recoverTypedDataAddress, type Address, type Hash, type Hex } from 'viem';

export const DELEGATION_DOMAIN_NAME = 'AgenticID.Delegation';
export const DELEGATION_DOMAIN_VERSION = '1';
export const DELEGATION_KINDS = ['session', 'operator'] as const;
export type DelegationKind = (typeof DELEGATION_KINDS)[number];
export const SESSION_MAX_SECONDS = 604800;
export const ISSUED_AT_MAX_FUTURE_SECONDS = 300;
export const RECORD_TIMESTAMP_MAX = 9007199254740991;
export const SESSION_PRESET = ['status', 'session', 'logs', 'settings', 'credentials', 'merge', 'start', 'stop'] as const;
export const DELEGATION_PERMISSIONS = ['start', 'stop', 'status', 'session', 'logs', 'settings', 'credentials', 'merge'] as const;
export const OPERATOR_ALLOWED = ['start', 'stop', 'status', 'session', 'logs', 'settings', 'merge'] as const;
export const OPERATOR_MAX_AGENTS = 64;

export const MAX_WIRE_RECORD_BYTES = 8192;

export function isDelegationPermission(name: unknown): name is (typeof DELEGATION_PERMISSIONS)[number] {
  return typeof name === 'string' && (DELEGATION_PERMISSIONS as readonly string[]).includes(name);
}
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
export const DELEGATION_REVOKE_ALL_TAG = '0GDelegationRevokeAll';
export const DELEGATION_LIST_TAG = '0GDelegations';

export interface ListedDelegation {
  record: DelegationRecord;
  state: string;
  revokedAt?: number;
}

const RFC3339_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function revokedAtOf(value: unknown): { revokedAt?: number } {
  const seconds = typeof value === 'number' ? value : typeof value === 'string' && RFC3339_TIME.test(value) ? Math.floor(Date.parse(value) / 1000) : NaN;
  return Number.isSafeInteger(seconds) && seconds > 0 ? { revokedAt: seconds } : {};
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
  return { record, state: r.state, ...revokedAtOf(r.revoked_at) };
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

const SECP256K1_HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

const jsonEscapes: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

const unescapeJsonString = (raw: string): string => {
  let out = '';
  for (let i = 0; i < raw.length;) {
    if (raw[i] !== '\\') { out += raw[i]; i++; continue; }
    const c = raw[i + 1];
    if (c === undefined) throw malformedRecordError('malformed_record: string ends inside an escape');
    if (c === 'u') {
      if (i + 6 > raw.length || !/^[0-9a-fA-F]{4}$/.test(raw.slice(i + 2, i + 6))) {
        throw malformedRecordError('malformed_record: string carries a bad unicode escape');
      }
      const cp = parseInt(raw.slice(i + 2, i + 6), 16);
      if (cp >= 0xdc00 && cp <= 0xdfff) throw malformedRecordError('malformed_record: a lone surrogate escape');
      if (cp >= 0xd800 && cp <= 0xdbff) {
        if (i + 12 > raw.length || raw[i + 6] !== '\\' || raw[i + 7] !== 'u' || !/^[0-9a-fA-F]{4}$/.test(raw.slice(i + 8, i + 12))) {
          throw malformedRecordError('malformed_record: a lone surrogate escape');
        }
        const low = parseInt(raw.slice(i + 8, i + 12), 16);
        if (low < 0xdc00 || low > 0xdfff) throw malformedRecordError('malformed_record: a lone surrogate escape');
        out += String.fromCharCode(cp, low);
        i += 12;
        continue;
      }
      out += String.fromCharCode(cp);
      i += 6;
      continue;
    }
    const plain = jsonEscapes[c];
    if (plain === undefined) throw malformedRecordError('malformed_record: string carries an unknown escape');
    out += plain;
    i += 2;
  }
  return out;
};

function scanRecordRaw(text: string): string | undefined {
  const stack: (Set<string> | null)[] = [];
  let keyPosition = false;
  let i = 0;
  const readString = (): string => {
    let s = '';
    for (i++; i < text.length && text[i] !== '"';) {
      if (text[i] === '\\') {
        s += text[i];
        if (i + 1 < text.length) s += text[i + 1];
        i += 2;
      } else {
        s += text[i];
        i++;
      }
    }
    i++;
    return unescapeJsonString(s);
  };
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const s = readString();
      if (keyPosition) {
        const top = stack[stack.length - 1];
        if (top && top.has(s)) return s;
        top?.add(s);
      }
      continue;
    }
    if (c === '{') { stack.push(new Set()); keyPosition = true; }
    else if (c === '[') { stack.push(null); keyPosition = false; }
    else if (c === '}' || c === ']') { stack.pop(); keyPosition = false; }
    else if (c === ':') { keyPosition = false; }
    else if (c === ',' ) { keyPosition = stack.length > 0 && stack[stack.length - 1] !== null; }
    else if (c === 'n') {
      if (text.startsWith('null', i)) {
        if (stack.length > 0 && stack[stack.length - 1] === null) {
          throw malformedRecordError('malformed_record: a string array holds null');
        }
        i += 4;
        continue;
      }
      i++;
      continue;
    }
    else if (c === '-' || (c >= '0' && c <= '9')) {
      let j = i;
      while (j < text.length && /[0-9+.\-eE]/.test(text[j])) j++;
      const token = text.slice(i, j);
      if (!/^(0|-?[1-9][0-9]*)$/.test(token)) {
        throw malformedRecordError(`malformed_record: number ${token} is not a plain decimal integer`);
      }
      i = j;
      continue;
    }
    i++;
  }
  return undefined;
}

function malformedRecordError(message: string): Error {
  return Object.assign(new Error(message), { code: 'malformed_record' as const });
}

function parseRecordJson(text: string): unknown {
  const lead = text.match(/^[\t\n\r ]*(.)/);
  if (!lead || lead[1] !== '{') throw malformedRecordError('malformed_record: the record is not a JSON object');
  const repeated = scanRecordRaw(text);
  if (repeated !== undefined) throw malformedRecordError(`malformed_record: repeated key ${repeated}`);
  try {
    return JSON.parse(text);
  } catch (e) {
    throw malformedRecordError(`malformed_record: the record is not valid JSON (${e instanceof Error ? e.message.split('\n')[0] : String(e)})`);
  }
}

export function parseDelegationRecordB64(wire: string): DelegationRecord {
  let bytes: Uint8Array;
  try {
    bytes = utf8of(wire);
  } catch {
    throw malformedRecordError('malformed_record: X-Delegation-Record is not base64');
  }
  if (bytes.length > MAX_WIRE_RECORD_BYTES) throw malformedRecordError('malformed_record: the record is over 8 KiB');
  if (b64of(bytes) !== wire) throw malformedRecordError('malformed_record: X-Delegation-Record is not canonical base64');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw malformedRecordError('malformed_record: the record is not UTF-8');
  }
  if (text.startsWith('\uFEFF')) throw malformedRecordError('malformed_record: a byte-order mark precedes the record');
  return parseDelegationRecord(parseRecordJson(text));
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
      owner: record.owner.toLowerCase() as Address,
      holder: record.holder.toLowerCase() as Address,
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
  'session_record_required',
] as const;
export type DelegationRefusal = (typeof DELEGATION_REFUSALS)[number];

export type DelegationVerdict = { allow: true } | { allow: false; refusal: DelegationRefusal };

export interface DelegationCutoffs {
  session?: number;
  operator?: number;
}

const isHash32 = (value: unknown): value is Hash =>
  typeof value === 'string' && /^0x[0-9a-fA-F]{64}$/.test(value);


const sameAddress = (a: Address, b: Address): boolean => a.toLowerCase() === b.toLowerCase();

const RECORD_FIELDS = ['owner', 'holder', 'kind', 'agents', 'permissions', 'expires_at', 'issued_at', 'id'];

function wellFormed(record: DelegationRecord): boolean {
  if (typeof record.owner !== 'string' || typeof record.holder !== 'string') return false;
  if (!isAddress(record.owner, { strict: false }) || !isAddress(record.holder, { strict: false })) return false;
  if (typeof record.kind !== 'string') return false;
  if (!Array.isArray(record.agents) || record.agents.length > OPERATOR_MAX_AGENTS || !record.agents.every(isHash32)) return false;
  if (new Set(record.agents.map((agent) => agent.toLowerCase())).size !== record.agents.length) return false;
  if (!Array.isArray(record.permissions) || !record.permissions.every((p) => typeof p === 'string')) return false;
  if (!Number.isSafeInteger(record.expires_at) || record.expires_at < 0) return false;
  if (!Number.isSafeInteger(record.issued_at) || record.issued_at <= 0) return false;
  if (!isHash32(record.id)) return false;
  const keys = Object.keys(record as unknown as Record<string, unknown>);
  if (keys.some((k) => !RECORD_FIELDS.includes(k))) return false;
  return true;
}

export function parseDelegationRecord(value: unknown): DelegationRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw malformedRecordError('malformed_record: the delegation record must be an object');
  const r = value as Record<string, unknown>;
  for (const field of ['owner', 'holder', 'kind', 'agents', 'permissions', 'expires_at', 'issued_at', 'id']) {
    if (!(field in r)) throw malformedRecordError(`malformed_record: the delegation record is missing ${field}`);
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
      throw malformedRecordError(`malformed_record: the delegation record has unknown field ${field}`);
    }
  }
  if (!wellFormed(record)) throw malformedRecordError('malformed_record: the delegation record is not well formed');
  return record;
}

export async function verifyDelegationSignature(
  record: DelegationRecord,
  signature: Hex,
  domain: DelegationDomain,
): Promise<DelegationVerdict> {
  if (!wellFormed(record)) return { allow: false, refusal: 'malformed_record' };
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) return { allow: false, refusal: 'malformed_record' };
  const recovery = Number.parseInt(signature.slice(130, 132), 16);
  if (recovery !== 27 && recovery !== 28 && recovery !== 0 && recovery !== 1) {
    return { allow: false, refusal: 'malformed_record' };
  }
  if (BigInt('0x' + signature.slice(66, 130)) > SECP256K1_HALF_ORDER) {
    return { allow: false, refusal: 'not_owner_signed' };
  }
  const typedData = delegationTypedData(record, domain);
  let recovered: Address;
  try {
    recovered = await recoverTypedDataAddress({ ...typedData, signature });
  } catch {
    return { allow: false, refusal: 'not_owner_signed' };
  }
  if (!sameAddress(recovered, record.owner)) return { allow: false, refusal: 'not_owner_signed' };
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
  cutoffs?: DelegationCutoffs,
): DelegationVerdict {
  if (!Number.isSafeInteger(ownerSince) || ownerSince < 0) {
    throw new RangeError('ownerSince must be unix seconds, 0 when the agent was never transferred');
  }
  if (!wellFormed(record)) return { allow: false, refusal: 'malformed_record' };
  if (sameAddress(record.holder, agentSeal)) return { allow: false, refusal: 'holder_is_agent_seal' };
  const kind = record.kind;
  if (kind !== 'session' && kind !== 'operator') return { allow: false, refusal: 'unknown_kind' };
  if (kind === 'operator' && record.agents.length === 0) return { allow: false, refusal: 'empty_agents_operator' };
  if (record.agents.length > 0 && !record.agents.some((a) => a.toLowerCase() === agentSealId.toLowerCase())) {
    return { allow: false, refusal: 'agent_out_of_scope' };
  }
  if (!record.permissions.every(isDelegationPermission) || !isDelegationPermission(permission)) {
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
  if (!sameAddress(record.owner, liveOwner)) return { allow: false, refusal: 'owner_not_live_owner' };
  if (record.issued_at < ownerSince) return { allow: false, refusal: 'issued_before_owner' };
  if (!sameAddress(signer, record.holder)) return { allow: false, refusal: 'signer_not_holder' };
  if (record.expires_at !== 0 && record.expires_at <= now) return { allow: false, refusal: 'expired' };
  if (revoked(record.id)) return { allow: false, refusal: 'revoked' };
  const kindCutoff = record.kind === 'operator' ? cutoffs?.operator : cutoffs?.session;
  if (kindCutoff !== undefined && record.issued_at < kindCutoff) return { allow: false, refusal: 'revoked' };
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
  cutoffs?: DelegationCutoffs,
): Promise<DelegationVerdict> {
  if (!Number.isSafeInteger(ownerSince) || ownerSince < 0) {
    throw new RangeError('ownerSince must be unix seconds, 0 when the agent was never transferred');
  }
  const verified = await verifyDelegationSignature(record, signature, domain);
  if (!verified.allow) return verified;
  return checkDelegationRules(record, signer, agentSealId, agentSeal, liveOwner, ownerSince, permission, now, revoked, cutoffs);
}

