import { getAddress, isAddress, recoverMessageAddress, type Address, type Hash, type Hex } from 'viem';

/** Owner-signed, agent-scoped runtime delegation (not an NFT approval). Every grant the SDK signs uses it. */
export const OPERATOR_DOMAIN = 'AgenticID.Operator.v2';
export const OPERATOR_DOMAIN_V1 = 'AgenticID.Operator.v1';

/**
 * Every permission an owner can grant an operator, in the order of the shared
 * table (`docs/operator-permissions.json`). Transfer, clone, operator changes,
 * notification settings and contract calls are not on it: they cannot be granted.
 */
export const OPERATOR_PERMISSIONS = [
  'start', 'stop', 'recreate', 'retry', 'status', 'session', 'logs', 'settings', 'credentials', 'merge',
] as const;

export type OperatorPermission = typeof OPERATOR_PERMISSIONS[number];

export const OPERATOR_PRESETS: Readonly<Record<'runtime' | 'onDemand' | 'full', readonly OperatorPermission[]>> = Object.freeze({
  runtime: Object.freeze(['start', 'stop'] as OperatorPermission[]),
  onDemand: Object.freeze(['start', 'stop', 'recreate', 'retry', 'status', 'session'] as OperatorPermission[]),
  full: Object.freeze([...OPERATOR_PERMISSIONS] as OperatorPermission[]),
});

const KNOWN = new Set<string>(OPERATOR_PERMISSIONS);

export function isOperatorPermission(name: unknown): name is OperatorPermission {
  return typeof name === 'string' && KNOWN.has(name);
}

export function operatorPermissions(list: readonly unknown[]): OperatorPermission[] {
  if (!Array.isArray(list) || list.length === 0) throw new Error('operator permissions must name at least one permission');
  const seen = new Set<string>();
  for (const name of list) {
    if (!isOperatorPermission(name)) {
      throw new Error(`unknown operator permission ${JSON.stringify(name)}; known: ${OPERATOR_PERMISSIONS.join(', ')}`);
    }
    if (seen.has(name)) throw new Error(`operator permission ${name} is listed twice`);
    seen.add(name);
  }
  return OPERATOR_PERMISSIONS.filter((p) => seen.has(p));
}

export function v1OperatorPermissions(allowRecreate: boolean): OperatorPermission[] {
  return allowRecreate ? ['start', 'stop', 'recreate'] : ['start', 'stop'];
}

export function v1AllowRecreate(permissions: readonly OperatorPermission[]): boolean | null {
  const list = [...permissions].sort().join(',');
  if (list === 'start,stop') return false;
  if (list === 'recreate,start,stop') return true;
  return null;
}

export function grantPermissions(opts: { permissions?: readonly unknown[]; allowRecreate?: unknown }): OperatorPermission[] {
  if (opts.allowRecreate !== undefined && typeof opts.allowRecreate !== 'boolean') {
    throw new Error('operator allowRecreate must be a boolean');
  }
  if (opts.permissions === undefined) return v1OperatorPermissions(opts.allowRecreate ?? false);
  const list = operatorPermissions(opts.permissions);
  if (opts.allowRecreate !== undefined && opts.allowRecreate !== list.includes('recreate')) {
    throw new Error(`operator allowRecreate: ${opts.allowRecreate} contradicts permissions [${list.join(', ')}]`);
  }
  return list;
}

/** End-of-block ownership checkpoint covered by the owner's grant signature. */
export interface OperatorCheckpoint {
  number: number;
  hash: Hash;
}

export interface OperatorGrantProof {
  version: number;
  signedMessageB64: string;
  signature: Hex;
}

/** Public operator routing metadata; the attestor authorizes runtime requests independently. */
export interface OperatorState {
  sealId: Hash;
  owner: Address;
  operator: Address | null;
  version: number;
  permissions: OperatorPermission[];
  allowRecreate: boolean;
  /** Unix seconds; 0 means until replaced or revoked. */
  expiresAt: number;
  /** Normally null. Appointing an operator separately requests a fresh checkpoint; revocation signs null. */
  checkpoint: OperatorCheckpoint | null;
  grant: OperatorGrantProof | null;
}

export interface OperatorOptions {
  /** Unix seconds; omitted/0 means until replaced or revoked. */
  expiresAt?: number;
  /**
   * What the operator may do, each name from {@link OPERATOR_PERMISSIONS} once
   * (or a preset from {@link OPERATOR_PRESETS}). Omitted: start and stop, plus
   * recreate with `allowRecreate`.
   */
  permissions?: readonly OperatorPermission[];
  allowRecreate?: boolean;
  /** Optional compare-and-swap version. Omitted: read the current version before signing. */
  baseVersion?: number;
}

/** Binding on an operator-signed sandbox envelope; not forwarded in the create payload. */
export interface RuntimeBinding {
  chain_id: number;
  contract: Address;
  seal_id: Hash;
  operator_version: number;
}

export interface RuntimeAuthority {
  owner: Address;
  binding?: RuntimeBinding;
  permissions?: readonly OperatorPermission[];
}

export function permits(authority: RuntimeAuthority, permission: OperatorPermission): boolean {
  return !authority.binding || (authority.permissions ?? []).includes(permission);
}

/** Refuse, before anything is signed, an operator call its grant does not cover. */
export function requireOperatorPermission(authority: RuntimeAuthority, permission: OperatorPermission, what: string): void {
  if (!permits(authority, permission)) {
    throw new Error(`${what}: the operator's grant does not include the ${permission} permission (it has: ${(authority.permissions ?? []).join(', ') || 'none'}); the owner can grant it with setOperator`);
  }
}

/**
 * A model key given to start/reset/retry goes into the signer's own credential
 * set on the agent: an operator needs the `credentials` permission for that. A key sent with the
 * request only (`keepStoredModelKey`, LEGACY(model-key)) writes no set.
 */
export function assertOperatorKeyOptions(
  options: { apiKey?: unknown; sealedModelKey?: unknown; keepStoredModelKey?: unknown },
  permissions: readonly OperatorPermission[],
): void {
  const storesKey = (options.apiKey !== undefined || options.sealedModelKey !== undefined) && options.keepStoredModelKey !== true;
  if (storesKey && !permissions.includes('credentials')) {
    throw new Error("the model key goes into the operator's own credential set on the agent, which needs the credentials permission; the operator's grant does not include it (ask the owner to store the key, or to grant credentials)");
  }
}

export interface VerifiedOperatorGrant {
  version: number;
  domain: typeof OPERATOR_DOMAIN | typeof OPERATOR_DOMAIN_V1;
  owner: Address;
  operator: Address;
  permissions: OperatorPermission[];
  expiresAt: number;
}

function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Check an owner-signed grant without trusting whoever served it: the EIP-191
 * signature over the exact bytes must recover `expect.owner` (read it from
 * chain), the grant must be for this chain, contract and agent, name an
 * operator and not have expired. Operator and permissions come from the signed
 * bytes. Throws with the reason otherwise.
 *
 * It cannot tell an older genuine grant of the same owner from the current
 * one: only the attestor knows which grant is current.
 */
export async function verifyOperatorGrant(
  grant: OperatorGrantProof,
  expect: { owner: Address; chainId: number; contract: Address; sealId: Hash; now?: number },
): Promise<VerifiedOperatorGrant> {
  const fail = (why: string): never => { throw new Error(`operator grant not accepted: ${why}`); };
  let bytes: Uint8Array;
  try {
    bytes = fromB64(grant.signedMessageB64);
  } catch {
    return fail('its message is not base64');
  }
  let signer: Address;
  try {
    signer = await recoverMessageAddress({ message: { raw: bytes }, signature: grant.signature });
  } catch {
    return fail('its signature does not recover');
  }
  if (getAddress(signer) !== getAddress(expect.owner)) fail(`it is signed by ${signer}, not the owner ${getAddress(expect.owner)}`);
  let d: Record<string, unknown>;
  try {
    d = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as Record<string, unknown>;
  } catch {
    return fail('its message is not JSON');
  }
  if (!d || typeof d !== 'object' || Array.isArray(d)) fail('its message is not a JSON object');
  if (d.domain !== OPERATOR_DOMAIN && d.domain !== OPERATOR_DOMAIN_V1) fail(`unknown domain ${JSON.stringify(d.domain)}`);
  if (d.chain_id !== expect.chainId) fail(`it is for chain ${String(d.chain_id)}, not ${expect.chainId}`);
  if (typeof d.contract !== 'string' || !isAddress(d.contract) || getAddress(d.contract) !== getAddress(expect.contract)) fail('it is for another contract');
  if (typeof d.seal_id !== 'string' || d.seal_id.toLowerCase() !== expect.sealId.toLowerCase()) fail('it is for another agent');
  if (typeof d.owner !== 'string' || !isAddress(d.owner) || getAddress(d.owner) !== getAddress(signer)) fail('its owner field is not its signer');
  if (typeof d.operator !== 'string' || !isAddress(d.operator) || /^0x0{40}$/i.test(d.operator)) fail('it names no operator');
  const expiresAt = d.expires_at;
  if (!Number.isSafeInteger(expiresAt) || (expiresAt as number) < 0) fail('its expiry is not a Unix time');
  const now = expect.now ?? Math.floor(Date.now() / 1000);
  if (expiresAt !== 0 && (expiresAt as number) <= now) fail('it has expired');
  let permissions: OperatorPermission[];
  if (d.domain === OPERATOR_DOMAIN) {
    if ('allow_recreate' in d) fail('a v2 grant carries permissions, not allow_recreate');
    try {
      permissions = operatorPermissions(d.permissions as unknown[]);
    } catch (e) {
      return fail(e instanceof Error ? e.message : String(e));
    }
  } else {
    if ('permissions' in d || typeof d.allow_recreate !== 'boolean') fail('a v1 grant carries allow_recreate only');
    permissions = v1OperatorPermissions(d.allow_recreate as boolean);
  }
  return {
    version: grant.version,
    domain: d.domain as VerifiedOperatorGrant['domain'],
    owner: getAddress(signer),
    operator: getAddress(d.operator as string),
    permissions,
    expiresAt: expiresAt as number,
  };
}

/** A grant write raced another owner write; never automatically retried. */
export class OperatorConflictError extends Error {
  constructor(readonly sealId: Hash, readonly baseVersion: number, detail: string) {
    super(`operator authorization changed for ${sealId}; re-read getOperator() before retrying (base version ${baseVersion}). ${detail}`);
    this.name = 'OperatorConflictError';
  }
}

/** The ownership checkpoint must be refreshed and explicitly signed again; never automatically retried. */
export class OperatorCheckpointSupersededError extends Error {
  readonly code = 'operator_checkpoint_superseded';
  readonly status = 409;

  constructor(readonly sealId: Hash, readonly baseVersion: number, detail: string, readonly minimumBlock?: number) {
    super(`operator checkpoint for ${sealId} is no longer usable; explicitly refresh the checkpoint and sign a new setOperator() request${minimumBlock === undefined ? '' : ` at or after block ${minimumBlock}`}. ${detail}`);
    this.name = 'OperatorCheckpointSupersededError';
  }
}
