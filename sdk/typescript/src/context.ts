/**
 * @file context.ts
 * @description Shared config + runtime context for the AgentDNA facade and its
 * internal per-contract clients. Constructed once; passed to each sub-client.
 */

import { getAddress, type Address, type Hash } from 'viem';
import {
  createPublicClient,
  createWalletClient,
  http,
  type Account,
  type Chain,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { Ahead } from './Ahead';
import { ZERO_G_TESTNET, RPC_URL, type ContractAddresses } from './constants';
import { delegationHeaders, parseDelegationRecord, type DelegationRecord } from './Delegations';

/** A stored credential set's place in order, and its EIP-712 digest. */
export interface CredentialMarkRecord {
  epoch: number;
  version: number;
  digest?: string;
}

/** Public config for `new AgentDNA(config)` (exported as `AgentDNAConfig`). */
export interface AgenticIDConfig {
  /** RPC endpoint. Defaults to the 0G Galileo testnet RPC. */
  rpcUrl?: string;
  /** viem chain. Defaults to 0G Galileo (chainId 16602). */
  chain?: Chain;
  /** Contract addresses — required; passed explicitly (from DEPLOYMENT.md §6 / your config). */
  addresses: ContractAddresses;
  /** Attestor base URL — required for agent.deploy / agent.clone. */
  attestorUrl?: string;
  /**
   * Signer for writes. A private key (`0x…`) or a viem `Account`. When set, the
   * SDK builds the wallet client for you from the rpcUrl + chain — you don't
   * need to construct one. Omit for a read-only client.
   */
  account?: Account | `0x${string}`;
  /**
   * Bring-your-own wallet client (e.g. an injected browser wallet). Optional —
   * usually you just pass `account`. When set, its account is used for writes.
   */
  walletClient?: WalletClient;
  componentAppIds?: string[];
  /**
   * LEGACY(model-key): only the request copy of a model key is sealed with
   * the secret-env scheme.
   *
   * Sticky memory for the secret-env scheme (issue #166): once an attestor
   * has advertised `secret_env_scheme`, its later absence is treated as
   * tampering and refused (`scheme_withdrawn`) rather than silently falling
   * back to a clear-text key. Every client remembers within its own
   * lifetime; supply this store to remember across processes (the CLI backs
   * it with a file). `seen` answers whether the URL ever advertised the
   * scheme; `record` is called when it does.
   */
  secretEnvPin?: {
    seen(attestorUrl: string): boolean | Promise<boolean>;
    record(attestorUrl: string): void | Promise<void>;
  };
  /**
   * Memory of the newest credential set (ownership epoch, version) this
   * client has seen for each agent, so an older one the attestor serves
   * again is refused instead of signed anew. Every client remembers within
   * its own lifetime; supply this store to remember across processes (the
   * CLI backs it with a file). Keys are opaque strings; `record` is called
   * with a newer mark than `seen` answered, and should keep the newer of it
   * and what it holds. `where` names the store in the error that refuses an
   * older set, for an owner whose attestor's data was reset on purpose.
   */
  credentialMarks?: {
    seen(key: string): CredentialMarkRecord | undefined | Promise<CredentialMarkRecord | undefined>;
    record(key: string, mark: CredentialMarkRecord): void | Promise<void>;
    where?: string;
  };
  delegation?: {
    record: DelegationRecord;
    signature: `0x${string}`;
    holderKey: `0x${string}`;
  };
  /**
   * The default seller new sandboxes are bought from: `'0g-account'` (the
   * sandbox broker places them, paid from a 0G account) or `'deposit'`
   * (today's way, the owner's deposit at the sandbox provider). A call that
   * names its own `payFrom` wins over this.
   */
  payFrom?: SandboxPayFrom;
}

/** How a sandbox is paid for: `'0g-account'` (the sandbox broker places it,
 *  paid from a 0G account) or `'deposit'` (the owner's deposit at the
 *  sandbox provider — today's way). */
export type SandboxPayFrom = '0g-account' | 'deposit';

/** What a sandbox broker is, as GET /config states it: `signer` is null while
 *  the broker cannot be authenticated. */
export interface SandboxBrokerConfig {
  app_id: string;
  url: string;
  signer: Address | null;
}

/** The slice of the attestor's GET /config the SDK auto-configures from. */
export interface AttestorPublicConfig {
  attestor_version?: string;
  attestor_app_id?: string;
  kms_app_id?: string;
  sandbox_app_id?: string;
  sandbox_endpoint?: string;
  sandbox_provider_addr?: `0x${string}`;
  sandbox_serving_addr?: `0x${string}`;
  sandbox_grantee?: string | null;
  /** Default sealed image when a framework declares none. */
  sandbox_snapshot?: string;
  /** Selectable frameworks + the sealed image each needs (`image` omitted →
   *  `sandbox_snapshot`). The SDK resolves a deploy's image from here. */
  frameworks?: Array<{ name: string; image?: string }>;
  console_origins?: string[];
  /** Present when this attestor's sealed images open a sealed secret env
   *  (`'agent-seal-ecies-v1'`, issue #166): start/reset/retry then seal the
   *  inference key to the agent instead of signing it in clear. */
  secret_env_scheme?: string;
  inference_capabilities?: Array<{ image: string; providers: string[]; secret_env_versions: number[]; formats?: string[] }>;
  provider_registry_schema?: number;
  provider_registry_version?: number;
  provider_registry_digest?: string;
  deposit_ack_app_ids?: string[];
  /** Present when this attestor orders account-way sandboxes through a
   *  broker; absent when none is configured. `signer` is null while the
   *  broker cannot be authenticated. */
  sandbox_broker?: SandboxBrokerConfig;
  /** Present when this attestor keeps agent data on 0G Storage v2, paid by a
   *  card from a 0G account: the account service its owners sign in at, the
   *  card amount it proposes, and the confirm page it names (null when the
   *  account team has published none). Absent: storage stays as today. */
  storage?: import('./AgentStorage').StorageConfig;
}

export function depositAckAppIds(cfg: AttestorPublicConfig | null): string[] | null {
  const raw = cfg?.deposit_ack_app_ids;
  if (!Array.isArray(raw)) return null;
  return raw.every((id) => typeof id === 'string') ? (raw as string[]) : null;
}

/** Resolved context shared by the internal clients. */
export interface DelegationCtx {
  record: DelegationRecord;
  signature: `0x${string}`;
  account: Account;
}

export interface Ctx {
  publicClient: PublicClient;
  delegation?: DelegationCtx;
  walletClient?: WalletClient;
  account?: Account;
  chain: Chain;
  addresses: ContractAddresses;
  attestorUrl?: string;
  componentAppIds: string[];
  /** True when the caller passed componentAppIds explicitly — explicit
   *  config always beats the attestor /config auto-discovery. */
  componentAppIdsExplicit: boolean;
  /** Lazy, cached fetch of the attestor's GET /config (null when no
   *  attestorUrl is configured or the fetch fails). Environment-specific
   *  values (component appIds, sandbox provider) default from here so
   *  callers don't hand-copy them per deployment — the hardcoded-default
   *  footgun that made ack() revert "app not found" on non-prod envs.
   *  `fresh` reads it anew, for everybody who asks once it has come. `sure`
   *  takes the answer of the newest read, and reads anew when that failed. */
  attestorConfig: (opts?: { fresh?: boolean; sure?: boolean }) => Promise<AttestorPublicConfig | null>;
  /** The next {@link Ctx.attestorConfig} reads it anew. */
  forgetConfig: () => void;
  /** See {@link AgenticIDConfig.payFrom}. */
  payFrom?: SandboxPayFrom;
  /** See {@link AgenticIDConfig.secretEnvPin}. */
  secretEnvPin?: {
    seen(attestorUrl: string): boolean | Promise<boolean>;
    record(attestorUrl: string): void | Promise<void>;
  };
  /** See {@link AgenticIDConfig.credentialMarks}. */
  credentialMarks?: AgenticIDConfig['credentialMarks'];
  ahead?: Ahead;
}

const DEFAULT_COMPONENT_APP_IDS = ['0g-attestor', '0g-kms', '0g-sandbox-provider'];

/** One memoized read of GET /config for all who share it, begun with one that
 *  was made already (`known`). A failure answers null — callers fall back to
 *  explicit config / built-in defaults — and is not kept: the next caller
 *  asks again, and what was read before stays. */
export function sharedConfig(url: string | undefined, known?: AttestorPublicConfig): Pick<Ctx, 'attestorConfig' | 'forgetConfig'> {
  const base = url?.replace(/\/$/, '');
  let kept: Promise<AttestorPublicConfig | null> | undefined = known && Promise.resolve(known);
  let newest = kept;
  let begun = 0;
  let keptFrom = 0;
  const readAnew = () => {
    const number = (begun += 1);
    const read: Promise<AttestorPublicConfig | null> = fetch(`${base}/config`, { signal: AbortSignal.timeout(10_000) })
      .then((r) => (r.ok ? (r.json() as Promise<AttestorPublicConfig>) : null))
      .catch(() => null)
      .then((cfg) => {
        if (cfg === null) {
          if (kept === read) kept = undefined;
        } else if (number > keptFrom) {
          kept = read;
          keptFrom = number;
        }
        return cfg;
      });
    kept ??= read;
    newest = read;
    return read;
  };
  return {
    attestorConfig: (opts) => {
      if (!base) return Promise.resolve(null);
      if (opts?.sure && newest) return newest.then((cfg) => cfg ?? readAnew());
      if (kept && !opts?.fresh) return kept;
      return readAnew();
    },
    forgetConfig: () => {
      kept = undefined;
      newest = undefined;
      keptFrom = begun;
    },
  };
}

export function buildCtx(config: AgenticIDConfig, known?: AttestorPublicConfig): Ctx {
  const chain = (config.chain ?? ZERO_G_TESTNET) as Chain;
  const rpcUrl = config.rpcUrl ?? RPC_URL;

  // Resolve the signer + wallet client. A bring-your-own walletClient wins; else
  // build one from `account` (a private key string or a viem Account) — so the
  // caller only needs to supply an RPC + a key, not a hand-built viem client.
  let account: Account | undefined;
  let walletClient: WalletClient | undefined;
  if (config.walletClient) {
    walletClient = config.walletClient;
    account =
      config.walletClient.account ??
      (typeof config.account === 'string' ? privateKeyToAccount(config.account) : config.account);
  } else if (config.account) {
    account = typeof config.account === 'string' ? privateKeyToAccount(config.account) : config.account;
    walletClient = createWalletClient({ account, chain, transport: http(rpcUrl) });
  }


  let delegation: DelegationCtx | undefined;
  if (config.delegation) {
    const record = parseDelegationRecord(config.delegation.record);
    const holder = privateKeyToAccount(config.delegation.holderKey);
    if (getAddress(holder.address) !== getAddress(record.holder)) {
      throw new Error("delegation: the holder key does not match the record's holder address");
    }
    delegation = { record, signature: config.delegation.signature, account: holder };
  }

  return {
    chain,
    addresses: config.addresses,
    attestorUrl: config.attestorUrl,
    walletClient,
    account,
    delegation,
    componentAppIds: config.componentAppIds ?? DEFAULT_COMPONENT_APP_IDS,
    componentAppIdsExplicit: config.componentAppIds !== undefined,
    ...sharedConfig(config.attestorUrl, known),
    payFrom: config.payFrom,
    secretEnvPin: config.secretEnvPin,
    credentialMarks: config.credentialMarks,
    ahead: new Ahead(),
    publicClient: createPublicClient({ chain, transport: http(rpcUrl) }),
  };
}

export const OWNER_WALLET_REQUIRED_MESSAGE =
  'money and ownership never delegate: this call needs the owner\'s wallet — connect it (account/walletClient), or sign out of the login';

export class MissingPermissionError extends Error {
  readonly code = 'missing_permission';

  constructor(readonly permission: string, what: string, message: string = `${what}: the delegation record does not list the ${permission} permission`) {
    super(message);
    this.name = 'MissingPermissionError';
  }
}

export class AgentOutOfScopeError extends Error {
  readonly code = 'agent_out_of_scope';

  constructor(readonly agent: Hash, what: string) {
    super(`${what}: agent ${agent} is not among the delegation record's agents`);
    this.name = 'AgentOutOfScopeError';
  }
}

export class OwnerWalletRequiredError extends Error {
  readonly code = 'owner_wallet_required';

  constructor(message: string = OWNER_WALLET_REQUIRED_MESSAGE) {
    super(message);
    this.name = 'OwnerWalletRequiredError';
  }
}

export type RequestSigner = 'wallet' | 'holder' | 'none';

export function requestSigner(ctx: Ctx): RequestSigner {
  if (ctx.walletClient && ctx.account) return 'wallet';
  return ctx.delegation ? 'holder' : 'none';
}

export function holderSigns(ctx: Ctx): boolean {
  return requestSigner(ctx) === 'holder';
}

export function recordHeaders(ctx: Ctx): Record<string, string> {
  const { delegation } = ctx;
  return delegation && holderSigns(ctx) ? delegationHeaders(delegation) : {};
}

export function holderLacks(ctx: Ctx, permission: string): boolean {
  const { delegation } = ctx;
  return !!delegation && holderSigns(ctx) && !delegation.record.permissions.includes(permission);
}

export function requireDelegatedPermission(ctx: Ctx, permission: string, what: string): void {
  if (!holderLacks(ctx, permission)) return;
  throw new MissingPermissionError(permission, what);
}

export function requireDelegatedAgent(ctx: Ctx, sealId: Hash, what: string): void {
  const { delegation } = ctx;
  const agents = delegation && holderSigns(ctx) ? delegation.record.agents : [];
  if (agents.length === 0 || agents.some((a) => a.toLowerCase() === sealId.toLowerCase())) return;
  throw new AgentOutOfScopeError(sealId, what);
}

export function requestOwner(ctx: Ctx): Address | undefined {
  const { delegation } = ctx;
  return delegation && holderSigns(ctx) ? delegation.record.owner : ctx.account?.address;
}

export function requestSignerAddress(ctx: Ctx): Address | undefined {
  const { delegation } = ctx;
  return delegation && holderSigns(ctx) ? delegation.account.address : ctx.account?.address;
}

/** Guard used by write methods. */
export function requireWallet(ctx: Ctx): { walletClient: WalletClient; account: Account } {
  const { walletClient, account } = ctx;
  if (walletClient && account) return { walletClient, account };
  if (ctx.delegation) {
    throw new OwnerWalletRequiredError();
  }
  throw new Error('a walletClient + account are required for write operations');
}

export function requireRequestSigner(ctx: Ctx): { walletClient: WalletClient; account: Account } {
  const { walletClient, account } = ctx;
  if (walletClient && account) return { walletClient, account };
  if (ctx.delegation) {
    const holder = ctx.delegation.account;
    const holderWallet = {
      signMessage: ({ message }: { message: string }) => holder.signMessage!({ message }),
      signTypedData: (args: { domain: unknown; types: unknown; primaryType: string; message: unknown }) =>
        holder.signTypedData!(args as Parameters<NonNullable<Account['signTypedData']>>[0]),
    } as unknown as WalletClient;
    return { walletClient: holderWallet, account: holder };
  }
  throw new Error('a walletClient + account (or a delegation login) are required for this request');
}
