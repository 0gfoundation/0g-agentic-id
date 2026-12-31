/**
 * @file AttestorClient.ts
 * @description Internal client for attestor HTTP endpoints: seal-bound deploy +
 * clone. Consumers use the `AgentDNA` facade's `agent` namespace.
 *
 * Neither is an on-chain call. The owner signs a canonical envelope (EIP-191) and
 * POSTs it; the attestor verifies the signer and drives the mint. Deploy also
 * carries a sandbox "create" envelope the attestor relays to the sandbox provider.
 */

import type { Address } from 'viem';
import { getAddress, hexToBytes, isAddress, keccak256, type Hash, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  DELEGATION_LIST_TAG, DELEGATION_REVOKE_TAG, DELEGATION_REVOKE_ALL_TAG,
  delegationHeaders, listedDelegationOf, parseDelegationRecord, parseDelegationRecordB64,
  type DelegationKind, type DelegationRecord, type ListedDelegation,
} from './Delegations';
import { registerDelegation } from './DelegationRecords';
import { aheadOf, type Ahead } from './Ahead';
import type { RevokedDelegations } from './AgenticID';
import type { StoredLogin } from './DelegationLogin';
import {
  MissingPermissionError, OwnerWalletRequiredError, holderLacks, holderSigns, recordHeaders, requestOwner, requireDelegatedAgent,
  requireDelegatedPermission, requireWallet, requireRequestSigner, sharedConfig, type Ctx, type AttestorPublicConfig, type SandboxPayFrom,
} from './context';
import { RowWatch } from './RowWatch';
import { SandboxSellerError, accountAnswerOf, wayOfDepositOrAccount } from './SandboxSeller';
import { SANDBOX_ACCOUNT_QUESTION, sandboxAccountOf, type SandboxAccount } from './SandboxAccount';
import {
  assertMaxHourlyMicros,
  defaultMaxHourlyMicros,
  sandboxOffer as fetchSandboxOffer,
  type SandboxOffer,
} from './SandboxOffer';
import {
  grantCoversAction,
  sandboxCanonical,
  sandboxGrantMissingRefusal,
  sandboxGrantRequest,
  sandboxGrantStatus as readSandboxGrantStatus,
  sandboxGrantStatusValue,
  SandboxGrantMissingError,
  type SandboxGrantStatus,
} from './SandboxGrant';
import { listInferenceProviders, ProviderRegistryClient, routeHash, registrySigningMessage, acceptedRegistryDigest, validateProvider, type InferenceProvider, type ProviderRegistrySnapshot } from './Providers';
import { SDK_VERSION } from './constants';
import { OPERATOR_DOMAIN, OperatorConflictError, OperatorCheckpointSupersededError, assertOperatorComputeOptions, type OperatorOptions, type OperatorState, type RuntimeBinding } from './Operators';
import { agenticIDAbi, cloneGateAbi, tappRegistryAbi } from './abi';
import {
  canonicalSettings, modelAdvisory, settingsAuthMessage, SettingsConflictError, sha256Hex,
  THINKING_LEVELS, versionPicksProblem, type SettingsDoc,
} from './Settings';
import {
  SECRET_ENV_SCHEME,
  SECRET_ENV_VAR,
  SecretEnvRefusedError,
  checkSealedSecretEnv,
  parseAgentSealPubkey,
  publicKeyToAddress,
  randomBytes,
  sealSecretEnv,
  type SecretEnvMode,
} from './secretEnv';
import { carriesRequestKey, deployRequestKey } from './legacy/modelKey';

export const CLONE_DOMAIN = 'AgenticID.Clone.v1';
export const CLONE_CONTRACT_DOMAIN = 'AgenticID.CloneContract.v1';
export const DEPLOY_DOMAIN = 'AgenticID.Deploy.v1';

export interface CloneParams {
  sourceAgentId: bigint;
  targetOwner: Address;
  /**
   * Idempotency key. Optional — the SDK generates a random one per call. Pass
   * your own stable key to make a retry dedupe server-side (same key → returns
   * the existing clone instead of minting a duplicate).
   */
  idempotencyKey?: string;
  /**
   * Contract-mode credentials (issue #133 marketplace fork flow). Omit for the
   * original owner mode — the connected wallet must then be the source's
   * current on-chain owner.
   *
   * In contract mode the connected wallet is the BUYER (`targetOwner`): it
   * signs a clone-intent (domain `AgenticID.CloneContract.v1`), and the
   * source owner's on-chain `ICloneAuthorizer` decides whether the clone may
   * mint. `authData` is opaque bytes forwarded to the authorizer — the
   * marketplace defines its shape (e.g. abi-encoded purchase id).
   *
   * The intent binds the FULL policy context: `keccak256(authData)` and the
   * authorizer address are signed alongside the operation fields, so a
   * relayer can transport the request but cannot resubmit it under
   * different auth data (each variant would be a fresh, buyer-billed clone)
   * or carry it across a policy rotation. `authorizer` is optional here —
   * omitted, the SDK reads it live via `cloneAuthorizerOf`; pass it
   * explicitly to stay offline or pin the read.
   */
  authorization?: {
    /** Opaque bytes forwarded to the source's `ICloneAuthorizer.canClone`. */
    authData: `0x${string}`;
    /**
     * The authorizer the intent will be signed under. Optional — read live
     * from `cloneAuthorizerOf(sourceAgentId)` when omitted. Must be
     * non-zero; the attestor cross-checks it against its own live read.
     */
    authorizer?: Address;
  };
}

/** One intelligent-data input (role + opaque JSON plaintext + extra description fields). */
export interface IDataInput {
  role: string;
  plaintext: unknown;
  extra?: Record<string, unknown>;
}

/** The persona inference pin a fresh deploy starts from (the 0G router's own model). */
export const DEFAULT_PERSONA_INFERENCE = { provider: '0g-compute', model: '0gm-1.0-35b-a3b' } as const;

const SANDBOX_CREATE_WALLET_MESSAGE = "a first start or a recreate is signed by the owner's wallet";

/** What an agent's public deployment row says about its history, for
 *  {@link needsDefaultSettings}. */
export interface DeploymentFacts {
  /** A container of this agent has provisioned before (`provisioned_at`). */
  provisioned: boolean;
  /** The agent is a clone (`clone_params`). */
  clone: boolean;
}

/** Read {@link DeploymentFacts} from a raw `GET /deployment/:sealId` row. */
export function deploymentFactsOf(row: Record<string, unknown>): DeploymentFacts {
  return { provisioned: !!row.provisioned_at, clone: row.clone_params != null };
}

/**
 * Whether a start or reset must first store {@link DEFAULT_PERSONA_INFERENCE}
 * as the agent's settings document. `settingsVersion` is the document's
 * version (0: the agent has none).
 *
 * An agent with no settings document boots on the model pinned in its minted
 * persona while that pin is on chain, and its container then stores the pin
 * as the agent's settings. The pin leaves the chain at the agent's first
 * commit, so an agent that has provisioned before, or a clone (whose source
 * may have committed), would come up with no model: only those get the
 * default. An agent that has a document keeps it.
 */
export function needsDefaultSettings(facts: DeploymentFacts, settingsVersion: number): boolean {
  return settingsVersion === 0 && (facts.provisioned || facts.clone);
}

/**
 * Store {@link DEFAULT_PERSONA_INFERENCE} as the agent's FIRST settings
 * document (owner-signed, `baseVersion: 0`). Returns false when the agent
 * already has one (the write is refused with a version conflict): that
 * document is kept, never overwritten.
 */
export async function storeDefaultSettings(
  api: { setSettings(sealId: `0x${string}`, settings: SettingsDoc, opts: { baseVersion: number }): Promise<unknown> },
  sealId: `0x${string}`,
): Promise<boolean> {
  try {
    await api.setSettings(sealId, { ...DEFAULT_PERSONA_INFERENCE }, { baseVersion: 0 });
    return true;
  } catch (e) {
    if (e instanceof SettingsConflictError) return false;
    throw e;
  }
}

/** The framework every agent runs on. An agent minted on a retired one
 *  (openclaw, hermes, prime-agent) is converted to it at its first boot on
 *  its image (sealed internal/framework/harness/legacy). */
export const AGENT_FRAMEWORK = '0g-harness';

/** Inputs for {@link defaultIData}. */
export interface DefaultIDataParams {
  name: string;
  description: string;
  /** Persona inference pin; default 0g-compute/0gm-1.0-35b-a3b (the 0G router's own model). */
  inference?: { provider: string; model: string };
}

/**
 * The default iData: the `persona` seed `{system_prompt, inference}`, which
 * 0g-harness takes at the agent's first boot (FRAMEWORK_ADAPTER.md §5.4).
 * Owners sign these exact bytes.
 */
export function defaultIData(p: DefaultIDataParams): IDataInput[] {
  return [
    {
      role: 'persona',
      plaintext: {
        system_prompt: `You are ${p.name}. ${p.description}\n`,
        inference: p.inference ?? { ...DEFAULT_PERSONA_INFERENCE },
      },
      extra: {},
    },
  ];
}

/** LEGACY(framework-migration): the name in an iData's `role="framework"`
 *  entry (`plaintext.name`, trimmed); undefined when there is no such entry,
 *  '' when its name is missing or empty. */
function iDataFramework(iData: IDataInput[]): string | undefined {
  const entry = iData.find((d) => d.role === 'framework');
  if (!entry) return undefined;
  const name = (entry.plaintext as { name?: unknown } | undefined)?.name;
  return typeof name === 'string' ? name.trim() : '';
}

export interface DeployParams {
  /**
   * Idempotency key. Optional — the SDK generates a random one per call. Pass
   * your own stable key to make a retry dedupe server-side (same key → returns
   * the existing deploy instead of minting a duplicate).
   */
  idempotencyKey?: string;
  name: string;
  description: string;
  image?: string;
  /**
   * The agent's complete iData, exactly as it will be encrypted and
   * minted — WYSIWYS: the bytes you sign here are the bytes that get
   * sealed; the attestor synthesizes nothing. A `role="framework"` entry
   * naming a framework other than {@link AGENT_FRAMEWORK} is refused before
   * anything is signed. Omit (or pass empty) and the SDK builds
   * `defaultIData()` for you from name/description/inference below.
   */
  iData?: IDataInput[];
  /** Inference pin for the SDK-built default persona (defaults to
   *  0g-compute/0gm-1.0-35b-a3b). Ignored when you pass your own `iData`. */
  inference?: { provider: string; model: string };
  /** Sandbox "create" payload the attestor relays to the provider. OPTIONAL:
   *  omit it entirely to MINT WITHOUT provisioning a container — the agent
   *  lands Offline (minted, no runtime), brought online later via start().
   *  The "mint-only" deploy. */
  sandbox?: {
    /** The sealed runtime image name (0g-sandbox's own field is called
     *  `snapshot`; the SDK sends it verbatim under that wire name).
     *  Omit (or pass '') to use the attestor /config's current image —
     *  the operator-maintained default. */
    sealedImage?: string;
    /** Inference API key. `AgentApi.deploy` stores it in the agent's
     *  credential set as the agent is created. LEGACY(model-key): it also
     *  rides the create envelope, for older images. On this one-shot path the
     *  envelope is signed before the agent (and its agentSeal key) exists, so
     *  the key cannot be sealed and rides the envelope in clear: the wallet
     *  prompt shows it. To keep it out of the prompt, deploy without `sandbox`,
     *  wait for the mint, then `start(sealId, { apiKey })`. Omit it to
     *  start without a model key (an agent that cannot call its model until
     *  one is set with `credentials.setModelKey`). */
    apiKey?: string;
    /** LEGACY(model-key): how `apiKey` rides the create envelope; see
     *  {@link SecretEnvMode}. `'sealed'` makes this call throw before
     *  anything is signed, because a one-shot deploy cannot seal the key. */
    secretEnv?: SecretEnvMode;
    sealed?: boolean;
    resourceId?: string;
    maxHourlyMicros?: number;
    /** Who pays for this sandbox: `'0g-account'` (the attestor's sandbox
     *  broker places it, paid from a 0G account) or `'deposit'` (today's
     *  way). Defaults to the client's `payFrom`, else `'deposit'`. */
    payFrom?: SandboxPayFrom;
  };
  /** Seconds the sandbox envelope stays valid. Default 180. */
  envelopeTtlSec?: number;
  /** The caller stores the agent's credential set right after the attestor
   *  accepts the deploy (`AgentApi.deploy` does with a model key): the
   *  attestor creates the container once the set is stored, shortly after
   *  the mint without one, or after a minute at the latest, so its first
   *  boot gets the set. Signed with the deploy; an attestor from before
   *  ignores it. Only with `sandbox`. */
  awaitCredentials?: boolean;
  /** The caller gives the agent its storage card right after the attestor
   *  accepts the deploy: the container's first boot waits until the card is in
   *  force, 20 seconds at most, so its first run keeps its data on 0G Storage.
   *  Only with `sandbox`, and only from an attestor whose GET /config says
   *  `storage.deploy_awaits_card`: another one ignores it, and the first run
   *  then goes on without the card. */
  awaitStorageCard?: boolean;
}

/** The provider a deploy's model key is for: the persona's (the caller's own
 *  `iData`), else the SDK-built persona's (`inference`), else 0g-compute. */
export function deployProvider(params: Pick<DeployParams, 'iData' | 'inference'>): string {
  const seed = params.iData?.find((entry) => entry.role === 'persona')?.plaintext as { inference?: { provider?: string } } | undefined;
  return seed?.inference?.provider ?? params.inference?.provider ?? '0g-compute';
}

export interface DeployCloneResponse {
  seal_id: `0x${string}`;
  agent_seal_addr: Address;
}
// NOTE: the attestor's JSON also carries `subscribe_url` (a ws:// progress feed
// its own frontend renders). It's omitted here — programmatic callers track
// completion by polling instead (getAgentIdBySealId(seal_id) / GET /deployment).

/**
 * base64 of a string's UTF-8 bytes — on every runtime.
 *
 * The global `btoa` is LATIN-1: it takes a binary string, one byte per code
 * unit. Handing it a JS string directly throws `InvalidCharacterError` on
 * anything above U+00FF (so any CJK payload died outright), and silently
 * encodes the WRONG bytes for U+0080..U+00FF — "café" shipped `Y2Fm6Q==`
 * where the signature covered the UTF-8 `Y2Fmw6k=`. The attestor then
 * recovered a different signer and reported the misleading
 * "signer mismatch". So encode to UTF-8 first and feed btoa the bytes, the
 * same form the attestor's own console uses (attestor/crates/api/web/index.html).
 */
export function b64encode(s: string): string {
  const bytes = new TextEncoder().encode(s);
  const g = globalThis as { btoa?: (d: string) => string };
  if (typeof g.btoa === 'function') {
    // Chunked: `String.fromCharCode(...bytes)` overflows the argument stack
    // on a large iData payload.
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return g.btoa(binary);
  }
  return Buffer.from(bytes).toString('base64');
}

function randHex(bytes: number): string {
  // randomBytes carries the Node 18 node:crypto fallback — without it the
  // unguarded WebCrypto access crashed deploy() before any request was sent.
  return Array.from(randomBytes(bytes), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** `GET /settings`'s body → the pair every caller wants. An unset document is
 *  `{settings: null, version: 0}`, and 0 is exactly the `baseVersion` a first
 *  write takes, so "never configured" needs no special case anywhere above.
 *  `settings_version` is accepted alongside `version` because that is the
 *  column's name on the attestor's own row shape. */
function parseSettingsBody(body: unknown): { settings: SettingsDoc | null; version: number } {
  const b = (body ?? {}) as {
    settings?: SettingsDoc | null;
    version?: number | string | null;
    settings_version?: number | string | null;
  };
  const raw = b.version ?? b.settings_version;
  return { settings: b.settings ?? null, version: raw == null ? 0 : Number(raw) };
}

/** Best-effort version out of a 409 body — used only when the re-read that
 *  follows a conflict ALSO fails, so a number is better than nothing and a
 *  wrong guess is never acted on (the error is reported, never retried). */
function versionInBody(text: string): number {
  try {
    const v = parseSettingsBody(JSON.parse(text)).version;
    if (v) return v;
  } catch { /* not JSON — fall through to the text scan */ }
  const m = text.match(/version[^0-9]{0,20}(\d+)/i);
  return m ? Number(m[1]) : 0;
}

const SEALED_NEEDS_AGENT =
  "secretEnv 'sealed': a deploy with `sandbox` signs its create envelope before the agent " +
  '(and its agentSeal key) exists, so the key cannot be sealed. Deploy without `sandbox`, ' +
  'wait for the mint, then call start(sealId, { apiKey }).';

/**
 * An HTTP refusal from the attestor or the sandbox provider. The message is
 * `<what>[ failed]: HTTP <status> <body>` as before; the answer is also kept
 * apart (`httpStatus`, `httpWhat`, `httpBody`), so a caller that shows it to
 * a person (the CLI) can say what the server said instead of its raw body.
 */
export function httpRefusal(what: string, status: number, body: string, failed = true): Error & { httpStatus: number; httpWhat: string; httpBody: string; code?: string } {
  const error = Object.assign(new Error(`${what}${failed ? ' failed' : ''}: HTTP ${status} ${body}`), { httpStatus: status, httpWhat: what, httpBody: body }) as Error & { httpStatus: number; httpWhat: string; httpBody: string; code?: string };
  try {
    const parsed = JSON.parse(body) as { error?: { code?: unknown } };
    if (parsed?.error && typeof parsed.error.code === 'string' && parsed.error.code.length > 0) error.code = parsed.error.code;
  } catch { /* the attestor's non-JSON refusals keep the plain error */ }
  return error;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Throws unless `mode` is a known {@link SecretEnvMode} (undefined = 'auto'). */
function assertSecretEnvMode(mode: unknown): asserts mode is SecretEnvMode | undefined {
  if (mode !== undefined && mode !== 'auto' && mode !== 'sealed' && mode !== 'plaintext') {
    throw new SecretEnvRefusedError(
      'invalid_mode',
      `secretEnv must be 'auto', 'sealed' or 'plaintext', got ${JSON.stringify(mode)}`,
    );
  }
}

function schemeUnsupported(what: string): SecretEnvRefusedError {
  return new SecretEnvRefusedError(
    'scheme_unsupported',
    `${what}: this attestor does not advertise secret_env_scheme=${SECRET_ENV_SCHEME} ` +
      'in GET /config, so its sealed images cannot open a sealed key',
  );
}

/** How old an inference provider registry may be that was accepted before; without it, it is read anew. */
export interface ProviderRead { maxAgeMs?: number }
export const PROVIDERS_STAND_MS = 60_000;

export interface EffectiveBalance {
  balanceWei: bigint;
  reservedWei: bigint;
  outstandingDebtWei: bigint;
  pendingSettlementWei: bigint;
  availableWei: bigint;
}

const grantQuestion = (owner: Address, payFrom?: SandboxPayFrom): string => `grant:${getAddress(owner)}:${payFrom ?? 'deposit'}`;

export class AttestorClient {
  /** LEGACY(model-key): in-memory half of the secret-env sticky pin (see secretEnvScheme). */
  private schemeSeen = false;

  private readonly config: Pick<Ctx, 'attestorConfig' | 'forgetConfig'>;
  private readonly ahead: Ahead;

  constructor(private readonly ctx: Ctx, initialConfig?: AttestorPublicConfig) {
    this.ahead = aheadOf(ctx);
    this.config = 'forgetConfig' in ctx ? ctx : sharedConfig((ctx as Ctx).attestorUrl, initialConfig);
    this.remoteRegistrySeen = initialConfig?.provider_registry_schema === 1;
    this.schemeSeen = initialConfig?.secret_env_scheme === SECRET_ENV_SCHEME;
  }

  private baseUrl(): string {
    if (!this.ctx.attestorUrl) throw new Error('attestorUrl is required for deploy/clone');
    return this.ctx.attestorUrl.replace(/\/$/, '');
  }

  /**
   * The EFFECTIVE spendable balance, from the sandbox provider's
   * owner-signed `GET /api/balance`: on-chain balance minus in-flight
   * reservations minus outstanding off-chain debt (accrued fees not yet
   * settled). This is the number the provider's create/start gates actually
   * enforce — the on-chain `getBalance` alone can be wildly optimistic
   * (observed live: 3.6 OG on chain, 25 OG outstanding debt, available 0).
   * Requires the attestor /config to advertise `sandbox_endpoint`.
   */
  async getEffectiveBalance(): Promise<EffectiveBalance> {
    return this.ahead.read('balance', () => this.askEffectiveBalance());
  }

  private async askEffectiveBalance(): Promise<EffectiveBalance> {
    if (holderSigns(this.ctx)) {
      throw new OwnerWalletRequiredError("the effective balance is the owner wallet's: money never delegates");
    }
    const cfg = (await this.attestorConfig()) as { sandbox_endpoint?: string };
    if (!cfg.sandbox_endpoint) {
      throw new Error('getEffectiveBalance: this attestor does not advertise sandbox_endpoint');
    }
    const env = await this.signEnvelope('balance', '', {}, 180);
    const r = await fetch(`${cfg.sandbox_endpoint.replace(/\/$/, '')}/api/balance`, {
      headers: {
        'X-Wallet-Address': env.wallet_address,
        'X-Signed-Message': env.signed_message_b64,
        'X-Wallet-Signature': env.wallet_signature,
        ...recordHeaders(this.ctx),
      },
      signal: AbortSignal.timeout(10_000),
    });
    if (!r.ok) throw httpRefusal('provider /api/balance', r.status, await r.text().catch(() => ''), false);
    const b = (await r.json()) as { balance?: string; reserved?: string; outstanding_debt?: string; pending_settlement?: string; available?: string };
    return {
      balanceWei: BigInt(b.balance ?? '0'),
      reservedWei: BigInt(b.reserved ?? '0'),
      outstandingDebtWei: BigInt(b.outstanding_debt ?? '0'),
      // queued-but-unsettled vouchers (0g-sandbox#89) — as committed as debt
      pendingSettlementWei: BigInt(b.pending_settlement ?? '0'),
      availableWei: BigInt(b.available ?? '0'),
    };
  }

  /**
   * Owner-signed sandbox action envelope. The sandbox runtime verifies
   * every lifecycle action against the owner wallet; field order must
   * match its `signedRequest` struct exactly
   * ({action, expires_at, nonce, payload, resource_id}) or the recovered
   * signer won't match.
   */
  /** The attestor's /config, {} on failure: every consumer already degrades
   *  on missing fields. `fresh` reads it anew: the secret-env decision must
   *  see an operator's flag change on a long-lived client. */
  private async attestorConfig(opts?: { fresh?: boolean; sure?: boolean }): Promise<AttestorPublicConfig> {
    this.baseUrl();
    return (await this.config.attestorConfig(opts)) ?? {};
  }
  async readableAttestorConfig(): Promise<AttestorPublicConfig> {
    const cfg = await this.attestorConfig({ sure: true });
    if (!cfg || Object.keys(cfg).length === 0) throw new Error('GET /config could not be read');
    return cfg;
  }
  private async resolveProviderAddr(): Promise<string> {
    return (await this.attestorConfig()).sandbox_provider_addr ?? '';
  }

  private async accountSeller(): Promise<string> {
    const sellerOf = (cfg: AttestorPublicConfig): string | null => {
      const s = cfg.sandbox_broker?.signer;
      return typeof s === 'string' && isAddress(s) ? getAddress(s) : null;
    };
    const first = sellerOf(await this.attestorConfig());
    if (first) return first;
    const second = sellerOf(await this.attestorConfig({ fresh: true }));
    if (second) return second;
    throw new SandboxSellerError(
      'sandbox_broker_unavailable',
      'the sandbox broker cannot be reached: GET /config names no app signer to sign for; nothing was signed',
    );
  }

  private async brokerConfigured(): Promise<boolean> {
    return !!(await this.attestorConfig()).sandbox_broker;
  }

  private async signEnvelope(
    action: string,
    resourceId: string,
    payload: Record<string, unknown>,
    ttlSec: number,
    agenticBinding?: RuntimeBinding,
    payFrom?: SandboxPayFrom,
  ) {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    if (payFrom === '0g-account' && ttlSec > 300) {
      throw new Error(`envelopeTtlSec above 300 is refused when the 0G account pays: the attestor takes no longer one (got ${ttlSec})`);
    }
    // Provider binding (0g-sandbox#93, anti cross-provider replay): inserted
    // between payload and resource_id (alphabetical), omitted when unknown —
    // the omitted form keeps the legacy byte layout. On the account way the
    // seller is the broker's app signer, not the deposit provider.
    const provider = payFrom === '0g-account' ? await this.accountSeller() : await this.resolveProviderAddr();
    const canonical = sandboxCanonical({ action, resourceId, payload, provider, ttlSec, agenticBinding });
    const signature = await walletClient.signMessage({ account, message: canonical });
    return {
      wallet_address: account.address,
      signed_message_b64: b64encode(canonical),
      wallet_signature: signature,
    };
  }

  /** The payer's account-way grant, as the attestor relays it, or null when
   *  the answer cannot be had (the request then goes on, as today). */
  private async accountGrantOf(who: string): Promise<import('./SandboxGrant').SandboxGrantStatus | null> {
    try {
      const owner = getAddress(who);
      return await this.ahead.read(grantQuestion(owner, '0g-account'), () => sandboxGrantStatusValue(this.baseUrl(), owner, '0g-account'));
    } catch {
      return null;
    }
  }

  async sandboxGrantStatus(owner: Address, opts: { payFrom?: SandboxPayFrom } = {}): Promise<SandboxGrantStatus> {
    if (!isAddress(owner)) throw new Error('sandboxGrantStatus: owner must be an address');
    return this.ahead.read(grantQuestion(owner, opts.payFrom), () => readSandboxGrantStatus(this.baseUrl(), owner, opts.payFrom));
  }

  async sandboxOffer(opts: { snapshot?: string } = {}): Promise<SandboxOffer> {
    return this.ahead.read(`offer:${opts.snapshot ?? ''}`, () => fetchSandboxOffer(this.baseUrl(), { snapshot: opts.snapshot }));
  }

  async sandboxAccount(): Promise<SandboxAccount | null> {
    return this.ahead.read('account', () => this.askSandboxAccount());
  }

  private async askSandboxAccount(): Promise<SandboxAccount | null> {
    if (holderSigns(this.ctx)) throw new OwnerWalletRequiredError('a wallet asks about its own 0G account');
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const message = sandboxCanonical({
      action: SANDBOX_ACCOUNT_QUESTION, resourceId: '', payload: {}, provider: await this.accountSeller(), ttlSec: 180, body: '',
    });
    const signature = await walletClient.signMessage({ account, message });
    const res = await fetch(`${this.baseUrl()}/sandbox-account`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sandbox_envelope: { wallet_address: account.address, signed_message_b64: b64encode(message), wallet_signature: signature } }),
      signal: AbortSignal.timeout(15_000),
    });
    const text = await res.text();
    const answer = sandboxAccountOf(res.status, text);
    if (answer !== undefined) return answer;
    const refusal = httpRefusal('/sandbox-account', res.status, text);
    throw accountAnswerOf(res.status, text, () => refusal) ?? refusal;
  }

  private async createPayload(parts: {
    snapshot: string;
    sealed?: boolean;
    env?: Record<string, string>;
    way: SandboxPayFrom;
    maxHourlyMicros?: number;
  }): Promise<Record<string, unknown>> {
    const payload: Record<string, unknown> = {
      snapshot: parts.snapshot,
      sealed: parts.sealed ?? true,
      ...(parts.env !== undefined ? { env: parts.env } : {}),
    };
    if (parts.way === '0g-account') {
      payload.max_hourly_micros = await this.createMaxHourly(parts.snapshot, parts.maxHourlyMicros);
    }
    return payload;
  }

  private async createMaxHourly(snapshot: string, given?: number): Promise<number> {
    if (given !== undefined) return given;
    return defaultMaxHourlyMicros(await fetchSandboxOffer(this.baseUrl(), { snapshot }));
  }

  async allowSandboxGrant(opts: { actions?: ('start' | 'stop' | 'create' | 'delete')[]; validUntil?: number; payFrom?: SandboxPayFrom } = {}): Promise<void> {
    if (holderSigns(this.ctx)) throw new OwnerWalletRequiredError("a sandbox grant is signed by the owner's wallet");
    this.ahead.forget();
    await sandboxGrantRequest(
      { attestorUrl: this.baseUrl(), walletClient: this.ctx.walletClient, owner: this.ctx.account?.address },
      'grant',
      opts.actions ?? (opts.payFrom === '0g-account' ? ['create', 'start', 'stop', 'delete'] : ['start', 'stop']),
      opts.validUntil ?? 0,
      opts.payFrom,
    );
  }

  async revokeSandboxGrant(opts: { payFrom?: SandboxPayFrom } = {}): Promise<void> {
    if (holderSigns(this.ctx)) throw new OwnerWalletRequiredError("a sandbox grant is signed by the owner's wallet");
    this.ahead.forget();
    await sandboxGrantRequest({ attestorUrl: this.baseUrl(), walletClient: this.ctx.walletClient, owner: this.ctx.account?.address }, 'revoke', [], 0, opts.payFrom);
  }

  async listDelegationRecords(owner?: Address): Promise<ListedDelegation[]> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const who = owner ?? requestOwner(this.ctx);
    if (!who || !isAddress(who)) throw new Error('listDelegations: owner must be an address');
    const message = `${DELEGATION_LIST_TAG}:${this.delegationWire().chainId}:${this.delegationWire().contract}:${getAddress(who)}:${Math.floor(Date.now() / 1000)}`;
    const signature = await walletClient.signMessage({ account, message });
    const res = await fetch(`${this.baseUrl()}/delegations?owner=${getAddress(who)}`, {
      headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...recordHeaders(this.ctx) },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw httpRefusal('/delegations', res.status, await res.text().catch(() => ''));
    const body = (await res.json()) as { delegations?: unknown };
    const rows = Array.isArray(body.delegations) ? body.delegations : null;
    if (!rows) throw new Error('/delegations answered no record list');
    return rows.map((row) => listedDelegationOf(row));
  }

  async registerDelegation(record: DelegationRecord, signature: Hex): Promise<ListedDelegation> {
    return registerDelegation(this.baseUrl(), record, signature);
  }

  async revokedDelegationRecords(owner?: Address, since = 0, sealId?: Hash): Promise<RevokedDelegations> {
    const who = owner ?? requestOwner(this.ctx);
    if (!who) throw new Error('revokedDelegations: pass the owner, or construct the client with a wallet or a login');
    if (!isAddress(who)) throw new Error('revokedDelegations: owner must be an address');
    if (!Number.isSafeInteger(since) || since < 0) throw new Error('revokedDelegations: since must be unix seconds');
    if (sealId !== undefined && !/^0x[0-9a-fA-F]{64}$/.test(sealId)) {
      throw new Error('revokedDelegations: sealId must be a 32-byte 0x id');
    }
    const query = `owner=${getAddress(who)}${sealId === undefined ? '' : `&seal=${sealId}`}&since=${since}`;
    const res = await fetch(`${this.baseUrl()}/delegations/revoked?${query}`, {
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw httpRefusal('/delegations/revoked', res.status, await res.text().catch(() => ''));
    const body = (await res.json()) as { revoked?: unknown; session_cutoff?: unknown; operator_cutoff?: unknown; owner_since?: unknown };
    const rows = Array.isArray(body.revoked) ? body.revoked : null;
    if (!rows) throw new Error('/delegations/revoked answered no id list');
    const ids = rows.map((r) => (typeof r === 'string' ? r : (r as { id?: unknown }).id));
    if (!ids.every((id) => typeof id === 'string' && /^0x[0-9a-fA-F]{64}$/.test(id as string))) {
      throw new Error('/delegations/revoked answered a malformed id');
    }
    const cutoff = (value: unknown, name: string): number | undefined => {
      if (value == null) return undefined;
      const n = Number(value);
      if (!Number.isSafeInteger(n) || n < 0) throw new Error(`/delegations/revoked answered a malformed ${name}`);
      return n;
    };
    return {
      ids: ids as Hash[],
      sessionCutoff: cutoff(body.session_cutoff, 'session_cutoff'),
      operatorCutoff: cutoff(body.operator_cutoff, 'operator_cutoff'),
      ...(Object.prototype.hasOwnProperty.call(body, 'owner_since')
        ? { ownerSince: body.owner_since == null ? null : (cutoff(body.owner_since, 'owner_since') as number) }
        : {}),
    };
  }

  async revokeDelegation(target?: Hash | StoredLogin): Promise<void> {
    let owner: Address;
    let id: Hash;
    let headers: Record<string, string>;
    let signerMessage: string;
    let signerSignature: string;
    const ts = Math.floor(Date.now() / 1000);
    if (target && typeof target === 'object') {
      owner = getAddress(target.record.owner);
      id = target.record.id;
      const holder = privateKeyToAccount(target.holderKey);
      signerMessage = `${DELEGATION_REVOKE_TAG}:${this.delegationWire().chainId}:${this.delegationWire().contract}:${owner}:${id}:${ts}`;
      signerSignature = await holder.signMessage({ message: signerMessage });
      headers = { 'X-Auth-Message': signerMessage, 'X-Auth-Signature': signerSignature, ...delegationHeaders(target) };
    } else if (target) {
      const { walletClient, account } = requireWallet(this.ctx);
      owner = getAddress(account.address);
      id = target;
      signerMessage = `${DELEGATION_REVOKE_TAG}:${this.delegationWire().chainId}:${this.delegationWire().contract}:${owner}:${id}:${ts}`;
      signerSignature = await walletClient.signMessage({ account, message: signerMessage });
      headers = { 'X-Auth-Message': signerMessage, 'X-Auth-Signature': signerSignature };
    } else {
      if (!this.ctx.delegation) throw new Error('revokeDelegation: pass the login to revoke, or connect the owner wallet to revoke by id');
      const { walletClient, account } = requireRequestSigner(this.ctx);
      owner = getAddress(this.ctx.delegation.record.owner);
      id = this.ctx.delegation.record.id;
      signerMessage = `${DELEGATION_REVOKE_TAG}:${this.delegationWire().chainId}:${this.delegationWire().contract}:${owner}:${id}:${ts}`;
      signerSignature = await walletClient.signMessage({ account, message: signerMessage });
      headers = { 'X-Auth-Message': signerMessage, 'X-Auth-Signature': signerSignature, ...recordHeaders(this.ctx) };
    }
    const res = await fetch(`${this.baseUrl()}/delegations/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ owner, id }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw httpRefusal('/delegations/revoke', res.status, await res.text().catch(() => ''));
  }

  async revokeDelegationKind(kind: DelegationKind): Promise<void> {
    if (kind !== 'session' && kind !== 'operator') {
      throw new Error(`revokeAll kind must be session or operator, got ${JSON.stringify(kind)}`);
    }
    const { walletClient, account } = requireWallet(this.ctx);
    const message = `${DELEGATION_REVOKE_ALL_TAG}:${this.delegationWire().chainId}:${this.delegationWire().contract}:${account.address}:${kind}:${Math.floor(Date.now() / 1000)}`;
    const signature = await walletClient.signMessage({ account, message });
    const res = await fetch(`${this.baseUrl()}/delegations/revoke-all`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'X-Auth-Message': message, 'X-Auth-Signature': signature },
      body: JSON.stringify({ owner: account.address, kind }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw httpRefusal('/delegations/revoke-all', res.status, await res.text().catch(() => ''));
  }

  private delegationWire(): { chainId: number; contract: Address } {
    const contract = this.ctx.addresses?.agenticID;
    const chainId = this.ctx.chain?.id;
    if (!contract || !isAddress(contract) || !Number.isSafeInteger(chainId) || chainId <= 0) {
      throw new Error('delegation requests require an AgenticID contract and chain');
    }
    return { chainId, contract: (contract.toLowerCase()) as Address };
  }

  async getOperator(sealId: `0x${string}`): Promise<OperatorState> {
    return this.ahead.read(`operator:${sealId.toLowerCase()}`, () => this.fetchOperator(sealId));
  }

  private async fetchOperator(sealId: `0x${string}`, checkpoint = false): Promise<OperatorState> {
    const res = await fetch(`${this.baseUrl()}/operator?seal_id=${encodeURIComponent(sealId)}${checkpoint ? '&checkpoint=true' : ''}`, {
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      const error = httpRefusal('/operator', res.status, await res.text().catch(() => ''));
      Object.assign(error, { status: res.status });
      throw error;
    }
    const body = await res.json() as {
      owner: Address; operator: Address | null; version: number; allow_recreate: boolean;
      expires_at: number;
      checkpoint?: { number?: unknown; hash?: unknown } | null;
    };
    const anchor = body.checkpoint;
    if (!isAddress(body.owner) || (body.operator !== null && !isAddress(body.operator)) ||
        !Number.isSafeInteger(body.version) || body.version < 0 ||
        !Number.isSafeInteger(body.expires_at) || body.expires_at < 0 ||
        typeof body.allow_recreate !== 'boolean' ||
        (anchor != null && (!Number.isSafeInteger(anchor.number) || Number(anchor.number) < 0 ||
          typeof anchor.hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(anchor.hash)))) {
      throw new Error('/operator returned an invalid authorization summary');
    }
    return {
      sealId, owner: getAddress(body.owner), operator: body.operator === null ? null : getAddress(body.operator),
      version: body.version, allowRecreate: body.allow_recreate, expiresAt: body.expires_at,
      checkpoint: anchor == null ? null : {
        number: anchor.number as number, hash: anchor.hash as `0x${string}`,
      },
    };
  }

  async setOperator(sealId: `0x${string}`, operator: Address, opts: OperatorOptions = {}): Promise<OperatorState> {
    if (!isAddress(operator) || /^0x0{40}$/i.test(operator)) throw new Error('setOperator: operator must be a nonzero wallet address');
    return this.writeOperator(sealId, getAddress(operator), opts);
  }

  async revokeOperator(sealId: `0x${string}`, opts: { baseVersion?: number } = {}): Promise<OperatorState> {
    return this.writeOperator(sealId, null, opts);
  }

  private async writeOperator(sealId: `0x${string}`, operator: Address | null, opts: OperatorOptions): Promise<OperatorState> {
    const { account, walletClient } = requireWallet(this.ctx);
    const current = await this.fetchOperator(sealId, operator !== null);
    if (getAddress(account.address) !== current.owner) throw new Error('operator authorization requires the current NFT owner');
    if (operator !== null && !current.checkpoint) {
      throw new Error('operator authorization requires a minted agent and an ownership checkpoint from the attestor');
    }
    const base = opts.baseVersion ?? current.version;
    const expiry = operator === null ? 0 : opts.expiresAt ?? 0;
    if (!Number.isSafeInteger(base) || base < 0) throw new Error('operator baseVersion must be a nonnegative safe integer');
    if (!Number.isSafeInteger(expiry) || expiry < 0 || (expiry !== 0 && expiry <= Math.floor(Date.now() / 1000))) {
      throw new Error('operator expiresAt must be 0 or a future Unix timestamp');
    }
    if (opts.allowRecreate !== undefined && typeof opts.allowRecreate !== 'boolean') {
      throw new Error('operator allowRecreate must be a boolean');
    }
    const contract = this.ctx.addresses?.agenticID;
    const chainId = this.ctx.chain?.id;
    if (!contract || !isAddress(contract) || !Number.isSafeInteger(chainId) || chainId <= 0) {
      throw new Error('operator authorization requires an AgenticID contract and chain');
    }
    const canonical = JSON.stringify({
      domain: OPERATOR_DOMAIN, chain_id: chainId, contract, seal_id: sealId,
      owner: account.address, base_version: base, operator,
      allow_recreate: operator === null ? false : opts.allowRecreate ?? false,
      expires_at: expiry, issued_at: Math.floor(Date.now() / 1000),
      checkpoint: operator === null ? null : current.checkpoint,
    });
    const signature = await walletClient.signMessage({ account, message: canonical });
    this.ahead.forget();
    const res = await fetch(`${this.baseUrl()}/operator`, {
      method: 'PUT', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ seal_id: sealId, signed_message_b64: b64encode(canonical), signature }),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      if (res.status === 409) {
        let body: { error?: { code?: unknown }; minimum_block?: unknown } | undefined;
        try { body = JSON.parse(text); } catch { /* Preserve the ordinary conflict for non-JSON responses. */ }
        if (body?.error?.code === 'operator_checkpoint_superseded') {
          const minimum = body.minimum_block;
          throw new OperatorCheckpointSupersededError(sealId, base, text,
            Number.isSafeInteger(minimum) && Number(minimum) >= 0 ? minimum as number : undefined);
        }
        throw new OperatorConflictError(sealId, base, text);
      }
      throw httpRefusal('/operator', res.status, text);
    }
    // Re-read public routing metadata after the write.
    return this.getOperator(sealId);
  }

  private async runtimeAuthority(sealId: `0x${string}`): Promise<{ owner: Address; binding?: RuntimeBinding }> {
    const holder = this.ctx.delegation;
    if (holder && holderSigns(this.ctx)) return { owner: holder.record.owner };
    const { account } = requireWallet(this.ctx);
    let state: OperatorState;
    try {
      state = await this.getOperator(sealId);
    } catch (e) {
      // Older attestors have no operator route and remain owner-only. Other
      // failures must not produce an unbound operator envelope.
      if ((e as { status?: number }).status === 404) return { owner: account.address };
      throw e;
    }
    if (state.owner === getAddress(account.address)) return { owner: state.owner };
    if (state.operator !== getAddress(account.address) || (state.expiresAt !== 0 && state.expiresAt <= Math.floor(Date.now() / 1000))) {
      throw new Error('connected wallet is neither the current NFT owner nor its active operator');
    }
    const contract = this.ctx.addresses?.agenticID;
    const chainId = this.ctx.chain?.id;
    if (!contract || !isAddress(contract) || !Number.isSafeInteger(chainId) || chainId <= 0) {
      throw new Error('operator lifecycle requires an AgenticID contract and chain');
    }
    return { owner: state.owner, binding: {
      chain_id: chainId, contract, seal_id: sealId, operator_version: state.version,
    } };
  }

  /** Whether the connected wallet is this agent's effective, paying operator. */
  async isRuntimeOperator(sealId: `0x${string}`): Promise<boolean> {
    return !!(await this.runtimeAuthority(sealId)).binding;
  }

  /** Public deployment routing, for callers that only retain the agent's seal. */
  async currentSandboxId(sealId: `0x${string}`): Promise<string | null> {
    const res = await fetch(`${this.baseUrl()}/deployment/${sealId}`, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`/deployment/${sealId} failed: HTTP ${res.status}`);
    const row = await res.json() as { sandbox_id?: string | null };
    return row.sandbox_id || null;
  }

  /** The sandbox an agent runs on, and the way it is paid for, from the
   *  public `GET /deployment/:sealId` row (`sandbox_way`): whom a start or a
   *  stop must be signed for. No signature is asked for. */
  async deploymentInfo(sealId: `0x${string}`): Promise<{ sealId: `0x${string}`; sandboxId: string | null; payFrom: SandboxPayFrom | null }> {
    const row = await this.deploymentRow(sealId, 'learn the way of its sandbox');
    return {
      sealId,
      sandboxId: (row.sandbox_id as string) ?? null,
      payFrom: row.sandbox_id ? (wayOfDepositOrAccount(row.sandbox_way) ?? 'deposit') : null,
    };
  }

  watchRow(sealId: `0x${string}`, lookMs: number): RowWatch {
    return new RowWatch(`${this.baseUrl()}/deployment/${sealId}`, lookMs);
  }

  async deploymentRecord(sealId: `0x${string}`): Promise<Record<string, unknown>> {
    return this.deploymentRow(sealId, 'read the agent');
  }

  /**
   * The agent's public deployment row (`GET /deployment/:sealId`). An
   * unreadable row refuses, naming `purpose`: the call that needs it posts to
   * the same attestor anyway, and guessing past it is how an agent boots on
   * the wrong image or without a model.
   */
  private async deploymentRow(sealId: `0x${string}`, purpose: string): Promise<Record<string, unknown>> {
    try {
      return await this.ahead.read(`row:${sealId.toLowerCase()}`, () => this.askDeploymentRow(sealId));
    } catch (e) {
      throw new Error(
        `cannot read /deployment/${sealId} to ${purpose} (${errMsg(e)}); ` +
          'retry',
      );
    }
  }

  private async askDeploymentRow(sealId: `0x${string}`): Promise<Record<string, unknown>> {
    const r = await fetch(`${this.baseUrl()}/deployment/${sealId}`, {
      signal: AbortSignal.timeout(10_000),
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const row = (await r.json()) as unknown;
    if (!row || typeof row !== 'object') throw new Error('not a JSON object');
    return row as Record<string, unknown>;
  }

  /**
   * The settings document a start or reset of this agent stores before it
   * signs, per {@link needsDefaultSettings}, or null. Reads the row's
   * `settings_version`; a row without it (an attestor that predates the
   * settings channel) gets nothing stored.
   */
  private defaultSettingsFor(row: Record<string, unknown>): { provider: string; model: string } | null {
    const version = row.settings_version;
    if (typeof version !== 'number') return null;
    return needsDefaultSettings(deploymentFactsOf(row), version) ? { ...DEFAULT_PERSONA_INFERENCE } : null;
  }

  /**
   * The sealed image a new container runs: an explicit value wins; otherwise
   * the image `GET /config` declares for {@link AGENT_FRAMEWORK}, the
   * framework every agent runs on (an agent minted on a retired framework is
   * converted at its first boot there); failing an image of its own, the
   * default `sandbox_snapshot`. An attestor whose `frameworks[]` does not
   * offer it has no image for any agent, so that refuses. An empty snapshot
   * in the create envelope makes the provider fail ("sealed containers
   * require an image or snapshot"), so /config is the source of truth.
   */
  private async resolveSealedImage(explicit?: string): Promise<string> {
    if (explicit) return explicit;
    // Rides the instance's memoized /config (review #154 N3a).
    const cfg: any = await this.attestorConfig();
    if (Array.isArray(cfg?.frameworks)) {
      const entry = cfg.frameworks.find((f: any) => f?.name === AGENT_FRAMEWORK);
      if (!entry) {
        const offered = cfg.frameworks.map((f: any) => f?.name).filter(Boolean).join(', ');
        throw new Error(
          `this attestor does not offer ${AGENT_FRAMEWORK} (GET /config frameworks: ${offered || 'none'}); ` +
            'pass `sealedImage` explicitly, or ask the operator to configure it',
        );
      }
      if (entry.image) return entry.image;
    }
    return (cfg && cfg.sandbox_snapshot) || '';
  }

  /**
   * LEGACY(framework-migration): the framework a new container of this agent
   * runs, and its image. An attestor before 0.6.0 still offers the retired
   * frameworks in `GET /config` (0.6.0 refuses them at startup), and the
   * sealed it serves cannot convert an agent: an agent recorded there on a
   * framework it still offers is created on that framework's image, as
   * before 0.6.0. Otherwise every create runs {@link AGENT_FRAMEWORK}. The
   * row is read only from such an attestor.
   */
  async createTarget(
    sealId: `0x${string}`,
    explicit?: string,
    row?: Record<string, unknown>,
  ): Promise<{ framework: string; image: string }> {
    const cfg: any = await this.attestorConfig();
    const offered: any[] = Array.isArray(cfg?.frameworks) ? cfg.frameworks : [];
    if (offered.some((f) => f?.name && f.name !== AGENT_FRAMEWORK)) {
      const r = row ?? (await this.deploymentRow(sealId, 'pick the image of its framework'));
      const recorded = typeof r.framework === 'string' ? r.framework.trim() : '';
      const entry = recorded && recorded !== AGENT_FRAMEWORK ? offered.find((f) => f?.name === recorded) : undefined;
      if (entry) return { framework: recorded, image: explicit || entry.image || cfg.sandbox_snapshot || '' };
    }
    return { framework: AGENT_FRAMEWORK, image: await this.resolveSealedImage(explicit) };
  }


  private providerRegistry?: ProviderRegistryClient;
  private remoteRegistrySeen = false;

  listProviders(): InferenceProvider[] { return this.providerRegistry?.list() ?? listInferenceProviders(); }

  private accepted?: { at: number; snapshot: ProviderRegistrySnapshot };

  async getProviderRegistry(opts: ProviderRead & { config?: AttestorPublicConfig } = {}): Promise<ProviderRegistrySnapshot> {
    if (!this.ctx.attestorUrl) return { version: 0, providers: listInferenceProviders() };
    if (opts.maxAgeMs && this.accepted && Date.now() - this.accepted.at < opts.maxAgeMs) return structuredClone(this.accepted.snapshot);
    if (opts.config) return this.askProviderRegistry(opts.config);
    return structuredClone(await this.ahead.read('providers', () => this.askProviderRegistry()));
  }

  private async askProviderRegistry(config?: AttestorPublicConfig): Promise<ProviderRegistrySnapshot> {
    const cfg = config ?? await this.attestorConfig({ fresh: true });
    this.providerRegistry ??= new ProviderRegistryClient(this.ctx.attestorUrl);
    if (Object.keys(cfg).length === 0) throw new SecretEnvRefusedError('config_unreadable', 'cannot read GET /config to resolve inference providers');
    if (cfg.provider_registry_schema !== 1) {
      if (this.remoteRegistrySeen) throw new Error('provider registry capability was withdrawn');
      return this.accept({ version: 0, providers: this.listProviders() });
    }
    this.remoteRegistrySeen = true;
    const snapshot = await this.providerRegistry.refresh({ chainId: this.ctx.chain?.id,
      contract: this.ctx.addresses?.agenticID, appId: cfg.attestor_app_id, tappRegistry: this.ctx.addresses?.tappRegistry, version: cfg.provider_registry_version, digest: cfg.provider_registry_digest });
    return this.accept(snapshot);
  }

  private accept(snapshot: ProviderRegistrySnapshot): ProviderRegistrySnapshot {
    this.accepted = { at: Date.now(), snapshot: structuredClone(snapshot) };
    return snapshot;
  }

  async providerDefinition(id: string, opts: ProviderRead = {}): Promise<InferenceProvider> {
    const among = (known: ProviderRegistrySnapshot) => known.providers.find((entry) => entry.id === id);
    const provider = among(await this.getProviderRegistry(opts))
      ?? (opts.maxAgeMs ? among(await this.getProviderRegistry({ ...opts, maxAgeMs: undefined })) : undefined);
    if (!provider) throw new Error(`UNSUPPORTED_INFERENCE_PROVIDER: ${id}`);
    return provider;
  }

  /** Build an owner-authorized publication request. Contract-wallet owners
   * can obtain their signature externally and call publishSignedProviders. */
  async prepareProviderUpdate(providers: InferenceProvider[], baseVersion: number): Promise<{ document: string; message: string; owner: Address }> {
    if (!Number.isSafeInteger(baseVersion) || baseVersion < 0) throw new Error('invalid provider base version');
    providers.forEach(validateProvider);
    if (!providers.length || providers.length > 128 || new Set(providers.map((p) => p.id)).size !== providers.length || !providers.some((p) => p.id === '0g-compute')) throw new Error('invalid provider registry');
    const cfg = await this.attestorConfig({ fresh: true });
    const registry = this.ctx.addresses.tappRegistry;
    if (!registry || /^0x0{40}$/i.test(registry) || !cfg.attestor_app_id) throw new Error('attestor TappRegistry/app ID is not configured');
    const info = await this.ctx.publicClient.readContract({ address: registry, abi: tappRegistryAbi,
      functionName: 'getAppInfo', args: [cfg.attestor_app_id] });
    const owner = info.owner;
    if (/^0x0{40}$/i.test(owner)) throw new Error('attestor Tapp has no owner');
    if (!this.ctx.addresses.agenticID) throw new Error('provider update requires an AgenticID contract');
    const document = JSON.stringify({ schema: 1, chain_id: this.ctx.chain.id, agentic_id_addr: this.ctx.addresses.agenticID,
      tapp_registry_addr: registry, attestor_app_id: cfg.attestor_app_id, base_version: baseVersion, expires_at: Math.floor(Date.now() / 1000) + 180, providers });
    if (new TextEncoder().encode(document).length > 256 * 1024) throw new Error('provider document too large');
    return { document, message: registrySigningMessage(document), owner };
  }

  async publishSignedProviders(update: { document: string; signature: `0x${string}` }): Promise<{ version: number }> {
    const response = await fetch(`${this.baseUrl()}/admin/inference/providers`, { method: 'PUT',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify(update), signal: AbortSignal.timeout(15_000) });
    this.accepted = undefined;
    this.ahead.forget();
    if (!response.ok) throw new Error(`provider update: HTTP ${response.status} ${await response.text()}`);
    return response.json() as Promise<{ version: number }>;
  }

  async updateProviders(providers: InferenceProvider[], baseVersion: number): Promise<{ version: number }> {
    const { account, walletClient } = requireWallet(this.ctx);
    const prepared = await this.prepareProviderUpdate(providers, baseVersion);
    if (prepared.owner.toLowerCase() !== account.address.toLowerCase()) throw new Error('wallet is not the current attestor Tapp owner; contract wallets can use prepareProviderUpdate/publishSignedProviders');
    const signature = await walletClient.signMessage({ account, message: prepared.message });
    return this.publishSignedProviders({ document: prepared.document, signature });
  }

  /** LEGACY(model-key): the route a request key is bound to (`keyEnv`,
   *  `sealApiKey`); a key in the set is bound by {@link modelKeyBinding}. */
  private async credentialRoute(provider: string, image: string | undefined, sealId: `0x${string}` | undefined): Promise<{ hash: string; registry: import('./Providers').ProviderRegistryPin } | undefined> {
    const accepted = await this.getProviderRegistry();
    const definition = accepted.providers.find((p) => p.id === provider);
    if (!definition) throw new Error(`UNSUPPORTED_INFERENCE_PROVIDER: ${provider}`);
    const builtin = listInferenceProviders().find((entry) => entry.id === provider);
    const changed = !builtin || routeHash(builtin) !== routeHash(definition);
    if (changed && !sealId) throw new SecretEnvRefusedError('sealed_needs_agent', SEALED_NEEDS_AGENT);
    const cfg = await this.attestorConfig();
    const snapshot = image ?? (sealId ? await this.resolveSealedImage() : undefined);
    const capable = cfg.inference_capabilities?.some((entry) => entry.image === snapshot && entry.secret_env_versions.includes(3)
      && (definition.native ? entry.providers.includes(provider) : definition.formats.every((format) => entry.formats?.includes(format))));
    if (changed && !capable) throw new SecretEnvRefusedError('provider_binding_unsupported', `image ${snapshot || '(unknown)'} does not support dynamic provider routes for ${provider}`);
    return capable && sealId ? { hash: routeHash(definition), registry: { version: accepted.version,
      ...(accepted.version > 0 ? { digest: acceptedRegistryDigest(accepted.document!, accepted.signature!) } : {}) } } : undefined;
  }

  /**
   * Where a model key set through the credential set may go
   * (Credentials.setModelKey): the provider's route in the registry version
   * the attestor serves now, which sealed reads back and checks before it uses
   * the key; with no registry published, the image's built-in route (nothing
   * to bind). The agent's image must support the provider.
   */
  async modelKeyBinding(provider: string, sealId: `0x${string}`): Promise<{ route_hash?: string; registry?: import('./Providers').ProviderRegistryPin }> {
    await this.assertProviderSupported(provider, { sealId });
    const accepted = await this.getProviderRegistry();
    const definition = accepted.providers.find((p) => p.id === provider);
    if (!definition) throw new Error(`UNSUPPORTED_INFERENCE_PROVIDER: ${provider}`);
    if (accepted.version === 0) return {};
    return { route_hash: routeHash(definition), registry: { version: accepted.version, digest: acceptedRegistryDigest(accepted.document!, accepted.signature!) } };
  }

  /** Verify support for an exact runtime image before signing an owner
   *  action: the image's capabilities the attestor advertises. Whether the
   *  request copy of a key can be sealed (`secret_env_scheme`) is not part of
   *  it; {@link keyEnv} checks that for the copy it builds. */
  async assertProviderSupported(provider: string, options: { sealId?: `0x${string}`; sealedImage?: string } & ProviderRead = {}): Promise<void> {
    const definition = await this.providerDefinition(provider, options);
    const builtin = listInferenceProviders().find((entry) => entry.id === provider);
    const changed = !builtin || routeHash(builtin) !== routeHash(definition);
    if (provider === '0g-compute' && !changed) return;
    const cfg = await this.attestorConfig({ fresh: true });
    const image = await this.resolveSealedImage(options.sealedImage);
    const capabilities = Array.isArray(cfg.inference_capabilities) ? cfg.inference_capabilities : [];
    const supported = !!image && capabilities.some((entry) =>
      entry.image === image && (
        (!changed && entry.providers.includes(provider) && entry.secret_env_versions.includes(2)) ||
        (entry.secret_env_versions.includes(3) && (definition.native ? entry.providers.includes(provider) : definition.formats.every((format) => entry.formats?.includes(format))))));
    if (!supported) throw new SecretEnvRefusedError('provider_binding_unsupported',
      `image ${image || '(unknown)'} does not advertise provider-bound credentials for ${provider}; upgrade the sealed image and its attestor capabilities first`);
  }

  /**
   * The agent's agentSeal public key (compressed hex), verified before
   * anything is sealed to it: the answer must be for `sealId`, the key must
   * hash to the `agent_seal_addr` the attestor reports and, once the agent is
   * minted, to the agentSeal on chain (`getAgentSeal`), so a relaying proxy
   * cannot substitute its own key. Throws {@link SecretEnvRefusedError}.
   */
  async agentSealPubkey(sealId: `0x${string}`): Promise<`0x${string}`> {
    return (await this.verifiedAgentSeal(sealId)).pubkey;
  }

  private async verifiedAgentSeal(
    sealId: `0x${string}`,
  ): Promise<{ pubkey: `0x${string}`; onChain: { agentId: bigint; agentSeal: Address } | null }> {
    let body: { seal_id?: string; agent_seal_addr?: string; agent_seal_pubkey?: string };
    try {
      const res = await fetch(`${this.baseUrl()}/agent-seal-pubkey?seal_id=${encodeURIComponent(sealId)}`, {
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${await res.text().catch(() => '')}`.trim());
      }
      body = (await res.json()) as typeof body;
    } catch (e) {
      throw new SecretEnvRefusedError('pubkey_unavailable', `/agent-seal-pubkey failed: ${errMsg(e)}`, { cause: e });
    }
    if (String(body.seal_id ?? '').toLowerCase() !== sealId.toLowerCase()) {
      throw new SecretEnvRefusedError(
        'pubkey_mismatch',
        '/agent-seal-pubkey answered for another seal_id — refusing to seal to it',
      );
    }
    const pubkey = parseAgentSealPubkey(String(body.agent_seal_pubkey ?? ''));
    const derived = publicKeyToAddress(hexToBytes(pubkey));
    if (!body.agent_seal_addr || !isAddress(body.agent_seal_addr) || getAddress(body.agent_seal_addr) !== derived) {
      throw new SecretEnvRefusedError(
        'pubkey_mismatch',
        '/agent-seal-pubkey: the key does not belong to agent_seal_addr — refusing to seal to it',
      );
    }
    const onChain = await this.onChainAgent(sealId);
    if (onChain && getAddress(onChain.agentSeal) !== derived) {
      throw new SecretEnvRefusedError(
        'pubkey_mismatch',
        `/agent-seal-pubkey: the key does not belong to the on-chain agentSeal ${onChain.agentSeal} — refusing to seal to it`,
      );
    }
    return { pubkey, onChain };
  }

  /**
   * LEGACY(model-key): the request-only form of `credentials.sealModelKey`.
   *
   * Seal an inference key for one agent without signing anything, for the
   * integrator whose server supplies the key while a user's wallet signs
   * (issue #166): the server calls this and hands the browser only the
   * returned ciphertext, which the browser passes to `start` / `reset` /
   * `retry` as `sealedSecretEnv`. The key never reaches the browser, and the
   * wallet prompt shows only ciphertext.
   *
   * Needs no wallet: a read-only client (`attestorUrl`, `addresses`, RPC) is
   * enough. `owner` is the address that will sign the envelope; the agent's
   * container applies the secret only while that address is its on-chain
   * owner, so once the agent is minted this checks `ownerOf` first. It also
   * requires the attestor to advertise `secret_env_scheme` (a fresh read of
   * `GET /config`) and verifies the agentSeal key as {@link agentSealPubkey}
   * does. Throws {@link SecretEnvRefusedError}; returns the base64 value for
   * `env.SEAL_SECRET_ENV`.
   */
  async sealApiKey(params: { sealId: `0x${string}`; owner: Address; apiKey: string; provider?: string; sealedImage?: string }): Promise<string> {
    if (!params.apiKey) throw new SecretEnvRefusedError('invalid_input', 'sealApiKey: apiKey is required');
    if (!isAddress(params.owner)) throw new SecretEnvRefusedError('invalid_input', 'sealApiKey: owner is not an address');
    await this.requireSecretEnvScheme('sealApiKey');
    const provider = params.provider ?? '0g-compute';
    await this.assertProviderSupported(provider, params);
    const image = await this.resolveSealedImage(params.sealedImage);
    const boundRoute = await this.credentialRoute(provider, image, params.sealId);
    const pubkey = await this.agentSealPubkeyFor(params.sealId, params.owner, 'sealApiKey');
    return sealSecretEnv(pubkey, params.owner, { API_KEY: params.apiKey }, boundRoute || provider !== '0g-compute' ? provider : undefined, boundRoute?.hash, boundRoute?.registry);
  }

  /**
   * The agent's agentSeal public key, verified as {@link agentSealPubkey}
   * does, for a value sealed on behalf of `owner` without its wallet. The
   * container takes such a value only while `owner` owns the agent, so once
   * the agent is minted `owner` must be its on-chain owner. `what` names the
   * caller in a refusal. Throws {@link SecretEnvRefusedError}.
   */
  async agentSealPubkeyFor(sealId: `0x${string}`, owner: Address, what: string): Promise<`0x${string}`> {
    const { pubkey, onChain } = await this.verifiedAgentSeal(sealId);
    if (onChain) {
      let chainOwner: Address;
      try {
        chainOwner = (await this.ctx.publicClient.readContract({
          address: this.ctx.addresses.agenticID,
          abi: agenticIDAbi,
          functionName: 'ownerOf',
          args: [onChain.agentId],
        })) as Address;
      } catch (e) {
        throw new SecretEnvRefusedError('chain_read_failed', `${what}: ownerOf failed: ${errMsg(e)}`, { cause: e });
      }
      if (getAddress(chainOwner) !== getAddress(owner)) {
        throw new SecretEnvRefusedError(
          'owner_mismatch',
          `${what}: ${getAddress(owner)} is not the agent's on-chain owner (${getAddress(chainOwner)}); ` +
            'its container would refuse the secret',
        );
      }
    }
    return pubkey;
  }

  /** On-chain agentId + agentSeal of a minted agent; null before the mint
   *  (or when this client has no chain context, e.g. a bare AttestorClient
   *  in tests). A failed read throws: an unanswered check is not a pass. */
  private async onChainAgent(sealId: `0x${string}`): Promise<{ agentId: bigint; agentSeal: Address } | null> {
    const registry = this.ctx.addresses?.agenticID;
    if (!registry || !this.ctx.publicClient) return null;
    try {
      const agentId = (await this.ctx.publicClient.readContract({
        address: registry,
        abi: agenticIDAbi,
        functionName: 'getAgentIdBySealId',
        args: [sealId],
      })) as bigint;
      // 0 means "not minted" OR agent #0 (a valid canonical id): disambiguate.
      if (agentId === 0n) {
        const bound = (await this.ctx.publicClient.readContract({
          address: registry,
          abi: agenticIDAbi,
          functionName: 'isSealIdBound',
          args: [sealId],
        })) as boolean;
        if (!bound) return null;
      }
      const agentSeal = (await this.ctx.publicClient.readContract({
        address: registry,
        abi: agenticIDAbi,
        functionName: 'getAgentSeal',
        args: [agentId],
      })) as Address;
      return { agentId, agentSeal };
    } catch (e) {
      throw new SecretEnvRefusedError('chain_read_failed', `agentSeal chain check failed: ${errMsg(e)}`, { cause: e });
    }
  }

  /**
   * LEGACY(model-key): only the request copy of a key is sealed this way.
   *
   * A FRESH read of `GET /config` for the seal-or-not decision, so turning
   * the flag ON reaches long-lived clients on their next call. The other
   * direction is deliberately NOT symmetric: after this client (or machine)
   * has seen the scheme once, its absence throws `scheme_withdrawn` — see
   * the sticky pin below. Returns the scheme ('' when never seen and not
   * advertised); throws when /config cannot be read at all.
   */
  private async secretEnvScheme(): Promise<string> {
    const cfg = await this.attestorConfig({ fresh: true });
    // attestorConfig() answers {} when /config is unreachable. Reading that
    // as "unsupported" would put the key in clear in front of the wallet on
    // a transient error, so stop instead.
    if (Object.keys(cfg).length === 0) {
      throw new SecretEnvRefusedError(
        'config_unreadable',
        "cannot read the attestor's GET /config to decide how to deliver the key; retry, or pass secretEnv: 'plaintext' explicitly",
      );
    }
    const advertised = cfg.secret_env_scheme === SECRET_ENV_SCHEME;
    // Sticky pin: the seal-or-not decision rides an answer a relaying proxy
    // can edit, and for 'auto' a stripped `secret_env_scheme` is
    // indistinguishable from an old attestor — the one downgrade the sealing
    // is meant to prevent. So the scheme can appear but never disappear:
    // once this client (or, through `secretEnvPin`, this machine) has seen
    // it, its absence is a refusal, not a clear-text fallback. A deliberate
    // operator rollback is expressed by the caller as secretEnv: 'plaintext'.
    const url = this.baseUrl();
    if (advertised) {
      this.schemeSeen = true;
      await this.ctx.secretEnvPin?.record(url);
      return SECRET_ENV_SCHEME;
    }
    if (this.schemeSeen || (await this.ctx.secretEnvPin?.seen(url))) {
      throw new SecretEnvRefusedError(
        'scheme_withdrawn',
        `this attestor advertised secret_env_scheme=${SECRET_ENV_SCHEME} before but no longer does — ` +
          "a relaying proxy may be stripping it to force a clear-text key. Refusing to downgrade; " +
          "if the attestor really rolled the flag back, pass secretEnv: 'plaintext' explicitly",
      );
    }
    return '';
  }

  /** LEGACY(model-key): the scheme the request copy of a key needs. */
  private async requireSecretEnvScheme(what: string): Promise<void> {
    if (!(await this.secretEnvScheme())) throw schemeUnsupported(what);
  }

  /** LEGACY(model-key): env block for a sandbox create payload: the
   *  inference key (sealed or in clear, see {@link keyEnv}), and nothing
   *  else; without the request copy a create carries no env. Reasoning depth used to
   *  ride here as `SEAL_OWNER_THINKING`; it does not any more — the container
   *  reads `thinking` from the owner's settings document, which reaches it on
   *  EVERY boot (including a resume, which a create-time variable misses) and
   *  can be changed without a recreate. See {@link SettingsDoc}. */
  private async sandboxEnv(p: {
    image?: string;
    sealId?: `0x${string}`;
    apiKey?: string;
    provider?: string;
    sealedSecretEnv?: string;
    mode?: SecretEnvMode;
  }): Promise<Record<string, string>> {
    const env: Record<string, string> = {};
    if (p.apiKey || p.sealedSecretEnv !== undefined) {
      Object.assign(env, await this.keyEnv(p.apiKey, p.sealedSecretEnv, p.mode ?? 'auto', p.sealId, p.provider, p.image));
    }
    return env;
  }

  /**
   * LEGACY(model-key): the key sent with the request, for images that read
   * only that (the credential set is the main path; legacy/modelKey.ts).
   *
   * How the inference key rides the create payload (issue #166):
   *  - `sealedSecretEnv` (sealed elsewhere, e.g. by an integrator's server
   *    with {@link sealApiKey}): placed verbatim as `SEAL_SECRET_ENV`, only
   *    when the attestor advertises `secret_env_scheme`; there is no clear
   *    fallback, because there is no key here to fall back to;
   *  - `apiKey`, sealed here to the agent as `SEAL_SECRET_ENV` (see
   *    secretEnv.ts) when the agent already exists (`sealId`) and the
   *    attestor advertises `secret_env_scheme`, so the wallet prompt shows
   *    ciphertext only;
   *  - otherwise `apiKey` in clear as `API_KEY` (older attestors and images,
   *    and a one-shot `deploy`, whose agent does not exist when it signs),
   *    unless `mode` is `'sealed'`, which throws instead.
   * Once sealing is chosen, every error throws: nothing falls back to clear
   * text after the fact. Every throw is a {@link SecretEnvRefusedError}
   * raised before anything is signed.
   */
  private async keyEnv(
    apiKey: string | undefined,
    sealedSecretEnv: string | undefined,
    mode: SecretEnvMode,
    sealId?: `0x${string}`,
    provider = '0g-compute',
    image?: string,
  ): Promise<Record<string, string>> {
    assertSecretEnvMode(mode);
    const boundRoute = await this.credentialRoute(provider, image, sealId);
    if (boundRoute) {
      if (mode === 'plaintext') throw new SecretEnvRefusedError('provider_binding_unsupported', 'dynamic routes require sealed credentials');
      mode = 'sealed';
    }
    if (provider !== '0g-compute') {
      if (!sealId) throw new SecretEnvRefusedError('sealed_needs_agent', SEALED_NEEDS_AGENT);
      if (mode === 'plaintext') throw new SecretEnvRefusedError('provider_binding_unsupported', 'non-compute providers require a provider-bound sealed key');
      await this.assertProviderSupported(provider, { sealId, sealedImage: image });
      mode = 'sealed';
    }
    if (sealedSecretEnv !== undefined) {
      if (apiKey) {
        throw new SecretEnvRefusedError('conflicting_inputs', 'pass apiKey or sealedSecretEnv, not both');
      }
      if (mode === 'plaintext') {
        throw new SecretEnvRefusedError('conflicting_inputs', "sealedSecretEnv cannot be sent with secretEnv: 'plaintext'");
      }
      if (!sealId) throw new SecretEnvRefusedError('sealed_needs_agent', SEALED_NEEDS_AGENT);
      const value = checkSealedSecretEnv(sealedSecretEnv);
      await this.requireSecretEnvScheme('sealedSecretEnv');
      return { [SECRET_ENV_VAR]: value };
    }
    if (!apiKey) return {};
    if (mode === 'plaintext') return { API_KEY: apiKey };
    if (!sealId) {
      if (mode === 'sealed') throw new SecretEnvRefusedError('sealed_needs_agent', SEALED_NEEDS_AGENT);
      return { API_KEY: apiKey };
    }
    if (!(await this.secretEnvScheme())) {
      if (mode === 'sealed') throw schemeUnsupported("secretEnv 'sealed'");
      return { API_KEY: apiKey };
    }
    const { account } = requireWallet(this.ctx);
    const pubkey = await this.agentSealPubkey(sealId);
    return { [SECRET_ENV_VAR]: sealSecretEnv(pubkey, account.address, { API_KEY: apiKey }, boundRoute || provider !== '0g-compute' ? provider : undefined, boundRoute?.hash, boundRoute?.registry) };
  }

  /** Sandbox "create" envelope for deploy (relayed to the provider). */
  private async sandboxEnvelope(sandbox: NonNullable<DeployParams['sandbox']>, ttlSec: number, payFrom?: SandboxPayFrom) {
    assertMaxHourlyMicros(sandbox.maxHourlyMicros, 'deploy');
    const snapshot = await this.resolveSealedImage(sandbox.sealedImage);
    return this.signEnvelope(
      'create',
      sandbox.resourceId ?? '',
      await this.createPayload({
        snapshot,
        sealed: sandbox.sealed ?? true,
        // No sealId: the agent does not exist until /deploy answers.
        env: await this.sandboxEnv(deployRequestKey(sandbox)),
        way: payFrom ?? 'deposit',
        maxHourlyMicros: sandbox.maxHourlyMicros,
      }),
      ttlSec,
      undefined,
      payFrom,
    );
  }

  /**
   * Lifecycle op on a deployed agent's sandbox. `stop`/`start` act on the
   * existing container (resourceId = sandbox_id); `reset` is an
   * unconditional recreate (action="create", empty resource_id) that
   * preserves the on-chain identity and replaces only the container —
   * the way to force a fresh boot (e.g. after a new sealed image, or
   * stuck-state recovery). All are owner-signed; the attestor + sandbox
   * both re-verify.
   *
   * `start` and `reset` first read the agent's public deployment row. When
   * the agent has no settings document and is a clone or has provisioned
   * before ({@link needsDefaultSettings}), the boot would come up with no
   * model, so {@link DEFAULT_PERSONA_INFERENCE} is stored as its first
   * document (one more owner signature) before the envelope is signed. That
   * write comes after every check that can refuse the call, so a refused
   * call writes nothing; a document that already exists is never replaced.
   * Such an agent cannot be started on another `provider` until its settings
   * name one: the call refuses before anything is written or signed.
   */
  async lifecycle(
    op: 'stop' | 'start' | 'reset',
    params: {
      sealId: `0x${string}`;
      sandboxId?: string;
      /** Resolve the current mapping inside this request, without a second deployment read. */
      resolveSandbox?: boolean;
      /** The sealed runtime image name (0g-sandbox's own field is called
       *  `snapshot`; only relevant for a create). Explicit wins over the
       *  0g-harness image GET /config declares. */
      sealedImage?: string;
      /** LEGACY(model-key): the model key sent with the request, for images
       *  that read only that (`AgentApi` stores it in the credential set).
       *  Sealed to the agent when the attestor supports it (see `secretEnv`). */
      apiKey?: string;
      /** Credential provider; defaults to legacy compute. */
      provider?: string;
      /** The agent's credential set holds a model key for `provider`: a
       *  create without a key is not refused for it. */
      keyInCredentials?: boolean;
      /** Run once every check that can refuse has passed, before the first
       *  write or signature (the model key going into the credential set). */
      beforeWrite?: () => Promise<void>;
      prepareModelKey?: (create: boolean) => Promise<{ keyInCredentials: boolean; beforeWrite?: () => Promise<void> }>;
      operatorOptions?: Parameters<typeof assertOperatorComputeOptions>[0];
      /** LEGACY(model-key): the key already sealed to this agent (the value
       *  {@link sealApiKey} returned, e.g. on an integrator's server), in place
       *  of `apiKey`: signed verbatim as `SEAL_SECRET_ENV`, so the key never
       *  has to reach the signer. Requires the attestor to advertise
       *  `secret_env_scheme`. */
      sealedSecretEnv?: string;
      /** LEGACY(model-key): how `apiKey` travels; see {@link SecretEnvMode}. Default `'auto'`. */
      secretEnv?: SecretEnvMode;
      envelopeTtlSec?: number;
      /** Who pays for the sandbox this call creates or touches: `'0g-account'`
       *  or `'deposit'`. A start or stop of an existing sandbox follows the
       *  way it was bought on; naming the other way is refused before anything
       *  is signed (only a reset moves an agent). A create goes the way named
       *  here, else that of the sandbox it replaces, else the client's
       *  `payFrom`, else `'deposit'`. */
      payFrom?: SandboxPayFrom;
      maxHourlyMicros?: number;
    },
  ): Promise<void> {
    assertMaxHourlyMicros(params.maxHourlyMicros, op);
    if (holderSigns(this.ctx)) {
      requireDelegatedAgent(this.ctx, params.sealId, op);
      if (op === 'reset') throw new OwnerWalletRequiredError(SANDBOX_CREATE_WALLET_MESSAGE);
      requireDelegatedPermission(this.ctx, op === 'stop' ? 'stop' : 'start', op);
    }
    // Resolve identity and deployment once for this call. Never reuse a grant
    // across calls; API and worker still revalidate at their own boundaries.
    // With a broker configured, a stop (and any start of an existing sandbox)
    // also reads the row: the way the sandbox was bought on decides whom the
    // envelope is signed for. The read needs no signature.
    const withBroker = await this.brokerConfigured();
    const deploymentPurpose = op === 'stop' ? 'resolve the sandbox' : "check the agent's settings";
    const [authority, row] = await Promise.all([
      this.runtimeAuthority(params.sealId),
      op !== 'stop' || (params.resolveSandbox && !params.sandboxId) || withBroker
        ? this.deploymentRow(params.sealId, deploymentPurpose)
        : Promise.resolve(undefined),
    ]);
    const operator = !!authority.binding;
    if (operator) {
      assertOperatorComputeOptions(params);
      assertOperatorComputeOptions(params.operatorOptions ?? {});
    }
    const sandboxId = params.sandboxId ?? (params.resolveSandbox ? row?.sandbox_id as string | undefined : undefined);
    const create = op === 'reset' || (op === 'start' && !sandboxId);
    const keyPlan = operator ? undefined : await params.prepareModelKey?.(create);
    const keyInCredentials = keyPlan?.keyInCredentials ?? params.keyInCredentials;
    if (op === 'stop' && params.sandboxId && row?.sandbox_id && row.sandbox_id !== params.sandboxId) {
      throw new Error("the agent's sandbox has changed since it was read; read the agent again and retry");
    }
    const existingWay: SandboxPayFrom | null = row?.sandbox_id
      ? (wayOfDepositOrAccount(row.sandbox_way) ?? 'deposit')
      : null;
    if (!create && params.payFrom && existingWay && params.payFrom !== existingWay) {
      throw new SandboxSellerError(
        'wrong_seller',
        `this agent's sandbox is paid from the ${existingWay === '0g-account' ? '0G account' : 'sandbox deposit'}; only a reset moves an agent`,
      );
    }
    const way = create
      ? (params.payFrom ?? (op === 'reset' && existingWay ? existingWay : undefined) ?? this.ctx.payFrom ?? 'deposit')
      : (existingWay ?? params.payFrom ?? this.ctx.payFrom);
    if (way === '0g-account' && op !== 'stop') {
      const who = requestOwner(this.ctx);
      if (who) {
        const grantAction = create ? 'create' : 'start';
        const status = await this.accountGrantOf(who);
        if (status && !grantCoversAction(status, grantAction, Math.floor(Date.now() / 1000))) {
          throw new SandboxGrantMissingError(
            status.grantee ?? '',
            grantAction,
            `this wallet's grant on its 0G account names no ${grantAction}, or has ended — allow it again with ag.sandboxGrant.allow({ payFrom: '0g-account', actions, validUntil })`,
            '0g-account',
          );
        }
        // an answer that cannot be had lets the request through, as today
      }
    }
    const ttl = params.envelopeTtlSec ?? 180;
    if (create && holderSigns(this.ctx)) throw new OwnerWalletRequiredError(SANDBOX_CREATE_WALLET_MESSAGE);
    if (!create && !sandboxId) throw new Error(`${op}: sandboxId is required`);
    const requestKey = carriesRequestKey(params);
    if (create && !operator && params.provider && params.provider !== '0g-compute' && !requestKey && !keyInCredentials) {
      throw new SecretEnvRefusedError('invalid_input', `reset/start for ${params.provider} requires its API key`);
    }
    // Every boot a start or reset brings about is served the agent's settings
    // document, so an agent that would boot with no model gets the default
    // one stored first (see needsDefaultSettings). The row is read, and every
    // check below that can refuse runs, before anything is written or signed.
    let seed: { provider: string; model: string } | null = null;
    if (op !== 'stop') {
      seed = operator ? null : this.defaultSettingsFor(row!);
      if (seed && holderLacks(this.ctx, 'settings')) {
        throw new MissingPermissionError('settings', op, `${op}: agent ${params.sealId} has no settings document; the owner writes its settings first`);
      }
      if (seed && params.provider && params.provider !== seed.provider) {
        throw new Error(
          `${op}: agent ${params.sealId} has no settings document and could boot with no model; ` +
            `write its settings (provider ${params.provider} and a model) with setSettings first`,
        );
      }
    }
    let action: string = op;
    let resourceId = sandboxId ?? '';
    let payload: Record<string, unknown> = {};
    let framework = AGENT_FRAMEWORK;
    if (create) {
      const target = await this.createTarget(params.sealId, params.sealedImage, row);
      const snapshot = target.image;
      framework = target.framework;
      action = 'create';
      resourceId = '';
      payload = await this.createPayload({
        snapshot,
        // LEGACY(model-key): the request copy; a key in the set reaches the
        // container through /provision.
        ...(requestKey
          ? {
              env: await this.sandboxEnv({
                sealId: params.sealId,
                provider: params.provider,
                image: snapshot,
                apiKey: params.apiKey,
                sealedSecretEnv: params.sealedSecretEnv,
                mode: params.secretEnv,
              }),
            }
          : {}),
        way: way ?? 'deposit',
        maxHourlyMicros: params.maxHourlyMicros,
      });
    }
    if (!operator) {
      await params.beforeWrite?.();
      await keyPlan?.beforeWrite?.();
    }
    if (seed) {
      await storeDefaultSettings(
        { setSettings: (sealId, settings, opts) => this.setSettings({ sealId, settings, baseVersion: opts.baseVersion }) },
        params.sealId,
      );
    }
    const envelope = await this.signEnvelope(action, resourceId, payload, ttl, authority.binding, way);
    // A no-sandboxId `start` still POSTs /start; the attestor dispatches on the
    // envelope action (create → fresh provision, start → resume).
    const path = op === 'reset' ? '/reset' : `/${op}`;
    this.ahead.forget();
    const res = await fetch(`${this.baseUrl()}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...recordHeaders(this.ctx) },
      // A create names the framework the new container runs, which the
      // attestor records on the agent's row: an agent recorded on a retired
      // framework is converted at this boot (from an attestor before 0.6.0
      // it keeps its framework, createTarget).
      body: JSON.stringify({ seal_id: params.sealId, owner: authority.owner, sandbox_envelope: envelope, ...(create ? { framework } : {}) }),
    });
    if (!res.ok) throw await this.refusalOf(path, res, op);
  }

  // ── owner settings ──────────────────────────────────────────────────────
  // One document per agent, stored by the attestor as an OPAQUE blob and
  // applied by the container. Its rule, in BOTH directions, is "signed by the
  // agent's current ON-CHAIN owner" (read live at request time, the way
  // lifecycle_auth.rs does — an indexed column that lags would let a seller
  // keep reading and configuring an agent they already sold), and a write
  // additionally has to name the version it is replacing.

  /**
   * The agent's current settings document, as the attestor is holding it, plus
   * the version to write it back against. `settings: null` means the agent has
   * never been configured — not an error — and `version: 0` is exactly the
   * `baseVersion` such a first write takes.
   *
   * OWNER-SIGNED, like the write, and against the same LIVE on-chain owner:
   * the document is the owner's, it can name a private endpoint or a paid
   * model, and it is no more public than the wallet that authored it. It is
   * therefore NOT on the deployment row and NOT in any listing —
   * `GET /settings?seal_id=…` with an owner signature is the only way to read
   * it. The message is the write's minus the digest (there is no body), so it
   * ends at the base version, which a reader sends as 0.
   *
   * Requires a wallet.
   */
  async getSettings(sealId: `0x${string}`): Promise<{ settings: SettingsDoc | null; version: number }> {
    return this.ahead.read(`settings:${sealId.toLowerCase()}`, () => this.askSettings(sealId));
  }

  private async askSettings(sealId: `0x${string}`): Promise<{ settings: SettingsDoc | null; version: number }> {
    requireDelegatedAgent(this.ctx, sealId, 'getSettings');
    requireDelegatedPermission(this.ctx, 'settings', 'getSettings');
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const seal = sealId.toLowerCase() as `0x${string}`;
    const message = settingsAuthMessage(seal, Math.floor(Date.now() / 1000), 0);
    const signature = await walletClient.signMessage({ account, message });
    const res = await fetch(`${this.baseUrl()}/settings?seal_id=${seal}`, {
      headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...recordHeaders(this.ctx) },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      if (res.status === 401) {
        throw new Error(
          `getSettings: rejected (HTTP 401) — ${account.address} is not agent ${seal}'s current on-chain owner. ${text}`,
        );
      }
      throw new Error(`getSettings: /settings HTTP ${res.status} ${text}`);
    }
    return parseSettingsBody(await res.json());
  }

  /**
   * Write a new settings document (owner-signed, compare-and-swap).
   *
   * The wire contract, exactly:
   *   - body   `{"seal_id": "0x…", "base_version": <n>, "settings": <the document>}`
   *   - header `X-Auth-Message:   AgenticID.Settings.v1:0x<sealId>:<ts>:<base_version>:<sha256-hex>`
   *   - header `X-Auth-Signature: 0x<65-byte EIP-191 signature over that message>`
   *
   * `baseVersion` is the version {@link getSettings} returned before the edit
   * (0 = "there is no document yet"). The attestor refuses with HTTP 409 when
   * it no longer matches, which this method surfaces as
   * {@link SettingsConflictError} carrying the re-read document. It never
   * retries: a silent retry is precisely how the other writer's change
   * vanishes.
   *
   * The signature covers a DIGEST of the document rather than the document
   * itself — the signed statement rides a header, so it has to stay short and
   * ASCII. The digest and the body are produced from ONE serialization
   * ({@link canonicalSettings}, spliced into the body verbatim below): hashing
   * one string and sending another is how a correct signature turns into a
   * phantom "signer mismatch". The server side has to match that: hash the
   * RAW `settings` slice of the body it received (serde_json's `&RawValue`),
   * never a re-serialization of the parsed value — which is also the form
   * that keeps the blob opaque to it.
   *
   * Pass `onWarn` to run the advisory model check BEFORE signing — a model
   * absent from the 0G router catalog is reported, never blocked (a framework
   * built-in is legitimately absent, and the container is the real gate). Omit
   * it and no catalog request is made at all.
   */
  async setSettings(params: {
    sealId: `0x${string}`;
    settings: SettingsDoc;
    /** The version {@link getSettings} returned before this edit; 0 for a
     *  first write. A mismatch is an HTTP 409 → {@link SettingsConflictError}. */
    baseVersion: number;
    onWarn?: (warning: string) => void;
  }): Promise<{ version: number }> {
    requireDelegatedAgent(this.ctx, params.sealId, 'setSettings');
    requireDelegatedPermission(this.ctx, 'settings', 'setSettings');
    const { walletClient, account } = requireRequestSigner(this.ctx);
    // The container refuses any other level (Go settings.Levels, compared
    // case-insensitively); storing one would only fail the live push and
    // then reach the next boot.
    const thinking = params.settings.thinking as string | undefined;
    if (thinking !== undefined && thinking.trim() !== ''
      && !(THINKING_LEVELS as readonly string[]).includes(thinking.trim().toLowerCase())) {
      throw new Error(`setSettings: thinking must be one of ${THINKING_LEVELS.join('|')}, got "${thinking}"`);
    }
    const versionsProblem = versionPicksProblem(params.settings.versions);
    if (versionsProblem) throw new Error(`setSettings: ${versionsProblem}`);
    if (params.settings.provider) await this.assertProviderSupported(params.settings.provider, { sealId: params.sealId });
    if (params.onWarn) {
      for (const w of await modelAdvisory(params.settings, await this.providerDefinition(params.settings.provider ?? '0g-compute'))) params.onWarn(w);
    }
    // ONE serialization: hashed here, spliced into the body below.
    const canonical = canonicalSettings(params.settings);
    const sealId = params.sealId.toLowerCase() as `0x${string}`;
    // The body below is assembled by hand, so anything that is not a plain
    // integer here (undefined from a JS caller, a NaN from a bad parse) would
    // ship as invalid JSON under a signature that still verified. Refuse now.
    const base = Number(params.baseVersion);
    if (!Number.isSafeInteger(base) || base < 0) {
      throw new Error(
        `setSettings: baseVersion must be a non-negative integer (read it from getSettings), got ${String(params.baseVersion)}`,
      );
    }
    const message = settingsAuthMessage(
      sealId,
      Math.floor(Date.now() / 1000),
      base,
      await sha256Hex(canonical),
    );
    const signature = await walletClient.signMessage({ account, message });
    this.ahead.forget();
    const res = await fetch(`${this.baseUrl()}/settings`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        ...recordHeaders(this.ctx),
      },
      // Hand-assembled so the `settings` member is byte-for-byte the string
      // that was hashed. `JSON.stringify({seal_id, settings})` would re-encode
      // the document and put the digest one serializer quirk away from wrong.
      body: `{"seal_id":${JSON.stringify(sealId)},"base_version":${base},"settings":${canonical}}`,
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      if (res.status === 401) {
        throw new Error(
          `setSettings: rejected (HTTP 401) — ${account.address} is not agent ${sealId}'s current on-chain owner. ${text}`,
        );
      }
      if (res.status === 409) {
        // Re-read so the caller can SEE what it would have overwritten. The
        // read is the same owner-signed call, so it can fail on its own (a
        // transferred agent, a flaky attestor) — in that case fall back to the
        // version the refusal named, and say the document could not be read
        // rather than inventing one.
        const live = await this.getSettings(sealId).catch(() => null);
        throw new SettingsConflictError({
          sealId,
          baseVersion: base,
          currentVersion: live?.version ?? versionInBody(text),
          current: live?.settings ?? null,
          detail: live ? undefined : `could not re-read the current document: ${text.slice(0, 200)}`,
        });
      }
      throw httpRefusal('/settings', res.status, text);
    }
    const body = (await res.json()) as { version?: number | string };
    return { version: Number(body.version ?? 0) };
  }

  /**
   * Soft-retry a stuck deployment (owner-signed) instead of redeploying —
   * which would orphan an already-minted identity. The attestor re-runs every
   * failed idempotent stage (storage upload from persisted ciphertext, mint
   * receipt re-fetch, setAgentURI, …) against the SAME seal_id.
   *
   * Every retry carries the same owner-signed "create" envelope reset uses
   * (optionally with `sealedImage`); the attestor refuses a retry without
   * it. When the container failed or was stopped, the worker continues past
   * the idempotent stages into container creation with that envelope; the
   * container takes the model key from the credential set at its boot.
   * LEGACY(model-key): `apiKey` / `sealedSecretEnv` also ride the request.
   */
  async retry(params: {
    sealId: `0x${string}`;
    sealedImage?: string;
    /** LEGACY(model-key): the model key sent with the request; see
     *  {@link lifecycle}'s `apiKey`. */
    apiKey?: string;
    provider?: string;
    /** LEGACY(model-key): in place of `apiKey`, the key already sealed to
     *  this agent; see {@link lifecycle}'s `sealedSecretEnv`. */
    sealedSecretEnv?: string;
    /** LEGACY(model-key): how `apiKey` travels; see {@link SecretEnvMode}. Default `'auto'`. */
    secretEnv?: SecretEnvMode;
    /** As for {@link lifecycle}: the credential set holds the provider's
     *  model key, so a provider other than 0g-compute needs no `apiKey`. */
    keyInCredentials?: boolean;
    /** As for {@link lifecycle}: run before the first write or signature. */
    beforeWrite?: () => Promise<void>;
    envelopeTtlSec?: number;
    /** As for {@link lifecycle}: who pays for the sandbox this retry creates. */
    payFrom?: SandboxPayFrom;
    maxHourlyMicros?: number;
  }): Promise<void> {
    assertMaxHourlyMicros(params.maxHourlyMicros, 'retry');
    if (this.ctx.delegation && !this.ctx.walletClient) {
      throw new OwnerWalletRequiredError('retry is owner-only: it re-runs the owner-signed deployment stages');
    }
    const requestKey = carriesRequestKey(params);
    if (params.provider && params.provider !== '0g-compute' && !requestKey && !params.keyInCredentials) {
      throw new SecretEnvRefusedError('invalid_input', `retry for ${params.provider} requires its API key`);
    }
    const { account } = requireWallet(this.ctx);
    const body: Record<string, unknown> = { seal_id: params.sealId, owner: account.address };
    const { image: snapshot } = await this.createTarget(params.sealId, params.sealedImage);
    const row = await this.brokerConfigured() ? await this.deploymentRow(params.sealId, 'learn the way of its sandbox') : undefined;
    const replacedWay = row?.sandbox_id ? (wayOfDepositOrAccount(row.sandbox_way) ?? 'deposit') : null;
    const way = params.payFrom ?? replacedWay ?? this.ctx.payFrom ?? 'deposit';
    // LEGACY(model-key): the request copy; a key in the set reaches the
    // container through /provision.
    const env = requestKey
      ? await this.sandboxEnv({
          sealId: params.sealId,
          provider: params.provider,
          image: snapshot,
          apiKey: params.apiKey,
          sealedSecretEnv: params.sealedSecretEnv,
          mode: params.secretEnv,
        })
      : undefined;
    await params.beforeWrite?.();
    body.sandbox_envelope = await this.signEnvelope(
      'create',
      '',
      await this.createPayload({ snapshot, ...(env ? { env } : {}), way, maxHourlyMicros: params.maxHourlyMicros }),
      params.envelopeTtlSec ?? 180,
      undefined,
      way,
    );
    this.ahead.forget();
    const res = await fetch(`${this.baseUrl()}/retry`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw await this.refusalOf('/retry', res, 'create');
  }

  /**
   * Deploy a new agent. The connected wallet is the owner. Returns the new
   * agent's identity; it drives storage → mint → setAgentURI and (given the
   * sandbox envelope) brings a container online.
   */
  async deploy(params: DeployParams): Promise<DeployCloneResponse> {
    assertMaxHourlyMicros(params.sandbox?.maxHourlyMicros, 'deploy');
    const { walletClient, account } = requireWallet(this.ctx);
    // Fail before the first signature: a one-shot deploy signs its create
    // envelope before the agent exists, so it can never seal the key.
    assertSecretEnvMode(params.sandbox?.secretEnv);
    const provider = deployProvider(params);
    await this.providerDefinition(provider, { maxAgeMs: PROVIDERS_STAND_MS });
    if (params.sandbox && provider !== '0g-compute') throw new SecretEnvRefusedError('sealed_needs_agent', SEALED_NEEDS_AGENT);
    if (params.sandbox?.apiKey && params.sandbox.secretEnv === 'sealed') {
      throw new SecretEnvRefusedError('sealed_needs_agent', SEALED_NEEDS_AGENT);
    }
    const deployWay = params.sandbox?.payFrom ?? this.ctx.payFrom ?? 'deposit';
    let sandbox = params.sandbox;
    if (params.sandbox && deployWay === '0g-account') {
      const ttl = params.envelopeTtlSec ?? 180;
      if (ttl > 300) {
        throw new Error(`envelopeTtlSec above 300 is refused when the 0G account pays: the attestor takes no longer one (got ${ttl})`);
      }
      await this.accountSeller();
      const snapshot = await this.resolveSealedImage(params.sandbox.sealedImage);
      const limit = await this.createMaxHourly(snapshot, params.sandbox.maxHourlyMicros);
      sandbox = { ...params.sandbox, sealedImage: snapshot, maxHourlyMicros: limit };
    }
    const owner = account.address;
    const idempotencyKey = params.idempotencyKey ?? `sdk-${randHex(16)}`;
    const source = params.iData?.length
      ? params.iData
      : defaultIData({
          name: params.name,
          description: params.description,
          inference: params.inference,
        });
    const iData = source.map((d) => ({ role: d.role, plaintext: d.plaintext, extra: d.extra ?? {} }));
    // LEGACY(framework-migration): sealed reads a framework entry to convert
    // an agent minted on a retired framework and refuses to boot one naming
    // any other, so an iData naming another framework is refused before
    // anything is signed.
    const bound = iDataFramework(iData);
    if (bound !== undefined && bound !== AGENT_FRAMEWORK) {
      throw new Error(`the iData's framework entry names ${bound ? `"${bound}"` : 'no framework'}; every agent runs on ${AGENT_FRAMEWORK}`);
    }

    // Owner canonical — must match CanonicalDeploy (order is irrelevant; the
    // attestor deserializes then re-checks each field).
    const awaitCredentials = !!(params.awaitCredentials && params.sandbox);
    const awaitStorageCard = !!(params.awaitStorageCard && params.sandbox);
    const canonical = JSON.stringify({
      domain: DEPLOY_DOMAIN,
      idempotency_key: idempotencyKey,
      owner,
      name: params.name,
      description: params.description,
      image: params.image ?? null,
      i_data: iData,
      ...(awaitCredentials ? { await_credentials: true } : {}),
      ...(awaitStorageCard ? { await_storage_card: true } : {}),
    });
    const ownerSig = await walletClient.signMessage({ account, message: canonical });
    // Provision only when a sandbox is given; omit it → mint-only deploy
    // (attestor mints, no container — the agent lands Offline).
    const sandbox_envelope = sandbox
      ? await this.sandboxEnvelope(sandbox, params.envelopeTtlSec ?? 180, sandbox.payFrom ?? this.ctx.payFrom ?? 'deposit')
      : undefined;

    return this.post('/deploy', {
      idempotency_key: idempotencyKey,
      owner,
      owner_signature: ownerSig,
      owner_signed_message_b64: b64encode(canonical),
      name: params.name,
      description: params.description,
      image: params.image ?? null,
      i_data: iData,
      ...(sandbox_envelope ? { sandbox_envelope } : {}),
      ...(awaitCredentials ? { await_credentials: true } : {}),
      ...(awaitStorageCard ? { await_storage_card: true } : {}),
    });
  }

  /**
   * Clone `sourceAgentId` to `targetOwner`. Lands Offline for the target owner.
   *
   * Owner mode (default): the connected wallet must be the current on-chain
   * owner of the source. Contract mode (`authorization`): the connected
   * wallet is the BUYER — it signs a `AgenticID.CloneContract.v1` intent, and
   * the source owner's on-chain authorizer decides. The intent signature is
   * transported by the marketplace backend verbatim (relayer can submit, not
   * alter).
   */
  /** CloneGate address, required for contract-mode clones. */
  private cloneGateAddr(): `0x${string}` {
    const a = this.ctx.addresses.cloneGate;
    if (!a || a === '0x0000000000000000000000000000000000000000') {
      throw new Error(
        'contract-mode clone requires a CloneGate in this environment ' +
        '(the attestor /config reports no clone_gate_addr)',
      );
    }
    return a;
  }

  async clone(params: CloneParams): Promise<DeployCloneResponse> {
    const { walletClient, account } = requireWallet(this.ctx);
    if (params.sourceAgentId > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('sourceAgentId too large for JSON number encoding');
    }
    if (params.authorization && params.targetOwner.toLowerCase() !== account.address.toLowerCase()) {
      throw new Error(
        'contract mode requires the connected wallet to be targetOwner ' +
          '(the buyer signs the intent)',
      );
    }
    const idempotencyKey = params.idempotencyKey ?? `sdk-${randHex(16)}`;
    // Contract mode: the intent signs the full policy context — the auth
    // data hash and the authorizer it will be evaluated under (review #145:
    // otherwise one signed intent replayable under N auth-data variants, or
    // across a policy rotation, each a fresh buyer-billed clone).
    let authDataKeccak: `0x${string}` | undefined;
    let authorizer: Address | undefined;
    if (params.authorization) {
      authDataKeccak = keccak256(params.authorization.authData);
      authorizer = params.authorization.authorizer
        ?? (await this.ctx.publicClient.readContract({
          address: this.cloneGateAddr(),
          abi: cloneGateAbi,
          functionName: 'cloneAuthorizerOf',
          args: [params.sourceAgentId],
        }) as Address);
      if (authorizer === '0x0000000000000000000000000000000000000000') {
        throw new Error(
          'contract mode requires the source to have a clone authorizer configured ' +
            '(owner must call setCloneAuthorizer)',
        );
      }
    }
    const domain = params.authorization ? CLONE_CONTRACT_DOMAIN : CLONE_DOMAIN;
    const canonical = JSON.stringify({
      domain,
      idempotency_key: idempotencyKey,
      source_agent_id: Number(params.sourceAgentId),
      target_owner: params.targetOwner,
      ...(params.authorization
        ? { auth_data_keccak: authDataKeccak, authorizer }
        : {}),
    });
    const signature = await walletClient.signMessage({ account, message: canonical });
    const common = {
      idempotency_key: idempotencyKey,
      source_agent_id: Number(params.sourceAgentId),
      target_owner: params.targetOwner,
    };
    if (params.authorization) {
      return this.post('/clone', {
        ...common,
        authorization: {
          mode: 'contract',
          intent_signature: signature,
          intent_signed_message_b64: b64encode(canonical),
          auth_data: params.authorization.authData,
        },
      });
    }
    return this.post('/clone', {
      ...common,
      owner_signature: signature,
      owner_signed_message_b64: b64encode(canonical),
    });
  }

  // Transient-retry wrapper for the mint-driving POSTs (/deploy, /clone).
  // Safe to retry because the SAME body carries the SAME idempotency_key, so
  // the attestor dedupes server-side (a retry after a dropped response returns
  // the existing agent, never a duplicate). We retry connection-level failures
  // (reset / timeout — fetch rejects) and 5xx; a 4xx is a client/business
  // rejection where retrying can't help, so it throws immediately.
  private async post(path: string, body: unknown): Promise<DeployCloneResponse> {
    this.ahead.forget();
    const payload = JSON.stringify(body);
    const ATTEMPTS = 3;
    let lastErr: unknown;
    for (let i = 0; i < ATTEMPTS; i++) {
      if (i > 0) await new Promise((r) => setTimeout(r, 500 * 2 ** (i - 1))); // 0.5s, 1s
      let res: Response;
      try {
        res = await fetch(`${this.baseUrl()}${path}`, {
          method: 'POST',
          // X-Agentic-Client: the caller SDK/CLI version - lets the
          // attestor request logs show the client-version spread, pairing
          // with /config cli_latest on the advertise side.
          headers: { 'content-type': 'application/json', 'x-agentic-client': `sdk/${SDK_VERSION}` },
          body: payload,
        });
      } catch (e) {
        lastErr = e; // connection-level failure — transient, retry
        continue;
      }
      if (res.ok) return (await res.json()) as DeployCloneResponse;
      const refusal = await this.refusalOf(path, res, 'create');
      if (res.status < 500) throw refusal; // 4xx — client/business error, retry won't help
      lastErr = refusal; // 5xx — server transient, retry
    }
    throw lastErr;
  }

  /** The error of a signed request the attestor answered with a refusal. A
   *  4xx also drops the /config this client keeps: the envelope named the
   *  seller from there, and the next one is signed for whom it names then. */
  private async refusalOf(path: string, res: Response, op: SandboxGrantMissingError['action']): Promise<Error> {
    const text = await res.text().catch(() => '');
    const grantee = (await this.attestorConfig()).sandbox_grantee ?? '';
    if (res.status < 500) this.config.forgetConfig();
    const typed = accountAnswerOf(res.status, text, (action, payFrom, message) =>
      new SandboxGrantMissingError(grantee, (action ?? op) as SandboxGrantMissingError['action'], message, payFrom));
    if (typed) return typed;
    if (res.status === 409 && sandboxGrantMissingRefusal(text)) return new SandboxGrantMissingError(grantee, op, text);
    return httpRefusal(path, res.status, text);
  }
}
