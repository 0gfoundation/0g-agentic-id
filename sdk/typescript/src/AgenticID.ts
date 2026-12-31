import { modelsForProvider, type InferenceProvider } from './Providers';
/**
 * @file AgenticID.ts
 * @description The single entry point. Construct once with rpc + addresses (+
 * attestorUrl + signer), then use the agent/reputation namespaces and admin operations:
 *   - `agent`      — lifecycle (deploy / clone / transfer), reads, agent-seal gas top-up
 *   - `reputation` — serve-proof capture/verify + on-chain feedback
 *   - `admin`      — attestor-wide provider publication, authorized by its Tapp owner
 *
 * plus top-level ops that don't belong to a single agent: `ack` / `ackStatus`
 * (acknowledge the TEE trust-root component set) and `deposit` / `getBalance`
 * (prepaid sandbox balance).
 *
 * Backends (AgenticID / Reputation / TappRegistry / SandboxServing contracts +
 * attestor HTTP) are hidden behind the facade.
 *
 * @example
 * ```typescript
 * import { AgentDNA } from '@0gfoundation/0g-agentdna';
 * const ag = new AgentDNA({ addresses, account });  // addresses from DEPLOYMENT.md §6 / your config
 * await ag.agent.transferFrom(from, to, 33n);
 * const { proof } = await ag.reputation.capture(() => fetch(`${url}/chat`, ...));
 * await ag.ack();
 * ```
 */

import { plainText } from './AgentClient';
import { aheadOf } from './Ahead';
import { RowWatch } from './RowWatch';
import type { Address, Hash, Hex, TransactionReceipt, WriteContractReturnType } from 'viem';
import { encodeFunctionData } from 'viem';
import { RECEIPT_WAIT, ZERO_G_TESTNET, ZERO_G_MAINNET } from './constants';
import { AgenticIDClient, type IntelligentDataResult } from './AgenticIDClient';
import { ReputationClient } from './ReputationClient';
import { SandboxClient } from './SandboxClient';
import { SandboxGrantMissingError, grantCoversAction } from './SandboxGrant';
import { AttestorClient, deployProvider, PROVIDERS_STAND_MS, type CloneParams, type DeployParams, type DeployCloneResponse, type ProviderRead } from './AttestorClient';
import { CredentialsApi, CREDENTIAL_SETS_WALLET_MESSAGE, checkModelKeyInput, type SealedModelKey } from './Credentials';
import { requestKey, requestOnly, storeAfterMint } from './legacy/modelKey';
import { sha256Hex, type SettingsDoc } from './Settings';
import { SecretEnvRefusedError, type SecretEnvMode } from './secretEnv';
import { assertOperatorComputeOptions, type OperatorOptions, type OperatorState } from './Operators';
import { ServeSession, captureProof, proofFromResponse, parseServeProofHeader, taskRevealOf, type TaskExchange } from './ServeSession';
import { taskHashOf } from './taskHash';
import { AgentStorage, storageOfRow } from './AgentStorage';
import { listedHashes, trustRegistryOf } from './TrustRegistry';
import { mergeStatusOf, mergedRoleHashes, upstreamDigest, upstreamRecordOf, type MergeStatus, type UpstreamInfo } from './UpstreamMerge';
import { SEALED_TAG_PERMISSIONS, type DelegationRecord, type ListedDelegation } from './Delegations';
import type { StoredLogin } from './DelegationLogin';
import { agentMigrationOf, fetchReleases, type AgentMigration, type ReleaseNotice } from './Releases';
import {
  buildCtx, OwnerWalletRequiredError, holderSigns, recordHeaders, requestOwner, requestSigner, requestSignerAddress, requireDelegatedAgent,
  requireDelegatedPermission, requireWallet, requireRequestSigner, type AgenticIDConfig, type Ctx,
} from './context';
import { makeAgentClient, type AgentClient, type AgentIdentity, type AgentServiceEntry, type AgentRoute } from './AgentClient';
import type {
  ServeProof, GiveFeedbackParams, GiveFeedbackResult, AppendResponseParams,
  ReadAllFeedbackParams, GetSummaryParams, Feedback, FeedbackSummary, ServeData,
  ServeLayers, TaskReveal, SignatureRecord,
} from './types';

const ZERO = '0x0000000000000000000000000000000000000000';

export interface KnownAgent {
  url: string;
  sealId?: Hash;
  agentSeal?: Address;
}

class UnprovenHelloError extends Error {}

interface AgentSurface {
  services: AgentServiceEntry[];
  routes: AgentRoute[];
  agentId?: bigint;
}

/**
 * The agentId for a URL-form handle (`client` / `authenticate`): the one
 * `/hello`'s X-Agent-Proof envelope carries, or the caller's hint when the
 * envelope is absent. A hint that contradicts a signed `/hello` is refused.
 * The caller still binds the result to the URL on chain (#62).
 */
function urlAgentId(op: string, base: string, discovered: bigint | undefined, hint: bigint | undefined): bigint | undefined {
  if (hint === undefined) return discovered;
  if (discovered !== undefined && discovered !== hint) {
    throw new Error(`${op}: ${base}/hello is signed as agent ${discovered}, not the expected agent ${hint} — refusing to connect`);
  }
  return hint;
}

function assertSealBound(seal: Address, op: string): void {
  if (seal === ZERO) {
    throw new Error(`${op}: non-seal-bound agents are not supported yet (would go through iTransferFrom/iCloneFrom)`);
  }
}

/** How often a wait looks at the agent's record. */
const LOOK_MS = 1_000;

const until = (at: number): Promise<void> => new Promise((r) => setTimeout(r, Math.max(0, at - Date.now())));

type DeploymentListRow = Awaited<ReturnType<AgentApi['listDeployments']>>[number];

function stopMarkOf(row: Record<string, unknown> | null): { phase: string | null; lastProvisionError: string | null; lastProvisionErrorAt: string | null } | null {
  if (!row) return null;
  const words = (v: unknown): string | null => (typeof v === 'string' ? v : null);
  return {
    phase: words(row.phase),
    lastProvisionError: words(row.last_provision_error),
    lastProvisionErrorAt: words(row.last_provision_error_at),
  };
}

/** waitForMint tuning shared by the deploy/clone `wait` option. */
type WaitMintOpts = { timeoutMs?: number; pollIntervalMs?: number; preflight?: boolean };

/** 0.1 OG — the sandbox-balance floor deploys are gated on (attestor + console use the same). */
export const MIN_SANDBOX_BALANCE_WEI = 10n ** 17n;
/**
 * How long `deploy()` / `clone()` blocks before returning, in phase order:
 *   - omit       → return on **acceptance** ({@link DeployAccepted});
 *   - `'minted'` → also block on the on-chain **mint** (adds `agentId`);
 *   - `'running'`→ also block on **provision** (adds the reachable `url`).
 */
export type WaitLevel = 'minted' | 'running';

/**
 * Options of a start, reset or retry that creates a container. `apiKey` is
 * the agent's model key for `provider`: stored in its credential set and,
 * for older images, sent with the request (legacy/modelKey.ts).
 */
export interface ModelKeyLifecycleOpts {
  /** The provider `apiKey` is for. Without one the key is the 0g-compute key
   *  (`model.0g-compute`), whatever the agent's settings name: pass the
   *  provider for any other provider's key. A `sealedModelKey` names its own. */
  provider?: string;
  sealedImage?: string;
  apiKey?: string;
  /** The model key sealed for this owner on an integrator's server
   *  (`credentials.sealModelKey`), in place of `apiKey`: stored in the set as
   *  it is, so the signer never has the key. Its provider is the request's. */
  sealedModelKey?: SealedModelKey;
  /** LEGACY(model-key): `sealApiKey`'s output, sent with this request only
   *  and never stored; use `sealedModelKey`. */
  sealedSecretEnv?: string;
  /** LEGACY(model-key): how `apiKey` travels with the request; see {@link SecretEnvMode}. */
  secretEnv?: SecretEnvMode;
  /** LEGACY(model-key): the credential set already holds the key: send it with the request only (older images). */
  keepStoredModelKey?: boolean;
  /** Told when the key could not be stored in the credential set (it still goes with the request). */
  onWarn?: (warning: string) => void;
  /** Who pays for the sandbox this call creates or touches:
   *  `'0g-account'` or `'deposit'`. See
   *  {@link import("./context").AgenticIDConfig.payFrom}. */
  payFrom?: import('./context').SandboxPayFrom;
  maxHourlyMicros?: number;
}

/**
 * Facade-normalized deploy/clone acceptance — camelCase like every other
 * SDK return (the attestor's wire JSON speaks snake_case; the mapping
 * happens here so callers never see mixed casing).
 */
export interface DeployAccepted {
  sealId: Hash;
  agentSealAddr: Address;
  /** A key given went into the agent's credential set (`deploy`). False: an
   *  attestor from before sets were taken before the mint; it goes in once
   *  minted (a wait level, or the caller with `credentials.setModelKey`). */
  modelKeyStored?: boolean;
  stagesBefore?: DeploymentStages;
}
/** deploy/clone result once the background mint is awaited (`wait: 'minted'`). */
type MintedResponse = DeployAccepted & { agentId: bigint };
/** deploy/clone result once the container is up (`wait: 'running'`) — adds the
 *  reachable base url, which `wait: 'minted'` (mint-only) does not have yet. */
type RunningResponse = MintedResponse & { url: string };

function acceptedOf(res: DeployCloneResponse): DeployAccepted {
  return { sealId: res.seal_id, agentSealAddr: res.agent_seal_addr };
}

/** Agent lifecycle (deploy / clone / transfer) + reads. Seal-bound today; the
 *  seal branch is reserved for non-seal agents. */
/**
 * What an agent's current container last reported to the attestor
 * (`POST /status`), as carried on its deployment row. `level` is `starting`,
 * `running`, `warning`, `error` or `stopping`; `reason` is the container's
 * explanation for a `warning` / `error` / `stopping` report, null when it gave
 * none; `at` is when the attestor accepted the report (ISO 8601).
 */
export interface ContainerStatus {
  level: string;
  reason: string | null;
  at: string;
}

/** Read a row's `container_status`; null when absent or malformed. */
function containerStatusOf(raw: unknown): ContainerStatus | null {
  const s = raw as { level?: unknown; reason?: unknown; at?: unknown } | null | undefined;
  if (!s || typeof s !== 'object' || typeof s.level !== 'string') return null;
  return {
    level: s.level,
    reason: typeof s.reason === 'string' ? s.reason : null,
    at: typeof s.at === 'string' ? s.at : '',
  };
}

export type DeploymentStageRead = { state: string; at?: string; reason?: string };
export type DeploymentStages = Partial<Record<'storage' | 'mint' | 'container', DeploymentStageRead>> & {
  sandboxId?: string;
  lastProvisionError?: string | null;
  lastProvisionErrorAt?: string | null;
};

export type LastRefused = { request: 'start' | 'stop' | 'reset'; reason: string; at: string };

function lastRefusedOf(raw: Record<string, unknown>): LastRefused | null {
  const text = raw.last_provision_error;
  const errAt = raw.last_provision_error_at;
  if (typeof text !== 'string' || typeof errAt !== 'string' || !errAt) return null;
  for (const request of ['start', 'stop', 'reset'] as const) {
    const tag = `${request} refused: `;
    if (!text.startsWith(tag)) continue;
    const stageAt = Date.parse((raw.container_stage as { at?: string } | undefined)?.at ?? '');
    const refusedAt = Date.parse(errAt);
    if (Number.isFinite(stageAt) && Number.isFinite(refusedAt) && refusedAt < stageAt) return null;
    return { request, reason: text.slice(tag.length), at: errAt };
  }
  return null;
}

function freshRefusalOf(stages: DeploymentStages, before: DeploymentStages | undefined, kinds: readonly ('start' | 'reset')[]): { request: 'start' | 'reset'; reason: string } | null {
  const text = stages.lastProvisionError;
  const at = stages.lastProvisionErrorAt;
  if (typeof text !== 'string' || typeof at !== 'string' || !at) return null;
  if (at === before?.lastProvisionErrorAt) return null;
  for (const request of kinds) {
    const tag = `${request} refused: `;
    if (text.startsWith(tag)) return { request, reason: text.slice(tag.length) };
  }
  return null;
}

/** The placement of a sandbox bought on the account way, as an owner-tier
 *  row carries it: the paying wallet, the provider app the broker placed it
 *  with, and the public address of each exposed port. null on the deposit
 *  way. */
export interface SandboxPlacement {
  payer: Address;
  providerAppId: string;
  previewUrls: Record<string, string>;
  hourlyMicros: number | null;
  stoppedHourlyMicros: number | null;
}

export class StagesUnreadableError extends Error {
  readonly code = 'stages_unreadable';
  constructor() {
    super("Can't read the agent's state right now — try again.");
  }
}

/** How long waitForMint goes on once the container has failed: the mint runs beside it and mostly still lands. */
const MINT_AFTER_CONTAINER_MS = 60_000;

function freshFailedStage(
  stages: DeploymentStages, before: DeploymentStages, names: ReadonlyArray<'storage' | 'mint' | 'container'> = ['storage', 'mint', 'container'],
): string | null {
  for (const name of names) {
    const s = stages[name];
    if (!s || s.state !== 'failed') continue;
    if (s.at !== before[name]?.at) return s.reason ?? null;
  }
  return null;
}

export class RequestRefusedError extends Error {
  readonly request: 'start' | 'stop' | 'reset';
  readonly reason: string;
  constructor(request: 'start' | 'stop' | 'reset', reason: string) {
    super(`${request} refused: ${reason}`);
    this.name = 'RequestRefusedError';
    this.request = request;
    this.reason = reason;
  }
}

export class StopRefusedError extends RequestRefusedError {
  constructor(reason: string) {
    super('stop', reason);
    this.name = 'StopRefusedError';
  }
}

export class StopWaitCancelledError extends Error {
  constructor() {
    super('the wait for the stop was ended; the stop itself continues server-side');
    this.name = 'StopWaitCancelledError';
  }
}

export class StopTimedOutError extends Error {
  constructor(timeoutMs: number) {
    super(`the agent has not stopped yet: it still runs and is still paid for after ${Math.round(timeoutMs / 1000)}s`);
    this.name = 'StopTimedOutError';
  }
}

export class AgentApi {
  private readonly id: AgenticIDClient;
  private readonly attestor: AttestorClient;
  private readonly infra: SandboxClient;
  private readonly ctx: Ctx;
  private readonly credentials: CredentialsApi;
  private readonly agentAuth = new Map<string, { token?: string; mint?: Promise<string> }>();
  constructor(ctx: Ctx, initialConfig?: import('./context').AttestorPublicConfig, credentials?: CredentialsApi, attestor?: AttestorClient) {
    this.ctx = ctx;
    this.id = new AgenticIDClient(ctx);
    this.attestor = attestor ?? new AttestorClient(ctx, initialConfig);
    this.infra = new SandboxClient(ctx);
    this.credentials = credentials ?? new CredentialsApi(ctx, this.attestor);
  }

  /**
   * A model key given to start/reset/retry goes into the agent's credential
   * set as `model.<provider>`, stored once every check of the request has
   * passed and before it is sent (`beforeWrite`), so the new container boots
   * with it. (It also rides the request for older images: legacy/modelKey.ts.)
   *
   * The provider is the request's (0g-compute when none is given), or the
   * sealed key's. `keyInCredentials`: the set holds a key for the provider,
   * or is about to, so a create without one in the request is not refused;
   * the key a running container got with its own create does not count, as
   * the new container will not have it. `create`: the request opens a new
   * container; without one the set is not asked.
   */
  private async modelKeyPlan(sealId: Hash, opts: ModelKeyLifecycleOpts, { ownerResolved = false, create = true } = {}): Promise<{ keyInCredentials: boolean; beforeWrite?: () => Promise<void> }> {
    if (holderSigns(this.ctx) && opts.keepStoredModelKey !== true && (opts.apiKey !== undefined || opts.sealedModelKey !== undefined)) {
      throw new OwnerWalletRequiredError(CREDENTIAL_SETS_WALLET_MESSAGE);
    }
    if (!ownerResolved && await this.attestor.isRuntimeOperator(sealId)) {
      assertOperatorComputeOptions(opts);
      return { keyInCredentials: true };
    }
    const sealed = opts.sealedModelKey;
    if (sealed && opts.apiKey) throw new SecretEnvRefusedError('conflicting_inputs', 'pass apiKey or sealedModelKey, not both');
    if (sealed && opts.provider && opts.provider !== sealed.provider) {
      throw new SecretEnvRefusedError('conflicting_inputs', `the sealed model key is for ${sealed.provider}, not ${opts.provider}`);
    }
    const provider = sealed?.provider ?? opts.provider ?? '0g-compute';
    const key = sealed ?? opts.apiKey;
    if (key) {
      if (requestOnly(opts)) {
        // LEGACY(model-key): the key goes with the request only, so it needs
        // a request copy.
        if (sealed && !sealed.secretEnv) {
          throw new SecretEnvRefusedError('conflicting_inputs', 'keepStoredModelKey sends the key with the request only, and this sealed model key has no request copy (secretEnv)');
        }
        return { keyInCredentials: false };
      }
      // A sealed key with no request copy reaches the container only through
      // the set: storing it must not fail quietly.
      const required = !!sealed && !sealed.secretEnv;
      return { keyInCredentials: required, beforeWrite: async () => { await this.storeModelKey(sealId, provider, key, { onWarn: opts.onWarn, required }); } };
    }
    if (provider === '0g-compute' || !create) return { keyInCredentials: false };
    const cur = await this.credentials.get(sealId).catch((e: { httpStatus?: number }) => {
      if (e.httpStatus === 404) return undefined;
      throw e;
    });
    return { keyInCredentials: !!cur?.definitions.some((d) => d.inference?.provider === provider) };
  }

  /**
   * Store a model key in the set; whether it went in. A refusal is reported,
   * not thrown, when the key still goes with the request; `required`: thrown.
   * `newAgent`: see {@link CredentialsApi.setModelKey}. `sealedTo` hears the
   * agentSeal address a key given in clear was sealed to.
   */
  private async storeModelKey(
    sealId: Hash,
    provider: string,
    key: string | SealedModelKey,
    opts: { onWarn?: (warning: string) => void; required?: boolean; newAgent?: boolean; sealedTo?: (address: Address) => void } = {},
  ): Promise<boolean> {
    try {
      const stored = await this.credentials.setModelKey(sealId, provider, key, { push: false, newAgent: opts.newAgent });
      if (stored.sealedTo) opts.sealedTo?.(stored.sealedTo);
      return true;
    } catch (e) {
      if (opts.required) throw e;
      opts.onWarn?.(`the model key was not stored in the agent's credential set (${e instanceof Error ? e.message : String(e)}); this boot gets it with the request only`);
      return false;
    }
  }

  /** After a deploy's mint: the key stored before it was sealed to the agentSeal key now on chain. */
  private async checkSealedTo(agentId: bigint, sealedTo: Address | undefined): Promise<void> {
    if (!sealedTo) return;
    const onChain = await this.id.getAgentSeal(agentId);
    if (onChain.toLowerCase() !== sealedTo.toLowerCase()) {
      throw new Error(
        `deploy: the model key was sealed to ${sealedTo}, but agent ${agentId}'s agentSeal on chain is ${onChain}: ` +
          'the attestor named another key than the one it minted with (a relaying proxy?). The agent cannot use the stored key; ' +
          'set it again with credentials.setModelKey and replace the key at its provider',
      );
    }
  }

  /**
   * Deploy/clone preflight: fail HERE, synchronously and with the fix
   * named, instead of the request being accepted and dying minutes later
   * as an async worker 402 with no context. Each check self-disables when
   * its surface isn't configured (zero address / unknown provider), and
   * read errors fail open — the attestor re-checks at accept anyway.
   * Opt out per call with `{ preflight: false }`.
   */
  private async preflightOwnerReady(opts: { createsSandbox: boolean; checksBalance: boolean; payFrom?: import('./context').SandboxPayFrom; isClone?: boolean }): Promise<void> {
    const who = this.ctx.account?.address;
    if (!who) return; // browser-wallet flows preflight in their own UI
    const cfg = (await this.ctx.attestorConfig()) ?? {};
    const withBroker = !!cfg.sandbox_broker;
    const acked = this.trustRootsAreAcked(who, withBroker, opts);
    const suffices = () => this.depositSuffices(who, withBroker, opts);
    const signsUnseen = this.ctx.account?.type === 'local';
    const said = await Promise.allSettled([
      acked,
      signsUnseen ? suffices() : acked.then(suffices),
      opts.createsSandbox && opts.payFrom === '0g-account' ? this.requireAccountCreateGrant(who) : undefined,
      this.preflightCanReceiveNfts(who),
    ]);
    for (const one of said) if (one.status === 'rejected') throw one.reason;
  }

  private async readProvidersAhead(params: DeployParams): Promise<void> {
    try {
      await this.attestor.providerDefinition(deployProvider(params), { maxAgeMs: PROVIDERS_STAND_MS });
    } catch {
      return;
    }
  }

  private async trustRootsAreAcked(who: Address, withBroker: boolean, opts: { createsSandbox: boolean; payFrom?: import('./context').SandboxPayFrom; isClone?: boolean }): Promise<void> {
    if (this.ctx.addresses.tappRegistry !== ZERO) {
      try {
        const required = await this.infra.requiredApps({ payFrom: opts.payFrom, createsSandbox: opts.createsSandbox, isClone: opts.isClone, withBroker });
        if (required.length > 0) {
          const { allAcked, missing } = await this.infra.ackStatusOf(who, required);
          if (!allAcked) {
            throw new Error((await this.infra.depositAckAppIds()) !== null
              ? `the sandbox provider's version is not acknowledged by ${who}: ${missing.join(', ')} — call ack() once, then retry`
              : `trust roots not acknowledged for ${who}: ${missing.join(', ')} — call ack() once, then retry`,
            );
          }
        }
      } catch (e) {
        if (e instanceof Error && e.message.includes('call ack() once')) throw e;
        // chain read failed — fail open, attestor re-checks at accept
      }
    }
  }

  private async depositSuffices(who: Address, withBroker: boolean, opts: { createsSandbox: boolean; checksBalance: boolean; payFrom?: import('./context').SandboxPayFrom }): Promise<void> {
    const skipBalance = opts.payFrom === '0g-account' || (withBroker && !opts.createsSandbox);
    if (opts.checksBalance && !skipBalance && this.ctx.addresses.sandboxServing !== ZERO) {
      try {
        // Prefer the provider's EFFECTIVE balance (on-chain minus reservations
        // minus outstanding off-chain debt) — the number its create/start
        // gates actually enforce. The raw chain read is the fallback and can
        // be optimistic: debt accrues off-chain between settlements.
        let bal: bigint;
        let effective = true;
        try {
          bal = (await this.attestor.getEffectiveBalance()).availableWei;
        } catch {
          effective = false;
          bal = await this.infra.getBalance(who);
        }
        if (bal < MIN_SANDBOX_BALANCE_WEI) {
          throw new Error(
            effective
              ? `effective sandbox balance is ${bal} wei (on-chain minus outstanding off-chain debt), below the 0.1 OG minimum — call deposit({ amountWei }) to cover the debt plus headroom, then retry`
              : `prepaid sandbox balance is ${bal} wei, below the 0.1 OG minimum — call deposit({ amountWei }) once, then retry`,
          );
        }
      } catch (e) {
        if (e instanceof Error && e.message.includes('sandbox balance')) throw e;
        // provider unknown or read failed — fail open (same backstop)
      }
    }
  }

  /** The payer's grant at the broker must name `create` and live, or the
   *  request is refused here instead of dying in the attestor's worker. An
   *  answer that cannot be had lets the request through, as today. */
  private async requireAccountCreateGrant(who: Address): Promise<void> {
    let status: import('./SandboxGrant').SandboxGrantStatus;
    try {
      status = await this.attestor.sandboxGrantStatus(who, { payFrom: '0g-account' });
    } catch {
      return;
    }
    if (!grantCoversAction(status, 'create', Math.floor(Date.now() / 1000))) {
      throw new SandboxGrantMissingError(
        status.grantee ?? '',
        'create',
        "this wallet's grant on its 0G account names no create, or has ended — allow it again with ag.sandboxGrant.allow({ payFrom: '0g-account', actions, validUntil })",
        '0g-account',
      );
    }
  }

  /**
   * A wallet carrying an EIP-7702 delegation is code-bearing, so every
   * safeMint/safeTransfer to it PROBES `onERC721Received` — a delegate that
   * doesn't answer (the pre-v4 FeedbackBatcher, or any third-party delegate)
   * makes the mint revert `ERC721InvalidReceiver` minutes later in the
   * worker, gas spent, with no in-CLI way back. Probe HERE, name the fix.
   * (feedback.md F13)
   */
  private async preflightCanReceiveNfts(who: Address): Promise<void> {
    let code: string | undefined;
    try {
      code = await this.ctx.publicClient.getCode({ address: who });
    } catch {
      return; // read failed — fail open, the mint is the backstop
    }
    if (!code || code === '0x') return; // plain EOA — always receives

    const SELECTOR_OK = '0x150b7a02'; // onERC721Received magic value
    let accepts: boolean;
    try {
      const res = await this.ctx.publicClient.call({
        to: who,
        data: encodeFunctionData({
          abi: [{
            type: 'function', name: 'onERC721Received', stateMutability: 'nonpayable',
            inputs: [
              { name: 'operator', type: 'address' }, { name: 'from', type: 'address' },
              { name: 'tokenId', type: 'uint256' }, { name: 'data', type: 'bytes' },
            ],
            outputs: [{ name: '', type: 'bytes4' }],
          }],
          functionName: 'onERC721Received',
          args: [who, who, 0n, '0x'],
        }),
      });
      accepts = !!res.data?.startsWith(SELECTOR_OK);
    } catch (e) {
      // A REVERT here is exactly what the mint would hit (delegate without
      // the hook, e.g. the pre-v4 batcher). Transport errors fail open.
      const s = `${(e as { name?: string }).name ?? ''} ${(e as Error).message ?? ''}`;
      if (!/revert|CallExecutionError/i.test(s)) return;
      accepts = false;
    }
    if (!accepts) {
      throw new Error(
        `wallet ${who} carries a 7702 delegation that rejects NFTs — the mint would revert ERC721InvalidReceiver. ` +
        'Fix: rate any agent once (the SDK re-delegates to the current batcher, which accepts NFTs), ' +
        'or clear the delegation with a type-4 tx to the zero address, then retry',
      );
    }
  }

  // — lifecycle —
  /**
   * Deploy a new agent. Async: returns `{ sealId, agentSealAddr }` once the
   * attestor accepts the job. Pass `wait: 'minted'` to also block on the
   * background mint (adds `agentId`) or `wait: 'running'` to also block on
   * provision (adds the reachable `url`); `timeoutMs` covers the whole wait.
   * See {@link WaitLevel}.
   *
   * A model key (`sandbox.apiKey`) is checked before anything is signed and
   * goes into the agent's credential set right after the attestor accepts
   * the deploy (two owner signatures). With a wait level, the key is also
   * checked to be sealed to the agentSeal key the agent was minted with.
   */
  deploy(params: DeployParams, opts: { wait: 'running' } & WaitMintOpts): Promise<RunningResponse>;
  deploy(params: DeployParams, opts: { wait: 'minted' } & WaitMintOpts): Promise<MintedResponse>;
  deploy(params: DeployParams, opts?: { wait?: undefined } & WaitMintOpts): Promise<DeployAccepted>;
  async deploy(params: DeployParams, opts?: { wait?: WaitLevel } & WaitMintOpts): Promise<DeployAccepted | MintedResponse | RunningResponse> {
    if (opts?.wait === 'running' && !params.sandbox) {
      throw new Error(
        "deploy: wait:'running' needs a sandbox to provision — a mint-only deploy (no sandbox) has no container to wait on; use wait:'minted'",
      );
    }
    if (opts?.preflight !== false) {
      await Promise.all([
        this.preflightOwnerReady({ createsSandbox: !!params.sandbox, checksBalance: !!params.sandbox, payFrom: params.sandbox?.payFrom ?? this.ctx.payFrom }),
        this.readProvidersAhead(params),
      ]);
    }
    // The key goes into the credential set as the agent is created: the
    // attestor takes the deploying owner's set before the mint, and holds
    // the container until it is stored (`awaitCredentials`), so the first
    // boot gets it. It is checked first, so a key the store would refuse
    // fails before the deploy is signed. (It also rides the create request
    // for older images: legacy/modelKey.ts.)
    const key = params.sandbox?.apiKey;
    const provider = deployProvider(params);
    if (key) checkModelKeyInput(provider, key);
    const stagesBefore: DeploymentStages = {};
    const created = { ...acceptedOf(await this.attestor.deploy(key ? { ...params, awaitCredentials: true } : params)), stagesBefore };
    let sealedTo: Address | undefined;
    const store = (sealId: Hash) =>
      this.storeModelKey(sealId, provider, key as string, { newAgent: true, sealedTo: (address) => { sealedTo = address; } });
    const accepted: DeployAccepted = key ? { ...created, modelKeyStored: await store(created.sealId) } : created;
    if (!opts?.wait) return accepted;
    // 'minted'  → block on the on-chain mint only (agentId, no url yet).
    // 'running' → block on provision (container up + reachable url), and on
    //             the mint before it only when the key goes in after the mint.
    // One timeout covers both waits.
    const deadline = Date.now() + (opts.timeoutMs ?? (opts.wait === 'running' ? 300_000 : 180_000));
    const left = () => ({ ...opts, timeoutMs: Math.max(0, deadline - Date.now()) });
    let agentId: bigint | undefined;
    if (opts.wait === 'minted' || (key && !accepted.modelKeyStored)) {
      agentId = await this.waitForMint(accepted.sealId, { ...left(), before: stagesBefore });
      if (key) await storeAfterMint(accepted, () => store(accepted.sealId));
    }
    if (opts.wait === 'running') {
      const running = await this.waitForRunning(accepted.sealId, { ...left(), before: stagesBefore });
      await this.checkSealedTo(running.agentId, sealedTo);
      if (key) await this.credentials.resyncModelKey(accepted.sealId, { agentUrl: running.url }).catch(() => undefined);
      return { ...accepted, ...running };
    }
    const minted = agentId as bigint;
    await this.checkSealedTo(minted, sealedTo);
    return { ...accepted, agentId: minted };
  }

  /**
   * Clone `sourceAgentId` to a new owner. Async like {@link deploy}: returns
   * `{ sealId, agentSealAddr }` on acceptance; `wait: 'minted'` also blocks on
   * the mint (adds `agentId`), `wait: 'running'` also blocks on provision.
   *
   * Two modes (issue #133): omit `authorization` for owner mode (the
   * connected wallet must be the source's current owner); pass
   * `authorization: { authData }` for contract mode — the marketplace fork
   * flow, where the connected wallet IS the buyer and the source owner's
   * on-chain `ICloneAuthorizer` (see {@link setCloneAuthorizer}) decides.
   */
  clone(params: CloneParams, opts: { wait: 'running' } & WaitMintOpts): Promise<RunningResponse>;
  clone(params: CloneParams, opts: { wait: 'minted' } & WaitMintOpts): Promise<MintedResponse>;
  clone(params: CloneParams, opts?: { wait?: undefined } & WaitMintOpts): Promise<DeployAccepted>;
  async clone(params: CloneParams, opts?: { wait?: WaitLevel } & WaitMintOpts): Promise<DeployAccepted | MintedResponse | RunningResponse> {
    if (opts?.preflight !== false) await this.preflightOwnerReady({ createsSandbox: false, checksBalance: true, isClone: true });
    assertSealBound(await this.id.getAgentSeal(params.sourceAgentId), 'clone');
    const stagesBefore: DeploymentStages = {};
    const accepted = { ...acceptedOf(await this.attestor.clone(params)), stagesBefore };
    if (!opts?.wait) return accepted;
    if (opts.wait === 'running') return { ...accepted, ...(await this.waitForRunning(accepted.sealId, { ...opts, before: stagesBefore })) };
    const agentId = await this.waitForMint(accepted.sealId, { ...opts, before: stagesBefore });
    return { ...accepted, agentId };
  }
  // ── Policy-mode cloning (issue #133) ──────────────────────────────────────

  /**
   * Configure (or clear, with the zero address) a token's clone authorizer —
   * the `ICloneAuthorizer` contract deciding which contract-mode clones may
   * mint. The publisher's one-time opt-in to marketplace forks; owner-only.
   * Cleared automatically when the token changes owner.
   */
  async setCloneAuthorizer(tokenId: bigint, authorizer: Address): Promise<WriteContractReturnType> {
    return this.id.setCloneAuthorizer(tokenId, authorizer);
  }

  /** The configured clone authorizer (`0x0` = none → contract-mode clones fail closed). */
  async cloneAuthorizerOf(tokenId: bigint): Promise<Address> {
    return this.id.cloneAuthorizerOf(tokenId);
  }

  /** For a clone, the agentId it was forked from (0n = not a clone; survives transfers). */
  async cloneSourceOf(agentId: bigint): Promise<bigint> {
    return this.id.cloneSourceOf(agentId);
  }

  /**
   * A clone's upstream from the chain alone — no container needed
   * (docs/clone-merge.md): its source, whether CloneGate lets its current
   * owner merge, and whether the source has a version the clone has not
   * merged, and how many units the last merge left for the owner. The
   * update check compares the digest of the source's current iData
   * ({@link upstreamDigest}) with the one the clone's `upstream` entry names;
   * an entry naming another source (inherited from the clone's own source)
   * counts as never merged, and a clone that never merged compares with its
   * own iData at its mint (read from chain history once per process; null
   * when the RPC has none). Not a clone, or no CloneGate in this
   * environment: `sourceAgentId` null. On a gate older than 1.2.0 (no
   * `mergeAllowed`) the source is read with `cloneSourceOf` and
   * `mergeAllowed` is null. Start a merge with {@link mergeUpstream}.
   */
  async upstreamOf(agentId: bigint): Promise<UpstreamInfo> {
    const none: UpstreamInfo = { sourceAgentId: null, mergeAllowed: null, mergedDigest: null, hasUpdate: null, deferred: 0 };
    if (!this.id.hasCloneGate()) return none;
    const verdict = await this.id.mergeAllowed(agentId);
    const mergeAllowed = verdict ? verdict.allowed : null;
    const source = verdict ? verdict.sourceAgentId : await this.id.cloneSourceOf(agentId);
    if (source === 0n) return { ...none, mergeAllowed };
    const [mine, theirs] = await Promise.all([this.id.intelligentDatasOf(agentId), this.id.intelligentDatasOf(source)]);
    const record = upstreamRecordOf(mine);
    const mergedDigest = record && record.source === source ? record.digest : null;
    const deferred = record && record.source === source ? record.deferred : 0;
    const sourceDigest = upstreamDigest(mergedRoleHashes(theirs));
    const base = mergedDigest ?? (await this.id.mintDigest(agentId));
    return {
      sourceAgentId: source,
      mergeAllowed,
      sourceDigest,
      mergedDigest,
      hasUpdate: base ? base !== sourceDigest.toLowerCase() : null,
      deferred,
    };
  }

  // Standard-policy purchase helpers — resolve the token's configured
  // authorizer live and speak the OFFICIAL StandardCloneAuthorizer ABI to it.
  // Against a custom policy these revert; use that policy's own surface.

  /** Seller: allow `buyer` to fork this agent — a permission switch (standard policy only). */
  async grantClone(sourceAgentId: bigint, buyer: Address): Promise<WriteContractReturnType> {
    return this.id.grantClone(sourceAgentId, buyer);
  }

  /** Seller: close the door for `buyer` — refund or manual one-shot consumption (standard policy only). */
  async revokeClone(sourceAgentId: bigint, buyer: Address): Promise<WriteContractReturnType> {
    return this.id.revokeClone(sourceAgentId, buyer);
  }

  /** A grant's seller + whether it is currently effective (standard policy only). */
  async cloneGrantOf(sourceAgentId: bigint, buyer: Address): Promise<{ grantor: Address; effective: boolean }> {
    return this.id.cloneGrantOf(sourceAgentId, buyer);
  }

  async transferFrom(from: Address, to: Address, tokenId: bigint): Promise<WriteContractReturnType> {
    assertSealBound(await this.id.getAgentSeal(tokenId), 'transferFrom');
    return this.id.transferFrom(from, to, tokenId);
  }
  async safeTransferFrom(from: Address, to: Address, tokenId: bigint, data: `0x${string}` = '0x'): Promise<WriteContractReturnType> {
    assertSealBound(await this.id.getAgentSeal(tokenId), 'safeTransferFrom');
    return this.id.safeTransferFrom(from, to, tokenId, data);
  }
  /** Send native gas to an agent's agentSeal so it can self-fund on-chain writes. */
  topUpAgentSeal(agentSeal: Address, amountWei: bigint): Promise<`0x${string}`> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.sendTransaction({ to: agentSeal, value: amountWei, account, chain: this.ctx.chain });
  }

  /**
   * What this agent costs to keep running, from on-chain data alone:
   * the owner's prepaid balance, the provider's price schedule, the
   * agent's evolution-gas balance, and the runway those imply. `spec`
   * defaults to the standard sealed container (2 CPU / 4 GB) — pass the
   * actual shape if yours differs. Per-agent metered spend needs
   * provider-side usage records and is not available on chain yet.
   */
  /**
   * What WOULD an agent cost — no agent needed (pre-deploy planning).
   * Provider pricing + cost/min for the spec (default 2C/4GB), plus the
   * caller's prepaid balance and implied runway when an account is set.
   */
  async estimateCosts(spec?: { cpu?: number; memGb?: number }): Promise<{
    prepaidBalanceWei: bigint | null;
    pricing: { pricePerCPUPerMin: bigint; pricePerMemGBPerMin: bigint; createFee: bigint };
    costPerMinWei: bigint;
    estimatedRunwayMinutes: number | null;
  }> {
    const cpu = BigInt(spec?.cpu ?? 2);
    const memGb = BigInt(spec?.memGb ?? 4);
    const svc = await this.infra.services();
    const costPerMinWei = cpu * svc.pricePerCPUPerMin + memGb * svc.pricePerMemGBPerMin;
    let prepaidBalanceWei: bigint | null = null;
    if (this.ctx.account) {
      try { prepaidBalanceWei = await this.infra.getBalance(); } catch { /* stays null */ }
    }
    return {
      prepaidBalanceWei,
      pricing: { pricePerCPUPerMin: svc.pricePerCPUPerMin, pricePerMemGBPerMin: svc.pricePerMemGBPerMin, createFee: svc.createFee },
      costPerMinWei,
      estimatedRunwayMinutes:
        prepaidBalanceWei !== null && costPerMinWei > 0n ? Number(prepaidBalanceWei / costPerMinWei) : null,
    };
  }

  /** estimateCosts() plus the given agent's evolution-gas balance. */
  async runtimeCosts(agentId: bigint, spec?: { cpu?: number; memGb?: number }): Promise<{
    prepaidBalanceWei: bigint | null;
    sealGasWei: bigint;
    pricing: { pricePerCPUPerMin: bigint; pricePerMemGBPerMin: bigint; createFee: bigint };
    costPerMinWei: bigint;
    estimatedRunwayMinutes: number | null;
  }> {
    const [est, sealAddr] = await Promise.all([this.estimateCosts(spec), this.id.getAgentSeal(agentId)]);
    const sealGasWei = await this.ctx.publicClient.getBalance({ address: sealAddr });
    return { ...est, sealGasWei };
  }

  /**
   * Model catalog of the 0g-compute router (the `provider: '0g-compute'`
   * inference path). Public endpoint, no key needed — use it to populate
   * a model picker before deploy.
   */
  listProviders(): InferenceProvider[] { return this.attestor.listProviders(); }

  /** The attestor's inference providers, read anew, or as they were accepted at most `maxAgeMs` ago. */
  async refreshProviders(opts: ProviderRead = {}): Promise<InferenceProvider[]> { return (await this.attestor.getProviderRegistry(opts)).providers; }

  getProviderRegistry() { return this.attestor.getProviderRegistry(); }

  assertProviderSupported(provider: string, options: { sealId?: Hash; sealedImage?: string } & ProviderRead = {}): Promise<void> {
    return this.attestor.assertProviderSupported(provider, options);
  }

  async listModels(opts: { provider?: string } = {}): Promise<string[]> {
    return (await this.listModelCaps(opts)).map((model) => model.id);
  }

  async listModelCaps(opts: { provider?: string } & ProviderRead = {}): Promise<Array<{ id: string; chat: boolean; tools: boolean; formats: string[] }>> {
    return (await modelsForProvider(await this.attestor.providerDefinition(opts.provider ?? '0g-compute', opts))).map((model) => ({
      id: model.id,
      chat: (model.type ?? 'chatbot') === 'chatbot',
      tools: (model.supported_parameters ?? []).includes('tools'),
      formats: model.supported_formats ?? [],
    }));
  }

  /**
   * Get an {@link AgentClient} for a running agent — one handle for every
   * caller, one argument: an `agentId` OR an `agentUrl` (whichever you have).
   * The SDK fills in the other half:
   *   - `agentId` → on-chain `tokenURI` → the AgentCard's serve URL;
   *   - `agentUrl` → the agent's **signed** `/hello`, whose `X-Agent-Proof`
   *     envelope carries the numeric agentId (so a URL alone is enough).
   *
   * Whether it can do owner ops is inherited from THIS `ag`, exactly like
   * {@link AgenticID}'s account gates chain writes: an `ag` with an owner key
   * gets `chat`/`chatStream` (the owner token is minted on first use and
   * re-minted on rotation, e.g. after a `reset` — you never pass or refresh a
   * token); a read-only `ag` gets a public client (`fetch`/`fetchWithProof`
   * against `/api/*`). Being the ACTUAL owner is verified only when an owner op
   * runs (chat throws for a non-owner); `/hello` and `/api/*` work regardless.
   *
   * With an `agentUrl`, the agentId comes from `/hello`'s proof envelope — which
   * is absent when the runtime signs nothing (no `VERIFIED_FEEDBACK_ADDR`).
   * Callers that already know the id pass it as `opts.agentId`: it is used when
   * `/hello` carries no proof, must equal the envelope's id when it does, and
   * is bound to the URL on chain like a discovered id. An `ag` with a key that
   * still ends up with no agentId gets a public handle and a console warning —
   * never a silent downgrade.
   */
  async client(idOrUrl: bigint | string, opts?: { instanceId?: string; agentId?: bigint; known?: KnownAgent }): Promise<AgentClient> {
    const known = typeof idOrUrl === 'bigint' && opts?.known ? await this.openKnown(idOrUrl, opts.known) : undefined;
    const base = known?.base ?? await this.resolveBase(idOrUrl);
    const disc: AgentSurface = known ?? await this.discoverSurface(base);
    const fromUrl = typeof idOrUrl === 'string';
    const agentId = fromUrl ? urlAgentId('client', base, disc.agentId, opts?.agentId) : idOrUrl;
    // #62: when the agentId came from the agent's (untrusted) /hello — or from
    // the caller's hint — bind it to this URL via chain before this handle
    // could ever sign for it.
    if (fromUrl && agentId !== undefined && this.hasAccount()) {
      await this.assertAgentIdBoundToUrl(agentId, base);
    }
    if (agentId === undefined && this.hasAccount()) {
      console.warn(
        `[0g-agentdna] client(${base}): /hello carried no X-Agent-Proof, so the agentId is unknown — ` +
          'this handle has NO owner ops (chat/logs) although this AgentDNA client holds a key. ' +
          'Pass { agentId } (or call client(agentId)) to connect as the owner.',
      );
    }
    const owner = agentId !== undefined && this.hasAccount();
    const sealId = known?.identity.sealId;
    const auth = owner ? this.agentAuthSession(base, agentId!, sealId) : undefined;
    const logAuth = owner ? async () => ({ ...(await this.signOwner('0GSealLog', base, agentId!, 'logs', sealId)), headers: recordHeaders(this.ctx) }) : undefined;
    return makeAgentClient({ base, identity: known?.identity, services: disc.services, routes: disc.routes, reauth: auth?.ensure, dropAuth: auth?.drop, logAuth, clientAddress: requestSignerAddress(this.ctx), instanceId: opts?.instanceId });
  }

  /**
   * Owner handshake, eager: like {@link client} on an `ag` with a key, but
   * mints the token up front so a non-owner fails HERE, not at first chat.
   * Kept for that fail-fast semantics and back-compat; requires a wallet.
   *
   * With an `agentUrl`, `opts.agentId` works as in {@link client}: used when
   * `/hello` carries no proof (runtime without `VERIFIED_FEEDBACK_ADDR`),
   * must equal the envelope's id when it does, and is bound to the URL on
   * chain before anything is signed.
   */
  async authenticate(idOrUrl: bigint | string, opts?: { agentId?: bigint }): Promise<AgentClient> {
    requireRequestSigner(this.ctx);
    const base = await this.resolveBase(idOrUrl);
    const disc = await this.discoverSurface(base);
    const fromUrl = typeof idOrUrl === 'string';
    const agentId = fromUrl ? urlAgentId('authenticate', base, disc.agentId, opts?.agentId) : idOrUrl;
    if (agentId === undefined) {
      throw new Error(
        `authenticate: ${base}/hello carried no X-Agent-Proof (the runtime has no VERIFIED_FEEDBACK_ADDR, ` +
          'or the agent is not provisioned yet), so its agentId is unknown — pass { agentId } or call authenticate(agentId)',
      );
    }
    // #62: reject a lying /hello (URL claims someone else's agentId) before signing.
    if (fromUrl) await this.assertAgentIdBoundToUrl(agentId, base);
    const auth = this.agentAuthSession(base, agentId);
    const token = await auth.ensure();
    return makeAgentClient({
      base, services: disc.services, routes: disc.routes, token,
      reauth: auth.ensure,
      dropAuth: auth.drop,
      logAuth: async () => ({ ...(await this.signOwner('0GSealLog', base, agentId, 'logs')), headers: recordHeaders(this.ctx) }),
      clientAddress: requestSignerAddress(this.ctx),
    });
  }

  /**
   * Explicit public handle — never attaches a token even if this `ag` holds a
   * key. For a third party calling the agent's `/api/*` services and capturing
   * the serve-proof (`client.fetchWithProof('/api/…')` → `{ response, proof }`).
   */
  async connect(idOrUrl: bigint | string): Promise<AgentClient> {
    const base = await this.resolveBase(idOrUrl);
    const disc = await this.discoverSurface(base);
    // Public handle (no token), but still declare the caller as redeemer so a
    // captured serve-proof is bound to and redeemable by them.
    return makeAgentClient({ base, services: disc.services, routes: disc.routes, clientAddress: this.ctx.account?.address });
  }

  /**
   * Sign an owner control message `<tag>:<sealId>:<ts>:<audience>` (EIP-191).
   * `audience` is the agent's serve base — issue #62 binds the signature to the
   * endpoint it's meant for, so it can't be relayed to a different agent that
   * happens to share the owner. Shared by {@link mintToken} (tag `0GSealAuth`)
   * and the `/log/agent` reader (tag `0GSealLog`).
   */
  private async signOwner(tag: string, base: string, agentId: bigint, what: string, knownSealId?: Hash): Promise<{ message: string; signature: string }> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = knownSealId ?? await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, what);
    requireDelegatedPermission(this.ctx, SEALED_TAG_PERMISSIONS[tag] ?? 'session', what);
    // Audience is the origin (scheme://host[:port]) — that's what the runtime
    // composes as its own public URL, so a base carrying a path still matches.
    const audience = new URL(base).origin;
    const message = `${tag}:${sealId}:${Math.floor(Date.now() / 1000)}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });
    return { message, signature };
  }

  /**
   * Push a settings document into a RUNNING container, so a change takes
   * effect without rebuilding it.
   *
   * This is the second half of a settings write and it is deliberately
   * separate from the first. {@link AttestorClient.setSettings} stores the
   * document — that is the authoritative act, and it is what a future boot
   * reads. This call only makes the change visible NOW. If it fails, the
   * document is still stored and the next boot picks it up, which is why the
   * caller treats a failure here as a warning rather than an error.
   *
   * The signed message carries a field the other owner tags do not: the
   * sha256 of the body, placed before the audience (see the comment on the
   * message below for why the order is forced). Without it the signature attests only to who is
   * calling, and anything able to alter the request in flight could keep a
   * valid signature while substituting a different document — harmless on the
   * read-only routes the tag scheme started with, not harmless on one that
   * accepts a payload.
   *
   * Applying it restarts the framework process, so whatever the agent was
   * doing is interrupted. The container says so in its response and callers
   * should pass that on rather than reporting a silent success.
   */
  async pushSettingsToContainer(base: string, agentId: bigint, doc: unknown): Promise<{ note?: string }> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, 'pushSettingsToContainer');
    requireDelegatedPermission(this.ctx, 'settings', 'pushSettingsToContainer');
    const body = JSON.stringify(doc);
    const digest = await sha256Hex(body);
    const audience = new URL(base).origin;
    // Digest BEFORE audience. An audience is a URL and carries its own colons,
    // so the container can only keep it whole as the final field of a limited
    // split; a digest appended after it lands in the digest's slot as
    // "//host:port:<digest>" and every request 401s — a signature-shaped
    // failure that is not a signature problem.
    const message = `0GSealSettings:${sealId}:${Math.floor(Date.now() / 1000)}:${digest}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });

    const r = await fetch(`${base}/_seal/settings`, {
      method: 'POST',
      headers: {
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        ...recordHeaders(this.ctx),
        'content-type': 'application/json',
      },
      body,
    });
    if (!r.ok) throw new Error(`pushSettingsToContainer: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json().catch(() => ({}))) as { note?: string };
  }

  /**
   * Take the agent's single-driver seat, WeChat-style: the claim always wins
   * and whoever held the seat learns via 409 the next time they speak. Call it
   * on entering a session; re-entering after being displaced claims the seat
   * back. Owner-signed with the body digest bound in (tag `0GSealClaim`).
   *
   * Best-effort by contract: a container from before the seat existed 404s —
   * callers should treat any failure as "no occupancy on this agent".
   */
  async claimAgent(base: string, agentId: bigint, instanceId: string, known?: Pick<KnownAgent, 'sealId'>): Promise<{ displaced?: boolean }> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = known?.sealId ?? await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, 'claimAgent');
    requireDelegatedPermission(this.ctx, 'session', 'claimAgent');
    const body = JSON.stringify({ instance: instanceId });
    const digest = await sha256Hex(body);
    const audience = new URL(base).origin;
    const message = `0GSealClaim:${sealId}:${Math.floor(Date.now() / 1000)}:${digest}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });
    const r = await fetch(`${base}/_seal/claim`, {
      method: 'POST',
      headers: {
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        'content-type': 'application/json',
        ...recordHeaders(this.ctx),
      },
      body,
    });
    if (!r.ok) throw new Error(`claimAgent: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json().catch(() => ({}))) as { displaced?: boolean };
  }

  /**
   * Wipe the agent's ONE persisted conversation and restart its framework so
   * a fresh one is presented immediately. Clears WORKING CONTEXT only — the
   * chain-tracked memory (what the agent chose to keep) is untouched; that is
   * the difference between /clear and a container reset. Owner-signed (tag
   * `0GSealClear`, the settings-push grammar); a framework whose history is
   * client-held answers 501 — there is nothing server-side to clear. Pass
   * `instanceId` when the caller participates in the single-driver seat: a
   * clear is a driving action and is refused (409) from a displaced window.
   */
  async clearConversation(base: string, agentId: bigint, instanceId?: string): Promise<{ note?: string }> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, 'clearConversation');
    requireDelegatedPermission(this.ctx, 'session', 'clearConversation');
    const body = '{}';
    const digest = await sha256Hex(body);
    const audience = new URL(base).origin;
    const message = `0GSealClear:${sealId}:${Math.floor(Date.now() / 1000)}:${digest}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });
    const r = await fetch(`${base}/_seal/clear`, {
      method: 'POST',
      headers: {
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        ...recordHeaders(this.ctx),
        'content-type': 'application/json',
        ...(instanceId ? { 'X-Client-Instance': instanceId } : {}),
      },
      body,
    });
    if (!r.ok) throw new Error(`clearConversation: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json().catch(() => ({}))) as { note?: string };
  }

  /**
   * Compact the agent's ONE persisted conversation in place: the framework's
   * own compaction replaces the older history with a summary and keeps the
   * newest part verbatim (how much is the framework's: openclaw ~20K tokens,
   * 0g-harness only its newest item), so later requests carry less of it
   * while the conversation goes on — the middle ground between doing nothing and
   * {@link clearConversation}. No restart. The summary takes one or more
   * model calls, so this can take minutes — longer than Node's fetch waits
   * for an answer (300s). A connection dropped or timed out meanwhile does not
   * abort it; the outcome is in the runtime log. Nothing to compact —
   * including nothing said since the last compaction — is a 200 whose note
   * says so. Owner-signed (tag `0GSealCompact`, the clear grammar). A
   * framework, or a framework version, that cannot compact on demand answers
   * 501: openclaw before 2026.7.1 has no `sessions compact` CLI command, which
   * the adapter drives. A second compaction while one runs, a replayed
   * signature, or a framework declining for now (busy) answers 409. Pass
   * `instanceId` when the caller participates in the single-driver seat:
   * compaction is a driving action and is refused (409) from a displaced
   * window.
   * LEGACY(framework-migration): the openclaw parts (its ~20K tokens, its 501).
   */
  async compactConversation(base: string, agentId: bigint, instanceId?: string): Promise<{ note?: string }> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, 'compactConversation');
    requireDelegatedPermission(this.ctx, 'session', 'compactConversation');
    const body = '{}';
    const digest = await sha256Hex(body);
    const audience = new URL(base).origin;
    const message = `0GSealCompact:${sealId}:${Math.floor(Date.now() / 1000)}:${digest}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });
    const r = await fetch(`${base}/_seal/compact`, {
      method: 'POST',
      headers: {
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        ...recordHeaders(this.ctx),
        'content-type': 'application/json',
        ...(instanceId ? { 'X-Client-Instance': instanceId } : {}),
      },
      body,
    });
    if (!r.ok) throw new Error(`compactConversation: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json().catch(() => ({}))) as { note?: string };
  }

  /**
   * Restart one layer of a 0g-harness agent's runtime, in place: `harness`
   * restarts the harness process (the conversation and the disk stay);
   * `sealed` ends sealed, and the loader starts it again — the agent is away
   * for about one start, the disk stays. Either applies the owner's version
   * picks and the trust registry's lists as a start does (sealed/LAYERS.md
   * §3). Owner-signed (tag `0GSealRestart`, the clear grammar, the body
   * `{"layer": …}` bound by its digest). Answers 202 once the restart is
   * under way. 501: the framework has no owner restart, or a `sealed`
   * restart on an image without the loader; 503: sealed is still starting;
   * 409: a replayed signature, or a displaced window when `instanceId` is
   * passed (a restart is a driving action).
   */
  async restartRuntime(
    base: string,
    agentId: bigint,
    layer: 'harness' | 'sealed',
    instanceId?: string,
  ): Promise<{ note?: string }> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, 'restartRuntime');
    requireDelegatedPermission(this.ctx, 'session', 'restartRuntime');
    const body = JSON.stringify({ layer });
    const digest = await sha256Hex(body);
    const audience = new URL(base).origin;
    const message = `0GSealRestart:${sealId}:${Math.floor(Date.now() / 1000)}:${digest}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });
    const r = await fetch(`${base}/_seal/restart`, {
      method: 'POST',
      headers: {
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        ...recordHeaders(this.ctx),
        'content-type': 'application/json',
        ...(instanceId ? { 'X-Client-Instance': instanceId } : {}),
      },
      body,
    });
    if (!r.ok) throw new Error(`restartRuntime: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json().catch(() => ({}))) as { note?: string };
  }

  /**
   * Start an upstream merge on a clone's running container
   * (docs/clone-merge.md): the container checks CloneGate's `mergeAllowed`,
   * pulls the source's current version, merges it three-way with the
   * clone's own content (the agent merges what both sides changed, as a
   * 0g-harness task) and commits the result in one update. Returns the new
   * merge's first status (`checking`); follow it with
   * {@link upstreamMergeStatus}. Owner-signed (tag `0GSealMerge`, the
   * restart grammar, the body `{}` bound by its digest); a signed request
   * starts one merge only. 409: a merge already runs (the body carries its
   * status under `merge`), a replayed signature, or a displaced window when
   * `instanceId` is passed (a merge is a driving action); 400
   * `unsupported_framework`: the agent does not run 0g-harness; 503: sealed
   * is still starting; 404: a runtime from before upstream merge.
   */
  async mergeUpstream(base: string, agentId: bigint, instanceId?: string): Promise<MergeStatus> {
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const sealId = await this.id.getSealId(agentId);
    requireDelegatedAgent(this.ctx, sealId, 'mergeUpstream');
    requireDelegatedPermission(this.ctx, 'merge', 'mergeUpstream');
    const body = '{}';
    const digest = await sha256Hex(body);
    const audience = new URL(base).origin;
    const message = `0GSealMerge:${sealId}:${Math.floor(Date.now() / 1000)}:${digest}:${audience}`;
    const signature = await walletClient.signMessage({ account, message });
    const r = await fetch(`${base}/_seal/merge`, {
      method: 'POST',
      headers: {
        'X-Auth-Message': message,
        'X-Auth-Signature': signature,
        ...recordHeaders(this.ctx),
        'content-type': 'application/json',
        ...(instanceId ? { 'X-Client-Instance': instanceId } : {}),
      },
      body,
      // The container answers at once (the merge runs after); one that holds
      // the connection does not hold the caller.
      signal: AbortSignal.timeout(30_000),
    });
    if (!r.ok) throw new Error(`mergeUpstream: HTTP ${r.status}: ${plainText(await r.text())}`);
    const status = mergeStatusOf(await r.json().catch(() => null));
    if (!status) throw new Error('mergeUpstream: the agent answered no merge status');
    return status;
  }

  /**
   * The current or last upstream merge on the agent's container
   * ({@link mergeUpstream}); null when none has run there. The status lives
   * in the container: a new container starts without one. Owner-signed (tag
   * `0GSealMerge`, the read-only grammar). 400 `unsupported_framework`: the
   * agent does not run 0g-harness; 404 with no `no_merge` code: a runtime
   * from before upstream merge.
   */
  async upstreamMergeStatus(base: string, agentId: bigint): Promise<MergeStatus | null> {
    const { message, signature } = await this.signOwner('0GSealMerge', base, agentId, 'upstreamMergeStatus');
    const r = await fetch(`${base}/_seal/merge`, {
      headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...recordHeaders(this.ctx) },
      signal: AbortSignal.timeout(20_000),
    });
    if (!r.ok) {
      const text = await r.text();
      if (r.status === 404) {
        let code: unknown;
        try { code = (JSON.parse(text) as { code?: unknown }).code; } catch { /* not JSON: an older runtime's 404 */ }
        if (code === 'no_merge') return null;
      }
      throw new Error(`upstreamMergeStatus: HTTP ${r.status}: ${plainText(text)}`);
    }
    const status = mergeStatusOf(await r.json().catch(() => null));
    if (!status) throw new Error('upstreamMergeStatus: the agent answered no merge status');
    return status;
  }

  /**
   * The versions of the layered runtime (0g-harness) the trust registry
   * lists, each list in listing order. An agent runs its owner's pick while
   * it is listed — picked through the settings document's `versions` —
   * otherwise keeps its running version while that stays listed, and
   * otherwise moves to the last entry, the newest (sealed/LAYERS.md §10).
   */
  async listedVersions(): Promise<{ registry: Address; sealed: Hash[]; harness: Hash[] }> {
    const registry = await trustRegistryOf(this.ctx.publicClient, this.ctx.addresses.agenticID);
    const [sealed, harness] = await Promise.all([
      listedHashes(this.ctx.publicClient, registry, 'sealed'),
      listedHashes(this.ctx.publicClient, registry, 'harness'),
    ]);
    return { registry, sealed, harness };
  }

  /**
   * What the agent's sign socket signed, and what its rules refused, oldest
   * first: one record per signature or refusal, with what identifies it (a
   * message's hash and start, a typed-data digest and domain, a transaction's
   * hash, chain, target, value, nonce and selector). The runtime keeps the
   * last 1000 and keeps them across its restarts; it records every request,
   * whichever way the agent reached the socket. Only a 0g-harness agent's
   * runtime keeps the record; the other frameworks answer 404. `after` is a
   * record number (`seq`): only newer records come back. Owner-signed (tag
   * `0GSealSignatures`, the read-only grammar).
   */
  async signatures(base: string, agentId: bigint, opts?: { after?: number }): Promise<SignatureRecord[]> {
    const { message, signature } = await this.signOwner('0GSealSignatures', base, agentId, 'signatures');
    const query = opts?.after !== undefined ? `?after=${opts.after}` : '';
    const r = await fetch(`${base}/_seal/signatures${query}`, {
      headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...recordHeaders(this.ctx) },
      signal: AbortSignal.timeout(20_000),
    });
    if (!r.ok) throw new Error(`signatures: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json()) as SignatureRecord[];
  }

  /** Sign `0GSealAuth` (audience-bound) and exchange it at `{base}/_seal/auth` for a token. */
  private async mintToken(base: string, agentId: bigint, sealId?: Hash): Promise<string> {
    const { message, signature } = await this.signOwner('0GSealAuth', base, agentId, 'authenticate', sealId);
    const r = await fetch(`${base}/_seal/auth`, {
      method: 'POST',
      headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...recordHeaders(this.ctx) },
    });
    if (!r.ok) throw new Error(`authenticate: HTTP ${r.status}: ${plainText(await r.text())}`);
    return ((await r.json()) as { token: string }).token;
  }

  private agentAuthSession(base: string, agentId: bigint, sealId?: Hash): { ensure: () => Promise<string>; drop: () => void } {
    const signer = requestSignerAddress(this.ctx)?.toLowerCase() ?? 'anon';
    const key = `${new URL(base).origin}|${signer}`;
    let entry = this.agentAuth.get(key);
    if (!entry) {
      entry = {};
      this.agentAuth.set(key, entry);
    }
    const ensure = (): Promise<string> => {
      if (entry.token) return Promise.resolve(entry.token);
      if (!entry.mint) {
        entry.mint = this.mintToken(base, agentId, sealId).then(
          (token) => { entry.token = token; entry.mint = undefined; return token; },
          (err) => { entry.mint = undefined; throw err; },
        );
      }
      return entry.mint;
    };
    return { ensure, drop: () => { entry.token = undefined; } };
  }

  /**
   * #62 defense-in-depth: verify a URL-derived agentId actually belongs to the
   * URL we're talking to. Resolves the agent's canonical serve origin from chain
   * (`tokenURI` → AgentCard `url`) and compares to `base`'s origin. A phishing
   * endpoint whose `/hello` claims someone else's agentId is rejected here,
   * before we sign anything for it. (The audience-bound signature also makes the
   * real agent reject a relayed signature server-side — this just fails fast
   * with a clear reason.)
   */
  private async assertAgentIdBoundToUrl(agentId: bigint, base: string): Promise<void> {
    const chainOrigin = await this.resolveAgentUrl(agentId); // already an origin
    const gotOrigin = new URL(base).origin;
    if (chainOrigin.toLowerCase() !== gotOrigin.toLowerCase()) {
      throw new Error(
        `agentId/URL mismatch (possible phishing, issue #62): the endpoint at ${gotOrigin} ` +
          `claims to be agent ${agentId}, but chain says agent ${agentId} serves at ${chainOrigin}. ` +
          `Refusing to sign an owner message.`,
      );
    }
  }

  /** Resolve the serve base URL: a bigint agentId via on-chain tokenURI; a string URL as-is. */
  private async resolveBase(idOrUrl: bigint | string): Promise<string> {
    return typeof idOrUrl === 'bigint' ? this.resolveAgentUrl(idOrUrl) : idOrUrl.replace(/\/$/, '');
  }

  private hasAccount(): boolean {
    return requestSigner(this.ctx) !== 'none';
  }

  /**
   * Resolve an agent's live serve base URL from its on-chain identity — no
   * attestor. Reads `tokenURI(agentId)` (the canonical AgentCard pointer on 0G
   * storage), fetches the card, and returns the origin of its `url` (the serve
   * endpoint, refreshed on storage as the container is (re)created). Throws if
   * the agent isn't provisioned yet (no URI, or a card with no url).
   */
  private async resolveAgentUrl(agentId: bigint): Promise<string> {
    const uri = await this.id.tokenURI(agentId);
    if (!uri) throw new Error(`agent ${agentId}: no on-chain URI yet (not provisioned)`);
    let card: Record<string, unknown>;
    try {
      card = (await (await fetch(uri)).json()) as Record<string, unknown>;
    } catch (e) {
      const viaAttestor = await this.provenAttestorUrl(agentId).catch((err: unknown) => (err instanceof Error ? err : new Error(String(err))));
      if (typeof viaAttestor === 'string') return viaAttestor;
      throw new Error(`agent ${agentId}: fetch AgentCard (${uri}) failed: ${(e as Error).message}; the attestor's URL did not prove itself either: ${viaAttestor.message}`);
    }
    const cardUrl = typeof card.url === 'string' ? card.url : '';
    if (!cardUrl) throw new Error(`agent ${agentId}: AgentCard has no serve url (not running)`);
    return new URL(cardUrl).origin;
  }

  private async signedHello(agentId: bigint, url: string): Promise<{ base: string; proof: ServeProof; surface: AgentSurface }> {
    const base = new URL(url).origin;
    const res = await fetch(`${base}/hello`, { signal: AbortSignal.timeout(10_000) })
      .catch((e: unknown) => { throw new Error(`agent ${agentId}: ${base} did not answer: ${e instanceof Error ? e.message : String(e)}`); });
    const proof = proofFromResponse(res);
    if (!proof) throw new UnprovenHelloError(`${base}/hello carried no X-Agent-Proof`);
    if (proof.agentId !== agentId) throw new UnprovenHelloError(`${base}/hello is signed as agent ${proof.agentId}, not ${agentId}`);
    const responseBytes = new Uint8Array(await res.arrayBuffer());
    const covered = taskRevealOf({ method: 'GET', url: `${base}/hello`, responseBytes, status: res.status })
      .some((reveal) => taskHashOf(reveal).toLowerCase() === proof.taskHash.toLowerCase());
    if (!covered) throw new UnprovenHelloError(`${base}/hello is not the answer its X-Agent-Proof signs`);
    const hello = JSON.parse(new TextDecoder().decode(responseBytes)) as { public_url?: string; services?: AgentServiceEntry[]; routes?: AgentRoute[] };
    if (!hello.public_url || new URL(hello.public_url).origin !== base) {
      throw new UnprovenHelloError(`${base}/hello is signed for ${hello.public_url || 'no address'}, not for ${base}`);
    }
    return { base, proof, surface: { services: hello.services ?? [], routes: hello.routes ?? [] } };
  }

  private async openKnown(agentId: bigint, known: KnownAgent): Promise<(AgentSurface & { base: string; identity: AgentIdentity }) | undefined> {
    const fromChain = async (): Promise<AgentIdentity> => {
      const [sealId, agentSeal] = await Promise.all([this.id.getSealId(agentId), this.id.getAgentSeal(agentId)]);
      return { sealId, agentSeal };
    };
    const kept = known.sealId && known.agentSeal ? { sealId: known.sealId, agentSeal: known.agentSeal } : undefined;
    const [answer, first] = await Promise.all([
      this.signedHello(agentId, known.url).catch((e: unknown) => { if (e instanceof UnprovenHelloError) return undefined; throw e; }),
      kept ?? fromChain(),
    ]);
    if (!answer) return undefined;
    const session = new ServeSession(this.ctx);
    const isSigner = ({ agentSeal }: AgentIdentity) => session.signedBy(answer.proof, agentSeal, BigInt(this.ctx.chain.id));
    let identity = first;
    if (!(await isSigner(identity))) {
      if (!kept) return undefined;
      identity = await fromChain();
      if (!(await isSigner(identity))) return undefined;
    }
    return { base: answer.base, ...answer.surface, identity };
  }

  private async provenAttestorUrl(agentId: bigint): Promise<string> {
    if (!this.ctx.attestorUrl) throw new Error('no attestor configured');
    const sealId = await this.id.getSealId(agentId);
    const r = await fetch(`${this.attestorBase()}/deployment/${sealId}`, { signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`/deployment/${sealId}: HTTP ${r.status}`);
    const row = (await r.json()) as { url?: string; agent_card?: { url?: string } };
    const raw = row.url ?? row.agent_card?.url;
    if (!raw) throw new Error('the attestor lists no serve url (not running)');
    const { base, proof } = await this.signedHello(agentId, raw);
    const verdict = await new ServeSession(this.ctx).verifyProof(proof);
    if (!verdict.signerMatches || !verdict.notExpired) {
      throw new Error(`${base}/hello is not signed by agent ${agentId}'s on-chain agentSeal: ${verdict.reasons.join('; ')}`);
    }
    return base;
  }

  /**
   * Read the agent's signed `/hello` to learn its declared surface AND its
   * numeric agentId — the latter from the response's `X-Agent-Proof` envelope,
   * so a caller who has only the URL still gets the id needed to authenticate.
   * Absent on pre-route / unprovisioned builds → empty surface + undefined id
   * (fetch/fetchWithProof still work; owner ops just aren't offered).
   */
  private async discoverSurface(base: string): Promise<AgentSurface> {
    try {
      const res = await fetch(`${base}/hello`);
      const hello = (await res.json()) as { services?: AgentServiceEntry[]; routes?: AgentRoute[] };
      const agentId = proofFromResponse(res)?.agentId; // /hello is signed; its envelope carries agent_id
      return { services: hello.services ?? [], routes: hello.routes ?? [], agentId };
    } catch {
      return { services: [], routes: [] }; // best-effort; fetch/fetchWithProof still work
    }
  }

  // — runtime: interacting with a live agent —

  /**
   * Greet a running agent and verify it in one call: GET {agentUrl}/hello,
   * capture the X-Agent-Proof header, and check the proof against chain
   * (signer == on-chain agentSeal, deadline, declared data hashes all on
   * chain — via {@link ServeSession}). Returns the agent's self-report
   * plus a structured verification. The whole "is this agent who it
   * claims, running what chain says" check, without hand-rolling the
   * fetch + parse + verify.
   *
   * The proof signature is bound to the VerifiedFeedbackRegistry, so the
   * check needs `addresses.verifiedFeedback` (fromAttestor fills it from
   * /config). Without it `verification.signerMatches` is false with the
   * reason 'no VerifiedFeedbackRegistry configured — cannot verify
   * serve-proof'.
   */
  async sayHi(agentUrl: string): Promise<{
    hello: {
      agent: Address; owner: Address; public_url: string; message: string;
      services: AgentServiceEntry[]; routes: AgentRoute[];
    };
    proof: ServeProof | null;
    verification: import('./ServeSession').ProofVerification | null;
  }> {
    const base = agentUrl.replace(/\/$/, '');
    const { response, proof } = await captureProof(() => fetch(`${base}/hello`));
    if (!response.ok) throw new Error(`sayHi: /hello returned HTTP ${response.status}`);
    const rawText = await response.text();
    const raw = JSON.parse(rawText) as {
      agent: Address; owner: Address; public_url: string; message: string;
      services?: AgentServiceEntry[]; routes?: AgentRoute[];
    };
    const hello = { ...raw, services: raw.services ?? [], routes: raw.routes ?? [] };
    // Per-exchange binding: the verification verdict is computed against the
    // exact /hello bytes received, so `services` (including `transport`) is
    // bound to this content, not only attributed to the signer.
    const task: TaskExchange = {
      method: 'GET', url: `${base}/hello`, requestBytes: '',
      responseBytes: rawText, status: response.status,
    };
    const verification = proof ? await new ServeSession(this.ctx).verifyProof(proof, { task }) : null;
    return { hello, proof, verification };
  }

  private attestorBase(): string {
    if (!this.ctx.attestorUrl) throw new Error('attestorUrl is required for listDeployments');
    return this.ctx.attestorUrl.replace(/\/$/, '');
  }

  /**
   * Normalized view of the attestor's /deployments listing. The raw rows
   * speak hex ("agent_id": "0x77") and snake_case; this returns bigint
   * agentIds and camelCase so they compose with every other SDK call.
   *
   * `url` is the agent's public base URL (feed it to sayHi/authenticate/
   * the /v1 chat API) — null until the container is provisioned.
   * `lastProvisionError` is WHY a deployment is stuck (e.g. "image_hash
   * not in validFrameworkHashes") — always check it before debugging a
   * deployment that never reaches `running`. It is non-null only when the
   * row is currently failed (any pipeline stage) or offline due to a
   * genuine container failure; recovered rows report null.
   *
   * `containerStatus` is what the agent's current container last reported
   * (`{ level, reason, at }`, owner listing only; null until that container
   * reports, and from attestors that predate the field). `phase` shows a
   * `warning` as `running`: the agent is up but needs the owner, for example
   * because its settings give it no model (`reason` says so; write them with
   * {@link AgentApi.setSettings}, then {@link AgentApi.pushSettingsToContainer}
   * applies them to the running container). Check it when a running agent
   * does not answer.
   *
   * When `phase` is `"failed"`, try {@link AgentApi.retry} FIRST — it resumes
   * the failed stages on the same identity. Redeploying instead orphans the
   * already-minted agent; reset only helps once the container stage is
   * reached.
   *
   * This is the PUBLIC listing: the attestor returns only non-sensitive fields
   * for an unauthenticated GET (issue #64), so `sandboxId`,
   * `lastProvisionError` and `containerStatus` come back **null** here. No tier carries the owner's
   * settings document — read it with {@link AgentApi.getSettings}, which is
   * owner-signed. `agentId`/`sealId`/`phase`/`url`/`name` are still
   * present, and `owner` and `agentSeal` appear for MINTED rows (both
   * chain-public once the agent exists — ownerOf /
   * getAgentSeal; unminted rows keep them withheld). `agentSeal` is the
   * agent's on-chain signing address: matching it against another row's
   * `owner` is how client code spots agent-owned agents (delegation
   * hierarchies, self-funded runs).
   * Use {@link AgentApi.listMyDeployments} — owner-signed — to get the withheld
   * fields for your own agents.
   */
  async listDeployments(): Promise<Array<{
    agentId: bigint | null; sealId: Hash; phase: string; framework: string | null;
    sandboxId: string | null; url: string | null; owner: Address | null; name: string | null;
    agentSeal: Address | null;
    createdAt: string | null; lastProvisionError: string | null;
    containerStatus: ContainerStatus | null;
    migrate: AgentMigration | null;
    payFrom: import('./context').SandboxPayFrom | null;
    placement: SandboxPlacement | null;
    lastRefused: LastRefused | null;
    storage: import('./AgentStorage').StorageRowOfDeployment | null;
  }>> {
    // slim=1 drops the embedded avatar data-URIs (~95% of the payload); servers
    // predating the param ignore it.
    const rows = (await (await fetch(`${this.attestorBase()}/deployments?slim=1`)).json()) as Array<Record<string, unknown>>;
    return rows.map((r) => this.normalizeDeploymentRow(r));
  }

  /**
   * The attestor's published release notices, newest first: what each
   * release changed, and the images it replaces with the end of their
   * transition period. Which of your agents run one of those images is on
   * {@link AgentApi.listMyDeployments} (`migrate`). Empty from an attestor
   * without release notices.
   */
  async releases(): Promise<ReleaseNotice[]> {
    return fetchReleases(this.attestorBase());
  }

  /**
   * Owner-scoped, authenticated listing — your own agents WITH the fields the
   * public {@link AgentApi.listDeployments} withholds (`sandboxId`,
   * `lastProvisionError`, `containerStatus`, stages). Signs `0GDeployments:<owner>:<ts>` with
   * `ctx.account` and sends it as `X-Auth-Message`/`X-Auth-Signature`; the
   * attestor verifies the signer controls `<owner>` before returning its rows.
   * Requires a wallet. This is how you get a container's `sandboxId` for
   * {@link AgentApi.stop}/{@link AgentApi.start}.
   */
  async listMyDeployments(): Promise<Awaited<ReturnType<AgentApi['listDeployments']>>> {
    requireDelegatedPermission(this.ctx, 'status', 'listMyDeployments');
    const { walletClient, account } = requireRequestSigner(this.ctx);
    const owner = requestOwner(this.ctx);
    if (!owner) throw new Error('listMyDeployments: a wallet, or a login, is required');
    const message = `0GDeployments:${owner}:${Math.floor(Date.now() / 1000)}`;
    const signature = await walletClient.signMessage({ account, message });
    const res = await fetch(`${this.attestorBase()}/deployments?owner=${owner}&slim=1`, {
      headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...recordHeaders(this.ctx) },
    });
    if (!res.ok) throw new Error(`listMyDeployments: HTTP ${res.status}: ${await res.text()}`);
    const rows = (await res.json()) as Array<Record<string, unknown>>;
    const { delegation } = this.ctx;
    const agents = delegation && holderSigns(this.ctx) ? delegation.record.agents : [];
    return rows
      .filter((r) => agents.length === 0 || agents.some((a) => typeof r.seal_id === 'string' && a.toLowerCase() === r.seal_id.toLowerCase()))
      .map((r) => this.normalizeDeploymentRow(r));
  }

  /** Map one raw attestor deployment row to the normalized SDK shape. Shared
   *  by the public {@link AgentApi.listDeployments} and the owner-scoped
   *  {@link AgentApi.listMyDeployments}; whatever the tier omits simply
   *  comes through as null — public tier: owner/agentSeal only on minted
   *  rows (agentSeal only from attestors carrying the field),
   *  sandboxId/lastProvisionError/containerStatus never; owner tier: everything present
   *  for your own rows, including unminted ones. */
  private normalizeDeploymentRow(r: Record<string, unknown>): {
    agentId: bigint | null; sealId: Hash; phase: string; framework: string | null;
    sandboxId: string | null; url: string | null; owner: Address | null; name: string | null;
    agentSeal: Address | null;
    createdAt: string | null; lastProvisionError: string | null;
    containerStatus: ContainerStatus | null;
    migrate: AgentMigration | null;
    payFrom: import('./context').SandboxPayFrom | null;
    placement: SandboxPlacement | null;
    lastRefused: LastRefused | null;
    storage: import('./AgentStorage').StorageRowOfDeployment | null;
  } {
    const card = (r.agent_card as Record<string, unknown>) ?? {};
    // The card's url points at the /hello card endpoint; the base (origin)
    // is what every other interaction wants.
    let url: string | null = null;
    try { url = card.url ? new URL(card.url as string).origin : null; } catch { /* malformed → null */ }
    // Failure reasons live on the per-track stage objects
    // (storage/mint/container_stage.reason); last_provision_error is a
    // sticky DB column (cleared only by the next accepted /provision or a
    // new container's boot ticket) so it is only consulted for
    // phase=failed, as a backstop — same gating and priority as the
    // attestor console's failureReason(). phase=offline surfaces only a
    // genuine container failure (a clean owner stop carries no reason);
    // recovered rows report null rather than a stale sticky error. (These
    // stage fields are owner-tier only — on the public listing they are
    // absent, so failureReason naturally degrades to null.)
    const stageReason = (stage: unknown): string | null => {
      const s = stage as { state?: string; reason?: string } | null;
      return s?.state === 'failed' && s.reason ? s.reason : null;
    };
    const phase = (r.phase as string) ?? 'unknown';
    const placementPriceOf = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null);
    const rawPlacement = (r.placement ?? null) as { payer?: unknown; provider_app_id?: unknown; preview_urls?: unknown; hourly_micros?: unknown; stopped_hourly_micros?: unknown } | null;
    const placement: SandboxPlacement | null = rawPlacement ? {
      payer: (rawPlacement.payer as Address) ?? '',
      providerAppId: (rawPlacement.provider_app_id as string) ?? '',
      previewUrls: (rawPlacement.preview_urls as Record<string, string>) ?? {},
      hourlyMicros: placementPriceOf(rawPlacement.hourly_micros),
      stoppedHourlyMicros: placementPriceOf(rawPlacement.stopped_hourly_micros),
    } : null;
    const failureReason =
      phase === 'failed'
        ? stageReason(r.storage_stage) ??
          stageReason(r.mint_stage) ??
          stageReason(r.container_stage) ??
          ((r.last_provision_error as string) ?? null)
        : phase === 'offline'
          ? stageReason(r.container_stage)
          : null;
    return {
      agentId: r.agent_id ? BigInt(r.agent_id as string) : null,
      agentSeal: (r.agent_seal_addr as Address) ?? null,
      sealId: r.seal_id as Hash,
      phase,
      framework: (r.framework as string) ?? null,
      sandboxId: (r.sandbox_id as string) ?? null,
      url,
      owner: (r.owner as Address) ?? null,
      name: (card.name as string) ?? null,
      createdAt: (r.created_at as string) ?? null,
      lastProvisionError: failureReason,
      lastRefused: lastRefusedOf(r),
      containerStatus: containerStatusOf(r.container_status),
      // Owner tier only: the release that asks this agent to move to a
      // newer image, and by when (GET /releases has the notes).
      migrate: agentMigrationOf(r.migrate),
      // No `settings`: the owner's configuration document is owner-gated on
      // READ as well as write and is served only by {@link getSettings}. No
      // listing tier carries it, so advertising it here would have meant a
      // field that is null even for a configured agent.
      // A row with a placement was bought on the account way; one with a
      // sandbox but no placement is the deposit way; no sandbox, no way.
      payFrom: placement ? '0g-account' : ((r.sandbox_id as string) ? 'deposit' : null),
      placement,
      storage: storageOfRow(r.storage),
    };
  }

  /** The placement an owner-tier row carries for a sandbox bought on the
   *  account way: who pays for it, the provider app the broker placed it
   *  with, and the public address of each port. null on the deposit way. */
  async deployment(sealId: Hash): Promise<{ sealId: Hash; sandboxId: string | null; payFrom: import('./context').SandboxPayFrom | null }> {
    return this.attestor.deploymentInfo(sealId);
  }

  getOperator(sealId: Hash): Promise<OperatorState> {
    return this.attestor.getOperator(sealId);
  }

  setOperator(sealId: Hash, operator: Address, opts: OperatorOptions = {}): Promise<OperatorState> {
    return this.attestor.setOperator(sealId, operator, opts);
  }

  /** Owner-only. Revokes the operator and retires the current runtime. */
  revokeOperator(sealId: Hash, opts: { baseVersion?: number } = {}): Promise<OperatorState> {
    return this.attestor.revokeOperator(sealId, opts);
  }

  async stop(sealId: Hash, sandboxId?: string, opts: { payFrom?: import('./context').SandboxPayFrom; wait?: 'stopped'; timeoutMs?: number; pollIntervalMs?: number; signal?: AbortSignal } = {}): Promise<{ phase: string } | void> {
    const watch = this.attestor.watchRow(sealId, opts.pollIntervalMs ?? LOOK_MS);
    let baseline = opts.wait === 'stopped' ? stopMarkOf(await watch.look()) : null;
    await this.attestor.lifecycle('stop', { sealId, sandboxId, resolveSandbox: !sandboxId, payFrom: opts.payFrom });
    if (opts.wait !== 'stopped') return;
    const deadline = Date.now() + (opts.timeoutMs ?? 90_000);
    for (;;) {
      if (opts.signal?.aborted) throw new StopWaitCancelledError();
      const row = stopMarkOf(await watch.look({ deadline, signal: opts.signal }));
      if (opts.signal?.aborted) throw new StopWaitCancelledError();
      if (row) {
        if (baseline === null) baseline = row;
        if (row.phase !== null && row.phase !== 'running') return { phase: row.phase };
        if (row.lastProvisionError !== null
          && row.lastProvisionError.startsWith('stop refused: ')
          && row.lastProvisionErrorAt !== null
          && row.lastProvisionErrorAt !== baseline?.lastProvisionErrorAt) {
          throw new StopRefusedError(row.lastProvisionError.slice('stop refused: '.length));
        }
      }
      if (Date.now() >= deadline) throw new StopTimedOutError(opts.timeoutMs ?? 90_000);
    }
  }
  /**
   * Bring an agent online with its owner or appointed operator wallet.
   * The signing wallet controls and pays for the sandbox. Two shapes:
   *  - `start(sealId, sandboxId)` — resume a STOPPED container.
   *  - `start(sealId, options?)` — resumes the mapped sandbox, or first
   *    provisions a mint-only agent when there is no sandbox mapping. It never
   *    resets a mapped sandbox automatically after a failed resume.
   *    A first provision spins a fresh
   *    container. The semantic counterpart to a sandbox-less `deploy` —
   *    use this, not `reset` (which means "recreate an existing container").
   *    `apiKey`, the model key, goes into the agent's credential set (see
   *    {@link ModelKeyLifecycleOpts}); a set that holds one already needs
   *    none. When a server supplies the key, pass its
   *    `credentials.sealModelKey` output as `sealedModelKey` instead of
   *    `apiKey`, so the key never reaches the signer at all.
   *
   * Owner calls, like {@link reset}, first store the default model
   * (`DEFAULT_PERSONA_INFERENCE`) as the agent's settings document when it
   * has none and could boot without a model: a clone, or an agent that has
   * provisioned before (`needsDefaultSettings`). That write is one more
   * owner signature, made after every check that can refuse the call; an
   * existing document is never replaced. Operator calls do not write settings
   * or credentials; the owner must configure the model before delegation.
   */
  start(sealId: Hash, sandboxId: string): Promise<void>;
  start(sealId: Hash, opts?: ModelKeyLifecycleOpts): Promise<void>;
  async start(sealId: Hash, arg?: string | ModelKeyLifecycleOpts): Promise<void> {
    if (typeof arg === 'string') return this.attestor.lifecycle('start', { sealId, sandboxId: arg });
    return this.attestor.lifecycle('start', { sealId, resolveSandbox: true,
      provider: arg?.provider ?? arg?.sealedModelKey?.provider, sealedImage: arg?.sealedImage,
      ...requestKey(arg ?? {}), operatorOptions: arg ?? {},
      payFrom: arg?.payFrom, maxHourlyMicros: arg?.maxHourlyMicros,
      prepareModelKey: (create) => this.modelKeyPlan(sealId, arg ?? {}, { ownerResolved: true, create }) });
  }
  /**
   * Reset (recreate) an agent's container, preserving its on-chain
   * identity — a fresh boot on the 0g-harness image that re-reads iData from
   * chain; an agent minted on a retired framework is converted at that boot
   * (LEGACY(framework-migration)). An operator needs the owner's
   * `allowRecreate` permission and cannot supply model or credential changes. The new
   * container takes its model key from the agent's credential set at boot:
   * a key held there needs no `apiKey`. A given `apiKey` (or
   * `sealedModelKey`) is stored there first, as for {@link start}.
   * LEGACY(model-key): for older images it also rides the request, sealed
   * to the agent's agentSeal key when the attestor advertises
   * `secret_env_scheme`, else in clear (`secretEnv`).
   *
   * An agent with no settings document boots on the model pinned in its
   * minted persona, which leaves the chain at its first commit. So when the
   * agent has none and is a clone or has provisioned before
   * (`needsDefaultSettings`), the default model (`DEFAULT_PERSONA_INFERENCE`,
   * 0g-compute) is stored as its first document before the envelope is
   * signed (one more owner signature, after every check that can refuse the
   * call); an existing document is never replaced. Such an agent cannot be
   * reset onto another `provider` until its settings name one: write them
   * with {@link setSettings} first.
   */
  async reset(sealId: Hash, opts?: ModelKeyLifecycleOpts): Promise<void> {
    return this.attestor.lifecycle('reset', { sealId, provider: opts?.provider ?? opts?.sealedModelKey?.provider,
      sealedImage: opts?.sealedImage, ...requestKey(opts ?? {}),
      operatorOptions: opts ?? {},
      payFrom: opts?.payFrom, maxHourlyMicros: opts?.maxHourlyMicros,
      prepareModelKey: (create) => this.modelKeyPlan(sealId, opts ?? {}, { ownerResolved: true, create }) });
  }

  /**
   * The agent's current settings document — which model it thinks with, and
   * how hard — with the version to write it back against. `settings: null`
   * means it has never been configured; `version: 0` then, which is exactly
   * the `baseVersion` a first write takes.
   *
   * OWNER-SIGNED: the document is the owner's, not public, so this needs a
   * wallet and the attestor checks it against the LIVE on-chain owner. It is
   * not carried on {@link listDeployments} rows or anywhere else.
   *
   * Configuration deliberately does NOT live on chain: it is re-suppliable
   * (an owner re-picks a model in ten seconds), where the agent's memory is
   * not. The attestor holds this blob opaquely and hands it to the container
   * on every boot.
   */
  async getSettings(sealId: Hash): Promise<{ settings: SettingsDoc | null; version: number }> {
    return this.attestor.getSettings(sealId);
  }

  /**
   * Replace the agent's settings document (owner-signed; the attestor
   * verifies the signer against the LIVE on-chain owner). Returns the new
   * version.
   *
   * WHOLE-DOCUMENT, COMPARE-AND-SWAP write — what you pass becomes the
   * document, and `baseVersion` is the version you read before editing:
   *
   * ```typescript
   * const { settings, version } = await ag.agent.getSettings(sealId);
   * await ag.agent.setSettings(
   *   sealId,
   *   { ...(settings ?? {}), model: '0gm-1.0-35b-a3b' },
   *   { baseVersion: version },
   * );
   * ```
   *
   * If the stored version has moved on — another client, another device — the
   * write is refused with {@link SettingsConflictError}, which carries the
   * document that is actually there. Show it and let a human decide; do not
   * loop on it, or the other writer's change is what disappears.
   *
   * The container applies it on its next boot and reports back, which
   * promotes it to last-known-good; a container that keeps coming back
   * without ever confirming one is handed the last document a boot did
   * confirm, so a document that prevents boot costs a boot, not the agent.
   *
   * Pass `onWarn` for the advisory model check before signing (a model
   * missing from the 0G router catalog is reported, never blocked).
   */
  async setSettings(
    sealId: Hash,
    settings: SettingsDoc,
    opts: { baseVersion: number; onWarn?: (warning: string) => void; modelKey?: string },
  ): Promise<{ version: number }> {
    // A provider switch takes the new provider's key with it: stored (and
    // pushed to the running agent) first, so the agent can switch to it.
    if (opts.modelKey) await this.credentials.setModelKey(sealId, settings.provider ?? '0g-compute', opts.modelKey);
    return this.attestor.setSettings({
      sealId,
      settings,
      baseVersion: opts.baseVersion,
      onWarn: opts.onWarn,
    });
  }

  /**
   * LEGACY(model-key): use `credentials.sealModelKey`, whose key goes into
   * the agent's credential set and reaches every boot; this one reaches only
   * the request it is sent with.
   *
   * Seal an inference key to one agent WITHOUT signing anything — for the
   * integrator whose server supplies the key while the agent's owner signs
   * in a browser. The server calls this (a read-only client is enough: no
   * wallet), hands the browser only the returned ciphertext, and the browser
   * calls `start` / `reset` / `retry` with `{ sealedSecretEnv }`. The key
   * never reaches the browser, and the wallet prompt shows only ciphertext.
   *
   * `owner` must be the address that will sign; the agent's container
   * applies the secret only while that address owns the agent on chain.
   * Requires the attestor to advertise `secret_env_scheme`. Refusals throw
   * {@link SecretEnvRefusedError}.
   */
  sealApiKey(sealId: Hash, opts: { owner: Address; apiKey: string; provider?: string; sealedImage?: string }): Promise<string> {
    return this.attestor.sealApiKey({ sealId, ...opts });
  }

  /**
   * Soft-retry a stuck deployment (owner-signed), preserving its identity.
   * This is the FIRST recovery step for a `phase: "failed"` row (see
   * {@link listDeployments}) — it re-runs the failed idempotent stages
   * (storage upload, mint re-fetch, setAgentURI, …) against the same sealId,
   * where redeploying would orphan an already-minted agent.
   *
   * The owner signs a create envelope, so when the container failed or was
   * stopped it continues past those stages into container creation,
   * optionally on `sealedImage`. A model key given (`apiKey` or
   * `sealedModelKey`) is stored in the credential set as with {@link reset}.
   */
  async retry(sealId: Hash, opts?: ModelKeyLifecycleOpts): Promise<void> {
    const key = await this.modelKeyPlan(sealId, opts ?? {});
    return this.attestor.retry({ sealId, provider: opts?.provider ?? opts?.sealedModelKey?.provider, sealedImage: opts?.sealedImage, ...requestKey(opts ?? {}), ...key, payFrom: opts?.payFrom, maxHourlyMicros: opts?.maxHourlyMicros });
  }

  async deploymentStages(sealId: Hash): Promise<DeploymentStages> {
    return (await this.readRecord(sealId))?.stages ?? {};
  }

  private recordUrl(sealId: Hash): string {
    return `${this.attestorBase()}/deployment/${sealId}`;
  }

  private async readRecord(sealId: Hash): Promise<{ stages: DeploymentStages; row: DeploymentListRow } | null> {
    try {
      const res = await fetch(this.recordUrl(sealId), { signal: AbortSignal.timeout(10_000) });
      if (!res.ok) return null;
      return this.recordOf(sealId, (await res.json()) as Record<string, unknown>);
    } catch {
      return null;
    }
  }

  private recordOf(sealId: Hash, said: Record<string, unknown>): { stages: DeploymentStages; row: DeploymentListRow } | null {
    try {
      const d = said as Record<string, unknown> & {
        storage_stage?: DeploymentStageRead;
        mint_stage?: DeploymentStageRead;
        container_stage?: DeploymentStageRead;
        sandbox_id?: string;
        last_provision_error?: string | null;
        last_provision_error_at?: string | null;
      };
      const stages = {
        storage: d.storage_stage,
        mint: d.mint_stage,
        container: d.container_stage,
        sandboxId: typeof d.sandbox_id === 'string' ? d.sandbox_id : undefined,
        lastProvisionError: typeof d.last_provision_error === 'string' ? d.last_provision_error : null,
        lastProvisionErrorAt: typeof d.last_provision_error_at === 'string' ? d.last_provision_error_at : null,
      };
      return { stages, row: this.normalizeDeploymentRow({ ...d, seal_id: sealId }) };
    } catch {
      return null;
    }
  }

  async readStages(sealId: Hash): Promise<DeploymentStages> {
    for (let attempt = 0; ; attempt++) {
      const read = await this.readRecord(sealId);
      if (read !== null) return read.stages;
      if (attempt >= 2) throw new StagesUnreadableError();
      await new Promise((resolve) => setTimeout(resolve, 1_000));
    }
  }

  /**
   * Wait for a deploy OR clone to mint on-chain, returning the new agent's
   * tokenId (agentId). Both are async and return only a `seal_id` up front — the
   * tokenId doesn't exist until the background mint. This polls
   * `getAgentIdBySealId(sealId)` (0 until minted), no WebSocket. A stage the
   * wait already saw before its first poll (written before the request that
   * started this work, e.g. by an earlier failed attempt that `retry` now
   * re-runs) cannot fail the wait: only a stage whose `at` moved after the
   * wait began counts, and `submitted` / `not_started` are not final, so a
   * retry that turns an old failure into a fresh run keeps polling until the
   * mint lands or the new stage fails. Throws on such a fresh pre-mint
   * failure, surfacing its owner-scoped reason — or on timeout. A sandbox that
   * is refused while the mint is on its way does not end the wait: the agent
   * exists then, and can be started.
   *
   * Without a `before` the wait reads the stages when it starts and counts
   * only later moves; that form is only for a request that has not been sent
   * yet — a request already sent (retry, reset, start) must carry the
   * reading {@link readStages} took before it, or an earlier failure reads
   * as this request's.
   *
   * @example
   * const before = await ag.agent.readStages(sealId);
   * await ag.agent.retry(sealId);
   * const tokenId = await ag.agent.waitForMint(sealId, { before });
   */
  async waitForMint(
    sealId: Hash,
    opts: { timeoutMs?: number; pollIntervalMs?: number; before?: DeploymentStages } = {},
  ): Promise<bigint> {
    const timeoutMs = opts.timeoutMs ?? 180_000;
    const pollIntervalMs = opts.pollIntervalMs ?? LOOK_MS;
    const deadline = Date.now() + timeoutMs;
    const before = opts.before ?? await this.readStages(sealId);
    let containerFailedAt: number | null = null;
    for (;;) {
      const next = Date.now() + pollIntervalMs;
      const [agentId, stages] = await Promise.all([
        // transient RPC hiccup — treat as "not ready yet" and keep polling
        this.id.getAgentIdBySealId(sealId).catch(() => 0n),
        this.deploymentStages(sealId),
      ]);
      if (agentId !== 0n) return agentId;
      const mintIsOut = ['submitted', 'confirmed'].includes(stages.mint?.state ?? '');
      let fresh = freshFailedStage(stages, before, ['storage', 'mint']);
      if (fresh === null && !mintIsOut) {
        // A container that failed (no room for a sandbox) says nothing about the mint, which is on its way beside it.
        const container = freshFailedStage(stages, before, ['container']);
        containerFailedAt = container === null ? null : containerFailedAt ?? Date.now();
        if (containerFailedAt !== null && (Date.now() >= deadline || Date.now() - containerFailedAt >= MINT_AFTER_CONTAINER_MS)) fresh = container;
      }
      if (fresh !== null) {
        throw new Error(`waitForMint: seal ${sealId} failed — ${fresh ?? 'unknown'}`);
      }
      const refusal = freshRefusalOf(stages, before, ['start', 'reset']);
      if (refusal) {
        throw new RequestRefusedError(refusal.request, refusal.reason);
      }
      if (Date.now() >= deadline) {
        const refused = freshFailedStage(stages, before);
        throw new Error(`waitForMint: seal ${sealId} not minted within ${timeoutMs}ms${refused ? `; its sandbox was refused: ${refused}` : ''}`);
      }
      await until(next);
    }
  }

  /**
   * Wait for a freshly-deployed/cloned agent's CONTAINER to come up, returning
   * its agentId + reachable base url. {@link deploy}/{@link clone} with
   * `wait: 'minted'` only block on the on-chain mint — the agentId exists but
   * the container (and its url) may still be on its way; `wait: 'running'`
   * routes here to also block on provision. Polls the agent's own record;
   * a container stage the wait already saw before its first poll cannot fail
   * it (see {@link waitForMint}), `submitted` / `not_started` are not final,
   * and a freshly failed stage throws with its reason. Throws on timeout
   * (default 300s, longer than mint because provision includes container start).
   *
   * Without a `before` the wait reads the stages when it starts and counts
   * only later moves; that form is only for a request that has not been sent
   * yet — a request already sent (retry, reset, start) must carry the
   * reading {@link readStages} took before it, or an earlier failure reads
   * as this request's.
   *
   * @example
   * const before = await ag.agent.readStages(sealId);
   * await ag.agent.start(sealId);
   * const r = await ag.agent.waitForRunning(sealId, { before });
   */
  async waitForRunning(
    sealId: Hash,
    opts: { timeoutMs?: number; pollIntervalMs?: number; before?: DeploymentStages } = {},
  ): Promise<{ agentId: bigint; url: string }> {
    const timeoutMs = opts.timeoutMs ?? 300_000;
    const pollIntervalMs = opts.pollIntervalMs ?? LOOK_MS;
    const deadline = Date.now() + timeoutMs;
    const before = opts.before ?? await this.readStages(sealId);
    const beforeContainer = opts.before?.container;
    let progressed = !opts.before || !beforeContainer || beforeContainer.at === undefined;
    const watch = new RowWatch(this.recordUrl(sealId), pollIntervalMs);
    for (;;) {
      // transient attestor hiccup — treat as "not ready yet" and keep polling
      const said = await watch.look({ deadline });
      const read = said && this.recordOf(sealId, said);
      const stages = read?.stages ?? {};
      let row = read?.row;
      if (!progressed && stages.container) {
        const fresh = stages.container.at !== undefined
          && beforeContainer?.at !== undefined
          && stages.container.at > beforeContainer.at;
        progressed = (fresh && !(stages.container.state === 'confirmed' && beforeContainer.state === 'confirmed'))
          || (stages.sandboxId !== undefined && opts.before?.sandboxId !== undefined && stages.sandboxId !== opts.before.sandboxId);
      }
      // A record of an older attestor may leave out what its listing says.
      if (progressed && row && (row.phase === 'unknown' || (row.phase === 'running' && !(row.url && row.agentId != null)))) {
        row = (await this.listDeployments().catch(() => [])).find((r) => r.sealId === sealId);
      }
      if (progressed && row?.phase === 'running' && row.url && row.agentId != null) {
        return { agentId: row.agentId, url: row.url };
      }
      const refusal = freshRefusalOf(stages, before, ['start', 'reset']);
      if (refusal) {
        throw new RequestRefusedError(refusal.request, refusal.reason);
      }
      const fresh = freshFailedStage(stages, before);
      if (fresh !== null) {
        throw new Error(`waitForRunning: seal ${sealId} failed — ${fresh ?? 'unknown'}`);
      }
      if (Date.now() >= deadline) {
        throw new Error(`waitForRunning: seal ${sealId} not running within ${timeoutMs}ms (phase=${row?.phase ?? '?'})`);
      }
    }
  }

  // — reads —
  getAgentSeal(agentId: bigint): Promise<Address> { return this.id.getAgentSeal(agentId); }
  getSealId(agentId: bigint): Promise<Hash> { return this.id.getSealId(agentId); }
  getAgentIdBySealId(sealId: Hash): Promise<bigint> { return this.id.getAgentIdBySealId(sealId); }
  isSealIdBound(sealId: Hash): Promise<boolean> { return this.id.isSealIdBound(sealId); }
  intelligentDatasOf(tokenId: bigint): Promise<IntelligentDataResult[]> { return this.id.intelligentDatasOf(tokenId); }
  sealedKeysOf(tokenId: bigint): Promise<`0x${string}`[]> { return this.id.sealedKeysOf(tokenId); }
  ownerOf(tokenId: bigint): Promise<Address> { return this.id.ownerOf(tokenId); }
  balanceOf(owner: Address): Promise<bigint> { return this.id.balanceOf(owner); }
  waitForTransaction(txHash: Hash): Promise<TransactionReceipt> { return this.id.waitForTransaction(txHash); }
}

/** Reputation: serve-proof transport/verify + on-chain feedback. */
export class ReputationApi {
  private readonly rep: ReputationClient;
  private readonly session: ServeSession;
  constructor(ctx: Ctx) {
    this.rep = new ReputationClient(ctx);
    this.session = new ServeSession(ctx);
  }

  // — serve-proof transport (framework-agnostic; captures X-Agent-Proof) —
  capture(call: () => Promise<Response>) { return captureProof(call); }
  proofFromResponse(res: Response): ServeProof | null { return proofFromResponse(res); }
  parseServeProofHeader(value: string): ServeProof { return parseServeProofHeader(value); }
  /** Verify a serve-proof. Without `opts.task`: signer attribution only.
   *  With a task (a TaskReveal, the TaskExchange a recorder returned, or
   *  null for "not recorded") the verdict additionally binds the proof to
   *  that exchange's bytes — see ServeSession.verifyProof. */
  verifyProof(proof: ServeProof, opts?: { task?: TaskReveal | TaskExchange | null }) {
    return this.session.verifyProof(proof, opts);
  }

  // — feedback (canonical write + TEE verification mark, bundled) —
  giveFeedback(params: GiveFeedbackParams): Promise<GiveFeedbackResult> { return this.rep.giveFeedback(params); }
  attestFeedback(agentId: bigint, feedbackIndex: bigint, proof: ServeProof): Promise<WriteContractReturnType> { return this.rep.attestFeedback(agentId, feedbackIndex, proof); }
  attestFeedbackWithTask(agentId: bigint, feedbackIndex: bigint, proof: ServeProof, task: TaskReveal): Promise<WriteContractReturnType> { return this.rep.attestFeedbackWithTask(agentId, feedbackIndex, proof, task); }
  revokeFeedback(agentId: bigint, feedbackIndex: bigint): Promise<WriteContractReturnType> { return this.rep.revokeFeedback(agentId, feedbackIndex); }
  appendResponse(params: AppendResponseParams): Promise<WriteContractReturnType> { return this.rep.appendResponse(params); }
  // — canonical reads (raw feedback, verified or not) —
  readFeedback(agentId: bigint, client: Address, feedbackIndex: bigint): Promise<Feedback> { return this.rep.readFeedback(agentId, client, feedbackIndex); }
  readAllFeedback(params: ReadAllFeedbackParams): Promise<Feedback[]> { return this.rep.readAllFeedback(params); }
  getSummary(params: GetSummaryParams): Promise<FeedbackSummary> { return this.rep.getSummary(params); }
  getClients(agentId: bigint): Promise<Address[]> { return this.rep.getClients(agentId); }
  getLastIndex(agentId: bigint, client: Address): Promise<bigint> { return this.rep.getLastIndex(agentId, client); }
  getResponseCount(agentId: bigint, client: Address, feedbackIndex: bigint, responders: Address[]): Promise<bigint> { return this.rep.getResponseCount(agentId, client, feedbackIndex, responders); }
  // — verified reads (TEE marks) —
  isVerified(agentId: bigint, client: Address, feedbackIndex: bigint): Promise<boolean> { return this.rep.isVerified(agentId, client, feedbackIndex); }
  getVerifiedIndexes(agentId: bigint, client: Address): Promise<bigint[]> { return this.rep.getVerifiedIndexes(agentId, client); }
  getVerifiedClients(agentId: bigint): Promise<Address[]> { return this.rep.getVerifiedClients(agentId); }
  getVerifiedSummary(params: GetSummaryParams): Promise<FeedbackSummary> { return this.rep.getVerifiedSummary(params); }
  getVerifiedEndpoint(agentId: bigint, client: Address, feedbackIndex: bigint): Promise<string> { return this.rep.getVerifiedEndpoint(agentId, client, feedbackIndex); }
  getVerifiedSummaryForEndpoint(agentId: bigint, uri: string, clients?: Address[]): Promise<FeedbackSummary> { return this.rep.getVerifiedSummaryForEndpoint(agentId, uri, clients); }
  getServeData(agentId: bigint, client: Address, feedbackIndex: bigint): Promise<ServeData> { return this.rep.getServeData(agentId, client, feedbackIndex); }
  /** The sealed program and official harness version a verified entry's v2 proof named; zero for a v1 entry (registry 1.3.0+). */
  getServeLayers(agentId: bigint, client: Address, feedbackIndex: bigint): Promise<ServeLayers> { return this.rep.getServeLayers(agentId, client, feedbackIndex); }
  waitForTransaction(txHash: Hash): Promise<TransactionReceipt> { return this.rep.waitForTransaction(txHash); }
}

/** Attestor-wide operations, authorized by its current Tapp owner. */
export class AdminApi {
  constructor(private readonly attestor: AttestorClient) {}

  updateProviders(providers: InferenceProvider[], opts: { baseVersion: number }) { return this.attestor.updateProviders(providers, opts.baseVersion); }

  prepareProviderUpdate(providers: InferenceProvider[], opts: { baseVersion: number }) { return this.attestor.prepareProviderUpdate(providers, opts.baseVersion); }

  publishSignedProviders(update: { document: string; signature: `0x${string}` }) { return this.attestor.publishSignedProviders(update); }
}

/** The AgentDNA SDK entry point, exported as `AgentDNA` (`AgenticID` is the
 *  legacy alias). */
export interface RevokedDelegations {
  ids: Hash[];
  sessionCutoff?: number;
  operatorCutoff?: number;
  ownerSince?: number | null;
}

export interface DelegationsApi {
  domain(): { chainId: number; contract: Address };
  register(record: DelegationRecord, signature: Hex): Promise<ListedDelegation>;
  list(owner?: Address): Promise<ListedDelegation[]>;
  revoked(since?: number, sealId?: Hash): Promise<RevokedDelegations>;
  revoke(target?: Hash | StoredLogin): Promise<void>;
  revokeAll(opts: { kind: 'session' | 'operator' }): Promise<void>;
}

export class AgenticID {
  readonly agent: AgentApi;
  readonly admin: AdminApi;
  readonly reputation: ReputationApi;
  readonly delegations: DelegationsApi;
  readonly sandboxGrant: {
    status(owner?: Address, opts?: { payFrom?: import('./context').SandboxPayFrom }): Promise<import('./SandboxGrant').SandboxGrantStatus>;
    allow(opts?: { actions?: ('start' | 'stop' | 'create' | 'delete')[]; validUntil?: number; payFrom?: import('./context').SandboxPayFrom }): Promise<void>;
    revoke(opts?: { payFrom?: import('./context').SandboxPayFrom }): Promise<void>;
  };
  /** Owner credentials served by the agent's sealed credential proxy. */
  readonly credentials: CredentialsApi;
  private readonly infra: SandboxClient;
  /** Long-lived so its instance caches (/config: provider address, sandbox
   *  endpoint) are paid once per session, not per call. */
  private readonly attestor: AttestorClient;
  private readonly ctx: Ctx;
  readonly storage: import('./AgentStorage').AgentStorage;

  constructor(config: AgenticIDConfig, initialConfig?: import('./context').AttestorPublicConfig) {
    const ctx = buildCtx(config, initialConfig);
    this.ctx = ctx;
    this.attestor = new AttestorClient(ctx, initialConfig);
    this.storage = new AgentStorage(ctx);
    this.credentials = new CredentialsApi(ctx, this.attestor);
    this.agent = new AgentApi(ctx, initialConfig, this.credentials, this.attestor);
    this.reputation = new ReputationApi(ctx);
    this.infra = new SandboxClient(ctx);
    this.admin = new AdminApi(this.attestor);
    this.delegations = {
      domain: () => ({ chainId: this.ctx.chain.id, contract: this.ctx.addresses.agenticID }),
      register: (record, signature) => this.attestor.registerDelegation(record, signature),
      list: (owner) => this.attestor.listDelegationRecords(owner),
      revoked: (since, sealId) => this.attestor.revokedDelegationRecords(undefined, since, sealId),
      revoke: (target) => this.attestor.revokeDelegation(target),
      revokeAll: (opts) => this.attestor.revokeDelegationKind(opts.kind),
    };
    this.sandboxGrant = {
      status: (owner, opts) => {
        const who = owner ?? requestOwner(this.ctx);
        if (!who) throw new Error('sandboxGrant.status: pass the owner, or construct the client with a wallet or a login');
        return this.attestor.sandboxGrantStatus(who, opts);
      },
      allow: (opts) => this.attestor.allowSandboxGrant(opts),
      revoke: (opts) => this.attestor.revokeSandboxGrant(opts),
    };
  }

  /**
   * Block until a top-level tx (ack/deposit) is mined. `ack()`/`deposit()`
   * return the hash immediately, like any writeContract — reading state
   * right after (ackStatus/getBalance) can race the still-pending tx and
   * see the old value. `ag.agent`/`ag.reputation` have their own
   * equivalents for txs made through those namespaces.
   */
  waitForTransaction(txHash: Hash): Promise<TransactionReceipt> {
    return this.ctx.publicClient.waitForTransactionReceipt({ hash: txHash, ...RECEIPT_WAIT });
  }

  /**
   * Bootstrap a client from ONE URL: the attestor's GET /config is the
   * environment's self-description (contract set, chain RPC, component
   * appIds), so `attestorUrl` alone fully determines an environment —
   * switching environments is switching URLs, with no hand-copied
   * address set to go stale. Explicit `overrides` win over /config for
   * callers who verify addresses out-of-band rather than trusting the
   * attestor. Addresses absent from /config resolve to the zero address
   * (their module reads as "not deployed here").
   */
  static async fromAttestor(
    attestorUrl: string,
    opts?: Omit<AgenticIDConfig, 'addresses' | 'attestorUrl'> & { overrides?: Partial<import('./constants').ContractAddresses> },
  ): Promise<AgenticID> {
    const base = attestorUrl.replace(/\/$/, '');
    const r = await fetch(`${base}/config`);
    if (!r.ok) throw new Error(`fromAttestor: GET ${base}/config returned HTTP ${r.status}`);
    const cfg = (await r.json()) as Record<string, string | undefined>;
    const Z = '0x0000000000000000000000000000000000000000' as Address;
    const addr = (v: string | undefined): Address => (v && v.length === 42 ? (v as Address) : Z);
    const { overrides, ...rest } = opts ?? {};
    // The signing chain MUST match what the attestor targets, or every tx is
    // signed with the wrong chainId and the node rejects it ("have X want Y").
    // Derive the viem chain from /config.chain_id — without this the SDK fell
    // back to the hardcoded testnet default (16602), so a mainnet attestor's
    // RPC got testnet-signed txs.
    const cfgChainId = cfg.chain_id ? Number(cfg.chain_id) : undefined;
    const chainFromCfg = rest.chain
      ?? (cfgChainId === ZERO_G_MAINNET.id ? (ZERO_G_MAINNET as unknown as import('viem').Chain)
        : cfgChainId === ZERO_G_TESTNET.id ? (ZERO_G_TESTNET as unknown as import('viem').Chain)
        : cfgChainId != null
          ? ({ id: cfgChainId, name: `chain-${cfgChainId}`, nativeCurrency: { name: '0G', symbol: '0G', decimals: 18 }, rpcUrls: { default: { http: [cfg.chain_rpc ?? ''] } } } as unknown as import('viem').Chain)
          : undefined);
    const known = cfg as unknown as import('./context').AttestorPublicConfig;
    const client = new AgenticID({
      ...rest,
      attestorUrl: base,
      rpcUrl: rest.rpcUrl ?? cfg.chain_rpc,
      ...(chainFromCfg ? { chain: chainFromCfg } : {}),
      addresses: {
        agenticID: addr(cfg.agentic_id_addr),
        verifiedFeedback: addr(cfg.verified_feedback_addr),
        feedbackBatcher: addr(cfg.feedback_batcher_addr),
        cloneGate: addr(cfg.clone_gate_addr),
        teeDataVerifier: addr(cfg.tee_data_verifier_addr),
        tappRegistry: addr(cfg.tapp_registry_addr),
        sandboxServing: addr(cfg.sandbox_serving_addr),
        ...overrides,
      },
    }, known);
    if (Number(cfg.provider_registry_schema) === 1) await client.attestor.getProviderRegistry({ config: known });
    return client;
  }

  requiredApps(request?: import('./SandboxClient').RequiredAppsRequest): Promise<string[]> { return this.infra.requiredApps(request); }
  depositAckAppIds(): Promise<string[] | null> { return this.infra.depositAckAppIds(); }
  ack(opts?: { payFrom?: import('./context').SandboxPayFrom }): Promise<WriteContractReturnType | null> { return this.infra.ack(opts); }
  components(user?: Address) { return this.infra.components(user); }
  ackStatus(user?: Address, opts?: { payFrom?: import('./context').SandboxPayFrom }): Promise<{ allAcked: boolean; missing: string[] }> { return this.infra.ackStatus(user, opts); }

  // — prepaid sandbox balance —
  /** Fund a prepaid sandbox balance (payable). Recipient defaults to the caller; provider to the attestor /config's. */
  deposit(params: { amountWei: bigint; provider?: Address; recipient?: Address }): Promise<WriteContractReturnType> { return this.infra.deposit(params); }
  /**
   * Read a prepaid sandbox balance (wei). User defaults to the account;
   * provider to the attestor /config's. Takes an options object like
   * {@link deposit} (`getBalance({ user, provider })`); the positional form
   * `getBalance(user, provider)` also works.
   */
  getBalance(opts?: { user?: Address; provider?: Address }): Promise<bigint>;
  getBalance(user?: Address, provider?: Address): Promise<bigint>;
  getBalance(userOrOpts?: Address | { user?: Address; provider?: Address }, provider?: Address): Promise<bigint> {
    if (userOrOpts && typeof userOrOpts === 'object') {
      return this.infra.getBalance(userOrOpts.user, userOrOpts.provider);
    }
    return this.infra.getBalance(userOrOpts, provider);
  }
  /**
   * Full prepaid-account view: spendable `balance`, plus `pendingRefund` and
   * `refundUnlockAt` (funds mid-refund and when they unlock — invisible to
   * {@link getBalance}, which returns only the spendable part).
   */
  getBalanceDetail(opts?: { user?: Address; provider?: Address }): Promise<{ balance: bigint; pendingRefund: bigint; refundUnlockAt: bigint }> {
    return this.infra.getBalanceDetail(opts?.user, opts?.provider);
  }
  attestorConfig(): Promise<import('./context').AttestorPublicConfig> {
    return this.attestor.readableAttestorConfig();
  }

  lookAhead(op: 'start' | 'reset', agent: { sealId: Hash; payFrom?: import('./context').SandboxPayFrom | null }): { at: number; row: Promise<Record<string, unknown> | null> } {
    const { sealId, payFrom } = agent;
    const at = Date.now();
    let row: Promise<Record<string, unknown>> | undefined;
    const record = () => (row = this.attestor.deploymentRecord(sealId));
    const operator = () => this.attestor.getOperator(sealId);
    const reads: Array<() => Promise<unknown>> = [record, record, operator, operator];
    if (op === 'reset') {
      const credentials = () => this.credentials.get(sealId);
      reads.push(
        () => this.attestor.getSettings(sealId),
        credentials,
        credentials,
        () => this.attestor.getProviderRegistry({ maxAgeMs: PROVIDERS_STAND_MS }),
      );
    }
    if (payFrom === 'deposit') reads.push(() => this.getEffectiveBalance(), () => this.ackStatus());
    if (payFrom === '0g-account') {
      const grant = async () => this.sandboxGrant.status(undefined, { payFrom });
      const offer = () => this.sandboxOffer();
      reads.push(() => this.sandboxAccount(), () => this.ackStatus(undefined, { payFrom }), grant, grant, offer, offer);
    }
    aheadOf(this.ctx).begin(reads);
    return { at, row: (row ?? Promise.reject(new Error('not asked'))).catch(() => null) };
  }

  sandboxOffer(opts: { snapshot?: string } = {}): Promise<import('./SandboxOffer').SandboxOffer> {
    return this.attestor.sandboxOffer(opts);
  }

  /** Which 0G account stands behind the wallet, and how it stands. Null: the
   *  wallet has none. The wallet signs the question; nothing is changed. */
  sandboxAccount(): Promise<import('./SandboxAccount').SandboxAccount | null> {
    return this.attestor.sandboxAccount();
  }

  /** The caller wallet's NATIVE gas balance (wei) — the funds that pay tx
   *  fees AND back a deposit's principal. A prepaid top-up can't exceed it. */
  async nativeBalance(address?: Address): Promise<bigint> {
    const who = address ?? this.ctx.account?.address;
    if (!who) throw new Error('nativeBalance: no address and no connected account');
    return this.ctx.publicClient.getBalance({ address: who });
  }
  /**
   * The EFFECTIVE spendable balance from the sandbox provider (owner-signed):
   * on-chain balance minus in-flight reservations minus outstanding off-chain
   * debt — the number the provider's create/start gates actually enforce.
   * {@link getBalance} (raw chain read) can be optimistic between settlements.
   * Needs a wallet and an attestor /config that advertises `sandbox_endpoint`.
   */
  getEffectiveBalance(): Promise<{ balanceWei: bigint; reservedWei: bigint; outstandingDebtWei: bigint; pendingSettlementWei: bigint; availableWei: bigint }> {
    // Reuse the facade's long-lived AttestorClient — its instance caches
    // (config/provider address) pay the /config round-trips once, not per call.
    return this.attestor.getEffectiveBalance();
  }
  /** Start withdrawing prepaid funds: moves `amountWei` into `pendingRefund` (time-locked). REPLACES any existing pending refund and restarts its lock (`amountWei` = new total). Claim with {@link withdrawRefund}. */
  requestRefund(params: { amountWei: bigint; provider?: Address }): Promise<WriteContractReturnType> { return this.infra.requestRefund(params); }
  /** Claim the pending refund once `refundUnlockAt` has passed (reverts earlier); pays out to the caller's wallet. */
  withdrawRefund(opts?: { provider?: Address }): Promise<WriteContractReturnType> { return this.infra.withdrawRefund(opts?.provider); }
}
