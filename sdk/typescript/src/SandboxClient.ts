/**
 * @file SandboxClient.ts
 * @description Internal client for trust-root ack (TappRegistry) + prepaid
 * sandbox balance (SandboxServing). Surfaced on the `AgentDNA` facade as
 * top-level ops (`ack`/`ackStatus`/`deposit`/`getBalance`) — none is scoped to a
 * single agent. (Agent-seal gas top-up lives on the `agent` namespace.)
 *
 *  - ack:     acknowledge what the pay way needs (with the attestor's
 *             deposit_ack_app_ids: the sandbox provider's app on the
 *             deposit way, nothing on the account way) in one batched call.
 *  - deposit: prepaid sandbox balance (charged for create/CPU/mem before deploy).
 *
 * NOTE: acknowledgeApps is a TappRegistry (tapp-layer) primitive wrapped here
 * until a dedicated tapp SDK exists.
 */

import {
  type Address,
  type WriteContractReturnType,
} from 'viem';
import { tappRegistryAbi, sandboxServingAbi } from './abi';
import { depositAckAppIds, requireWallet, type Ctx } from './context';

export interface RequiredAppsRequest {
  payFrom?: import('./context').SandboxPayFrom;
  createsSandbox?: boolean;
  isClone?: boolean;
  withBroker?: boolean;
}

export class SandboxClient {
  constructor(private readonly ctx: Ctx) {}

  private get tappRegistry(): Address { return this.ctx.addresses.tappRegistry; }
  private get sandboxServing(): Address { return this.ctx.addresses.sandboxServing; }

  /**
   * Which apps a way needs acknowledged. `payFrom` names the way (none named
   * means the deposit way); `createsSandbox: false` is a mint-only deploy,
   * `isClone` a clone, `withBroker` that /config has a sandbox broker. An
   * explicit componentAppIds config wins; an attestor without
   * deposit_ack_app_ids gets the set it always asked for.
   */
  async requiredApps(request: RequiredAppsRequest = {}): Promise<string[]> {
    const cfg = await this.attestorConfig();
    const field = depositAckAppIds(cfg);
    if (field !== null && !this.ctx.componentAppIdsExplicit) {
      if (request.payFrom === '0g-account') return [];
      if (request.isClone) return request.withBroker ? [] : field;
      if (request.createsSandbox === false) return [];
      return field;
    }
    const base = await this.componentApps();
    const twoAcks = request.payFrom === '0g-account'
      || (request.withBroker && (request.isClone || request.createsSandbox === false));
    if (!twoAcks) return base;
    const sandboxAppId = cfg?.sandbox_app_id;
    return sandboxAppId ? base.filter((id) => id !== sandboxAppId) : base;
  }

  /** Every component this environment runs — what `components()` describes,
   *  not what a pay way acknowledges. */
  private async componentApps(): Promise<string[]> {
    if (this.ctx.componentAppIdsExplicit) return this.ctx.componentAppIds;
    const cfg = await this.attestorConfig();
    const fromCfg = cfg
      ? [cfg.attestor_app_id, cfg.kms_app_id, cfg.sandbox_app_id]
        .filter((s): s is string => !!s && s.length > 0)
      : [];
    return fromCfg.length > 0 ? fromCfg : this.ctx.componentAppIds;
  }

  /** The attestor's `deposit_ack_app_ids` as the SDK reads it (null when the
   *  field is absent or malformed) — what a deposit payer acknowledges. */
  async depositAckAppIds(): Promise<string[] | null> {
    return depositAckAppIds(await this.attestorConfig());
  }

  private async attestorConfig(): Promise<import('./context').AttestorPublicConfig | null> {
    return this.ctx.attestorConfig();
  }

  /** Sandbox provider address: explicit arg wins, else attestor /config. */
  async resolveProvider(provider?: Address): Promise<Address> {
    if (provider) return provider;
    const cfg = await this.ctx.attestorConfig();
    if (cfg?.sandbox_provider_addr) return cfg.sandbox_provider_addr;
    throw new Error(
      'sandbox provider address unknown — pass `provider` explicitly or set attestorUrl (it is read from GET /config)',
    );
  }

  // ── ack ──────────────────────────────────────────────────────────────────

  /** Which of the apps `way` still needs `user` to acknowledge. Nothing to
   *  acknowledge answers `{ allAcked: true, missing: [] }` without reading
   *  the chain — and without needing an address. */
  async ackStatus(user?: Address, opts: { payFrom?: import('./context').SandboxPayFrom } = {}): Promise<{ allAcked: boolean; missing: string[] }> {
    const appIds = await this.requiredApps({ payFrom: opts.payFrom });
    if (appIds.length === 0) return { allAcked: true, missing: [] };
    const addr = user ?? this.ctx.account?.address;
    if (!addr) throw new Error('no user address (pass one or set account)');
    return this.ackStatusOf(addr, appIds);
  }

  async ackStatusOf(addr: Address, appIds: string[]): Promise<{ allAcked: boolean; missing: string[] }> {
    const flags = await Promise.all(
      appIds.map((appId) =>
        this.ctx.publicClient.readContract({
          address: this.tappRegistry,
          abi: tappRegistryAbi,
          functionName: 'isAcknowledged',
          args: [addr, appId],
        }) as Promise<boolean>,
      ),
    );
    const missing = appIds.filter((_, i) => !flags[i]);
    return { allAcked: missing.length === 0, missing };
  }

  /** Acknowledge the apps `way` still needs, in one tx. Returns null when
   *  nothing is missing — no chain read, no transaction. */
  async ack(opts: { payFrom?: import('./context').SandboxPayFrom } = {}): Promise<WriteContractReturnType | null> {
    const { walletClient, account } = requireWallet(this.ctx);
    const { missing } = await this.ackStatus(account.address, opts);
    if (missing.length === 0) return null;
    return walletClient.writeContract({
      address: this.tappRegistry,
      abi: tappRegistryAbi,
      functionName: 'acknowledgeApps',
      args: [missing],
      account,
      chain: this.ctx.chain,
    });
  }

  /**
   * Full TappRegistry picture of every trust-root component this
   * environment depends on — the "what am I actually acknowledging"
   * data (code hashes, current ackVersion, registered nodes) that
   * ack() asks the user to sign off on. One entry per component appId.
   */
  async components(user?: Address): Promise<Array<{
    appId: string;
    acked: boolean | null;
    ackVersion: bigint;
    owner: Address;
    registeredAt: bigint;
    composeHash: `0x${string}`;
    imageHashes: `0x${string}`[];
    nodes: Address[];
  }>> {
    const addr = user ?? this.ctx.account?.address ?? null;
    const appIds = await this.componentApps();
    return Promise.all(appIds.map(async (appId) => {
      const read = (functionName: string, args: unknown[]) =>
        this.ctx.publicClient.readContract({
          address: this.tappRegistry, abi: tappRegistryAbi,
          functionName: functionName as never, args: args as never,
        });
      const [info, ackVersion, nodes, acked] = await Promise.all([
        read('getAppInfo', [appId]) as Promise<{ composeHash: `0x${string}`; volumesHash: `0x${string}`; imageHashes: `0x${string}`[]; owner: Address; registeredAt: bigint }>,
        read('getAckVersion', [appId]) as Promise<bigint>,
        read('getNodeList', [appId]) as Promise<Address[]>,
        addr ? (read('isAcknowledged', [addr, appId]) as Promise<boolean>) : Promise.resolve(null),
      ]);
      return {
        appId, acked, ackVersion,
        owner: info.owner, registeredAt: info.registeredAt,
        composeHash: info.composeHash, imageHashes: info.imageHashes,
        nodes,
      };
    }));
  }

  // ── deposit ──────────────────────────────────────────────────────────────

  /**
   * Read a user's *spendable* prepaid sandbox balance against a provider (wei).
   * Both args optional: `user` defaults to the configured account,
   * `provider` to the attestor /config's provider.
   * Funds mid-refund are excluded — see {@link getBalanceDetail}.
   */
  async getBalance(user?: Address, provider?: Address): Promise<bigint> {
    return (await this.getBalanceDetail(user, provider)).balance;
  }

  /**
   * Full prepaid-account view: spendable `balance`, `pendingRefund` (moved out
   * by requestRefund, locked), and `refundUnlockAt` (unix seconds when the
   * pending refund becomes withdrawable; 0 if none). All wei/bigint.
   */
  async getBalanceDetail(user?: Address, provider?: Address): Promise<{ balance: bigint; pendingRefund: bigint; refundUnlockAt: bigint }> {
    const addr = user ?? this.ctx.account?.address;
    if (!addr) throw new Error('no user address (pass one or set account)');
    const [balance, pendingRefund, refundUnlockAt] = (await this.ctx.publicClient.readContract({
      address: this.sandboxServing,
      abi: sandboxServingAbi,
      functionName: 'getBalance',
      args: [addr, await this.resolveProvider(provider)],
    })) as [bigint, bigint, bigint];
    return { balance, pendingRefund, refundUnlockAt };
  }

  /** Provider's registered service entry (endpoint + price schedule). Provider defaults from /config. */
  async services(provider?: Address): Promise<{ url: string; appId: string; pricePerCPUPerMin: bigint; pricePerMemGBPerMin: bigint; createFee: bigint }> {
    const p = await this.resolveProvider(provider);
    const [url, appId, pricePerCPUPerMin, pricePerMemGBPerMin, createFee] =
      (await this.ctx.publicClient.readContract({
        address: this.sandboxServing, abi: sandboxServingAbi, functionName: 'services', args: [p],
      })) as [string, string, bigint, bigint, bigint];
    return { url, appId, pricePerCPUPerMin, pricePerMemGBPerMin, createFee };
  }

  /**
   * Fund a prepaid sandbox balance (SandboxServing.deposit, payable).
   * Recipient defaults to the caller; provider to the attestor /config's.
   */
  async deposit(params: {
    amountWei: bigint;
    provider?: Address;
    recipient?: Address;
  }): Promise<WriteContractReturnType> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: this.sandboxServing,
      abi: sandboxServingAbi,
      functionName: 'deposit',
      args: [params.recipient ?? account.address, await this.resolveProvider(params.provider)],
      value: params.amountWei,
      account,
      chain: this.ctx.chain,
    });
  }

  /**
   * Start withdrawing prepaid funds: moves `amountWei` into `pendingRefund`,
   * locked until `refundUnlockAt` (contract-set delay). NB the contract
   * REPLACES any existing pending refund (re-absorbing it into the spendable
   * balance first) and restarts the lock — `amountWei` is the new total, and
   * may go up to `balance + pendingRefund`. Claim with {@link withdrawRefund}
   * once unlocked; track via {@link getBalanceDetail}. Provider defaults to
   * the attestor /config's.
   */
  async requestRefund(params: { amountWei: bigint; provider?: Address }): Promise<WriteContractReturnType> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: this.sandboxServing,
      abi: sandboxServingAbi,
      functionName: 'requestRefund',
      args: [await this.resolveProvider(params.provider), params.amountWei],
      account,
      chain: this.ctx.chain,
    });
  }

  /** Claim the pending refund (reverts before `refundUnlockAt`); pays out to the caller's wallet. */
  async withdrawRefund(provider?: Address): Promise<WriteContractReturnType> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: this.sandboxServing,
      abi: sandboxServingAbi,
      functionName: 'withdrawRefund',
      args: [await this.resolveProvider(provider)],
      account,
      chain: this.ctx.chain,
    });
  }
}
