/**
 * @file AgenticIDClient.ts
 * @description Internal client for the AgenticID contract (seal-bound transfer +
 * the reads that transfer/clone/reputation use). Consumers use the `AgentDNA`
 * facade's `agent` namespace, not this directly.
 */

import {
  type Address,
  type Hash,
  type TransactionReceipt,
  type WriteContractReturnType,
} from 'viem';
import { agenticIDAbi, cloneGateAbi, standardCloneAuthorizerAbi } from './abi';
import { RECEIPT_WAIT } from './constants';
import { requireWallet, type Ctx } from './context';
import { isContractRevert } from './viemErrors';
import { findMintBlock, mergedRoleHashes, mintedOnRetiredFramework, upstreamDigest } from './UpstreamMerge';

/** Agents' iData digests at their mint block (AgenticIDClient.mintDigest), per chain, contract and agent. */
const mintDigests = new Map<string, Hash | null>();
/** When a mint digest could not be read, per key: not tried again for MINT_DIGEST_RETRY_MS. */
const mintDigestFailures = new Map<string, number>();
const MINT_DIGEST_RETRY_MS = 10 * 60_000;

export interface IntelligentDataResult {
  dataDescription: string;
  dataHash: Hash;
}

export class AgenticIDClient {
  constructor(private readonly ctx: Ctx) {}

  private get address(): Address {
    return this.ctx.addresses.agenticID;
  }

  // ── Seal-bound transfer ────────────────────────────────────────────────────

  async transferFrom(from: Address, to: Address, tokenId: bigint): Promise<WriteContractReturnType> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: this.address,
      abi: agenticIDAbi,
      functionName: 'transferFrom',
      args: [from, to, tokenId],
      account,
      chain: this.ctx.chain,
    });
  }

  async safeTransferFrom(
    from: Address,
    to: Address,
    tokenId: bigint,
    data: `0x${string}` = '0x',
  ): Promise<WriteContractReturnType> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: this.address,
      abi: agenticIDAbi,
      functionName: 'safeTransferFrom',
      args: [from, to, tokenId, data],
      account,
      chain: this.ctx.chain,
    });
  }

  // ── Reads ──────────────────────────────────────────────────────────────────

  async getAgentSeal(agentId: bigint): Promise<Address> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'getAgentSeal', args: [agentId],
    }) as Promise<Address>;
  }

  async getSealId(agentId: bigint): Promise<Hash> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'getSealId', args: [agentId],
    }) as Promise<Hash>;
  }

  /**
   * The agent's on-chain URI (ERC-8004 canonical). Points at the agent's
   * AgentCard (a JSON doc on 0G storage) whose `url` field is the live serve
   * endpoint. Empty string until the attestor's two-phase setAgentURI fills it
   * (i.e. before the agent is provisioned).
   */
  async tokenURI(tokenId: bigint): Promise<string> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'tokenURI', args: [tokenId],
    }) as Promise<string>;
  }

  async getAgentIdBySealId(sealId: Hash): Promise<bigint> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'getAgentIdBySealId', args: [sealId],
    }) as Promise<bigint>;
  }

  async isSealIdBound(sealId: Hash): Promise<boolean> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'isSealIdBound', args: [sealId],
    }) as Promise<boolean>;
  }

  async intelligentDatasOf(tokenId: bigint): Promise<IntelligentDataResult[]> {
    const result = (await this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'intelligentDatasOf', args: [tokenId],
    })) as readonly { dataDescription: string; dataHash: Hash }[];
    return result.map((d) => ({ dataDescription: d.dataDescription, dataHash: d.dataHash }));
  }

  /** intelligentDatasOf as of `blockNumber` (needs an RPC that serves chain history). */
  async intelligentDatasOfAt(tokenId: bigint, blockNumber: bigint): Promise<IntelligentDataResult[]> {
    const result = (await this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'intelligentDatasOf', args: [tokenId], blockNumber,
    })) as readonly { dataDescription: string; dataHash: Hash }[];
    return result.map((d) => ({ dataDescription: d.dataDescription, dataHash: d.dataHash }));
  }

  /** Whether the token existed at `blockNumber`: ownerOf answers there, a revert means not yet. */
  async existsAt(tokenId: bigint, blockNumber: bigint): Promise<boolean> {
    try {
      await this.ctx.publicClient.readContract({
        address: this.address, abi: agenticIDAbi, functionName: 'ownerOf', args: [tokenId], blockNumber,
      });
      return true;
    } catch (e) {
      if (isContractRevert(e)) return false;
      throw e;
    }
  }

  async blockNumber(): Promise<bigint> {
    return this.ctx.publicClient.getBlockNumber();
  }

  /**
   * The digest ({@link upstreamDigest}) of an agent's iData at its mint
   * block — for a clone, its source's at clone time — read from chain
   * history; null when the RPC cannot serve it. Kept for the process: it
   * never changes. A read that failed is not tried again for ten minutes
   * (an RPC without history fails the same way, after a head read and a
   * search), so a session entry does not pay for it each time. An agent
   * minted on a retired framework (its roles at mint are openclaw's, hermes's
   * or prime-agent's), converted to 0g-harness since, has none either: its
   * 0g-harness files did not exist at its mint (null, kept).
   */
  async mintDigest(agentId: bigint): Promise<Hash | null> {
    const key = `${this.ctx.chain?.id ?? 0}:${this.address}:${agentId}`;
    const known = mintDigests.get(key);
    if (known !== undefined) return known;
    const failed = mintDigestFailures.get(key);
    if (failed !== undefined && Date.now() - failed < MINT_DIGEST_RETRY_MS) return null;
    try {
      const head = await this.blockNumber();
      const mint = await findMintBlock(head, (b) => this.existsAt(agentId, b));
      const atMint = await this.intelligentDatasOfAt(agentId, mint);
      const digest = mintedOnRetiredFramework(atMint) ? null : (upstreamDigest(mergedRoleHashes(atMint)).toLowerCase() as Hash);
      mintDigests.set(key, digest);
      mintDigestFailures.delete(key);
      return digest;
    } catch {
      mintDigestFailures.set(key, Date.now());
      return null;
    }
  }

  async sealedKeysOf(tokenId: bigint): Promise<`0x${string}`[]> {
    const result = (await this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'sealedKeysOf', args: [tokenId],
    })) as readonly `0x${string}`[];
    return [...result];
  }

  async ownerOf(tokenId: bigint): Promise<Address> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'ownerOf', args: [tokenId],
    }) as Promise<Address>;
  }

  // ── Policy-mode cloning (issue #133) ──────────────────────────────────────

  /**
   * Configure (or clear, with `0x0`) this token's clone authorizer — the
   * `ICloneAuthorizer` policy contract that decides which contract-mode
   * clones may mint. Owner-only on chain. Setting an authorizer is the
   * publisher's one-time opt-in to marketplace fork flows; clearing it
   * revokes, and an ownership transfer auto-invalidates it (the gate binds
   * the config to the owner who set it). Lives on the CloneGate satellite.
   */
  /** CloneGate address, or a named error when this environment has none. */
  private get cloneGateAddress(): Address {
    const a = this.ctx.addresses.cloneGate;
    if (!a || a === '0x0000000000000000000000000000000000000000') {
      throw new Error(
        'cloneGate: this environment has no CloneGate deployed ' +
        '(the attestor /config reports no clone_gate_addr) — ' +
        'policy-mode cloning is unavailable here',
      );
    }
    return a;
  }

  async setCloneAuthorizer(tokenId: bigint, authorizer: Address): Promise<WriteContractReturnType> {
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: this.cloneGateAddress,
      abi: cloneGateAbi,
      functionName: 'setCloneAuthorizer',
      args: [tokenId, authorizer],
      account,
      chain: this.ctx.chain,
    });
  }

  /**
   * The token's configured clone authorizer (`0x0` = none configured →
   * contract-mode clones fail closed).
   */
  async cloneAuthorizerOf(tokenId: bigint): Promise<Address> {
    return this.ctx.publicClient.readContract({
      address: this.cloneGateAddress, abi: cloneGateAbi, functionName: 'cloneAuthorizerOf', args: [tokenId],
    }) as Promise<Address>;
  }

  /**
   * For a clone, the agentId it was forked from (0n = not a clone). Survives
   * transfers — lineage is a historical fact.
   */
  async cloneSourceOf(agentId: bigint): Promise<bigint> {
    return this.ctx.publicClient.readContract({
      address: this.cloneGateAddress, abi: cloneGateAbi, functionName: 'cloneSourceOf', args: [agentId],
    }) as Promise<bigint>;
  }

  /** Whether this environment has a CloneGate (the attestor /config names one). */
  hasCloneGate(): boolean {
    const a = this.ctx.addresses.cloneGate;
    return !!a && a !== '0x0000000000000000000000000000000000000000';
  }

  /**
   * CloneGate 1.2.0+: whether `cloneAgentId` may merge its source's newer
   * versions, and its recorded source (0n = none). The gate answers false
   * rather than reverting for a missing token or a misbehaving policy, so a
   * revert means a gate older than 1.2.0, which has no such function: null.
   */
  async mergeAllowed(cloneAgentId: bigint): Promise<{ sourceAgentId: bigint; allowed: boolean } | null> {
    try {
      const [sourceAgentId, allowed] = (await this.ctx.publicClient.readContract({
        address: this.cloneGateAddress, abi: cloneGateAbi, functionName: 'mergeAllowed', args: [cloneAgentId],
      })) as readonly [bigint, boolean];
      return { sourceAgentId, allowed };
    } catch (e) {
      // LEGACY(CloneGate pre-1.2.0)
      if (isContractRevert(e)) return null;
      throw e;
    }
  }

  // ── Standard-policy purchase management (StandardCloneAuthorizer) ─────────
  // These helpers speak the OFFICIAL stock policy's ABI to whatever authorizer
  // the token has configured (resolved live via cloneAuthorizerOf). They only
  // work when that policy IS the StandardCloneAuthorizer — a custom policy has
  // its own management surface and these calls would revert against it.

  /** The token's effective authorizer, or a named error when none is configured. */
  private async requireAuthorizer(sourceAgentId: bigint): Promise<Address> {
    const a = await this.cloneAuthorizerOf(sourceAgentId);
    if (a === '0x0000000000000000000000000000000000000000') {
      throw new Error(
        `agent ${sourceAgentId} has no effective clone authorizer — the owner must ` +
        `setCloneAuthorizer first (and still hold the token)`,
      );
    }
    return a;
  }

  /** Seller: allow `buyer` to fork this agent (a permission switch; idempotent). */
  async grantClone(sourceAgentId: bigint, buyer: Address): Promise<WriteContractReturnType> {
    const authorizer = await this.requireAuthorizer(sourceAgentId);
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: authorizer,
      abi: standardCloneAuthorizerAbi,
      functionName: 'grant',
      args: [sourceAgentId, buyer],
      account,
      chain: this.ctx.chain,
    });
  }

  /** Seller: close the door for `buyer` (refund, or manual one-shot consumption). */
  async revokeClone(sourceAgentId: bigint, buyer: Address): Promise<WriteContractReturnType> {
    const authorizer = await this.requireAuthorizer(sourceAgentId);
    const { walletClient, account } = requireWallet(this.ctx);
    return walletClient.writeContract({
      address: authorizer,
      abi: standardCloneAuthorizerAbi,
      functionName: 'revoke',
      args: [sourceAgentId, buyer],
      account,
      chain: this.ctx.chain,
    });
  }

  /** The grant's recorded seller + whether it is currently effective ((0x0, false) = no grant). */
  async cloneGrantOf(sourceAgentId: bigint, buyer: Address): Promise<{ grantor: Address; effective: boolean }> {
    const authorizer = await this.requireAuthorizer(sourceAgentId);
    const [grantor, effective] = (await this.ctx.publicClient.readContract({
      address: authorizer, abi: standardCloneAuthorizerAbi, functionName: 'grantOf', args: [sourceAgentId, buyer],
    })) as readonly [Address, boolean];
    return { grantor, effective };
  }

  async balanceOf(owner: Address): Promise<bigint> {
    return this.ctx.publicClient.readContract({
      address: this.address, abi: agenticIDAbi, functionName: 'balanceOf', args: [owner],
    }) as Promise<bigint>;
  }

  async waitForTransaction(txHash: Hash): Promise<TransactionReceipt> {
    return this.ctx.publicClient.waitForTransactionReceipt({ hash: txHash, ...RECEIPT_WAIT });
  }
}
