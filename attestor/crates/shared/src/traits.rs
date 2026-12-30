//! Service contracts. Real and mock implementations live alongside
//! (`crypto.rs`, `repo.rs`, `mocks.rs`).

use crate::events::WsEvent;
use crate::types::*;
use alloy::primitives::{Address, Bytes, TxHash, B256};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const MOST_BLOCKS_A_SECOND: u64 = 10;
const BLOCKS_OF_GRACE: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainHead {
    pub block: u64,
    pub made_at: DateTime<Utc>,
}

impl ChainHead {
    pub fn highest_by(&self, now: DateTime<Utc>) -> u64 {
        let since = u64::try_from((now - self.made_at).num_seconds()).unwrap_or(0);
        self.block
            .saturating_add(since.saturating_mul(MOST_BLOCKS_A_SECOND))
            .saturating_add(BLOCKS_OF_GRACE)
    }
}

pub const MAX_OPERATOR_CHECKPOINT_SPAN: u64 = 10_000;
pub const OPERATOR_TRANSFER_LOG_CHUNK: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorContinuityRejection {
    NonCanonical,
    OwnerChanged,
    TransferObserved,
    CheckpointTooOld { maximum_span: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorContinuity {
    Continuous {
        snapshot: crate::auth::operator::OperatorCheckpoint,
    },
    RefreshRequired {
        reason: OperatorContinuityRejection,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("operator checkpoint predates indexed ownership block {minimum_block}; fetch a new checkpoint and sign again")]
pub struct OperatorCheckpointSuperseded {
    pub minimum_block: u64,
}

pub const FIRST_REPORT_SECS: i64 = 30 * 60;
pub const PROVISION_SECS: i64 = 5 * 60;
pub const RESUME_NOT_STARTED: &str = "resume_not_started";

#[derive(Debug, thiserror::Error)]
#[error("its deploy did not finish; retry the deploy first")]
pub struct IdentityFailed;

// ── Chain ───────────────────────────────────────────────────────────────
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentUpdate {
    pub tx_hash: TxHash,
    pub gas: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub agent_id: AgentId,
    pub entries: Vec<IntelligentData>,
    pub sealed_keys: Vec<Bytes>,
    pub base: alloy::primitives::B256,
    pub owner: Address,
    pub not_before: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stuck {
    pub nonce: u64,
    pub block: u64,
    pub since: tokio::time::Instant,
    pub refused_at: Option<tokio::time::Instant>,
    pub refused_for: std::time::Duration,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tended {
    pub stuck: Option<Stuck>,
    pub pending: u64,
    pub hangs: bool,
}

#[async_trait]
pub trait ChainClient: Send + Sync {
    async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<TxHash>;

    /// Wait for a tx to confirm. Pulls `Registered` event when applicable.
    async fn wait_receipt(&self, tx_hash: TxHash) -> anyhow::Result<ReceiptSummary>;

    async fn get_agent_id_by_seal_id(&self, seal_id: SealId) -> anyhow::Result<Option<AgentId>>;

    async fn transaction_outcome(&self, _tx_hash: TxHash) -> anyhow::Result<TransactionOutcome> {
        Ok(TransactionOutcome::Pending)
    }

    async fn owner_of(&self, agent_id: AgentId) -> anyhow::Result<Address>;

    async fn owner_lately(&self, agent_id: AgentId) -> anyhow::Result<Address> {
        self.owner_of(agent_id).await
    }

    async fn owner_at(&self, agent_id: AgentId, _block: u64) -> anyhow::Result<Address> {
        self.owner_of(agent_id).await
    }
    async fn operator_checkpoint(
        &self,
    ) -> anyhow::Result<crate::auth::operator::OperatorCheckpoint> {
        anyhow::bail!("operator chain checkpoints are not implemented")
    }
    /// Header-only check. An unavailable/missing header remains a dependency
    /// error; a known canonical header with another hash returns false.
    async fn is_checkpoint_canonical(
        &self,
        _checkpoint: &crate::auth::operator::OperatorCheckpoint,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("checkpoint header reads are not implemented")
    }
    /// Prove H's ownership from current state and the intervening Transfer
    /// history. No state read at H is required on pruning RPC nodes.
    async fn verify_operator_continuity(
        &self,
        _agent: AgentId,
        _checkpoint: &crate::auth::operator::OperatorCheckpoint,
        _owner: Address,
    ) -> anyhow::Result<OperatorContinuity> {
        anyhow::bail!("operator ownership continuity is not implemented")
    }
    /// Optional historical-state reader. None means a known hash mismatch or
    /// no owner at H; missing headers/state and RPC failures remain errors.
    async fn owner_at_checkpoint(
        &self,
        _agent: AgentId,
        _checkpoint: &crate::auth::operator::OperatorCheckpoint,
    ) -> anyhow::Result<Option<Address>> {
        anyhow::bail!("historical operator ownership is not implemented")
    }

    async fn block_timestamp(&self, _block: u64) -> anyhow::Result<i64> {
        anyhow::bail!("block timestamps are not implemented")
    }
    async fn is_valid_framework_hash(&self, hash: ImageHash) -> anyhow::Result<bool>;
    async fn is_trusted_attestor(&self, addr: Address) -> anyhow::Result<bool>;

    /// AgenticID `trustRegistry()`: the contract holding the deployer's trust
    /// lists (sealed/LAYERS.md §10).
    async fn trust_registry(&self) -> anyhow::Result<Address> {
        anyhow::bail!("trust registry reads not implemented")
    }

    async fn renew_answers(&self) {}

    /// TrustRegistry `isListed(kind, hash)`; `kind` is `crate::chain::trust_kind`.
    async fn is_listed(
        &self,
        _registry: Address,
        _kind: B256,
        _hash: B256,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("trust registry reads not implemented")
    }

    /// Live owner of this attestor's Tapp, used for administrative writes.
    async fn tapp_app_owner(&self, _registry: Address, _app_id: &str) -> anyhow::Result<Address> {
        anyhow::bail!("Tapp owner lookup not implemented")
    }

    /// EIP-1271 verification for contract-wallet owners. Implementations must
    /// fail closed; the default never grants a contract signature.
    async fn is_valid_contract_signature(
        &self,
        _owner: Address,
        _digest: [u8; 32],
        _signature: &[u8],
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    /// TappRegistry.isAcknowledged(user, appId) — whether `user` has acked
    /// `app_id` at its CURRENT ackVersion. Used by the deploy-edge
    /// preflight so "trust roots not acked" fails synchronously with
    /// context instead of surfacing minutes later as an async worker
    /// error. `registry` rides per-call (from config) so the chain client
    /// stays stateless about it.
    async fn is_acknowledged(
        &self,
        registry: Address,
        user: Address,
        app_id: &str,
    ) -> anyhow::Result<bool>;

    /// SandboxServing.getBalance(user, provider) — the prepaid sandbox
    /// balance (wei) `user` holds against `provider`. Same preflight use;
    /// `serving` rides per-call like `registry` above.
    async fn sandbox_balance(
        &self,
        serving: Address,
        user: Address,
        provider: Address,
    ) -> anyhow::Result<alloy::primitives::U256>;

    /// ERC-721 `tokenURI(agentId)`. Used by indexer reconstruction.
    async fn token_uri(&self, agent_id: AgentId) -> anyhow::Result<String>;

    /// ERC-7857 `intelligentDatasOf(agentId)` view. Returns the on-chain
    /// (description, dataHash) list. Used by indexer reconstruction.
    async fn intelligent_datas_of(&self, agent_id: AgentId)
        -> anyhow::Result<Vec<IntelligentData>>;

    async fn head(&self) -> anyhow::Result<ChainHead> {
        anyhow::bail!("this chain client does not know the newest block")
    }

    async fn entries_since(
        &self,
        agent_id: AgentId,
        _not_before: u64,
    ) -> anyhow::Result<(Vec<IntelligentData>, u64)> {
        Ok((self.intelligent_datas_of(agent_id).await?, 0))
    }

    /// ERC-7857 `sealedKeysOf(agentId)` view — the per-iData sealed data
    /// keys (ECIES to the agent's agentSeal), in the same order as
    /// `intelligentDatasOf`. This is the AUTHORITATIVE current state (the
    /// agent may have evolved its iData on chain since deploy), so clone
    /// reads sealed keys from here rather than the deploy-time DB snapshot.
    async fn sealed_keys_of(&self, agent_id: AgentId) -> anyhow::Result<Vec<Bytes>>;

    /// AgenticID `cloneAuthorizerOf(agentId)` view — the source owner's
    /// configured `ICloneAuthorizer` (0 = none → contract-mode clones fail
    /// closed). Read LIVE, never taken from the request (issue #133).
    async fn clone_authorizer_of(&self, agent_id: AgentId) -> anyhow::Result<Address>;

    /// Policy PRE-CHECK for contract-mode clones: STATICCALL
    /// `canClone(source, target, caller, data)` on `authorizer`, bounded in
    /// wall time by the implementation. UX only — it turns a would-be mint
    /// revert into a friendly early 4xx and avoids burning the idempotency
    /// key on a certain deny. The AUTHORITATIVE gate is the atomic policy
    /// consult inside the on-chain `cloneFrom` mint. Fail-closed: any RPC
    /// error, authorizer revert or timeout surfaces as `Err` (→ reject,
    /// key not burned), never as "allow".
    async fn can_clone(
        &self,
        authorizer: Address,
        source: AgentId,
        target: Address,
        caller: Address,
        data: Bytes,
    ) -> anyhow::Result<bool>;

    /// AgenticID `cloneFrom(...)` — the policy-mode clone mint (issue #133).
    /// The attestor EOA submits (trusted-attestor-gated on chain); the
    /// owner's authorizer is consulted ATOMICALLY inside the tx, and the
    /// submitted `data_hashes` must match the source's live on-chain iData
    /// (a stale re-seal reverts `AgenticIDCloneDataHashMismatch` — re-seal
    /// from current data and resubmit).
    async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<TxHash>;

    /// CloneGate `VERSION()`; `None` when no gate is configured.
    /// `chain::clone_gate_has_owner_path` reads it: from 1.2.0 owner-mode
    /// clones mint through `cloneFrom`.
    async fn clone_gate_version(&self) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    /// CloneGate `cloneSourceOf(agentId)` (0 = no recorded source).
    async fn clone_source_of(&self, _agent_id: AgentId) -> anyhow::Result<AgentId> {
        anyhow::bail!("clone_source_of: not supported by this chain client")
    }

    /// CloneGate `mergeAllowed(clone)` → (source, allowed): may the clone
    /// merge its source's newer iData (docs/clone-merge.md).
    async fn merge_allowed(&self, _clone_agent_id: AgentId) -> anyhow::Result<(AgentId, bool)> {
        anyhow::bail!("merge_allowed: not supported by this chain client")
    }

    /// LEGACY(ecies-data-key): `merge_allowed` as of `block`.
    async fn merge_allowed_at(
        &self,
        _clone_agent_id: AgentId,
        _block: u64,
    ) -> anyhow::Result<(AgentId, bool)> {
        anyhow::bail!("merge_allowed_at: not supported by this chain client")
    }

    /// LEGACY(ecies-data-key): `intelligent_datas_of` and `sealed_keys_of` as of `block`.
    async fn idata_and_keys_at(
        &self,
        _agent_id: AgentId,
        _block: u64,
    ) -> anyhow::Result<(Vec<IntelligentData>, Vec<Bytes>)> {
        anyhow::bail!("idata_and_keys_at: not supported by this chain client")
    }

    /// CloneGate `recordCloneSource` — the trusted attestor records the
    /// source of a clone minted before CloneGate 1.2.0 (lineage backfill).
    async fn record_clone_source(
        &self,
        _source_agent_id: AgentId,
        _clone_agent_id: AgentId,
        _to: Address,
        _caller: Address,
    ) -> anyhow::Result<TxHash> {
        anyhow::bail!("record_clone_source: not supported by this chain client")
    }

    /// VerifiedFeedbackRegistry `getIdentityRegistry()` on `registry` — the
    /// AgenticID that registry verifies ServeProofs against. Read once at
    /// startup (`chain::check_verified_feedback_anchor`). An address with no
    /// code, or a call that reverts, is an `Err`.
    async fn identity_registry_of(&self, registry: Address) -> anyhow::Result<Address>;

    /// ERC-8004 `setAgentURI(agentId, uri)`. AgenticID has authorized
    /// trusted attestors to call this, so the attestor EOA can write the
    /// AgentCard URL after OSS upload without going through the owner.
    /// A deploy mints with the URL of its card; a clone, whose mint takes
    /// none, gets it through this call.
    async fn set_agent_uri(&self, agent_id: AgentId, uri: String) -> anyhow::Result<TxHash>;

    async fn register_entry(&self, _call: EntryCall) -> anyhow::Result<TxHash> {
        anyhow::bail!("storage registrations are not implemented")
    }

    async fn attestor_may_update(&self) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn update_i_data(&self, _update: Update) -> anyhow::Result<SentUpdate> {
        anyhow::bail!("update_i_data: not supported by this chain client")
    }

    async fn update_out(&self, _update: &Update) -> anyhow::Result<Option<SentUpdate>> {
        Ok(None)
    }

    async fn updates_left(&self) -> anyhow::Result<Option<u64>> {
        Ok(None)
    }

    async fn tend_wallet(&self, _before: Option<Stuck>) -> anyhow::Result<Tended> {
        Ok(Tended::default())
    }
}

// ── Crypto ──────────────────────────────────────────────────────────────
// Mostly CPU-bound/sync, EXCEPT `derive_agent_seal`, which is a per-seal KMS
// round-trip (the master never resides in the attestor).
#[async_trait]
pub trait CryptoModule: Send + Sync {
    fn generate_seal_id(&self) -> SealId;

    /// `agentSeal_priv = KMS.derive(chainId‖contract‖sealId)`. A KMS call per
    /// seal — the attestor holds no fleet-wide master. Same seal on the same
    /// chain/contract is deterministic (safe to call again on retry/recreate).
    async fn derive_agent_seal(&self, seal_id: SealId) -> anyhow::Result<AgentSealKeyPair>;

    /// The agent's post-quantum root: a version-2 KMS key, from which its
    /// ML-KEM key is derived (`hybrid_kem::agent_kem_key`). Deterministic per
    /// seal, like agentSeal; fails where the KMS serves no version-2 keys.
    async fn derive_pq_root(&self, seal_id: SealId) -> anyhow::Result<[u8; 32]>;

    fn aes_gcm_encrypt(&self, plaintext: &[u8], key: &[u8; 32]) -> anyhow::Result<Vec<u8>>;
    fn aes_gcm_decrypt(&self, ciphertext: &[u8], key: &[u8; 32]) -> anyhow::Result<Vec<u8>>;

    /// ECIES (secp256k1 + AES-256-GCM, eciesjs-compatible).
    fn ecies_encrypt(&self, data: &[u8], pubkey: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn ecies_decrypt(&self, data: &[u8], privkey: &[u8; 32]) -> anyhow::Result<Vec<u8>>;

    fn random_key_32(&self) -> [u8; 32];
    fn keccak256(&self, data: &[u8]) -> [u8; 32];

    /// Recover signer from a 32-byte prehash and a 65-byte signature.
    fn recover_signer(&self, digest: &[u8; 32], signature: &[u8]) -> anyhow::Result<Address>;
}

// ── Storage ─────────────────────────────────────────────────────────────
#[async_trait]
pub trait StorageClient: Send + Sync {
    /// Compute the merkle root (== on-chain dataHash) locally without
    /// contacting storage nodes. Enables mint to proceed in parallel with
    /// the actual upload.
    async fn compute_root(&self, data: &[u8]) -> anyhow::Result<B256>;

    async fn holds(&self, _root: B256) -> anyhow::Result<bool> {
        anyhow::bail!("storage lookups are not implemented")
    }

    async fn knows(&self, _root: B256) -> anyhow::Result<bool> {
        anyhow::bail!("storage lookups are not implemented")
    }

    async fn entry_for(&self, _content: &[u8]) -> anyhow::Result<EntryCall> {
        anyhow::bail!("storage registrations are not implemented")
    }

    async fn put(&self, _content: Vec<u8>) -> anyhow::Result<()> {
        anyhow::bail!("storage uploads are not implemented")
    }
}

// ── Sandbox ─────────────────────────────────────────────────────────────
#[async_trait]
pub trait SandboxClient: Send + Sync {
    /// The latest provider-signed attestor TLS statement, relayed
    /// byte-identical for sealed. Clients without a relay have none.
    async fn attestor_tls_statement(
        &self,
        _provider: Address,
    ) -> Result<Bytes, crate::attestor_tls::RelayError> {
        Err(crate::attestor_tls::RelayError::Unavailable)
    }
    /// Full authenticated issuer scope used by workload attestations: of the
    /// provider that runs `sandbox_id`. Explicit mocks must configure it; the
    /// default never authorizes an arbitrary key.
    async fn authenticated_service_identity(
        &self,
        _sandbox_id: &str,
    ) -> anyhow::Result<Option<crate::identity::SandboxServiceIdentity>> {
        Ok(None)
    }
    /// Current authenticated connection metadata; mock implementations may omit it.
    async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
        Ok(None)
    }
    /// Create a new sandbox container for `seal_id`. The user-signed
    /// `envelope` (action="create") is relayed as the three X-Wallet-*
    /// headers. Returns sandbox's id + lifecycle state so callers can
    /// persist them and later sign `start`/`stop` envelopes whose
    /// `resource_id = <sandbox-id>`.
    async fn create(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        boot_ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse>;

    /// Resume a previously stopped sandbox. Envelope action="start",
    /// resource_id=<sandbox_id>. Sandbox's HTTP path is
    /// `POST /api/sandbox/:id/start` with empty body.
    async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()>;

    /// Stop a running sandbox. Envelope action="stop",
    /// resource_id=<sandbox_id>. Sandbox path: `POST /api/sandbox/:id/stop`.
    async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()>;

    /// Permanently destroy a sandbox using attestor admin auth (no
    /// owner-signed envelope). Used in two scenarios:
    ///   - after `SandboxRecreate` succeeds, to remove the previous
    ///     sandbox that the deployment no longer points at;
    ///   - after a permanent /provision rejection (image_hash not
    ///     whitelisted, signer mismatch, etc.), to free the dead
    ///     container immediately rather than leaving it idling.
    /// Best-effort at the call site — failures must NOT fail the
    /// outer flow. Implementations with no admin signer configured
    /// should return Ok(()) and warn.
    async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()>;

    /// Read-only sandbox lookup using attestor admin auth. Used by the
    /// `/probe` route and the worker's heartbeat sweep to verify a
    /// deployment marked Running actually has a live container on the
    /// sandbox side, and by the worker's start/stop jobs to check the
    /// provider's state before a no-op and after a failed call.
    /// - `Ok(Some(info))` → sandbox exists; `info.state` is sandbox's
    ///   current lifecycle state ("started", "stopped", "archived", …).
    /// - `Ok(None)`       → sandbox 404 (gone). Caller should flip the
    ///   deployment to Stopped.
    /// - `Err(_)`         → transport / auth / parse failure; caller
    ///   should NOT mutate state on this (could be a flapping RPC).
    async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>>;

    async fn grant_lookup(
        &self,
        owner: Address,
        grantee: Address,
    ) -> anyhow::Result<Option<crate::sandbox::SandboxGrant>>;

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)>;

    async fn start_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()>;

    async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()>;
}

// ── Deployment repository ───────────────────────────────────────────────
#[async_trait]
pub trait DeploymentRepo: Send + Sync {
    // Owner-signed runtime delegation and generation-fenced compute control.
    async fn operator_grant(
        &self,
        _seal_id: SealId,
    ) -> anyhow::Result<Option<crate::auth::operator::OperatorGrant>> {
        Ok(None)
    }

    async fn observe_operator_transfer(&self, _agent: AgentId, _block: u64) -> anyhow::Result<()> {
        anyhow::bail!("operator ownership admission fencing is not implemented")
    }

    async fn invalidate_operator_for_transfer(
        &self,
        _agent_id: AgentId,
        _previous_owner: Address,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// A canonical signed block-end checkpoint protects only the revision
    /// inspected by the indexer. False asks it to re-read after a concurrent CAS.
    async fn invalidate_operator_for_transfer_at(
        &self,
        _agent: AgentId,
        _previous_owner: Address,
        _event_block: u64,
        _expected_version: i64,
        _canonical_checkpoint: Option<crate::auth::operator::OperatorCheckpoint>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("checkpoint-aware operator transfer invalidation is not implemented")
    }

    /// Includes disabled and legacy binding rows whose ticket is NULL.
    async fn runtime_generation(&self, _seal: SealId) -> anyhow::Result<Option<i64>> {
        anyhow::bail!("runtime revision reads are not implemented")
    }

    async fn compare_and_swap_operator(
        &self,
        _seal_id: SealId,
        _base_version: i64,
        _grant: crate::auth::operator::OperatorGrant,
    ) -> anyhow::Result<Option<crate::auth::operator::OperatorUpdate>> {
        anyhow::bail!("operator delegation storage is not implemented")
    }

    async fn pending_operator_teardowns(&self) -> anyhow::Result<Vec<(SealId, String)>> {
        Ok(Vec::new())
    }

    async fn teardown_is_to_stop_first(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn teardown_was_told_within(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
        _secs: i64,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn teardown_was_told_to_stop(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// The sandboxes of the rows in the container stage `confirmed`: the
    /// sweep keeps one report path per provider that runs an agent of the
    /// account way, whether or not its heartbeat is stale yet.
    async fn confirmed_sandboxes(&self) -> anyhow::Result<Vec<(SealId, String)>> {
        Ok(Vec::new())
    }

    async fn settle_identities(&self) -> anyhow::Result<Vec<(SealId, IdentitySettled)>> {
        Ok(Vec::new())
    }

    async fn unresolved_mints(
        &self,
        _before: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<(SealId, Option<TxHash>)>> {
        Ok(Vec::new())
    }

    async fn await_from_owner(
        &self,
        _seal_id: SealId,
        _awaited: crate::AwaitedFromOwner,
    ) -> anyhow::Result<()> {
        anyhow::bail!("waiting for the owner is not implemented")
    }

    async fn awaited_from_owner(
        &self,
        _seal_id: SealId,
    ) -> anyhow::Result<crate::AwaitedFromOwner> {
        Ok(crate::AwaitedFromOwner::default())
    }

    async fn unpublished_cards(
        &self,
        _before: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<SealId>> {
        Ok(Vec::new())
    }

    async fn arm_missing_deadlines(
        &self,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<SealId>> {
        Ok(Vec::new())
    }

    async fn sandboxes_at_rest(&self) -> anyhow::Result<Vec<SandboxAtRest>> {
        Ok(Vec::new())
    }

    async fn close_mint(
        &self,
        _seal_id: SealId,
        _tx_hash: Option<TxHash>,
        _failed: StageStatus,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("closing a mint is not implemented")
    }

    async fn end_start_without_sandbox(
        &self,
        _seal_id: SealId,
        _deadline: chrono::DateTime<chrono::Utc>,
        _stage: StageStatus,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn complete_operator_teardown(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("operator teardown storage is not implemented")
    }

    async fn enqueue_operator_teardown(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("operator teardown storage is not implemented")
    }

    async fn enqueue_teardown_of_a_stopping(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("operator teardown storage is not implemented")
    }

    async fn prepare_operator_boot(
        &self,
        _seal_id: SealId,
        _ticket: Option<[u8; 32]>,
        _owner: Address,
        _operator: Address,
        _operator_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        anyhow::bail!("operator boot authorization is not implemented")
    }

    /// Resume only the exact sandbox and boot revision inspected by the caller.
    /// A replacement or role change must leave its complete boot state intact.
    async fn prepare_status_resume(
        &self,
        _seal_id: SealId,
        _expected_sandbox: &str,
        _expected_generation: i64,
        _owner: Address,
    ) -> anyhow::Result<Option<i64>> {
        anyhow::bail!("owner resume fencing is not implemented")
    }

    async fn prepare_operator_resume(
        &self,
        _seal_id: SealId,
        _expected_sandbox: &str,
        _expected_generation: i64,
        _owner: Address,
        _operator: Address,
        _operator_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        anyhow::bail!("operator resume fencing is not implemented")
    }

    async fn bind_runtime_sandbox(
        &self,
        _seal_id: SealId,
        _sandbox_id: String,
        _generation: i64,
        _pin: Option<Vec<u8>>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("runtime sandbox generation binding is not implemented")
    }

    /// Complete a provider stop without requiring the captured boot to remain
    /// enabled. Both stopped and failed stop outcomes retain revision fencing.
    async fn complete_runtime_stop(
        &self,
        _seal: SealId,
        _sandbox: Option<&str>,
        _generation: Option<i64>,
        _stage: StageStatus,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("stop completion revision fencing is not implemented")
    }

    async fn transition_runtime(
        &self,
        _seal_id: SealId,
        _expected_sandbox: Option<&str>,
        _expected_generation: Option<i64>,
        _stage: StageStatus,
        _deadline: Option<chrono::DateTime<chrono::Utc>>,
        _deadline_reason: Option<String>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("runtime transition generation fencing is not implemented")
    }

    async fn insert(&self, deployment: &Deployment) -> anyhow::Result<()>;
    async fn get(&self, seal_id: SealId) -> anyhow::Result<Option<Deployment>>;
    async fn get_by_agent_id(&self, agent_id: AgentId) -> anyhow::Result<Option<Deployment>>;
    async fn note_source_version(&self, clone: SealId, version: B256) -> anyhow::Result<()>;
    async fn versions_used_by_clones(&self, source: SealId) -> anyhow::Result<Vec<B256>>;
    async fn list_by_owner(&self, owner: Address) -> anyhow::Result<Vec<Deployment>>;

    /// List every deployment this attestor has handled, newest first.
    /// Used by the Discovery page (public, no owner filter).
    async fn list_all(&self) -> anyhow::Result<Vec<Deployment>>;
    /// Every wallet that owns an agent, each once.
    async fn owners(&self) -> anyhow::Result<Vec<Address>>;

    async fn set_storage_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()>;
    async fn set_mint_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()>;
    async fn set_container_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()>;

    /// A reconciler's verdict (the heartbeat sweep, `/probe`): apply `stage`
    /// only while the row is still what the reconciler inspected, i.e. the
    /// same `sandbox_id`, a container stage whose state tag is
    /// `expected_state`, and, with `stale_before`, a last heartbeat older
    /// than that. A lifecycle job that moved the row on in the meantime (a
    /// reset onto a new sandbox, a resume) keeps it. Stopped and Failed
    /// revoke the boot binding as `set_container_stage` does. Returns whether
    /// the stage was applied.
    async fn set_container_stage_if(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        expected_state: &str,
        stale_before: Option<chrono::DateTime<chrono::Utc>>,
        stage: StageStatus,
    ) -> anyhow::Result<bool>;

    /// Reset the container track after the sandbox is torn down on ownership
    /// transfer: container_stage → NotStarted, sandbox_id → NULL,
    /// provisioned_at → NULL. With storage + mint still Confirmed this yields
    /// With expected_sandbox, return false if a newer sandbox or authorized
    /// create replaced it. No newer generation may be revoked by stale cleanup.
    /// phase `Ready` ("provisioned on chain + storage, no running container —
    /// the new owner brings it online via a fresh deploy"), rather than
    /// `Stopped` (implies resumable; the sandbox is deleted) or `Failed`
    /// (implies a crash). Recomputes + persists phase.
    async fn reset_container_track(
        &self,
        seal_id: SealId,
        expected_sandbox: Option<&str>,
    ) -> anyhow::Result<bool>;

    async fn set_agent_id(&self, seal_id: SealId, agent_id: AgentId) -> anyhow::Result<()>;

    /// Update the recorded framework (reset/first-start harness switch).
    async fn set_framework(&self, seal_id: SealId, framework: String) -> anyhow::Result<()>;

    /// Persist 0g-sandbox's resource id after container track submits, with
    /// the container key the provider certified for it. Both are bound to
    /// the enabled boot authorization: its first provision must come from
    /// this sandbox's container.
    async fn set_sandbox_id(
        &self,
        seal_id: SealId,
        sandbox_id: String,
        container_pubkey: Option<Vec<u8>>,
    ) -> anyhow::Result<()>;

    /// Revoke the prior owner's binding and container record, preserving an
    /// authorized boot that belongs to the live chain owner. Return the
    /// captured old sandbox to clean up; never resolve a queued teardown to a
    /// later sandbox ID.
    async fn clear_container_binding(
        &self,
        agent_id: AgentId,
        live_owner: Address,
    ) -> anyhow::Result<Option<String>>;

    async fn set_owner(&self, agent_id: AgentId, new_owner: Address) -> anyhow::Result<()>;

    async fn set_i_data_artifacts(
        &self,
        seal_id: SealId,
        artifacts: Vec<IDataArtifact>,
        agent_uri: String,
    ) -> anyhow::Result<()>;

    /// Replace just the artifacts column, leaving `agent_uri` untouched.
    /// Used after storage Confirmed to blank out persisted ciphertexts
    /// without trampling the (possibly-already-set) Phase 2 agent_uri.
    async fn update_i_data_artifacts(
        &self,
        seal_id: SealId,
        artifacts: Vec<IDataArtifact>,
    ) -> anyhow::Result<()>;

    /// Reconcile chain metadata under the same row lock as scratch cleanup.
    /// A confirmed, empty snapshot stays empty; retry ciphertext comes only
    /// from the latest locked row, never from a caller's earlier read.
    async fn sync_chain_i_data(
        &self,
        _seal_id: SealId,
        _artifacts: Vec<ChainIDataArtifact>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("chain iData reconciliation is not implemented")
    }

    /// Set `agent_uri` and `agent_card` together — used by (a) the worker
    /// after building+uploading the AgentCard JSON and calling setAgentURI,
    /// and (b) the indexer when it observes a URIUpdated event and
    /// re-fetches the canonical card. `agent_card` may be `Value::Null` if
    /// the fetch failed; callers should still update `agent_uri`.
    async fn set_agent_uri_and_card(
        &self,
        seal_id: SealId,
        agent_uri: String,
        agent_card: serde_json::Value,
    ) -> anyhow::Result<()>;

    /// Overwrite the full `sealed_key` array for the deployment, ordered
    /// by index. Used by the indexer after observing any event that
    /// rewrites sealedKeys on chain (`ITransferred` / `Updated` /
    /// `EntryUpdated` / `Cloned`); the indexer pulls authoritative
    /// bytes via `sealedKeysOf(token_id)` and hands the whole vector
    /// here. Returns the number of cells written.
    ///
    /// `keys.len() != deployment.i_data.len()` results in a partial
    /// write up to `min(keys.len(), i_data.len())` — caller is
    /// expected to feed in lockstep with the on-chain array. (Pre-V2
    /// rows may have `i_data` populated but no on-chain sealedKeys
    /// yet; that's reflected as a shorter `keys`.)
    async fn set_sealed_keys(
        &self,
        agent_id: AgentId,
        keys: Vec<alloy::primitives::Bytes>,
    ) -> anyhow::Result<usize>;

    /// Update `description` + `data_hash` of the artifact at `index`.
    /// Used by indexer to reflect `EntryUpdated` events.
    async fn update_i_data_entry_at(
        &self,
        agent_id: AgentId,
        index: usize,
        description: String,
        data_hash: DataHash,
    ) -> anyhow::Result<()>;

    async fn set_provision_deadline(
        &self,
        seal_id: SealId,
        deadline: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<String>,
    ) -> anyhow::Result<()>;

    async fn set_provision_deadline_if(
        &self,
        seal_id: SealId,
        expected_deadline: chrono::DateTime<chrono::Utc>,
        expected_reason: Option<String>,
        new_deadline: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("provision deadline changes are not implemented")
    }

    async fn set_provision_timeout_reason(
        &self,
        seal_id: SealId,
        reason: Option<String>,
    ) -> anyhow::Result<()>;

    /// Record a `/provision` validation failure for visibility. When
    /// `mark_failed` is true, ALSO flip `container_stage` to Failed and
    /// clear the provision deadline (use for permanent errors like wrong
    /// image_hash, signer mismatch, malformed pubkey — anything that won't
    /// fix on container retry). Atomic with the stage update.
    ///
    /// `generation`: the boot generation the rejected request was
    /// authorized under. The row is left alone unless that generation is
    /// still the enabled one, so a late rejection cannot overwrite a reset
    /// or stop that happened meanwhile. `None` records unconditionally.
    /// Returns whether the row was written.
    async fn record_provision_error(
        &self,
        seal_id: SealId,
        reason: String,
        mark_failed: bool,
        generation: Option<i64>,
    ) -> anyhow::Result<bool>;

    async fn record_provision_refusal(
        &self,
        _seal_id: SealId,
        _reason: String,
        _generation: Option<i64>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("provision refusals are not implemented")
    }

    async fn expired_provision_candidates(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<ExpiredProvision>>;

    async fn set_provision_stage_if(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        expired_before: chrono::DateTime<chrono::Utc>,
        stage: StageStatus,
    ) -> anyhow::Result<bool>;

    /// Bump `last_heartbeat = now()` for the given deployment. Called
    /// from `POST /status` to track container liveness; the worker
    /// sweep uses the resulting freshness to detect sandbox-side
    /// terminations attestor would otherwise miss.
    async fn mark_heartbeat(
        &self,
        seal_id: SealId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<()>;

    /// Atomically flip every running deployment whose last heartbeat
    /// is older than `now - threshold_secs` to `container_stage =
    /// Failed { reason }` + phase `offline`. A silent container is a
    /// runtime failure of a minted agent, not a user-initiated stop —
    /// `Stopped` would wrongly offer Resume against an unreachable
    /// sandbox (see the impl comment in `repo.rs`). Returns the
    /// affected `seal_id`s so the caller can publish failure events.
    ///
    /// NOTE: currently has no production caller — the worker's sweep
    /// uses `stale_running_candidates` below and reconciles each
    /// candidate against the sandbox instead of blind-flipping.
    async fn flip_stale_heartbeats(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        threshold_secs: i64,
        reason: String,
    ) -> anyhow::Result<Vec<SealId>>;

    // ── Owner settings (opaque document) ────────────────────────────
    //
    // attestor stores and serves the document; it never parses it. The
    // methods below move bytes between columns and nothing else — no
    // method here may grow an argument that names a settings field.

    /// Compare-and-swap the owner's settings document.
    ///
    /// `base_version` is the `settings_version` the writer believes is
    /// current (0 = "I believe there is no document yet"). The write lands
    /// only if it still matches, which is what makes a captured request
    /// unreplayable once the version has moved and stops two clients from
    /// silently overwriting each other. Returns `Ok(Some(new version))` on
    /// success and `Ok(None)` when `base_version` was stale — the caller
    /// re-reads the row to tell the client which version to rebase on.
    ///
    /// Also resets `settings_attempts`: a freshly written document is owed
    /// its own first boot, whatever the previous one spent.
    ///
    /// Callers MUST have verified the writer is the agent's current
    /// on-chain owner (`routes::settings`).
    async fn set_settings(
        &self,
        seal_id: SealId,
        settings: serde_json::Value,
        base_version: i64,
    ) -> anyhow::Result<Option<i64>>;

    /// An owner-authorized fresh sandbox retries the current unconfirmed
    /// document before falling back. Reset only the boot counter, preserving
    /// content, versions and last-known-good. The expected version prevents
    /// resetting another revision's attempts during a concurrent settings write.
    async fn retry_settings(&self, seal_id: SealId, version: i64) -> anyhow::Result<bool>;

    /// Start an owner-authorized generation. Some(ticket) creates a new
    /// sandbox: it stamps `ticket_issued_at` and clears the container record,
    /// so the new container must present a certificate, and the last
    /// `/provision` rejection, which was about the old one. None resumes the
    /// existing ticket and keeps the record; it returns None when no ticket
    /// was ever issued. Both clear the last status report, which described
    /// an earlier boot.
    async fn prepare_status_boot(
        &self,
        seal_id: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
    ) -> anyhow::Result<Option<i64>>;
    async fn boot_authorization(
        &self,
        seal_id: SealId,
    ) -> anyhow::Result<Option<crate::auth::status::BootAuthorization>>;
    /// §6: give an old sandbox its boot back after a reset whose create
    /// certainly made nothing. In one transaction, only while
    /// `failed_generation` is still the row's current generation, the
    /// binding row returns to `old`'s ticket, sandbox, container key, owner,
    /// operator and operator version, at `generation + 1`, `enabled = FALSE`
    /// and no binding; the deployment's stage is `Stopped { reason }`, its
    /// phase derived, `reason` with a new time in `last_provision_error`,
    /// and no deadline. `false`: nothing was written, the row belongs to
    /// somebody newer.
    async fn give_back_boot(
        &self,
        seal_id: SealId,
        failed_generation: i64,
        old: &crate::auth::status::BootAuthorization,
        reason: &str,
    ) -> anyhow::Result<bool>;
    /// In one transaction: compare-and-set the boot claim (enabled,
    /// generation, ticket, strictly newer `started_at`, persisted sandbox),
    /// install the status token hash and the served settings, write
    /// `record` unless an identical one is already recorded, and clear the
    /// last `/provision` rejection and status report. A different
    /// recorded container, or any failed compare, returns false and writes
    /// nothing.
    async fn bind_status_boot(
        &self,
        seal_id: SealId,
        record: &ContainerRecord,
        token_hash: [u8; 32],
        served: Option<crate::auth::status::ServedSettings>,
        claim: &crate::auth::status::BootClaim,
    ) -> anyhow::Result<bool>;
    /// Apply liveness/stage only while `token_hash` is the current boot's
    /// token and a sandbox is still tracked. `applied_digest` (a running or
    /// warning report's applied settings) confirms the current settings
    /// version only when it equals the digest that boot was served.
    /// `status` (the report's level and reason) is kept as the row's
    /// `container_status` in the same write.
    async fn apply_status_report(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
        stage: StageStatus,
        applied_digest: Option<B256>,
        status: &ContainerStatus,
    ) -> anyhow::Result<bool>;

    async fn status_token_is_current(
        &self,
        _seal_id: SealId,
        _token_hash: [u8; 32],
    ) -> anyhow::Result<bool> {
        anyhow::bail!("status token currency checks are not implemented")
    }

    /// Write a document ONLY onto a row that has never had one — the
    /// container-seeded recovery path (`POST /settings/seed`), which is
    /// agentSeal-signed and so must never be able to overwrite what an owner
    /// authored. The guard is `settings_version = 0`, not `settings IS
    /// NULL`: once any document has existed the seed is spent for good, so a
    /// captured seed request cannot re-plant itself later. Returns
    /// `Some(new version)` when it seeded, `None` when the row was already
    /// configured.
    async fn seed_settings(
        &self,
        seal_id: SealId,
        settings: serde_json::Value,
    ) -> anyhow::Result<Option<i64>>;

    /// Counter-based fixture helper. Runtime reports MUST use
    /// `apply_status_report` with the current status token instead.
    /// Promote `settings` to last-known-good: a container reported `running`
    /// on it.
    ///
    /// Keyed on the version, so it advances only while
    /// `settings_confirmed_version < settings_version` and the repeating
    /// heartbeat that carries the same `running` status promotes exactly
    /// once. Two further conditions, both about what the booting container
    /// was actually SERVED — `settings_attempts` records that, and
    /// `/provision` is the only writer of it:
    ///
    ///  - `settings_attempts >= 1`: some boot has been handed this version.
    ///    A document pushed while the agent runs has not (the write resets
    ///    the counter and the container does not re-provision), and the
    ///    heartbeat five minutes later must not bless it.
    ///  - `settings_attempts = 1`, unless there is no `settings_last_good`
    ///    at all: past the first attempt `/provision` serves the last known
    ///    good instead, so a `running` report then says that the FALLBACK
    ///    boots and nothing about the current document. Promoting on it
    ///    would overwrite the only document known to work with the one that
    ///    is failing — and then there is no way back.
    ///
    /// Also clears `settings_attempts`. Returns the version promoted, or
    /// `None` when there was nothing to promote.
    async fn promote_settings_last_good(&self, seal_id: SealId) -> anyhow::Result<Option<i64>>;

    /// Count one boot served the current unconfirmed document and return the
    /// new attempt count. Bumps only while
    /// `settings_version > settings_confirmed_version` (re-checked in the
    /// statement, so it is atomic against a concurrent promotion), and only
    /// for the expected document version and authorized generation; returns
    /// `None` when the document is already confirmed and nothing was
    /// counted. `/provision` uses the count to decide whether this boot gets
    /// the new document (first attempt) or the last one that worked.
    ///
    /// A retry by the same boot receives the same document. The initial
    /// handoff to the owner's selected sealed in the same generation also
    /// belongs to that attempt. A request without a boot ID always counts.
    async fn note_settings_attempt(
        &self,
        seal_id: SealId,
        version: i64,
        generation: Option<i64>,
        boot: Option<SettingsBoot>,
    ) -> anyhow::Result<Option<i32>>;

    async fn resolve_abandoned_stages(
        &self,
        seal_id: SealId,
        completes_identity: bool,
        reason: String,
        now: chrono::DateTime<chrono::Utc>,
        container_deadline: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<AbandonedStages>;

    /// Read-only: running deployments whose last heartbeat is older than
    /// `now - threshold_secs`, so the caller (the worker's reconcile sweep)
    /// can check each sandbox's real state and decide Stopped vs Failed vs
    /// reap — instead of blindly flipping Failed.
    async fn stale_running_candidates(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        threshold_secs: i64,
    ) -> anyhow::Result<Vec<StaleRunner>>;

    async fn set_start_seen_at(
        &self,
        _seal_id: SealId,
        _sandbox_id: &str,
        _at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("start limit marks are not implemented")
    }

    async fn clear_start_seen_at(&self, _seal_id: SealId) -> anyhow::Result<()> {
        anyhow::bail!("start limit marks are not implemented")
    }

    async fn set_container_warning(
        &self,
        _seal_id: SealId,
        _reason: String,
        _at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("container warnings are not implemented")
    }

    async fn set_container_warning_for_boot(
        &self,
        _seal_id: SealId,
        _token_hash: [u8; 32],
        _expected_stage_tag: &'static str,
        _reason: String,
        _at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        anyhow::bail!("boot-bound container warnings are not implemented")
    }
}

/// A running deployment whose last heartbeat is older than the staleness
/// window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleRunner {    pub seal_id: SealId,
    pub sandbox_id: Option<String>,
    /// Whether the current container completed a 0.4 provision (the row
    /// holds its container record), so it holds a status token and a silent
    /// heartbeat means it stopped reporting. False for a container created
    /// before 0.4, whose reports the attestor refuses, and after an
    /// ownership change revoked the container: such a heartbeat is stale
    /// whether or not the agent is alive.
    pub can_report: bool,
    pub start_seen_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredProvision {
    pub seal_id: SealId,
    pub sandbox_id: Option<String>,
    pub timeout_reason: Option<String>,
    pub start_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    pub deadline: chrono::DateTime<chrono::Utc>,
    pub provisioned: bool,
    pub last_heartbeat: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxAtRest {
    pub seal_id: SealId,
    pub sandbox_id: String,
    pub stage: String,
    pub changed_at: chrono::DateTime<chrono::Utc>,
    pub is_boot_on: bool,
    pub has_ticket: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySettled {
    Proven,
    Retired,
}

// ── Idempotency ─────────────────────────────────────────────────────────
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// What `key` is reserved for, None while nobody has used it.
    async fn get(&self, key: &str) -> anyhow::Result<Option<SealId>>;
    /// Reserve `key` for `seal_id`. If `key` already exists, returns the
    /// previously-reserved `SealId` (caller should dedupe-respond); else
    /// reserves and returns None.
    async fn try_reserve(&self, key: &str, seal_id: SealId) -> anyhow::Result<Option<SealId>>;
}

// ── Job queue ───────────────────────────────────────────────────────────
/// Which jobs a worker asks for: stops have a lane of their own, so a stop
/// never waits behind another agent's create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Stops,
    Others,
}

#[async_trait]
pub trait JobQueue: Send + Sync {
    async fn submit(&self, payload: JobPayload) -> anyhow::Result<JobId>;
    /// Claim the oldest runnable job of `lane`. `sandbox_stop` is the one
    /// kind of [`Lane::Stops`]. A job is claimable only when no older job of
    /// the same agent is waiting and still runnable, or running with a sign
    /// of life in the last 60 s.
    async fn claim_next(
        &self,
        worker_id: &str,
        lane: Lane,
    ) -> anyhow::Result<Option<(JobId, JobPayload)>>;
    /// Mark a running job done. A job that is no longer running (the reaper
    /// failed it) keeps its status.
    async fn complete(&self, job_id: JobId) -> anyhow::Result<()>;
    /// Mark a running job failed. A job that is no longer running keeps its
    /// status and error.
    async fn fail(&self, job_id: JobId, error: &str) -> anyhow::Result<()>;

    /// Permanently delete done/failed jobs whose `completed_at` is older
    /// than `older_than_secs`. Returns the number of rows deleted.
    async fn sweep_expired(&self, older_than_secs: i64) -> anyhow::Result<u64>;

    /// Refresh the liveness stamp of a running job. The worker calls it on
    /// a fixed interval for as long as the job executes. `false`: the job is
    /// no longer running (the reaper failed it), so the worker stops it.
    async fn heartbeat(&self, job_id: JobId) -> anyhow::Result<bool>;

    /// Mark failed, without requeueing, every running job whose liveness
    /// stamp is older than `abandoned_after_secs` (`ReapCause::Abandoned`)
    /// and every pending job whose owner envelope has expired or is about to
    /// (`ReapCause::Expired`; the claim skips those), clearing payloads.
    /// Returns those jobs plus every job reaped earlier whose settlement was
    /// not recorded with `mark_reap_settled`, so a settlement that failed, or
    /// was cut short by a worker exit, is retried on the next sweep.
    async fn reap(&self, abandoned_after_secs: i64) -> anyhow::Result<Vec<ReapedJob>>;

    /// Record that a reaped job's follow-up ran. Until then `reap` returns
    /// the job again and the retention sweep keeps its row.
    async fn mark_reap_settled(&self, job_id: JobId) -> anyhow::Result<()>;
}

// ── Event bus (Postgres LISTEN/NOTIFY backed) ──────────────────────────
#[async_trait]
pub trait EventBus: Send + Sync {
    async fn publish(&self, event: WsEvent) -> anyhow::Result<()>;
    async fn subscribe(&self, seal_id: SealId) -> anyhow::Result<EventSubscription>;
}

pub type EventSubscription = tokio::sync::mpsc::Receiver<WsEvent>;
