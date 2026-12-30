//! Mock implementations for `ChainClient`, `StorageClient`, `SandboxClient`.
//!
//! Swap out one at a time as real implementations land:
//!   1. ChainClient  → alloy + AgenticID ABI
//!   2. StorageClient → 0G Storage SDK
//!   3. SandboxClient → real 0g-sandbox HTTP client

use crate::events::WsEvent;
use crate::sandbox::CanonicalSignedMessage;
use crate::traits::{
    ChainClient, DeploymentRepo, EventBus, IdempotencyStore, JobQueue, SandboxClient, SentUpdate, StorageClient, IdentitySettled, Update,
};
use crate::types::*;
use alloy::primitives::{keccak256, Address, Bytes, TxHash, B256, U256};
use async_trait::async_trait;
use base64::Engine as _;
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

/// Build a validly EIP-191-signed sandbox lifecycle envelope for tests,
/// signed by `priv_bytes`. The returned envelope's `wallet_address` is the
/// signer's derived address — pass it as the deployment owner and/or the
/// `MockChain::set_owner_of` value to exercise the lifecycle owner gate.
pub fn signed_envelope(priv_bytes: &[u8; 32], action: &str) -> SandboxEnvelope {
    signed_envelope_for(priv_bytes, action, "")
}

/// [`signed_envelope`] naming `resource_id`, the sandbox a start or stop acts on.
pub fn signed_envelope_for(
    priv_bytes: &[u8; 32],
    action: &str,
    resource_id: &str,
) -> SandboxEnvelope {
    signed_envelope_with_payload(
        priv_bytes,
        action,
        resource_id,
        serde_json::Value::Object(Default::default()),
    )
}

/// [`signed_envelope_for`] carrying `payload` (e.g. a create's `env`).
pub fn signed_envelope_with_payload(
    priv_bytes: &[u8; 32],
    action: &str,
    resource_id: &str,
    payload: serde_json::Value,
) -> SandboxEnvelope {
    signed_envelope_full(
        priv_bytes,
        action,
        resource_id,
        payload,
        9_999_999_999,
        "00000000000000000000000000000000",
    )
}

pub fn signed_envelope_raw_bytes(
    priv_bytes: &[u8; 32],
    msg_bytes: &[u8],
) -> SandboxEnvelope {
    let sk = SigningKey::from_bytes(priv_bytes.into()).expect("valid signing key");
    let encoded = sk.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&keccak256(&encoded.as_bytes()[1..])[12..]);
    let digest = crate::sandbox::eip191_digest(msg_bytes);
    let (sig, rec_id): (Signature, RecoveryId) = sk.sign_prehash(&digest).expect("sign prehash");
    let mut sig_65 = [0u8; 65];
    sig_65[..64].copy_from_slice(&sig.to_bytes());
    sig_65[64] = Into::<u8>::into(rec_id) + 27;
    SandboxEnvelope {
        wallet_address: addr,
        signed_message_b64: base64::engine::general_purpose::STANDARD.encode(msg_bytes),
        wallet_signature: Bytes::from(sig_65.to_vec()),
    }
}

pub fn signed_envelope_full(
    priv_bytes: &[u8; 32],
    action: &str,
    resource_id: &str,
    payload: serde_json::Value,
    expires_at: i64,
    nonce: &str,
) -> SandboxEnvelope {
    let sk = SigningKey::from_bytes(priv_bytes.into()).expect("valid signing key");
    let encoded = sk.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&keccak256(&encoded.as_bytes()[1..])[12..]);

    let canonical = CanonicalSignedMessage {
        action: action.into(),
        body_sha256: None,
        expires_at,
        nonce: nonce.into(),
        payload,
        provider: None,
        resource_id: resource_id.into(),
        agentic_id: None,
    };
    let msg_bytes = serde_json::to_vec(&canonical).expect("serialize canonical");
    let digest = crate::sandbox::eip191_digest(&msg_bytes);
    let (sig, rec_id): (Signature, RecoveryId) = sk.sign_prehash(&digest).expect("sign prehash");
    let mut sig_65 = [0u8; 65];
    sig_65[..64].copy_from_slice(&sig.to_bytes());
    sig_65[64] = Into::<u8>::into(rec_id) + 27;

    SandboxEnvelope {
        wallet_address: addr,
        signed_message_b64: base64::engine::general_purpose::STANDARD.encode(&msg_bytes),
        wallet_signature: Bytes::from(sig_65.to_vec()),
    }
}

/// A provider attestor-TLS statement signed by `key`, in the provider's wire
/// field order (the shape of `GET /api/attestor-tls`).
pub fn signed_attestor_tls(
    key: &alloy::signers::local::PrivateKeySigner,
    chain_id: u64,
    registry: Address,
    pins: &[B256],
    issued_at: u64,
    expires_at: u64,
) -> Vec<u8> {
    use alloy::signers::SignerSync;
    let statement = crate::attestor_tls::Statement {
        chain_id,
        registry_address: registry,
        tls_spki_sha256: pins.to_vec(),
        issued_at,
        expires_at,
        signature: [0; 65],
    };
    let signature = key
        .sign_hash_sync(&statement.signing_digest())
        .expect("sign statement")
        .as_bytes();
    let pins = pins
        .iter()
        .map(|pin| format!("\"{}\"", hex::encode(pin)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"version":3,"chain_id":{chain_id},"registry_address":"{registry:#x}","tls_spki_sha256":[{pins}],"issued_at":{issued_at},"expires_at":{expires_at},"signature":"0x{}"}}"#,
        hex::encode(signature)
    )
    .into_bytes()
}

/// A v3 container certificate for `container_pubkey`, signed by `key` under
/// the scope of `identity` (the provider's `SANDBOX_SEAL_ATTESTATION`).
pub fn signed_certificate(
    key: &alloy::signers::local::PrivateKeySigner,
    identity: &crate::identity::SandboxServiceIdentity,
    seal_id: SealId,
    container_pubkey: &[u8],
    image_hash: B256,
    issued_at: u64,
) -> crate::image_attestation::Certificate {
    use alloy::signers::SignerSync;
    let parsed = crate::image_attestation::ParsedCertificate {
        chain_id: identity.chain_id,
        registry_address: identity.registry_address,
        app_id: identity.app_id.clone(),
        registered_at: identity.registered_at,
        seal_id,
        pubkey: Bytes::copy_from_slice(container_pubkey),
        image_hash,
        issued_at,
        signature: [0; 65],
    };
    let signature = key
        .sign_hash_sync(&parsed.signing_digest())
        .expect("sign certificate")
        .as_bytes();
    crate::image_attestation::Certificate {
        version: crate::image_attestation::VERSION,
        chain_id: parsed.chain_id,
        registry_address: parsed.registry_address,
        app_id: parsed.app_id,
        registered_at: parsed.registered_at,
        seal_id: hex::encode(seal_id),
        pubkey: format!("0x{}", hex::encode(container_pubkey)),
        image_hash: format!("sha256:{}", hex::encode(image_hash)),
        ts: issued_at,
        signature: format!("0x{}", hex::encode(signature)),
    }
}

/// Relay source with a fixed provider, statement body and own TLS key.
pub struct StaticStatementSource {
    pub provider: Mutex<Address>,
    /// `provider()` errors while set, like sandbox discovery during an outage.
    pub provider_fails: AtomicBool,
    pub provider_calls: AtomicU64,
    body: Mutex<Result<Vec<u8>, String>>,
    pub own_tls_spki: Mutex<B256>,
    /// What a re-read of the TLS key returns (the key changed), if set.
    pub reread_tls_spki: Mutex<Option<B256>>,
    pub rereads: AtomicU64,
    pub fetches: AtomicU64,
}

impl StaticStatementSource {
    pub fn new(provider: Address, body: Vec<u8>, own_tls_spki: B256) -> Self {
        Self {
            provider: Mutex::new(provider),
            provider_fails: AtomicBool::new(false),
            provider_calls: AtomicU64::new(0),
            body: Mutex::new(Ok(body)),
            own_tls_spki: Mutex::new(own_tls_spki),
            reread_tls_spki: Mutex::new(None),
            rereads: AtomicU64::new(0),
            fetches: AtomicU64::new(0),
        }
    }

    pub fn set_body(&self, body: Result<Vec<u8>, String>) {
        *self.body.lock().unwrap() = body;
    }
}

#[async_trait]
impl crate::attestor_tls::StatementSource for StaticStatementSource {
    async fn provider(&self) -> anyhow::Result<Address> {
        self.provider_calls.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(
            !self.provider_fails.load(Ordering::SeqCst),
            "mock: sandbox discovery unavailable"
        );
        Ok(*self.provider.lock().unwrap())
    }

    async fn fetch(&self, _provider: Address) -> anyhow::Result<Vec<u8>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.body
            .lock()
            .unwrap()
            .clone()
            .map_err(|error| anyhow::anyhow!(error))
    }

    async fn own_tls_spki(&self) -> anyhow::Result<B256> {
        Ok(*self.own_tls_spki.lock().unwrap())
    }

    async fn reread_own_tls_spki(&self) -> anyhow::Result<B256> {
        self.rereads.fetch_add(1, Ordering::SeqCst);
        let mut own = self.own_tls_spki.lock().unwrap();
        if let Some(changed) = *self.reread_tls_spki.lock().unwrap() {
            *own = changed;
        }
        Ok(*own)
    }
}

// ── ChainClient mock ─────────────────────────────────────────────────────

/// The trust registry `MockChain` answers.
const MOCK_TRUST_REGISTRY: Address = Address::repeat_byte(0x77);

pub struct MockChain {
    balance_wei: Mutex<U256>,
    operator_continuity_failure: AtomicBool,
    operator_continuity_rejection: Mutex<Option<crate::traits::OperatorContinuityRejection>>,
    operator_transfers: Mutex<HashMap<AgentId, Vec<u64>>>,
    operator_checkpoint: Mutex<crate::auth::operator::OperatorCheckpoint>,
    block_timestamps: Mutex<HashMap<u64, i64>>,
    checkpoint_hashes: Mutex<HashMap<u64, B256>>,
    checkpoint_owner: Mutex<Option<Option<Address>>>,
    operator_checkpoint_failure: AtomicBool,
    checkpoint_owner_failure: AtomicBool,
    checkpoint_canonical_failure: AtomicBool,
    tapp_owner: Mutex<Option<Address>>,
    tapp_owner_failure: AtomicBool,
    contract_signature_valid: AtomicBool,
    valid_framework: AtomicBool,
    next_agent_id: AtomicU64,
    seal_to_agent: Mutex<HashMap<SealId, AgentId>>,
    tx_to_receipt: Mutex<HashMap<TxHash, ReceiptSummary>>,
    tx_counter: AtomicU64,
    /// Address returned by `owner_of` (for any agent_id). Defaults to ZERO;
    /// set via `set_owner_of` to exercise the lifecycle owner gate in tests.
    owner: Mutex<Address>,
    owner_of_failure: AtomicBool,
    owner_of_reverts: AtomicBool,
    owner_of_fails_first: AtomicUsize,
    pub owner_of_reverts_first: AtomicUsize,
    pub answers_after: Mutex<std::time::Duration>,
    owner_of_calls: AtomicUsize,
    remembered_owner: Mutex<Option<Address>>,
    block_timestamp_calls: AtomicUsize,
    /// On-chain iData + sealed keys returned by `intelligent_datas_of` /
    /// `sealed_keys_of` (for any agent_id). Seed via `seed_idata` to exercise
    /// clone reading the authoritative chain state.
    idata: Mutex<Vec<IntelligentData>>,
    pub idata_of: Mutex<HashMap<AgentId, Vec<IntelligentData>>>,
    sealed_keys: Mutex<Vec<Bytes>>,
    /// Authorizer returned by `clone_authorizer_of` (0 = none). Seed via
    /// `set_clone_authorizer` (issue #133 contract-mode clone tests).
    authorizer: Mutex<Address>,
    /// Verdict returned by `can_clone`. `None` = revert (fail-closed Err);
    /// `Some(bool)` = normal policy verdict.
    can_clone_verdict: Mutex<Option<bool>>,
    /// Last `clone_from` params (recorder for worker-test assertions).
    pub last_clone_from: Mutex<Option<CloneFromParams>>,
    /// When set, the next `sealed_keys_of` is followed by a source commit:
    /// the iData and keys become these after the keys are returned.
    pub sealed_keys_read_moves_source: Mutex<Option<(Vec<IntelligentData>, Vec<Bytes>)>>,
    /// CloneGate 1.2.0 knobs (clone upstream merge).
    pub clone_gate: MockCloneGate,
    /// LEGACY(ecies-data-key): past blocks: what `merge_allowed_at` and `idata_and_keys_at`
    /// answer there; a block not in it is one the node has no state for.
    pub past: Mutex<HashMap<u64, MockPast>>,
    /// What `identity_registry_of` answers: `Some(addr)` = the registry's
    /// getIdentityRegistry(); `None` (default) = the read fails.
    identity_registry: Mutex<Option<Address>>,
    /// `trust_registry` fails as an unreadable chain does; else it answers
    /// `MOCK_TRUST_REGISTRY`.
    trust_registry_failure: AtomicBool,
    /// (kind, hash) pairs the trust registry lists.
    listed: Mutex<Vec<(B256, B256)>>,
    pub updates: MockUpdates,
}

#[derive(Default)]
pub struct MockUpdates {
    pub allowed: AtomicBool,
    pub gas: AtomicU64,
    pub unreadable: AtomicBool,
    pub left: Mutex<Option<u64>>,
    pub out: Mutex<VecDeque<Option<SentUpdate>>>,
    pub errors: Mutex<Vec<anyhow::Error>>,
    pub sent: Mutex<Vec<(AgentId, Vec<IntelligentData>, Vec<Bytes>)>>,
    pub next: Mutex<Vec<UpdateFate>>,
    pub fates: Mutex<HashMap<TxHash, UpdateFate>>,
    pub reads: Mutex<Vec<anyhow::Result<Vec<IntelligentData>>>>,
    pub asked: Mutex<Vec<(B256, Address, u64)>>,
    pub head: AtomicU64,
    pub head_made_at: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    pub tends: Mutex<Vec<anyhow::Result<crate::traits::Tended>>>,
    pub tended: Mutex<Vec<Option<crate::traits::Stuck>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateFate {
    Mined,
    Reverted,
    Pending,
    Dropped,
}

impl MockChain {
    async fn answers_late(&self) {
        let after = *self.answers_after.lock().unwrap();
        if !after.is_zero() {
            tokio::time::sleep(after).await;
        }
    }

    pub fn mined_in(&self, tx_hash: TxHash, block_number: u64) {
        let receipt = ReceiptSummary { tx_hash, block_number, success: true, agent_id: None };
        self.tx_to_receipt.lock().unwrap().insert(tx_hash, receipt);
    }

    pub fn mine(&self, tx_hash: TxHash, success: bool) {
        self.tx_to_receipt.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success,
                agent_id: None,
            },
        );
    }

    pub fn set_operator_continuity_failure(&self, fail: bool) {
        self.operator_continuity_failure
            .store(fail, Ordering::SeqCst);
    }
    pub fn set_operator_continuity_rejection(
        &self,
        reason: Option<crate::traits::OperatorContinuityRejection>,
    ) {
        *self.operator_continuity_rejection.lock().unwrap() = reason;
    }
    pub fn set_operator_transfers(&self, agent: AgentId, blocks: Vec<u64>) {
        self.operator_transfers
            .lock()
            .unwrap()
            .insert(agent, blocks);
    }
    pub fn set_operator_checkpoint(&self, checkpoint: crate::auth::operator::OperatorCheckpoint) {
        self.checkpoint_hashes
            .lock()
            .unwrap()
            .insert(checkpoint.number, checkpoint.hash);
        *self.operator_checkpoint.lock().unwrap() = checkpoint;
    }
    /// None simulates a noncanonical/absent checkpoint; Some fixes H's owner.
    pub fn set_checkpoint_owner(&self, owner: Option<Address>) {
        *self.checkpoint_owner.lock().unwrap() = Some(owner);
    }
    pub fn set_operator_checkpoint_failure(&self, fail: bool) {
        self.operator_checkpoint_failure
            .store(fail, Ordering::SeqCst);
    }
    pub fn set_checkpoint_owner_failure(&self, fail: bool) {
        self.checkpoint_owner_failure.store(fail, Ordering::SeqCst);
    }
    pub fn set_checkpoint_canonical_failure(&self, fail: bool) {
        self.checkpoint_canonical_failure
            .store(fail, Ordering::SeqCst);
    }

    pub fn set_tapp_owner(&self, owner: Address) {
        *self.tapp_owner.lock().unwrap() = Some(owner);
    }
    pub fn set_tapp_owner_failure(&self, fail: bool) {
        self.tapp_owner_failure.store(fail, Ordering::SeqCst);
    }
    pub fn set_contract_signature_valid(&self, valid: bool) {
        self.contract_signature_valid.store(valid, Ordering::SeqCst);
    }
    // Preflight knobs — MockChain is always permissive; ConfigurableChain
    // carries the real toggles for gate tests.
    fn preflight_acked(&self) -> bool {
        true
    }
    fn preflight_balance(&self) -> U256 {
        *self.balance_wei.lock().unwrap()
    }
    pub fn set_sandbox_balance(&self, wei: U256) {
        *self.balance_wei.lock().unwrap() = wei;
    }
    pub fn new() -> Self {
        Self {
            balance_wei: Mutex::new(U256::MAX),
            operator_continuity_failure: AtomicBool::new(false),
            operator_continuity_rejection: Mutex::new(None),
            operator_transfers: Mutex::new(HashMap::new()),
            operator_checkpoint: Mutex::new(crate::auth::operator::OperatorCheckpoint {
                number: 1,
                hash: B256::repeat_byte(1),
            }),
            block_timestamps: Mutex::new(HashMap::new()),
            checkpoint_hashes: Mutex::new(HashMap::from([(1, B256::repeat_byte(1))])),
            checkpoint_owner: Mutex::new(None),
            operator_checkpoint_failure: AtomicBool::new(false),
            checkpoint_owner_failure: AtomicBool::new(false),
            checkpoint_canonical_failure: AtomicBool::new(false),
            tapp_owner: Mutex::new(None),
            tapp_owner_failure: AtomicBool::new(false),
            contract_signature_valid: AtomicBool::new(false),
            valid_framework: AtomicBool::new(true),
            next_agent_id: AtomicU64::new(1),
            seal_to_agent: Mutex::new(HashMap::new()),
            tx_to_receipt: Mutex::new(HashMap::new()),
            tx_counter: AtomicU64::new(1),
            owner: Mutex::new(Address::ZERO),
            owner_of_failure: AtomicBool::new(false),
            owner_of_reverts: AtomicBool::new(false),
            owner_of_reverts_first: AtomicUsize::new(0),
            answers_after: Mutex::default(),
            owner_of_fails_first: AtomicUsize::new(0),
            owner_of_calls: AtomicUsize::new(0),
            remembered_owner: Mutex::new(None),
            block_timestamp_calls: AtomicUsize::new(0),
            idata: Mutex::new(Vec::new()),
            idata_of: Mutex::default(),
            sealed_keys: Mutex::new(Vec::new()),
            authorizer: Mutex::new(Address::ZERO),
            can_clone_verdict: Mutex::new(None),
            last_clone_from: Mutex::new(None),
            sealed_keys_read_moves_source: Mutex::new(None),
            clone_gate: MockCloneGate::default(),
            past: Mutex::new(HashMap::new()),
            identity_registry: Mutex::new(None),
            trust_registry_failure: AtomicBool::new(false),
            listed: Mutex::new(Vec::new()),
            updates: MockUpdates::default(),
        }
    }

    /// Make `trust_registry` fail as an unreadable chain does (test-only).
    pub fn set_trust_registry_failure(&self, fail: bool) {
        self.trust_registry_failure.store(fail, Ordering::SeqCst);
    }

    /// List (true) or delist (false) `hash` under the trust kind `kind` ("sealed", …).
    pub fn set_listed(&self, kind: &str, hash: B256, listed: bool) {
        let kind = crate::chain::trust_kind(kind);
        let mut all = self.listed.lock().unwrap();
        all.retain(|&(k, h)| (k, h) != (kind, hash));
        if listed {
            all.push((kind, hash));
        }
    }

    pub fn set_valid_framework(&self, valid: bool) {
        self.valid_framework.store(valid, Ordering::SeqCst);
    }

    /// Seed what `identity_registry_of` returns (test-only); `None` makes
    /// the read fail.
    pub fn set_identity_registry(&self, v: Option<Address>) {
        *self.identity_registry.lock().unwrap() = v;
    }

    /// Set the address `owner_of` returns (test-only).
    pub fn set_owner_of_failure(&self, failing: bool) {
        self.owner_of_failure.store(failing, Ordering::SeqCst);
    }

    /// Make `owner_of` answer with an execution revert (test-only).
    pub fn set_owner_of_reverts(&self, reverting: bool) {
        self.owner_of_reverts.store(reverting, Ordering::SeqCst);
    }

    /// Make `owner_of` fail this many times before it answers (test-only).
    pub fn set_owner_of_fails_first(&self, times: usize) {
        self.owner_of_fails_first.store(times, Ordering::SeqCst);
    }

    pub fn set_remembered_owner(&self, owner: Option<Address>) {
        *self.remembered_owner.lock().unwrap() = owner;
    }

    pub fn owner_of_calls(&self) -> usize {
        self.owner_of_calls.load(Ordering::SeqCst)
    }

    pub fn block_timestamp_calls(&self) -> usize {
        self.block_timestamp_calls.load(Ordering::SeqCst)
    }

    pub fn set_owner_of(&self, addr: Address) {
        *self.owner.lock().unwrap() = addr;
    }

    pub fn set_block_timestamp(&self, block: u64, ts: i64) {
        self.block_timestamps.lock().unwrap().insert(block, ts);
    }

    /// Seed the authorizer `clone_authorizer_of` returns (test-only; 0 =
    /// none configured → contract-mode clone must fail closed).
    pub fn set_clone_authorizer(&self, addr: Address) {
        *self.authorizer.lock().unwrap() = addr;
    }

    /// Seed the `can_clone` verdict (test-only). `None` makes the mock
    /// authorizer revert — exercising the fail-closed path.
    pub fn set_can_clone_verdict(&self, v: Option<bool>) {
        *self.can_clone_verdict.lock().unwrap() = v;
    }

    /// Seed the on-chain iData + sealed keys returned for any agent_id
    /// (test-only) — exercises clone reading the authoritative chain state.
    pub fn seed_idata(&self, idata: Vec<IntelligentData>, sealed_keys: Vec<Bytes>) {
        *self.idata.lock().unwrap() = idata;
        *self.sealed_keys.lock().unwrap() = sealed_keys;
    }

    fn next_tx_hash(&self) -> TxHash {
        let n = self.tx_counter.fetch_add(1, Ordering::SeqCst);
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&n.to_be_bytes());
        TxHash::from(bytes)
    }
}

impl Default for MockChain {
    fn default() -> Self {
        Self::new()
    }
}

pub fn reverted() -> anyhow::Error {
    alloy::contract::Error::TransportError(alloy::transports::TransportError::ErrorResp(
        alloy::rpc::json_rpc::ErrorPayload::<Box<serde_json::value::RawValue>> {
            code: 3,
            message: "execution reverted".into(),
            data: None,
        },
    ))
    .into()
}

#[async_trait]
impl ChainClient for MockChain {
    async fn block_timestamp(&self, block: u64) -> anyhow::Result<i64> {
        self.block_timestamp_calls.fetch_add(1, Ordering::SeqCst);
        self.block_timestamps
            .lock()
            .unwrap()
            .get(&block)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("block {block} timestamp is not stubbed"))
    }
    async fn tapp_app_owner(&self, _registry: Address, _app_id: &str) -> anyhow::Result<Address> {
        anyhow::ensure!(
            !self.tapp_owner_failure.load(Ordering::SeqCst),
            "Tapp RPC unavailable"
        );
        self.tapp_owner
            .lock()
            .unwrap()
            .ok_or_else(|| anyhow::anyhow!("Tapp owner not configured"))
    }
    async fn is_valid_contract_signature(
        &self,
        owner: Address,
        _digest: [u8; 32],
        _signature: &[u8],
    ) -> anyhow::Result<bool> {
        Ok(self.contract_signature_valid.load(Ordering::SeqCst)
            && *self.tapp_owner.lock().unwrap() == Some(owner))
    }
    async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<TxHash> {
        let agent_id = U256::from(self.next_agent_id.fetch_add(1, Ordering::SeqCst));
        self.seal_to_agent
            .lock()
            .unwrap()
            .insert(params.seal_id, agent_id);

        let tx_hash = self.next_tx_hash();
        self.tx_to_receipt.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: Some(agent_id),
            },
        );
        tracing::info!(?tx_hash, ?agent_id, "mock chain: registered");
        Ok(tx_hash)
    }

    async fn wait_receipt(&self, tx_hash: TxHash) -> anyhow::Result<ReceiptSummary> {
        // mock: instant
        self.tx_to_receipt
            .lock()
            .unwrap()
            .get(&tx_hash)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("mock receipt not found"))
    }

    async fn get_agent_id_by_seal_id(&self, seal_id: SealId) -> anyhow::Result<Option<AgentId>> {
        Ok(self.seal_to_agent.lock().unwrap().get(&seal_id).copied())
    }

    async fn owner_lately(&self, agent_id: AgentId) -> anyhow::Result<Address> {
        let remembered = *self.remembered_owner.lock().unwrap();
        match remembered {
            Some(owner) => Ok(owner),
            None => self.owner_of(agent_id).await,
        }
    }

    async fn owner_of(&self, _agent_id: AgentId) -> anyhow::Result<Address> {
        self.owner_of_calls.fetch_add(1, Ordering::SeqCst);
        self.answers_late().await;
        let left = self.owner_of_reverts_first.load(Ordering::SeqCst);
        self.owner_of_reverts_first.store(left.saturating_sub(1), Ordering::SeqCst);
        if left > 0 || self.owner_of_reverts.load(Ordering::SeqCst) {
            return Err(reverted());
        }
        anyhow::ensure!(
            !self.owner_of_failure.load(Ordering::SeqCst),
            "owner_of unavailable"
        );
        if self
            .owner_of_fails_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1))
            .is_ok()
        {
            anyhow::bail!("owner_of unavailable");
        }
        Ok(*self.owner.lock().unwrap())
    }

    async fn operator_checkpoint(
        &self,
    ) -> anyhow::Result<crate::auth::operator::OperatorCheckpoint> {
        anyhow::ensure!(
            !self.operator_checkpoint_failure.load(Ordering::SeqCst),
            "checkpoint RPC unavailable"
        );
        Ok(*self.operator_checkpoint.lock().unwrap())
    }
    async fn is_checkpoint_canonical(
        &self,
        checkpoint: &crate::auth::operator::OperatorCheckpoint,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(
            !self.checkpoint_canonical_failure.load(Ordering::SeqCst),
            "checkpoint header RPC unavailable"
        );
        let hashes = self.checkpoint_hashes.lock().unwrap();
        let hash = hashes
            .get(&checkpoint.number)
            .ok_or_else(|| anyhow::anyhow!("checkpoint header unavailable; node may be behind"))?;
        Ok(*hash == checkpoint.hash)
    }

    async fn verify_operator_continuity(
        &self,
        agent: AgentId,
        checkpoint: &crate::auth::operator::OperatorCheckpoint,
        owner: Address,
    ) -> anyhow::Result<crate::traits::OperatorContinuity> {
        use crate::traits::{
            OperatorContinuity, OperatorContinuityRejection as Rejection,
            MAX_OPERATOR_CHECKPOINT_SPAN,
        };
        anyhow::ensure!(
            !self.operator_continuity_failure.load(Ordering::SeqCst),
            "ownership continuity RPC unavailable"
        );
        let snapshot = self.operator_checkpoint().await?;
        anyhow::ensure!(
            snapshot.number >= checkpoint.number,
            "operator checkpoint is ahead of this RPC node"
        );
        let mut reason = *self.operator_continuity_rejection.lock().unwrap();
        if snapshot.number - checkpoint.number > MAX_OPERATOR_CHECKPOINT_SPAN {
            reason = Some(Rejection::CheckpointTooOld {
                maximum_span: MAX_OPERATOR_CHECKPOINT_SPAN,
            });
        } else if !self.is_checkpoint_canonical(checkpoint).await? {
            reason = Some(Rejection::NonCanonical);
        } else if *self.owner.lock().unwrap() != owner {
            reason = Some(Rejection::OwnerChanged);
        } else if self
            .operator_transfers
            .lock()
            .unwrap()
            .get(&agent)
            .is_some_and(|blocks| {
                blocks
                    .iter()
                    .any(|block| *block > checkpoint.number && *block <= snapshot.number)
            })
        {
            reason = Some(Rejection::TransferObserved);
        }
        anyhow::ensure!(
            self.is_checkpoint_canonical(&snapshot).await?,
            "operator ownership snapshot changed"
        );
        Ok(match reason {
            Some(reason) => OperatorContinuity::RefreshRequired { reason },
            None => OperatorContinuity::Continuous { snapshot },
        })
    }

    async fn owner_at_checkpoint(
        &self,
        _agent: AgentId,
        checkpoint: &crate::auth::operator::OperatorCheckpoint,
    ) -> anyhow::Result<Option<Address>> {
        anyhow::ensure!(
            !self.checkpoint_owner_failure.load(Ordering::SeqCst),
            "historical ownership RPC unavailable"
        );
        if !self.is_checkpoint_canonical(checkpoint).await? {
            return Ok(None);
        }
        Ok(self
            .checkpoint_owner
            .lock()
            .unwrap()
            .unwrap_or_else(|| Some(*self.owner.lock().unwrap())))
    }

    async fn is_valid_framework_hash(&self, _hash: ImageHash) -> anyhow::Result<bool> {
        self.answers_late().await;
        Ok(self.valid_framework.load(Ordering::SeqCst))
    }

    async fn trust_registry(&self) -> anyhow::Result<Address> {
        anyhow::ensure!(
            !self.trust_registry_failure.load(Ordering::SeqCst),
            "server returned an error response: error code -32000: header not found"
        );
        Ok(MOCK_TRUST_REGISTRY)
    }

    async fn is_listed(&self, registry: Address, kind: B256, hash: B256) -> anyhow::Result<bool> {
        self.answers_late().await;
        anyhow::ensure!(
            registry == MOCK_TRUST_REGISTRY,
            "isListed on {registry:#x}, which is not the chain's trust registry"
        );
        Ok(self.listed.lock().unwrap().contains(&(kind, hash)))
    }

    async fn is_trusted_attestor(&self, _addr: Address) -> anyhow::Result<bool> {
        Ok(true)
    }

    async fn is_acknowledged(
        &self,
        _registry: Address,
        _user: Address,
        _app_id: &str,
    ) -> anyhow::Result<bool> {
        // Permissive by default; the preflight gate tests flip
        // ConfigurableChain::acked to exercise rejection.
        Ok(self.preflight_acked())
    }

    async fn sandbox_balance(
        &self,
        _serving: Address,
        _user: Address,
        _provider: Address,
    ) -> anyhow::Result<alloy::primitives::U256> {
        Ok(self.preflight_balance())
    }

    async fn token_uri(&self, _agent_id: AgentId) -> anyhow::Result<String> {
        Ok(String::new())
    }

    async fn intelligent_datas_of(
        &self,
        agent_id: AgentId,
    ) -> anyhow::Result<Vec<IntelligentData>> {
        let mut first = self.updates.reads.lock().unwrap();
        if !first.is_empty() {
            return first.remove(0);
        }
        if let Some(entries) = self.idata_of.lock().unwrap().get(&agent_id) {
            return Ok(entries.clone());
        }
        Ok(self.idata.lock().unwrap().clone())
    }

    async fn sealed_keys_of(&self, _agent_id: AgentId) -> anyhow::Result<Vec<Bytes>> {
        let keys = self.sealed_keys.lock().unwrap().clone();
        if let Some((idata, sealed)) = self.sealed_keys_read_moves_source.lock().unwrap().take() {
            self.seed_idata(idata, sealed);
        }
        Ok(keys)
    }

    async fn clone_authorizer_of(&self, _agent_id: AgentId) -> anyhow::Result<Address> {
        Ok(*self.authorizer.lock().unwrap())
    }

    async fn can_clone(
        &self,
        _authorizer: Address,
        _source: AgentId,
        _target: Address,
        _caller: Address,
        _data: Bytes,
    ) -> anyhow::Result<bool> {
        match *self.can_clone_verdict.lock().unwrap() {
            Some(v) => Ok(v),
            None => anyhow::bail!("mock authorizer: configured to revert (fail-closed)"),
        }
    }

    async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<TxHash> {
        let agent_id = U256::from(self.next_agent_id.fetch_add(1, Ordering::SeqCst));
        self.seal_to_agent
            .lock()
            .unwrap()
            .insert(params.seal_id, agent_id);
        *self.last_clone_from.lock().unwrap() = Some(params);
        let tx_hash = self.next_tx_hash();
        self.tx_to_receipt.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: Some(agent_id),
            },
        );
        Ok(tx_hash)
    }

    async fn clone_gate_version(&self) -> anyhow::Result<Option<String>> {
        Ok(self.clone_gate.version.lock().unwrap().clone())
    }

    async fn clone_source_of(&self, agent_id: AgentId) -> anyhow::Result<AgentId> {
        Ok(self.clone_gate.source_of(agent_id))
    }

    async fn merge_allowed(&self, _clone_agent_id: AgentId) -> anyhow::Result<(AgentId, bool)> {
        self.clone_gate.merge()
    }

    async fn merge_allowed_at(
        &self,
        _clone_agent_id: AgentId,
        block: u64,
    ) -> anyhow::Result<(AgentId, bool)> {
        let past = self.past.lock().unwrap();
        let p = past.get(&block);
        Ok(p.ok_or_else(|| anyhow::anyhow!("mock: missing trie node"))?.0)
    }

    async fn idata_and_keys_at(
        &self,
        _agent_id: AgentId,
        block: u64,
    ) -> anyhow::Result<(Vec<IntelligentData>, Vec<Bytes>)> {
        let past = self.past.lock().unwrap();
        let p = past.get(&block);
        let p = p.ok_or_else(|| anyhow::anyhow!("mock: missing trie node"))?;
        Ok((p.1.clone(), p.2.clone()))
    }

    async fn record_clone_source(
        &self,
        source_agent_id: AgentId,
        clone_agent_id: AgentId,
        to: Address,
        caller: Address,
    ) -> anyhow::Result<TxHash> {
        self.clone_gate
            .record(source_agent_id, clone_agent_id, to, caller);
        let tx_hash = self.next_tx_hash();
        self.tx_to_receipt.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: None,
            },
        );
        Ok(tx_hash)
    }

    async fn identity_registry_of(&self, _registry: Address) -> anyhow::Result<Address> {
        (*self.identity_registry.lock().unwrap())
            .ok_or_else(|| anyhow::anyhow!("mock: getIdentityRegistry() reverts"))
    }

    async fn set_agent_uri(&self, agent_id: AgentId, uri: String) -> anyhow::Result<TxHash> {
        let tx_hash = self.next_tx_hash();
        self.tx_to_receipt.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: Some(agent_id),
            },
        );
        tracing::info!(?tx_hash, %agent_id, %uri, "mock chain: setAgentURI");
        Ok(tx_hash)
    }

    async fn transaction_outcome(&self, tx_hash: TxHash) -> anyhow::Result<TransactionOutcome> {
        if let Some(receipt) = self.tx_to_receipt.lock().unwrap().get(&tx_hash) {
            return Ok(TransactionOutcome::Mined(receipt.clone()));
        }
        Ok(match self.updates.fates.lock().unwrap().get(&tx_hash) {
            Some(UpdateFate::Pending) => TransactionOutcome::Pending,
            _ => TransactionOutcome::Unknown,
        })
    }

    async fn attestor_may_update(&self) -> anyhow::Result<bool> {
        self.answers_late().await;
        anyhow::ensure!(
            !self.updates.unreadable.load(Ordering::SeqCst),
            "the chain does not answer"
        );
        Ok(self.updates.allowed.load(Ordering::SeqCst))
    }

    async fn head(&self) -> anyhow::Result<crate::traits::ChainHead> {
        let made_at = *self.updates.head_made_at.lock().unwrap();
        Ok(crate::traits::ChainHead {
            block: self.updates.head.load(Ordering::SeqCst),
            made_at: made_at.unwrap_or_else(chrono::Utc::now),
        })
    }

    async fn entries_since(
        &self,
        agent_id: AgentId,
        not_before: u64,
    ) -> anyhow::Result<(Vec<IntelligentData>, u64)> {
        self.answers_late().await;
        let head = self.updates.head.load(Ordering::SeqCst);
        anyhow::ensure!(head >= not_before, "the chain node is behind");
        Ok((self.intelligent_datas_of(agent_id).await?, head))
    }

    async fn tend_wallet(
        &self,
        before: Option<crate::traits::Stuck>,
    ) -> anyhow::Result<crate::traits::Tended> {
        self.updates.tended.lock().unwrap().push(before);
        let mut next = self.updates.tends.lock().unwrap();
        if next.is_empty() {
            Ok(crate::traits::Tended::default())
        } else {
            next.remove(0)
        }
    }

    async fn update_i_data(&self, update: Update) -> anyhow::Result<SentUpdate> {
        let error = {
            let mut errors = self.updates.errors.lock().unwrap();
            (!errors.is_empty()).then(|| errors.remove(0))
        };
        if let Some(error) = error {
            return Err(error);
        }
        self.updates
            .asked
            .lock()
            .unwrap()
            .push((update.base, update.owner, update.not_before));
        if crate::commits::version_of(&self.idata.lock().unwrap()) != update.base {
            return Err(crate::chain::UpdateRefused::Moved.into());
        }
        let Update {
            agent_id,
            entries,
            sealed_keys,
            ..
        } = update;
        let head = self.updates.head.fetch_add(1, Ordering::SeqCst) + 1;
        let fate = {
            let mut next = self.updates.next.lock().unwrap();
            if next.is_empty() {
                UpdateFate::Mined
            } else {
                next.remove(0)
            }
        };
        let tx_hash = self.next_tx_hash();
        self.updates.fates.lock().unwrap().insert(tx_hash, fate);
        self.updates
            .sent
            .lock()
            .unwrap()
            .push((agent_id, entries.clone(), sealed_keys.clone()));
        if matches!(fate, UpdateFate::Mined | UpdateFate::Reverted) {
            self.tx_to_receipt.lock().unwrap().insert(
                tx_hash,
                ReceiptSummary {
                    tx_hash,
                    block_number: head,
                    success: fate == UpdateFate::Mined,
                    agent_id: None,
                },
            );
        }
        if fate == UpdateFate::Mined {
            self.seed_idata(entries, sealed_keys);
        }
        Ok(SentUpdate {
            tx_hash,
            gas: self.updates.gas.load(Ordering::SeqCst),
        })
    }

    async fn update_out(&self, _: &Update) -> anyhow::Result<Option<SentUpdate>> {
        Ok(self.updates.out.lock().unwrap().pop_front().flatten())
    }

    async fn updates_left(&self) -> anyhow::Result<Option<u64>> {
        Ok(*self.updates.left.lock().unwrap())
    }
}

// ── StorageClient mock ───────────────────────────────────────────────────

#[derive(Default)]
pub struct MockStorage;

#[async_trait]
impl StorageClient for MockStorage {
    async fn compute_root(&self, data: &[u8]) -> anyhow::Result<B256> {
        // Stand-in for 0G merkle root: keccak256 for v0.
        Ok(B256::from(keccak256(data)))
    }

    async fn holds(&self, _root: B256) -> anyhow::Result<bool> {
        Ok(true)
    }
}

pub fn signed_envelope_with_provider(
    priv_bytes: &[u8; 32],
    action: &str,
    resource_id: &str,
    provider: Option<String>,
) -> SandboxEnvelope {
    let canonical = CanonicalSignedMessage {
        action: action.into(),
        body_sha256: None,
        expires_at: 9_999_999_999,
        nonce: "00000000000000000000000000000000".into(),
        payload: serde_json::Value::Object(Default::default()),
        provider,
        resource_id: resource_id.into(),
        agentic_id: None,
    };
    signed_message(
        priv_bytes,
        &serde_json::to_vec(&canonical).expect("serialize canonical"),
    )
}

/// `message` as an owner envelope of the wallet of `priv_bytes`.
pub fn signed_request(priv_bytes: &[u8; 32], message: serde_json::Value) -> SandboxEnvelope {
    signed_message(priv_bytes, message.to_string().as_bytes())
}

fn signed_message(priv_bytes: &[u8; 32], msg_bytes: &[u8]) -> SandboxEnvelope {
    let sk = SigningKey::from_bytes(priv_bytes.into()).expect("valid signing key");
    let encoded = sk.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&keccak256(&encoded.as_bytes()[1..])[12..]);
    let digest = crate::sandbox::eip191_digest(msg_bytes);
    let (sig, rec_id): (Signature, RecoveryId) = sk.sign_prehash(&digest).expect("sign prehash");
    let mut sig_65 = [0u8; 65];
    sig_65[..64].copy_from_slice(&sig.to_bytes());
    sig_65[64] = Into::<u8>::into(rec_id) + 27;

    SandboxEnvelope {
        wallet_address: addr,
        signed_message_b64: base64::engine::general_purpose::STANDARD.encode(msg_bytes),
        wallet_signature: Bytes::from(sig_65.to_vec()),
    }
}

pub fn sandbox_action_matches(action: &str, method: &str, path_and_query: &str) -> bool {
    let Some((signed_method, target)) = action.split_once(':') else {
        return false;
    };
    if signed_method != method {
        return false;
    }
    target == path_and_query
}

// ── SandboxClient mock ──────────────────────────────────────────────────

/// No broker and no placement: every sandbox is the deposit provider's.
pub fn deposit_only() -> std::sync::Arc<crate::sandbox_ways::SandboxWays> {
    std::sync::Arc::new(crate::sandbox_ways::SandboxWays::deposit_only(
        std::sync::Arc::new(MockSandbox),
    ))
}

pub struct MockSandbox;

#[async_trait]
impl SandboxClient for MockSandbox {
    async fn create(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        _boot_ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        tracing::info!(
            ?seal_id,
            signer = %envelope.wallet_address,
            "mock sandbox: create"
        );
        // Deterministic stub id derived from seal_id so tests can recognise it.
        Ok(SandboxCreateResponse {
            id: format!("mock-{}", hex::encode(&seal_id.as_slice()[..8])),
            state: Some("creating".to_string()),
            created_at: None,
            container_pubkey: None,
        })
    }

    async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        tracing::info!(
            ?seal_id,
            signer = %envelope.wallet_address,
            "mock sandbox: start"
        );
        Ok(())
    }

    async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        tracing::info!(
            ?seal_id,
            signer = %envelope.wallet_address,
            "mock sandbox: stop"
        );
        Ok(())
    }

    async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        tracing::info!(%sandbox_id, "mock sandbox: admin_delete");
        Ok(())
    }

    async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        // Mock defaults to "still alive" so /probe paths return no-op
        // without test setup. Failure paths use ConfigurableSandbox.
        Ok(Some(SandboxInfo {
            id: sandbox_id.to_string(),
            state: "started".into(),
            desired_state: Some("started".into()),
                    stop_reason: None,
        }))
    }

    async fn grant_lookup(
        &self,
        _owner: Address,
        _grantee: Address,
    ) -> anyhow::Result<Option<crate::sandbox::SandboxGrant>> {
        Ok(None)
    }

    async fn relay_grant(
        &self,
        _envelope: &SandboxEnvelope,
        _body: Option<&str>,
        _revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        Ok((200, "{}".to_string()))
    }

    async fn start_as_app(&self, _seal_id: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
        Ok(())
    }

    async fn stop_as_app(&self, _seal_id: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

// ── ConfigurableSandbox (test double with explicit behaviour) ───────────
//
// MockSandbox always succeeds. Tests for failure paths need a sandbox
// that can be told to fail or to return a specific id. Knobs are set
// once at construction; trait calls observe atomics so tests can also
// assert which method was hit.

pub struct ConfigurableSandbox {
    pub create_delay_ms: AtomicU64,
    pub calls: Mutex<Vec<SandboxCall>>,
    pub grants: Mutex<HashMap<(Address, Address), crate::sandbox::SandboxGrant>>,
    pub grant_lookup_fails: AtomicBool,
    pub relayed_grants: Mutex<Vec<(SandboxEnvelope, Option<String>, bool)>>,
    pub relay_grant_response: Mutex<(u16, String)>,
    pub app_start_calls: AtomicU64,
    pub app_stop_calls: AtomicU64,
    pub app_start_fails: AtomicBool,
    pub app_stop_fails: AtomicBool,
    /// Authenticated issuer scope is opt-in; no arbitrary-signer acceptance.
    pub authenticated_identity: Mutex<Option<crate::identity::SandboxServiceIdentity>>,
    /// The provider and URL that discovery reports; none until set.
    pub service: Mutex<Option<(Address, String)>>,
    pub identity_fails: AtomicBool,
    /// `service_identity` never returns while set.
    pub identity_silent: AtomicBool,
    pub attestor_tls: Mutex<Option<std::sync::Arc<crate::attestor_tls::AttestorTlsRelay>>>,
    pub create_id: Mutex<String>,
    pub create_fails: AtomicBool,
    pub start_fails: AtomicBool,
    pub stop_fails: AtomicBool,
    pub admin_delete_fails: AtomicBool,
    /// Fail admin_delete this many times (with fail_error), then succeed —
    /// exercises the orphan-delete retry (409 clears after the old sandbox
    /// finishes its state change).
    pub admin_delete_fail_times: AtomicU64,
    /// When set, create/start/stop fail with this message instead of the
    /// generic "configured to fail" — lets tests inject a specific error such
    /// as the sandbox's 402 "insufficient balance" body.
    pub fail_msg: Mutex<Option<String>>,
    /// HTTP status the injected failure carries, so tests can exercise the
    /// SandboxError transient/fatal classification (e.g. 402 balance, 400
    /// "in progress", 409 conflict, 5xx). `None` → a plain error with no
    /// status, as a transport failure produces.
    pub fail_status: Mutex<Option<u16>>,
    /// What get_sandbox reports: `Some(state)`, or `None` for a missing sandbox.
    pub sandbox_state: Mutex<Option<String>>,
    pub sandbox_desired_state: Mutex<Option<String>>,
    pub get_sandbox_fails: AtomicBool,
    /// `get_sandbox` and `stop_as_app` never return while set.
    pub silent: AtomicBool,
    pub stops_slowly: AtomicBool,
    pub stopped: Mutex<HashSet<String>>,
    pub get_sandbox_calls: AtomicU64,
    pub create_calls: AtomicU64,
    pub start_calls: AtomicU64,
    pub stop_calls: AtomicU64,
    pub admin_delete_calls: AtomicU64,
    pub boot_tickets: Mutex<Vec<String>>,
    pub last_admin_delete_id: Mutex<Option<String>>,
    /// The container key a create reports, as read from the provider's
    /// certificate in its response.
    pub create_container_pubkey: Mutex<Option<Vec<u8>>>,
}

#[derive(Debug, Clone)]
pub struct SandboxCall {
    pub method: &'static str,
    pub envelope: Option<SandboxEnvelope>,
    pub app_identity: bool,
    pub sandbox_id: Option<String>,
}

impl ConfigurableSandbox {
    pub fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            grants: Mutex::new(HashMap::new()),
            grant_lookup_fails: AtomicBool::new(false),
            relayed_grants: Mutex::new(Vec::new()),
            relay_grant_response: Mutex::new((200, "{}".to_string())),
            app_start_calls: AtomicU64::new(0),
            app_stop_calls: AtomicU64::new(0),
            app_start_fails: AtomicBool::new(false),
            app_stop_fails: AtomicBool::new(false),
            create_delay_ms: AtomicU64::new(0),
            authenticated_identity: Mutex::new(None),
            service: Mutex::new(None),
            identity_fails: AtomicBool::new(false),
            identity_silent: AtomicBool::new(false),
            attestor_tls: Mutex::new(None),
            create_id: Mutex::new("mock-id".to_string()),
            create_fails: AtomicBool::new(false),
            start_fails: AtomicBool::new(false),
            stop_fails: AtomicBool::new(false),
            admin_delete_fails: AtomicBool::new(false),
            admin_delete_fail_times: AtomicU64::new(0),
            fail_msg: Mutex::new(None),
            fail_status: Mutex::new(None),
            sandbox_state: Mutex::new(Some("started".to_string())),
            sandbox_desired_state: Mutex::new(None),
            get_sandbox_fails: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            stops_slowly: AtomicBool::new(false),
            stopped: Mutex::new(HashSet::new()),
            get_sandbox_calls: AtomicU64::new(0),
            create_calls: AtomicU64::new(0),
            start_calls: AtomicU64::new(0),
            stop_calls: AtomicU64::new(0),
            admin_delete_calls: AtomicU64::new(0),
            boot_tickets: Mutex::new(Vec::new()),
            last_admin_delete_id: Mutex::new(None),
            create_container_pubkey: Mutex::new(None),
        }
    }

    pub fn fail_create(self) -> Self {
        self.create_fails.store(true, Ordering::SeqCst);
        self
    }

    pub fn with_create_id(self, id: impl Into<String>) -> Self {
        *self.create_id.lock().unwrap() = id.into();
        self
    }

    fn record(
        &self,
        method: &'static str,
        envelope: Option<SandboxEnvelope>,
        app_identity: bool,
        sandbox_id: Option<String>,
    ) {
        self.calls.lock().unwrap().push(SandboxCall {
            method,
            envelope,
            app_identity,
            sandbox_id,
        });
    }

    /// The error create/start/stop return when their fail flag is set — a
    /// `SandboxError` carrying the injected `fail_msg`/`fail_status` (so
    /// tests exercise the real status-based classification), or a plain
    /// error when no status is set.
    fn fail_error(&self) -> anyhow::Error {
        let msg = self
            .fail_msg
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "configured to fail".to_string());
        let Some(status) = *self.fail_status.lock().unwrap() else {
            return anyhow::anyhow!(msg);
        };
        crate::sandbox::SandboxError::new("mock", status, msg).into()
    }
}

impl Default for ConfigurableSandbox {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SandboxClient for ConfigurableSandbox {
    async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
        if self.identity_silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        anyhow::ensure!(
            !self.identity_fails.load(Ordering::SeqCst),
            "configured discovery failure"
        );
        Ok(self.service.lock().unwrap().clone())
    }

    async fn authenticated_service_identity(
        &self,
        _sandbox_id: &str,
    ) -> anyhow::Result<Option<crate::identity::SandboxServiceIdentity>> {
        if self.identity_fails.load(Ordering::SeqCst) {
            anyhow::bail!("configured discovery failure");
        }
        Ok(self.authenticated_identity.lock().unwrap().clone())
    }

    async fn attestor_tls_statement(
        &self,
        provider: Address,
    ) -> Result<Bytes, crate::attestor_tls::RelayError> {
        let relay = self.attestor_tls.lock().unwrap().clone();
        match relay {
            Some(relay) => relay.statement(provider).await,
            None => Err(crate::attestor_tls::RelayError::Unavailable),
        }
    }

    async fn create(
        &self,
        _seal_id: SealId,
        _envelope: &SandboxEnvelope,
        boot_ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        self.record("create", Some(_envelope.clone()), false, None);
        if let Some(ticket) = boot_ticket {
            self.boot_tickets.lock().unwrap().push(ticket.to_owned());
        }
        if self.create_fails.load(Ordering::SeqCst) {
            return Err(self.fail_error());
        }
        let delay = self.create_delay_ms.load(Ordering::SeqCst);
        if delay != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        Ok(SandboxCreateResponse {
            id: self.create_id.lock().unwrap().clone(),
            state: Some("creating".into()),
            created_at: None,
            container_pubkey: self.create_container_pubkey.lock().unwrap().clone(),
        })
    }

    async fn start(&self, _seal_id: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.record("start", Some(_envelope.clone()), false, None);
        if self.start_fails.load(Ordering::SeqCst) {
            return Err(self.fail_error());
        }
        Ok(())
    }

    async fn stop(&self, _seal_id: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        self.record("stop", Some(_envelope.clone()), false, None);
        if self.stop_fails.load(Ordering::SeqCst) {
            return Err(self.fail_error());
        }
        Ok(())
    }

    async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.admin_delete_calls.fetch_add(1, Ordering::SeqCst);
        self.record("admin_delete", None, false, Some(sandbox_id.to_string()));
        *self.last_admin_delete_id.lock().unwrap() = Some(sandbox_id.to_string());
        if self.admin_delete_fails.load(Ordering::SeqCst) {
            anyhow::bail!("configured to fail");
        }
        // Counted transient failures first (see admin_delete_fail_times).
        let remaining = self.admin_delete_fail_times.load(Ordering::SeqCst);
        if remaining > 0 {
            self.admin_delete_fail_times
                .store(remaining - 1, Ordering::SeqCst);
            return Err(self.fail_error());
        }
        Ok(())
    }

    async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        self.get_sandbox_calls.fetch_add(1, Ordering::SeqCst);
        self.record("get_sandbox", None, false, Some(sandbox_id.to_string()));
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.get_sandbox_fails.load(Ordering::SeqCst) {
            anyhow::bail!("configured to fail");
        }
        let is_as_set_up = self.sandbox_state.lock().unwrap().as_deref() == Some("started");
        if is_as_set_up && self.stopped.lock().unwrap().contains(sandbox_id) {
            return Ok(Some(SandboxInfo {
                id: sandbox_id.to_string(),
                state: "stopped".to_string(),
                desired_state: Some("stopped".to_string()),
                stop_reason: None,
            }));
        }
        let desired_state = self.sandbox_desired_state.lock().unwrap().clone();
        Ok(self
            .sandbox_state
            .lock()
            .unwrap()
            .clone()
            .map(|state| SandboxInfo {
                id: sandbox_id.to_string(),
                state,
                desired_state,
                            stop_reason: None,
            }))
    }

    async fn grant_lookup(
        &self,
        owner: Address,
        grantee: Address,
    ) -> anyhow::Result<Option<crate::sandbox::SandboxGrant>> {
        self.record("grant_lookup", None, false, None);
        if self.grant_lookup_fails.load(Ordering::SeqCst) {
            anyhow::bail!("configured grant lookup failure");
        }
        Ok(self.grants.lock().unwrap().get(&(owner, grantee)).cloned())
    }

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.signed_message_b64.as_bytes())
            .expect("relay canonical base64");
        let canonical: crate::sandbox::CanonicalSignedMessage =
            serde_json::from_slice(&msg_bytes).expect("relay canonical json");
        let path = if revoke {
            format!("/api/grants/{}", canonical.resource_id)
        } else {
            "/api/grants".to_string()
        };
        let method = if revoke { "DELETE" } else { "POST" };
        anyhow::ensure!(
            sandbox_action_matches(&canonical.action, method, &path),
            "the signed action must be {method}:{path}"
        );
        let body_bytes = body.unwrap_or_default().as_bytes();
        anyhow::ensure!(
            canonical
                .body_sha256
                .as_deref()
                .is_some_and(|signed| crate::sandbox::sha256_hex_matches(signed, body_bytes)),
            "the signed body hash must be the request body's"
        );
        self.record(
            if revoke { "relay_revoke" } else { "relay_grant" },
            Some(envelope.clone()),
            false,
            None,
        );
        self.relayed_grants.lock().unwrap().push((
            envelope.clone(),
            body.map(str::to_string),
            revoke,
        ));
        Ok(self.relay_grant_response.lock().unwrap().clone())
    }

    async fn start_as_app(&self, _seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.app_start_calls.fetch_add(1, Ordering::SeqCst);
        self.record("start_as_app", None, true, Some(sandbox_id.to_string()));
        if self.app_start_fails.load(Ordering::SeqCst) {
            return Err(self.fail_error());
        }
        self.stopped.lock().unwrap().remove(sandbox_id);
        Ok(())
    }

    async fn stop_as_app(&self, _seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.app_stop_calls.fetch_add(1, Ordering::SeqCst);
        self.record("stop_as_app", None, true, Some(sandbox_id.to_string()));
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.app_stop_fails.load(Ordering::SeqCst) {
            return Err(self.fail_error());
        }
        if !self.stops_slowly.load(Ordering::SeqCst) {
            self.stopped.lock().unwrap().insert(sandbox_id.to_string());
        }
        Ok(())
    }
}

// ── ConfigurableChain (chain mock with toggleable behaviour) ────────────
//
// Wraps `MockChain` with knobs the soft-retry path cares about:
//   - `seal_to_agent_seed`: pre-populate `getAgentIdBySealId` lookups
//     so tests can simulate "mint already landed" without going through
//     `register_with_seal` first.
//   - `register_calls`: counter so tests can assert mint did/didn't run.
//   - `register_fails`: toggle to error out the mint submit path.

/// A not-yet-minted deployment row with every optional field empty, for
/// tests that only care about a few fields.
pub fn deployment_fixture(seal_id: SealId) -> Deployment {
    let now = chrono::Utc::now();
    Deployment {
        seal_id,
        agent_seal_addr: Address::ZERO,
        owner: Address::ZERO,
        agent_id: None,
        agent_uri: String::new(),
        agent_card: serde_json::Value::Object(Default::default()),
        i_data: Vec::new(),
        framework: None,
        clone_params: None,
        phase: DeploymentPhase::Deploying,
        storage_stage: StageStatus::NotStarted,
        mint_stage: StageStatus::NotStarted,
        container_stage: StageStatus::NotStarted,
        sandbox_id: None,
        provisioned_at: None,
        container_record: None,
        provision_deadline: None,
        provision_timeout_reason: None,
        start_seen_at: None,
        last_provision_error: None, last_provision_refusal: None,
        last_provision_error_at: None,
        container_status: None,
        settings: None,
        settings_last_good: None,
        settings_version: 0,
        settings_confirmed_version: 0,
        settings_attempts: 0,
        created_at: now,
        updated_at: now,
    }
}

/// CloneGate 1.2.0 knobs shared by the mock chains (clone upstream merge):
/// `VERSION()`, recorded lineage, the `mergeAllowed` verdict and a recorder
/// for `recordCloneSource`.
#[derive(Default)]
pub struct MockCloneGate {
    /// `clone_gate_version` answer; None = no gate configured.
    pub version: Mutex<Option<String>>,
    /// `clone_source_of` answers (missing = 0).
    pub sources: Mutex<HashMap<AgentId, AgentId>>,
    /// `merge_allowed` answer; None = the call fails.
    pub merge_verdict: Mutex<Option<(AgentId, bool)>>,
    /// Every `record_clone_source` call: (source, clone, to, caller).
    pub recorded: Mutex<Vec<(AgentId, AgentId, Address, Address)>>,
}

/// One past block of a MockChain: the CloneGate verdict, the iData and the sealed keys.
pub type MockPast = ((AgentId, bool), Vec<IntelligentData>, Vec<Bytes>);

impl MockCloneGate {
    fn source_of(&self, clone: AgentId) -> AgentId {
        self.sources
            .lock()
            .unwrap()
            .get(&clone)
            .copied()
            .unwrap_or(U256::ZERO)
    }
    fn merge(&self) -> anyhow::Result<(AgentId, bool)> {
        (*self.merge_verdict.lock().unwrap())
            .ok_or_else(|| anyhow::anyhow!("mock: mergeAllowed call fails"))
    }
    fn record(&self, source: AgentId, clone: AgentId, to: Address, caller: Address) {
        self.sources.lock().unwrap().insert(clone, source);
        self.recorded
            .lock()
            .unwrap()
            .push((source, clone, to, caller));
    }
}

pub struct ConfigurableChain {
    pub seal_to_agent: Mutex<HashMap<SealId, AgentId>>,
    pub register_calls: AtomicU64,
    pub register_fails: AtomicBool,
    pub set_uri_calls: AtomicU64,
    pub set_uri_fails: AtomicBool,
    pub last_set_uri: Mutex<Option<(AgentId, String)>>,
    /// Last `registerWithSeal` params (to, agent_seal, sealed_keys) so tests
    /// can assert who a mint/clone was minted to.
    pub last_register: Mutex<Option<(Address, Address, Vec<Bytes>)>>,
    /// Preflight gate knobs: the provider's ack + prepaid sandbox balance
    /// returned by `is_acknowledged` / `sandbox_balance`. Default permissive.
    pub acked: AtomicBool,
    pub balance_wei: Mutex<U256>,
    /// On-chain iData + sealed keys for `intelligent_datas_of`/`sealed_keys_of`
    /// (for any agent_id). Seed via `seed_idata` to exercise clone.
    idata: Mutex<Vec<IntelligentData>>,
    sealed_keys: Mutex<Vec<Bytes>>,
    next_agent_id: AtomicU64,
    tx_counter: AtomicU64,
    pub receipts: Mutex<HashMap<TxHash, ReceiptSummary>>,
    pub receipts_unread: AtomicBool,
    pub lookups_hang: AtomicBool,
    pub minted_meanwhile: Mutex<Option<AgentId>>,
    /// Authorizer returned by `clone_authorizer_of` (0 = none) — issue #133.
    authorizer: Mutex<Address>,
    /// `can_clone` verdict; `None` = revert (fail-closed Err).
    can_clone_verdict: Mutex<Option<bool>>,
    /// Last `clone_from` params (worker-test assertions).
    pub last_clone_from: Mutex<Option<CloneFromParams>>,
    /// `clone_from` calls made.
    pub clone_from_calls: AtomicU64,
    /// When set, the next `clone_from` finds the source moved: the source's
    /// iData becomes this (as a commit landing between the read and the
    /// mint) and the call fails as CloneGate's data-hash check does — at
    /// submission, or mined and reverted when `clone_from_moved_mines`.
    pub clone_from_source_moves: Mutex<Option<(Vec<IntelligentData>, Vec<Bytes>)>>,
    pub clone_from_moved_mines: AtomicBool,
    /// With `clone_from_source_moves`: the mint goes out and lands, and the
    /// submission still answers an error (a timeout after the broadcast).
    pub clone_from_moved_minted: AtomicBool,
    /// CloneGate 1.2.0 knobs (clone upstream merge).
    pub clone_gate: MockCloneGate,
    pub dropped: Mutex<HashSet<TxHash>>,
    pub uris: Mutex<HashMap<AgentId, String>>,
    pub uris_unread: AtomicU64,
    pub owner_of_reverts_first: AtomicUsize,
    pub owner: Mutex<Address>,
    pub answers_after: Mutex<std::time::Duration>,
    pub on_receipt: Mutex<Option<OnReceipt>>,
    pub before_register: Mutex<Option<OnReceipt>>,
    pub entries: Mutex<Vec<EntryCall>>,
    pub entry_fate: Mutex<EntryFate>,
    pub entries_known_by: Mutex<Option<std::sync::Arc<ConfigurableStorage>>>,
}

pub type OnReceipt = std::sync::Arc<
    dyn Fn(TxHash) -> futures::future::BoxFuture<'static, Option<anyhow::Result<ReceiptSummary>>>
        + Send
        + Sync,
>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EntryFate {
    #[default]
    Mined,
    Reverted,
    Pending,
    NoRoom,
    Unclear,
}

impl ConfigurableChain {
    pub fn new() -> Self {
        Self {
            seal_to_agent: Mutex::new(HashMap::new()),
            register_calls: AtomicU64::new(0),
            register_fails: AtomicBool::new(false),
            set_uri_calls: AtomicU64::new(0),
            uris: Mutex::new(HashMap::new()),
            uris_unread: AtomicU64::new(0),
            owner_of_reverts_first: AtomicUsize::new(0),
            owner: Mutex::default(),
            answers_after: Mutex::default(),
            on_receipt: Mutex::new(None),
            before_register: Mutex::new(None),
            entries: Mutex::new(Vec::new()),
            entry_fate: Mutex::default(),
            entries_known_by: Mutex::new(None),
            set_uri_fails: AtomicBool::new(false),
            last_set_uri: Mutex::new(None),
            last_register: Mutex::new(None),
            idata: Mutex::new(Vec::new()),
            sealed_keys: Mutex::new(Vec::new()),
            next_agent_id: AtomicU64::new(1),
            tx_counter: AtomicU64::new(1),
            receipts: Mutex::new(HashMap::new()),
            receipts_unread: AtomicBool::new(false),
            lookups_hang: AtomicBool::new(false),
            minted_meanwhile: Mutex::new(None),
            acked: AtomicBool::new(true),
            balance_wei: Mutex::new(U256::MAX),
            authorizer: Mutex::new(Address::ZERO),
            can_clone_verdict: Mutex::new(None),
            last_clone_from: Mutex::new(None),
            clone_from_calls: AtomicU64::new(0),
            clone_from_source_moves: Mutex::new(None),
            clone_from_moved_mines: AtomicBool::new(false),
            clone_from_moved_minted: AtomicBool::new(false),
            clone_gate: MockCloneGate::default(),
            dropped: Mutex::new(HashSet::new()),
        }
    }

    // Preflight knobs (deploy-edge ack/balance gate). Default permissive.
    fn preflight_acked(&self) -> bool {
        self.acked.load(Ordering::SeqCst)
    }
    fn preflight_balance(&self) -> U256 {
        *self.balance_wei.lock().unwrap()
    }
    pub fn set_acked(&self, v: bool) {
        self.acked.store(v, Ordering::SeqCst);
    }
    pub fn set_sandbox_balance(&self, wei: U256) {
        *self.balance_wei.lock().unwrap() = wei;
    }

    pub fn seed_minted(&self, seal_id: SealId, agent_id: AgentId) {
        self.seal_to_agent.lock().unwrap().insert(seal_id, agent_id);
    }

    /// Seed the on-chain iData + sealed keys returned for any agent_id
    /// (test-only) — exercises clone reading the authoritative chain state.
    pub fn seed_idata(&self, idata: Vec<IntelligentData>, sealed_keys: Vec<Bytes>) {
        *self.idata.lock().unwrap() = idata;
        *self.sealed_keys.lock().unwrap() = sealed_keys;
    }

    /// Seed the authorizer `clone_authorizer_of` returns (test-only).
    pub fn set_clone_authorizer(&self, addr: Address) {
        *self.authorizer.lock().unwrap() = addr;
    }

    /// Seed the `can_clone` verdict (test-only); `None` = revert path.
    pub fn set_can_clone_verdict(&self, v: Option<bool>) {
        *self.can_clone_verdict.lock().unwrap() = v;
    }

    fn next_tx_hash(&self) -> TxHash {
        let n = self.tx_counter.fetch_add(1, Ordering::SeqCst);
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&n.to_be_bytes());
        TxHash::from(bytes)
    }
}

impl Default for ConfigurableChain {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ChainClient for ConfigurableChain {
    async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<TxHash> {
        self.register_calls.fetch_add(1, Ordering::SeqCst);
        let before = self.before_register.lock().unwrap().clone();
        if let Some(before) = before {
            before(TxHash::ZERO).await;
        }
        *self.last_register.lock().unwrap() =
            Some((params.to, params.agent_seal, params.sealed_keys.clone()));
        if self.register_fails.load(Ordering::SeqCst) {
            anyhow::bail!("configured to fail");
        }
        if let Some(agent_id) = self.minted_meanwhile.lock().unwrap().take() {
            let tx_hash = self.next_tx_hash();
            self.seal_to_agent
                .lock()
                .unwrap()
                .insert(params.seal_id, agent_id);
            self.receipts.lock().unwrap().insert(
                tx_hash,
                ReceiptSummary {
                    tx_hash,
                    block_number: 0,
                    success: false,
                    agent_id: None,
                },
            );
            return Ok(tx_hash);
        }
        let agent_id = U256::from(self.next_agent_id.fetch_add(1, Ordering::SeqCst));
        self.seal_to_agent
            .lock()
            .unwrap()
            .insert(params.seal_id, agent_id);
        self.uris.lock().unwrap().insert(agent_id, params.agent_uri);
        let tx_hash = self.next_tx_hash();
        self.receipts.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: Some(agent_id),
            },
        );
        Ok(tx_hash)
    }

    async fn register_entry(&self, call: EntryCall) -> anyhow::Result<TxHash> {
        let fate = *self.entry_fate.lock().unwrap();
        if fate == EntryFate::NoRoom {
            return Err(crate::wallet::NoRoom(16).into());
        }
        let root = ConfigurableStorage::root_in(&call);
        self.entries.lock().unwrap().push(call);
        let tx_hash = self.next_tx_hash();
        let success = match fate {
            EntryFate::Mined => true,
            EntryFate::Reverted => false,
            EntryFate::Pending => return Ok(tx_hash),
            EntryFate::Unclear | EntryFate::NoRoom => anyhow::bail!("broadcast status is unknown"),
        };
        if let (true, Some(storage)) = (success, self.entries_known_by.lock().unwrap().as_ref()) {
            storage.known.lock().unwrap().insert(root);
        }
        self.receipts.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success,
                agent_id: None,
            },
        );
        Ok(tx_hash)
    }

    async fn wait_receipt(&self, tx_hash: TxHash) -> anyhow::Result<ReceiptSummary> {
        tokio::task::yield_now().await;
        let hook = self.on_receipt.lock().unwrap().clone();
        if let Some(hook) = hook {
            if let Some(answer) = hook(tx_hash).await {
                return answer;
            }
        }
        anyhow::ensure!(
            !self.receipts_unread.load(Ordering::SeqCst),
            "timeout waiting for tx receipt"
        );
        self.receipts
            .lock()
            .unwrap()
            .get(&tx_hash)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("mock receipt not found"))
    }

    async fn transaction_outcome(&self, tx_hash: TxHash) -> anyhow::Result<TransactionOutcome> {
        if self.dropped.lock().unwrap().contains(&tx_hash) {
            return Ok(TransactionOutcome::Unknown);
        }
        Ok(match self.receipts.lock().unwrap().get(&tx_hash) {
            Some(receipt) => TransactionOutcome::Mined(receipt.clone()),
            None => TransactionOutcome::Pending,
        })
    }

    async fn get_agent_id_by_seal_id(&self, seal_id: SealId) -> anyhow::Result<Option<AgentId>> {
        if self.lookups_hang.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            anyhow::bail!("operation timed out");
        }
        Ok(self.seal_to_agent.lock().unwrap().get(&seal_id).copied())
    }

    async fn owner_of(&self, _agent_id: AgentId) -> anyhow::Result<Address> {
        let left = self.owner_of_reverts_first.load(Ordering::SeqCst);
        if left > 0 {
            self.owner_of_reverts_first.store(left - 1, Ordering::SeqCst);
            return Err(reverted());
        }
        let after = *self.answers_after.lock().unwrap();
        if !after.is_zero() {
            tokio::time::sleep(after).await;
        }
        Ok(*self.owner.lock().unwrap())
    }

    async fn is_valid_framework_hash(&self, _hash: ImageHash) -> anyhow::Result<bool> {
        Ok(true)
    }

    async fn is_trusted_attestor(&self, _addr: Address) -> anyhow::Result<bool> {
        Ok(true)
    }

    async fn is_acknowledged(
        &self,
        _registry: Address,
        _user: Address,
        _app_id: &str,
    ) -> anyhow::Result<bool> {
        // Permissive by default; the preflight gate tests flip
        // ConfigurableChain::acked to exercise rejection.
        Ok(self.preflight_acked())
    }

    async fn sandbox_balance(
        &self,
        _serving: Address,
        _user: Address,
        _provider: Address,
    ) -> anyhow::Result<alloy::primitives::U256> {
        Ok(self.preflight_balance())
    }

    async fn token_uri(&self, agent_id: AgentId) -> anyhow::Result<String> {
        let left = self.uris_unread.load(Ordering::SeqCst);
        if left > 0 {
            self.uris_unread.store(left - 1, Ordering::SeqCst);
            anyhow::bail!("execution reverted: ERC721NonexistentToken");
        }
        let last = self.last_set_uri.lock().unwrap().clone();
        let minted_with = self.uris.lock().unwrap().get(&agent_id).cloned();
        Ok(last
            .filter(|(agent, _)| *agent == agent_id)
            .map(|(_, uri)| uri)
            .or(minted_with)
            .unwrap_or_default())
    }

    async fn intelligent_datas_of(
        &self,
        _agent_id: AgentId,
    ) -> anyhow::Result<Vec<IntelligentData>> {
        Ok(self.idata.lock().unwrap().clone())
    }

    async fn sealed_keys_of(&self, _agent_id: AgentId) -> anyhow::Result<Vec<Bytes>> {
        Ok(self.sealed_keys.lock().unwrap().clone())
    }

    async fn clone_authorizer_of(&self, _agent_id: AgentId) -> anyhow::Result<Address> {
        Ok(*self.authorizer.lock().unwrap())
    }

    async fn can_clone(
        &self,
        _authorizer: Address,
        _source: AgentId,
        _target: Address,
        _caller: Address,
        _data: Bytes,
    ) -> anyhow::Result<bool> {
        match *self.can_clone_verdict.lock().unwrap() {
            Some(v) => Ok(v),
            None => anyhow::bail!("mock authorizer: configured to revert (fail-closed)"),
        }
    }

    async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<TxHash> {
        self.clone_from_calls.fetch_add(1, Ordering::SeqCst);
        if let Some((idata, keys)) = self.clone_from_source_moves.lock().unwrap().take() {
            self.seed_idata(idata, keys);
            if self.clone_from_moved_minted.load(Ordering::SeqCst) {
                let agent_id = U256::from(self.next_agent_id.fetch_add(1, Ordering::SeqCst));
                self.seal_to_agent
                    .lock()
                    .unwrap()
                    .insert(params.seal_id, agent_id);
                *self.last_clone_from.lock().unwrap() = Some(params);
                anyhow::bail!("timed out waiting for the transaction");
            }
            if !self.clone_from_moved_mines.load(Ordering::SeqCst) {
                anyhow::bail!("execution reverted: CloneGateDataHashMismatch");
            }
            let tx_hash = self.next_tx_hash();
            self.receipts.lock().unwrap().insert(
                tx_hash,
                ReceiptSummary {
                    tx_hash,
                    block_number: 0,
                    success: false,
                    agent_id: None,
                },
            );
            return Ok(tx_hash);
        }
        let agent_id = U256::from(self.next_agent_id.fetch_add(1, Ordering::SeqCst));
        self.seal_to_agent
            .lock()
            .unwrap()
            .insert(params.seal_id, agent_id);
        *self.last_clone_from.lock().unwrap() = Some(params);
        let tx_hash = self.next_tx_hash();
        self.receipts.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: Some(agent_id),
            },
        );
        Ok(tx_hash)
    }

    async fn clone_gate_version(&self) -> anyhow::Result<Option<String>> {
        Ok(self.clone_gate.version.lock().unwrap().clone())
    }

    async fn clone_source_of(&self, agent_id: AgentId) -> anyhow::Result<AgentId> {
        Ok(self.clone_gate.source_of(agent_id))
    }

    async fn merge_allowed(&self, _clone_agent_id: AgentId) -> anyhow::Result<(AgentId, bool)> {
        self.clone_gate.merge()
    }

    async fn record_clone_source(
        &self,
        source_agent_id: AgentId,
        clone_agent_id: AgentId,
        to: Address,
        caller: Address,
    ) -> anyhow::Result<TxHash> {
        self.clone_gate
            .record(source_agent_id, clone_agent_id, to, caller);
        let tx_hash = self.next_tx_hash();
        self.receipts.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: None,
            },
        );
        Ok(tx_hash)
    }

    async fn identity_registry_of(&self, _registry: Address) -> anyhow::Result<Address> {
        anyhow::bail!("ConfigurableChain: identity_registry_of not configured")
    }

    async fn set_agent_uri(&self, agent_id: AgentId, uri: String) -> anyhow::Result<TxHash> {
        self.set_uri_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_set_uri.lock().unwrap() = Some((agent_id, uri.clone()));
        if self.set_uri_fails.load(Ordering::SeqCst) {
            anyhow::bail!("configured to fail");
        }
        let tx_hash = self.next_tx_hash();
        self.receipts.lock().unwrap().insert(
            tx_hash,
            ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: true,
                agent_id: Some(agent_id),
            },
        );
        Ok(tx_hash)
    }
}

// ── ConfigurableStorage (storage mock with toggleable behaviour) ────────

#[derive(Default)]
pub struct ConfigurableStorage {
    pub held: Mutex<HashSet<B256>>,
    pub known: Mutex<HashSet<B256>>,
    pub put_calls: AtomicU64,
    pub lookup_fails: AtomicBool,
    pub put_fails: AtomicBool,
    pub entry_fails: AtomicBool,
}

impl ConfigurableStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn root_in(call: &EntryCall) -> B256 {
        B256::from_slice(&call.input)
    }
}

#[async_trait]
impl StorageClient for ConfigurableStorage {
    async fn compute_root(&self, data: &[u8]) -> anyhow::Result<B256> {
        Ok(B256::from(keccak256(data)))
    }

    async fn holds(&self, root: B256) -> anyhow::Result<bool> {
        anyhow::ensure!(!self.lookup_fails.load(Ordering::SeqCst), "the storage index is away");
        Ok(self.held.lock().unwrap().contains(&root))
    }

    async fn knows(&self, root: B256) -> anyhow::Result<bool> {
        anyhow::ensure!(!self.lookup_fails.load(Ordering::SeqCst), "the storage nodes are away");
        Ok(self.known.lock().unwrap().contains(&root))
    }

    async fn entry_for(&self, content: &[u8]) -> anyhow::Result<EntryCall> {
        anyhow::ensure!(!self.entry_fails.load(Ordering::SeqCst), "the storage names no price");
        let root = self.compute_root(content).await?;
        Ok(EntryCall {
            to: Address::repeat_byte(0xf1),
            value: U256::from(content.len()),
            input: Bytes::copy_from_slice(root.as_slice()),
        })
    }

    async fn put(&self, content: Vec<u8>) -> anyhow::Result<()> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(!self.put_fails.load(Ordering::SeqCst), "configured to fail");
        let root = self.compute_root(&content).await?;
        anyhow::ensure!(self.known.lock().unwrap().contains(&root), "nobody registered it");
        self.held.lock().unwrap().insert(root);
        Ok(())
    }
}

// ── In-memory DeploymentRepo ─────────────────────────────────────────────
//
// HashMap-backed implementation of every `DeploymentRepo` method. Tests
// for handlers like `/retry`, `handle_resume_deploy`, and the storage
// track use this to assert which fields the handler wrote (e.g. a Failed
// stage cleared, ciphertext blanked) without touching Postgres.

pub struct InMemoryDeploymentRepo {
    operator_transfer_blocks: Mutex<HashMap<AgentId, u64>>,
    pub operator_grants: Mutex<HashMap<SealId, crate::auth::operator::OperatorGrant>>,
    pub operator_teardowns: Mutex<HashSet<(SealId, String)>>,
    pub teardowns_to_stop_first: Mutex<HashSet<(SealId, String)>>,
    pub teardowns_told: Mutex<HashMap<(SealId, String), chrono::DateTime<chrono::Utc>>>,
    operator_transfer_invalidated: Mutex<HashSet<SealId>>,
    pub status_bindings: Mutex<HashMap<SealId, [u8; 32]>>,
    /// Settings served to the boot whose token hash is in `status_bindings`.
    pub served_settings: Mutex<HashMap<SealId, crate::auth::status::ServedSettings>>,
    pub boot_authorizations: Mutex<HashMap<SealId, crate::auth::status::BootAuthorization>>,
    /// Boot, generation and planned sealed handoff for the last settings attempt.
    settings_attempt_boots: Mutex<HashMap<SealId, (Option<i64>, SettingsBoot)>>,
    pub by_seal: Mutex<HashMap<SealId, Deployment>>,
    pub by_agent: Mutex<HashMap<AgentId, SealId>>,
    pub source_versions: Mutex<HashMap<SealId, BTreeSet<B256>>>,
    /// Mirror of `last_heartbeat` (DB column not surfaced on the
    /// `Deployment` struct). Tests checking heartbeat freshness read
    /// from this map directly.
    pub heartbeats: Mutex<HashMap<SealId, chrono::DateTime<chrono::Utc>>>,
    pub set_storage_stage_calls: AtomicU64,
    pub set_storage_stage_fails_first: AtomicU64,
    pub set_mint_stage_calls: AtomicU64,
    pub set_container_stage_calls: AtomicU64,
    pub set_agent_id_calls: AtomicU64,
    pub set_sandbox_id_calls: AtomicU64,
    pub fail_set_sandbox_id: AtomicBool,
    /// `get` errors while set.
    pub fail_get: AtomicBool,
    /// `resolve_abandoned_stages` errors while set.
    pub fail_resolve_abandoned_stages: AtomicBool,
    pub fail_record_provision_error: AtomicBool,
    pub set_i_data_artifacts_calls: AtomicU64,
    pub update_i_data_artifacts_calls: AtomicU64,
    pub set_agent_uri_and_card_calls: AtomicU64,
    pub set_provision_deadline_calls: AtomicU64,
    pub set_start_seen_at_calls: AtomicU64,
    pub record_provision_error_calls: AtomicU64,
    pub flip_provision_timeouts_calls: AtomicU64,
    pub mark_heartbeat_calls: AtomicU64,
    pub flip_stale_heartbeats_calls: AtomicU64,
    pub awaited_from_owner: Mutex<HashMap<SealId, crate::AwaitedFromOwner>>,
    pub on_bind: Mutex<Option<Box<dyn Fn(SealId) + Send + Sync>>>,
    pub teardown_looks_fail_first: AtomicU64,
    pub teardowns_cannot_be_queued: AtomicBool,
}

impl InMemoryDeploymentRepo {
    fn revoke_status_boot(&self, seal: SealId) {
        if let Some(auth) = self.boot_authorizations.lock().unwrap().get_mut(&seal) {
            auth.enabled = false;
            auth.generation += 1;
        }
        self.status_bindings.lock().unwrap().remove(&seal);
        self.served_settings.lock().unwrap().remove(&seal);
    }

    fn retire_status_boot(&self, seal: SealId) {
        self.revoke_status_boot(seal);
        if let Some(auth) = self.boot_authorizations.lock().unwrap().get_mut(&seal) {
            auth.sandbox_id = None;
            auth.container_pubkey = None;
        }
    }

    fn retire_row(&self, d: &mut Deployment) {
        let seal = d.seal_id;
        if let Some(sandbox) = d.sandbox_id.take().filter(|s| !s.is_empty()) {
            self.operator_teardowns
                .lock()
                .unwrap()
                .insert((seal, sandbox));
        }
        self.retire_status_boot(seal);
        d.container_record = None;
        d.container_status = None;
        d.provisioned_at = None;
        d.provision_deadline = None;
        d.provision_timeout_reason = None;
        d.start_seen_at = None;
        d.container_stage = StageStatus::NotStarted;
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        d.updated_at = chrono::Utc::now();
        self.heartbeats.lock().unwrap().remove(&seal);
    }

    fn settle_identity(&self, d: &mut Deployment) -> Option<IdentitySettled> {
        let before = (d.storage_stage.state_tag(), d.mint_stage.state_tag());
        let evidence = IdentityEvidence {
            has_agent_id: d.agent_id.is_some(),
            has_reported: self.heartbeats.lock().unwrap().contains_key(&d.seal_id),
        };
        (d.storage_stage, d.mint_stage) = proven_identity(
            d.storage_stage.clone(),
            d.mint_stage.clone(),
            &d.container_stage,
            evidence,
            chrono::Utc::now(),
        );
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        let has_failed = d.storage_stage.is_failed() || d.mint_stage.is_failed();
        if has_failed
            && !evidence.has_reported
            && !matches!(d.container_stage, StageStatus::Confirmed { .. })
        {
            self.retire_row(d);
            return Some(IdentitySettled::Retired);
        }
        (before != (d.storage_stage.state_tag(), d.mint_stage.state_tag()))
            .then_some(IdentitySettled::Proven)
    }

    fn transition_runtime_inner(
        &self,
        seal: SealId,
        expected_sandbox: Option<&str>,
        expected_generation: Option<i64>,
        stage: StageStatus,
        deadline: Option<chrono::DateTime<chrono::Utc>>,
        deadline_reason: Option<String>,
        stop_completion: bool,
    ) -> anyhow::Result<bool> {
        if stop_completion
            && !matches!(
                stage,
                StageStatus::Stopped { .. } | StageStatus::Failed { .. }
            )
        {
            return Ok(false);
        }
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal) else {
            return Ok(false);
        };
        if d.sandbox_id.as_deref() != expected_sandbox {
            return Ok(false);
        }
        let modern = self.boot_authorizations.lock().unwrap().get(&seal).cloned();
        let authorized = match (expected_generation, modern) {
            (None, None) => {
                (stop_completion || !self.operator_grants.lock().unwrap().contains_key(&seal))
                    && !self.status_bindings.lock().unwrap().contains_key(&seal)
            }
            (Some(expected), Some(boot)) => {
                boot.generation == expected && (stop_completion || boot.enabled)
            }
            (Some(0), None) if stop_completion => {
                self.status_bindings.lock().unwrap().contains_key(&seal)
            }
            _ => false,
        };
        if !authorized {
            return Ok(false);
        }
        let provisioned = self.status_bindings.lock().unwrap().contains_key(&seal);
        if provisioned
            && matches!(d.container_stage, StageStatus::Confirmed { .. })
            && matches!(stage, StageStatus::Submitted { .. })
        {
            return Ok(true);
        }
        let stopped = matches!(
            stage,
            StageStatus::Stopped { .. } | StageStatus::Failed { .. }
        );
        if stopped {
            self.revoke_status_boot(seal);
            d.container_status = None;
        }
        d.container_stage = stage;
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        if stopped {
            d.provision_deadline = None;
            d.provision_timeout_reason = None;
        } else if !provisioned {
            d.provision_deadline = deadline;
            d.provision_timeout_reason = deadline_reason;
        }
        d.last_provision_refusal = None;
        d.start_seen_at = None;
        d.updated_at = chrono::Utc::now();
        self.set_container_stage_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    fn invalidate_transfer(
        &self,
        agent: AgentId,
        previous_owner: Address,
        fence: Option<(u64, i64, Option<crate::auth::operator::OperatorCheckpoint>)>,
    ) -> anyhow::Result<bool> {
        let Some(seal) = self.by_agent.lock().unwrap().get(&agent).copied() else {
            return Ok(true);
        };
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal) else {
            return Ok(true);
        };
        let mut grants = self.operator_grants.lock().unwrap();
        let Some(grant) = grants.get_mut(&seal) else {
            return Ok(true);
        };
        if let Some((event_block, expected_version, canonical)) = fence {
            if grant.version != expected_version {
                return Ok(false);
            }
            if canonical.is_some_and(|checkpoint| event_block <= checkpoint.number) {
                return Ok(true);
            }
        }
        let mut invalidated = self.operator_transfer_invalidated.lock().unwrap();
        if grant.owner != previous_owner || invalidated.contains(&seal) {
            return Ok(true);
        }
        grant.version = grant
            .version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("operator version exhausted"))?;
        invalidated.insert(seal);
        let delegated = self
            .boot_authorizations
            .lock()
            .unwrap()
            .get(&seal)
            .is_some_and(|a| a.owner == Some(previous_owner) && a.operator.is_some());
        if delegated {
            self.retire_row(d);
        }
        Ok(true)
    }

    fn prepare_runtime_boot(
        &self,
        seal: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
        operator: Option<(Address, i64)>,
        expected: Option<(&str, i64)>,
    ) -> anyhow::Result<Option<i64>> {
        let mut rows = self.by_seal.lock().unwrap();
        let d = rows
            .get_mut(&seal)
            .ok_or_else(|| anyhow::anyhow!("unknown seal"))?;
        if d.storage_stage.is_failed() || d.mint_stage.is_failed() {
            return Err(crate::traits::IdentityFailed.into());
        }
        if let Some((_, version)) = operator {
            let grants = self.operator_grants.lock().unwrap();
            if !grants
                .get(&seal)
                .is_some_and(|g| g.version == version && g.owner == owner)
                || self
                    .operator_transfer_invalidated
                    .lock()
                    .unwrap()
                    .contains(&seal)
            {
                return Ok(None);
            }
        }
        let mut auths = self.boot_authorizations.lock().unwrap();
        if ticket.is_none() {
            let Some(boot) = auths.get(&seal) else {
                return Ok(None);
            };
            if boot.owner != Some(owner)
                || boot.operator != operator.map(|(actor, _)| actor)
                || boot.operator_version != operator.map(|(_, version)| version)
            {
                return Ok(None);
            }
            if let Some((sandbox, generation)) = expected {
                if sandbox.is_empty()
                    || d.sandbox_id.as_deref() != Some(sandbox)
                    || boot.sandbox_id.as_deref() != Some(sandbox)
                    || boot.generation != generation
                {
                    return Ok(None);
                }
            }
        }
        let ticket_hash = ticket.or_else(|| auths.get(&seal).map(|a| a.ticket_hash));
        let Some(ticket_hash) = ticket_hash else {
            return Ok(None);
        };
        let generation = auths.get(&seal).map_or(1, |a| a.generation + 1);
        d.container_status = None;
        let (sandbox_id, ticket_issued_at, container_pubkey) = match ticket {
            Some(_) => {
                d.container_record = None;
                d.last_provision_error = None;
                d.last_provision_error_at = None;
                d.last_provision_refusal = None;
                (None, Some(chrono::Utc::now().timestamp()), None)
            }
            None => (
                auths.get(&seal).and_then(|a| a.sandbox_id.clone()),
                auths.get(&seal).and_then(|a| a.ticket_issued_at),
                auths.get(&seal).and_then(|a| a.container_pubkey.clone()),
            ),
        };
        auths.insert(
            seal,
            crate::auth::status::BootAuthorization {
                generation,
                ticket_hash,
                ticket_issued_at,
                enabled: true,
                started_at: 0,
                owner: Some(owner),
                sandbox_id,
                container_pubkey,
                operator: operator.map(|(actor, _)| actor),
                operator_version: operator.map(|(_, version)| version),
            },
        );
        self.status_bindings.lock().unwrap().remove(&seal);
        self.served_settings.lock().unwrap().remove(&seal);
        Ok(Some(generation))
    }

    pub fn new() -> Self {
        Self {
            operator_transfer_blocks: Mutex::new(HashMap::new()),
            operator_grants: Mutex::new(HashMap::new()),
            operator_teardowns: Mutex::new(HashSet::new()),
            teardowns_to_stop_first: Mutex::new(HashSet::new()),
            teardowns_told: Mutex::new(HashMap::new()),
            operator_transfer_invalidated: Mutex::new(HashSet::new()),
            status_bindings: Mutex::new(HashMap::new()),
            settings_attempt_boots: Mutex::new(HashMap::new()),
            served_settings: Mutex::new(HashMap::new()),
            boot_authorizations: Mutex::new(HashMap::new()),
            by_seal: Mutex::new(HashMap::new()),
            by_agent: Mutex::new(HashMap::new()),
            source_versions: Mutex::default(),
            heartbeats: Mutex::new(HashMap::new()),
            set_storage_stage_calls: AtomicU64::new(0),
            set_storage_stage_fails_first: AtomicU64::new(0),
            set_mint_stage_calls: AtomicU64::new(0),
            set_container_stage_calls: AtomicU64::new(0),
            set_agent_id_calls: AtomicU64::new(0),
            set_sandbox_id_calls: AtomicU64::new(0),
            fail_set_sandbox_id: AtomicBool::new(false),
            fail_get: AtomicBool::new(false),
            fail_resolve_abandoned_stages: AtomicBool::new(false),
            fail_record_provision_error: AtomicBool::new(false),
            set_i_data_artifacts_calls: AtomicU64::new(0),
            update_i_data_artifacts_calls: AtomicU64::new(0),
            set_agent_uri_and_card_calls: AtomicU64::new(0),
            set_provision_deadline_calls: AtomicU64::new(0),
            record_provision_error_calls: AtomicU64::new(0),
            flip_provision_timeouts_calls: AtomicU64::new(0),
            set_start_seen_at_calls: AtomicU64::new(0),
            mark_heartbeat_calls: AtomicU64::new(0),
            flip_stale_heartbeats_calls: AtomicU64::new(0),
            awaited_from_owner: Mutex::new(HashMap::new()),
            on_bind: Mutex::new(None),
            teardown_looks_fail_first: AtomicU64::new(0),
            teardowns_cannot_be_queued: AtomicBool::new(false),
        }
    }

    pub fn seed(&self, d: Deployment) {
        if let Some(agent_id) = d.agent_id {
            self.by_agent.lock().unwrap().insert(agent_id, d.seal_id);
        }
        self.by_seal.lock().unwrap().insert(d.seal_id, d);
    }

    fn mut_with<F>(&self, seal_id: SealId, f: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut Deployment),
    {
        let mut g = self.by_seal.lock().unwrap();
        let d = g
            .get_mut(&seal_id)
            .ok_or_else(|| anyhow::anyhow!("InMemoryDeploymentRepo: unknown seal_id"))?;
        f(d);
        d.updated_at = chrono::Utc::now();
        Ok(())
    }
}

impl Default for InMemoryDeploymentRepo {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DeploymentRepo for InMemoryDeploymentRepo {
    async fn await_from_owner(
        &self,
        seal_id: SealId,
        awaited: crate::AwaitedFromOwner,
    ) -> anyhow::Result<()> {
        self.awaited_from_owner.lock().unwrap().insert(seal_id, awaited);
        Ok(())
    }

    async fn awaited_from_owner(
        &self,
        seal_id: SealId,
    ) -> anyhow::Result<crate::AwaitedFromOwner> {
        Ok(self.awaited_from_owner.lock().unwrap().get(&seal_id).copied().unwrap_or_default())
    }

    async fn operator_grant(
        &self,
        seal: SealId,
    ) -> anyhow::Result<Option<crate::auth::operator::OperatorGrant>> {
        Ok(self.operator_grants.lock().unwrap().get(&seal).cloned())
    }

    async fn observe_operator_transfer(&self, agent: AgentId, block: u64) -> anyhow::Result<()> {
        let Some(seal) = self.by_agent.lock().unwrap().get(&agent).copied() else {
            return Ok(());
        };
        let rows = self.by_seal.lock().unwrap();
        if rows.contains_key(&seal) {
            let mut blocks = self.operator_transfer_blocks.lock().unwrap();
            let floor = blocks.entry(agent).or_default();
            *floor = (*floor).max(block);
        }
        Ok(())
    }

    async fn invalidate_operator_for_transfer(
        &self,
        agent: AgentId,
        previous_owner: Address,
    ) -> anyhow::Result<()> {
        self.invalidate_transfer(agent, previous_owner, None)
            .map(|_| ())
    }

    async fn invalidate_operator_for_transfer_at(
        &self,
        agent: AgentId,
        previous_owner: Address,
        event_block: u64,
        expected_version: i64,
        canonical_checkpoint: Option<crate::auth::operator::OperatorCheckpoint>,
    ) -> anyhow::Result<bool> {
        self.invalidate_transfer(
            agent,
            previous_owner,
            Some((event_block, expected_version, canonical_checkpoint)),
        )
    }

    async fn runtime_generation(&self, seal: SealId) -> anyhow::Result<Option<i64>> {
        if let Some(boot) = self.boot_authorizations.lock().unwrap().get(&seal) {
            return Ok(Some(boot.generation));
        }
        Ok(self
            .status_bindings
            .lock()
            .unwrap()
            .contains_key(&seal)
            .then_some(0))
    }

    async fn compare_and_swap_operator(
        &self,
        seal: SealId,
        base_version: i64,
        grant: crate::auth::operator::OperatorGrant,
    ) -> anyhow::Result<Option<crate::auth::operator::OperatorUpdate>> {
        anyhow::ensure!(
            base_version >= 0,
            "operator base version must be nonnegative"
        );
        let version = base_version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("operator version exhausted"))?;
        anyhow::ensure!(grant.version == version, "operator grant version mismatch");
        let mut rows = self.by_seal.lock().unwrap();
        let d = rows
            .get_mut(&seal)
            .ok_or_else(|| anyhow::anyhow!("unknown seal"))?;
        let mut grants = self.operator_grants.lock().unwrap();
        if grants.get(&seal).map_or(0, |g| g.version) != base_version {
            return Ok(None);
        }
        if let Some(agent) = d.agent_id {
            use base64::Engine as _;
            let checkpoint = base64::engine::general_purpose::STANDARD
                .decode(&grant.signed_message_b64)
                .ok()
                .and_then(|raw| {
                    serde_json::from_slice::<crate::auth::operator::OperatorDirective>(&raw).ok()
                })
                .and_then(|directive| directive.operator.and(directive.checkpoint));
            let minimum_block = self
                .operator_transfer_blocks
                .lock()
                .unwrap()
                .get(&agent)
                .copied()
                .unwrap_or(0);
            if checkpoint.is_some_and(|checkpoint| checkpoint.number < minimum_block) {
                return Err(crate::traits::OperatorCheckpointSuperseded { minimum_block }.into());
            }
        }
        let retired_sandbox_id = d.sandbox_id.clone().filter(|id| !id.is_empty());
        if let Some(sandbox) = &retired_sandbox_id {
            self.teardowns_to_stop_first
                .lock()
                .unwrap()
                .insert((seal, sandbox.clone()));
        }
        grants.insert(seal, grant);
        self.operator_transfer_invalidated
            .lock()
            .unwrap()
            .remove(&seal);
        self.retire_row(d);
        Ok(Some(crate::auth::operator::OperatorUpdate {
            version,
            retired_sandbox_id,
        }))
    }

    async fn pending_operator_teardowns(&self) -> anyhow::Result<Vec<(SealId, String)>> {
        let mut pending: Vec<_> = self
            .operator_teardowns
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        pending.sort();
        Ok(pending)
    }

    async fn teardown_is_to_stop_first(
        &self,
        seal: SealId,
        sandbox: &str,
    ) -> anyhow::Result<bool> {
        let to_stop = self.teardowns_to_stop_first.lock().unwrap();
        Ok(to_stop.contains(&(seal, sandbox.to_owned())))
    }

    async fn teardown_was_told_to_stop(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        self.teardowns_to_stop_first
            .lock()
            .unwrap()
            .remove(&(seal, sandbox.to_owned()));
        self.teardowns_told
            .lock()
            .unwrap()
            .entry((seal, sandbox.to_owned()))
            .or_insert_with(crate::clock::now);
        Ok(())
    }

    async fn teardown_was_told_within(
        &self,
        seal: SealId,
        sandbox: &str,
        secs: i64,
    ) -> anyhow::Result<bool> {
        let fails = self
            .teardown_looks_fail_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1));
        anyhow::ensure!(fails.is_err(), "the database is away for a moment");
        let told = self.teardowns_told.lock().unwrap();
        Ok(told
            .get(&(seal, sandbox.to_owned()))
            .is_some_and(|at| *at > crate::clock::now() - chrono::Duration::seconds(secs)))
    }

    async fn settle_identities(&self) -> anyhow::Result<Vec<(SealId, IdentitySettled)>> {
        let mut rows = self.by_seal.lock().unwrap();
        let mut settled = Vec::new();
        for d in rows.values_mut() {
            let confirmed = |stage: &StageStatus| matches!(stage, StageStatus::Confirmed { .. });
            let has_failed = d.storage_stage.is_failed() || d.mint_stage.is_failed();
            let holds_one = d.sandbox_id.as_deref().is_some_and(|s| !s.is_empty());
            if (d.agent_id.is_some() && !confirmed(&d.mint_stage))
                || (confirmed(&d.container_stage)
                    && (!confirmed(&d.storage_stage)
                        || matches!(
                            d.mint_stage,
                            StageStatus::NotStarted | StageStatus::Failed { .. }
                        )))
                || (has_failed
                    && (holds_one || matches!(d.container_stage, StageStatus::Submitted { .. })))
            {
                if let Some(outcome) = self.settle_identity(d) {
                    settled.push((d.seal_id, outcome));
                }
            }
        }
        Ok(settled)
    }

    async fn unresolved_mints(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<(SealId, Option<TxHash>)>> {
        let rows = self.by_seal.lock().unwrap();
        let mut open: Vec<_> = rows
            .values()
            .filter(|d| d.agent_id.is_none())
            .filter_map(|d| match &d.mint_stage {
                StageStatus::Submitted { tx_hash, at } if *at < before => {
                    Some((*at, d.seal_id, *tx_hash))
                }
                _ => None,
            })
            .collect();
        open.sort();
        open.truncate(50);
        Ok(open.into_iter().map(|(_, seal, tx)| (seal, tx)).collect())
    }

    async fn unpublished_cards(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<SealId>> {
        let long_confirmed =
            |stage: &StageStatus| matches!(stage, StageStatus::Confirmed { at } if *at < before);
        let minted_lately =
            |stage: &StageStatus| matches!(stage, StageStatus::Confirmed { at } if *at > before - chrono::Duration::days(1));
        let rows = self.by_seal.lock().unwrap();
        let mut due: Vec<_> = rows
            .values()
            .filter(|d| {
                d.agent_uri.is_empty()
                    && d.agent_id.is_some()
                    && (matches!(d.container_stage, StageStatus::Confirmed { .. }) || minted_lately(&d.mint_stage))
                    && long_confirmed(&d.storage_stage)
                    && long_confirmed(&d.mint_stage)
            })
            .map(|d| (d.created_at, d.seal_id))
            .collect();
        due.sort();
        due.truncate(3);
        Ok(due.into_iter().map(|(_, seal)| seal).collect())
    }

    async fn arm_missing_deadlines(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<SealId>> {
        let bindings = self.status_bindings.lock().unwrap().clone();
        let boots = self.boot_authorizations.lock().unwrap().clone();
        let mut rows = self.by_seal.lock().unwrap();
        let heartbeats = self.heartbeats.lock().unwrap();
        let mut armed = Vec::new();
        for d in rows.values_mut() {
            let holds_one = d.sandbox_id.as_deref().is_some_and(|s| !s.is_empty());
            let has_ticket = boots
                .get(&d.seal_id)
                .is_some_and(|b| b.ticket_issued_at.is_some());
            if !matches!(d.container_stage, StageStatus::Submitted { .. })
                || d.provision_deadline.is_some()
                || (holds_one && !has_ticket)
            {
                continue;
            }
            let has_provisioned = bindings.contains_key(&d.seal_id)
                && boots.get(&d.seal_id).map_or(true, |b| b.enabled);
            let secs = if has_provisioned {
                crate::traits::FIRST_REPORT_SECS
            } else {
                crate::traits::PROVISION_SECS
            };
            d.provision_deadline = Some(now + chrono::Duration::seconds(secs));
            if heartbeats.contains_key(&d.seal_id) {
                d.provision_timeout_reason = Some(crate::traits::RESUME_NOT_STARTED.into());
            }
            armed.push(d.seal_id);
        }
        Ok(armed)
    }

    async fn sandboxes_at_rest(&self) -> anyhow::Result<Vec<crate::traits::SandboxAtRest>> {
        let boots = self.boot_authorizations.lock().unwrap().clone();
        let rows = self.by_seal.lock().unwrap();
        let mut at_rest: Vec<&Deployment> = rows
            .values()
            .filter(|d| d.sandbox_id.as_deref().is_some_and(|s| !s.is_empty()))
            .filter(|d| match d.container_stage {
                StageStatus::Failed { .. } | StageStatus::NotStarted => true,
                StageStatus::Confirmed { .. } => boots.get(&d.seal_id).is_some_and(|b| !b.enabled),
                _ => false,
            })
            .collect();
        at_rest.sort_by_key(|d| std::cmp::Reverse(d.updated_at));
        Ok(at_rest
            .into_iter()
            .map(|d| crate::traits::SandboxAtRest {
                seal_id: d.seal_id,
                sandbox_id: d.sandbox_id.clone().unwrap_or_default(),
                stage: d.container_stage.state_tag().to_string(),
                changed_at: d.updated_at,
                is_boot_on: boots.get(&d.seal_id).is_some_and(|b| b.enabled),
                has_ticket: boots
                    .get(&d.seal_id)
                    .is_some_and(|b| b.ticket_issued_at.is_some()),
            })
            .collect())
    }

    async fn close_mint(
        &self,
        seal_id: SealId,
        tx_hash: Option<TxHash>,
        failed: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal_id) else {
            return Ok(false);
        };
        let is_theirs = matches!(&d.mint_stage, StageStatus::Submitted { tx_hash: held, .. } if *held == tx_hash);
        if d.agent_id.is_some() || !is_theirs {
            return Ok(false);
        }
        d.mint_stage = failed;
        let _ = self.settle_identity(d);
        Ok(true)
    }

    async fn end_start_without_sandbox(
        &self,
        seal_id: SealId,
        deadline: chrono::DateTime<chrono::Utc>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal_id) else {
            return Ok(false);
        };
        if !matches!(d.container_stage, StageStatus::Submitted { .. })
            || d.sandbox_id.as_deref().is_some_and(|s| !s.is_empty())
            || d.provision_deadline != Some(deadline)
        {
            return Ok(false);
        }
        d.container_stage = stage;
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        d.provision_deadline = None;
        d.provision_timeout_reason = None;
        d.start_seen_at = None;
        d.last_provision_refusal = None;
        d.container_status = None;
        d.updated_at = chrono::Utc::now();
        self.revoke_status_boot(seal_id);
        Ok(true)
    }

    async fn complete_operator_teardown(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        self.teardowns_told
            .lock()
            .unwrap()
            .remove(&(seal, sandbox.to_owned()));
        self.operator_teardowns
            .lock()
            .unwrap()
            .remove(&(seal, sandbox.to_owned()));
        Ok(())
    }

    async fn enqueue_operator_teardown(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        anyhow::ensure!(!sandbox.is_empty(), "operator teardown ID must be nonempty");
        let rows = self.by_seal.lock().unwrap();
        anyhow::ensure!(rows.contains_key(&seal), "unknown seal");
        self.operator_teardowns
            .lock()
            .unwrap()
            .insert((seal, sandbox.to_owned()));
        Ok(())
    }

    async fn enqueue_teardown_of_a_stopping(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.teardowns_cannot_be_queued.load(Ordering::SeqCst),
            "the database is away for a moment"
        );
        self.enqueue_operator_teardown(seal, sandbox).await?;
        self.teardown_was_told_to_stop(seal, sandbox).await
    }

    async fn prepare_operator_boot(
        &self,
        seal: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
        operator: Address,
        operator_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(
            seal,
            ticket,
            owner,
            Some((operator, operator_version)),
            None,
        )
    }

    async fn prepare_status_resume(
        &self,
        seal: SealId,
        expected_sandbox: &str,
        expected_generation: i64,
        owner: Address,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(
            seal,
            None,
            owner,
            None,
            Some((expected_sandbox, expected_generation)),
        )
    }

    async fn prepare_operator_resume(
        &self,
        seal: SealId,
        expected_sandbox: &str,
        expected_generation: i64,
        owner: Address,
        operator: Address,
        operator_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(
            seal,
            None,
            owner,
            Some((operator, operator_version)),
            Some((expected_sandbox, expected_generation)),
        )
    }

    async fn bind_runtime_sandbox(
        &self,
        seal: SealId,
        sandbox: String,
        generation: i64,
        pin: Option<Vec<u8>>,
    ) -> anyhow::Result<bool> {
        self.set_sandbox_id_calls.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(
            !self.fail_set_sandbox_id.load(Ordering::SeqCst),
            "injected set_sandbox_id failure"
        );
        anyhow::ensure!(!sandbox.is_empty(), "sandbox ID must be nonempty");
        if let Some(pin) = &pin {
            anyhow::ensure!(
                pin.len() == 33 && k256::PublicKey::from_sec1_bytes(pin).is_ok(),
                "invalid certified container public key"
            );
        }
        let mut rows = self.by_seal.lock().unwrap();
        let d = rows
            .get_mut(&seal)
            .ok_or_else(|| anyhow::anyhow!("unknown seal"))?;
        let mut auths = self.boot_authorizations.lock().unwrap();
        let Some(auth) = auths.get_mut(&seal) else {
            return Ok(false);
        };
        if !auth.enabled || auth.generation != generation {
            return Ok(false);
        }
        auth.sandbox_id = Some(sandbox.clone());
        auth.container_pubkey = pin;
        d.sandbox_id = Some(sandbox);
        d.updated_at = chrono::Utc::now();
        if matches!(
            d.container_stage,
            StageStatus::Failed { .. } | StageStatus::Stopped { .. }
        ) {
            let now = chrono::Utc::now();
            d.container_stage = StageStatus::Submitted {
                tx_hash: None,
                at: now,
            };
            d.provision_deadline =
                Some(now + chrono::Duration::seconds(crate::traits::PROVISION_SECS));
            d.provision_timeout_reason = None;
            d.start_seen_at = None;
            d.last_provision_refusal = None;
            drop(auths);
            let _ = self.settle_identity(d);
        }
        Ok(true)
    }

    async fn transition_runtime(
        &self,
        seal: SealId,
        sandbox: Option<&str>,
        generation: Option<i64>,
        stage: StageStatus,
        deadline: Option<chrono::DateTime<chrono::Utc>>,
        deadline_reason: Option<String>,
    ) -> anyhow::Result<bool> {
        self.transition_runtime_inner(seal, sandbox, generation, stage, deadline, deadline_reason, false)
    }

    async fn complete_runtime_stop(
        &self,
        seal: SealId,
        sandbox: Option<&str>,
        generation: Option<i64>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        self.transition_runtime_inner(seal, sandbox, generation, stage, None, None, true)
    }

    async fn insert(&self, d: &Deployment) -> anyhow::Result<()> {
        if let Some(agent_id) = d.agent_id {
            self.by_agent.lock().unwrap().insert(agent_id, d.seal_id);
        }
        self.by_seal.lock().unwrap().insert(d.seal_id, d.clone());
        Ok(())
    }

    async fn get(&self, seal_id: SealId) -> anyhow::Result<Option<Deployment>> {
        anyhow::ensure!(
            !self.fail_get.load(Ordering::SeqCst),
            "deployments unavailable"
        );
        Ok(self.by_seal.lock().unwrap().get(&seal_id).cloned())
    }

    async fn note_source_version(&self, clone: SealId, version: B256) -> anyhow::Result<()> {
        anyhow::ensure!(self.by_seal.lock().unwrap().contains_key(&clone), "no such clone");
        self.source_versions.lock().unwrap().entry(clone).or_default().insert(version);
        Ok(())
    }

    async fn versions_used_by_clones(&self, source: SealId) -> anyhow::Result<Vec<B256>> {
        let noted = self.source_versions.lock().unwrap();
        let of_others = noted.iter().filter(|(clone, _)| **clone != source);
        let versions: BTreeSet<_> = of_others.flat_map(|(_, versions)| versions).copied().collect();
        Ok(versions.into_iter().collect())
    }

    async fn get_by_agent_id(&self, agent_id: AgentId) -> anyhow::Result<Option<Deployment>> {
        let seal = match self.by_agent.lock().unwrap().get(&agent_id).copied() {
            Some(s) => s,
            None => return Ok(None),
        };
        Ok(self.by_seal.lock().unwrap().get(&seal).cloned())
    }

    async fn list_by_owner(&self, owner: Address) -> anyhow::Result<Vec<Deployment>> {
        Ok(self
            .by_seal
            .lock()
            .unwrap()
            .values()
            .filter(|d| d.owner == owner)
            .cloned()
            .collect())
    }

    async fn list_all(&self) -> anyhow::Result<Vec<Deployment>> {
        Ok(self.by_seal.lock().unwrap().values().cloned().collect())
    }

    async fn owners(&self) -> anyhow::Result<Vec<Address>> {
        anyhow::ensure!(!self.fail_get.load(Ordering::SeqCst), "db unavailable");
        let agents = self.by_seal.lock().unwrap();
        let owners: std::collections::BTreeSet<Address> = agents.values().map(|d| d.owner).collect();
        Ok(owners.into_iter().collect())
    }

    async fn set_storage_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()> {
        self.set_storage_stage_calls.fetch_add(1, Ordering::SeqCst);
        let fails = self
            .set_storage_stage_fails_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1));
        anyhow::ensure!(fails.is_err(), "the database is away for a moment");
        self.mut_with(seal_id, |d| {
            d.storage_stage = stage;
            let _ = self.settle_identity(d);
        })
    }

    async fn set_mint_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()> {
        self.set_mint_stage_calls.fetch_add(1, Ordering::SeqCst);
        self.mut_with(seal_id, |d| {
            d.mint_stage = stage;
            let _ = self.settle_identity(d);
        })
    }

    async fn set_container_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()> {
        self.set_container_stage_calls
            .fetch_add(1, Ordering::SeqCst);
        self.mut_with(seal_id, |d| {
            if matches!(
                stage,
                StageStatus::Stopped { .. } | StageStatus::Failed { .. }
            ) {
                self.revoke_status_boot(seal_id);
                d.container_status = None;
                d.provision_deadline = None;
                d.provision_timeout_reason = None;
            d.last_provision_refusal = None;
                d.start_seen_at = None;
            }
            if matches!(stage, StageStatus::Submitted { .. }) {
                d.provision_deadline = None;
                d.provision_timeout_reason = None;
            d.last_provision_refusal = None;
                d.start_seen_at = None;
            }
            d.container_stage = stage;
            d.phase =
                crate::types::derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        })
    }

    async fn set_container_stage_if(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        expected_state: &str,
        stale_before: Option<chrono::DateTime<chrono::Utc>>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        let fresh = stale_before.is_some_and(|cutoff| {
            self.heartbeats
                .lock()
                .unwrap()
                .get(&seal_id)
                .map_or(true, |t| *t >= cutoff)
        });
        let matches = self.by_seal.lock().unwrap().get(&seal_id).is_some_and(|d| {
            d.sandbox_id.as_deref() == Some(sandbox_id)
                && d.container_stage.state_tag() == expected_state
        });
        if fresh || !matches {
            return Ok(false);
        }
        self.set_container_stage(seal_id, stage).await?;
        Ok(true)
    }

    async fn reset_container_track(
        &self,
        seal: SealId,
        expected: Option<&str>,
    ) -> anyhow::Result<bool> {
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal) else {
            return Ok(false);
        };
        if let Some(expected) = expected {
            if d.sandbox_id.as_deref() != Some(expected) {
                return Ok(false);
            }
            if self
                .boot_authorizations
                .lock()
                .unwrap()
                .get(&seal)
                .is_some_and(|a| a.enabled && a.sandbox_id.as_deref() != Some(expected))
            {
                return Ok(false);
            }
        }
        self.revoke_status_boot(seal);
        d.container_stage = StageStatus::NotStarted;
        d.sandbox_id = None;
        d.provisioned_at = None;
        d.provision_deadline = None;
        d.provision_timeout_reason = None;
            d.last_provision_refusal = None;
        d.start_seen_at = None;
        d.container_record = None;
        d.container_status = None;
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        Ok(true)
    }

    async fn set_agent_id(&self, seal_id: SealId, agent_id: AgentId) -> anyhow::Result<()> {
        self.set_agent_id_calls.fetch_add(1, Ordering::SeqCst);
        self.by_agent.lock().unwrap().insert(agent_id, seal_id);
        self.mut_with(seal_id, |d| {
            d.agent_id = Some(agent_id);
            let _ = self.settle_identity(d);
        })
    }

    async fn set_framework(&self, seal_id: SealId, framework: String) -> anyhow::Result<()> {
        self.mut_with(seal_id, |d| d.framework = Some(framework))
    }

    async fn set_sandbox_id(
        &self,
        seal_id: SealId,
        sandbox_id: String,
        container_pubkey: Option<Vec<u8>>,
    ) -> anyhow::Result<()> {
        self.set_sandbox_id_calls.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(
            !self.fail_set_sandbox_id.load(Ordering::SeqCst),
            "injected sandbox ID persistence failure"
        );
        self.mut_with(seal_id, |d| {
            if let Some(auth) = self.boot_authorizations.lock().unwrap().get_mut(&seal_id) {
                if auth.enabled {
                    auth.sandbox_id = Some(sandbox_id.clone());
                    auth.container_pubkey = container_pubkey;
                }
            }
            d.sandbox_id = Some(sandbox_id);
        })
    }

    async fn clear_container_binding(
        &self,
        agent: AgentId,
        live_owner: Address,
    ) -> anyhow::Result<Option<String>> {
        let Some(seal) = self.by_agent.lock().unwrap().get(&agent).copied() else {
            return Ok(None);
        };
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal) else {
            return Ok(None);
        };
        let sandbox = d.sandbox_id.clone();
        if let Some(grant) = self.operator_grants.lock().unwrap().get_mut(&seal) {
            let stale_grant = grant.owner != live_owner;
            let mut invalidated = self.operator_transfer_invalidated.lock().unwrap();
            if stale_grant && !invalidated.contains(&seal) {
                grant.version = grant
                    .version
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("operator version exhausted"))?;
                invalidated.insert(seal);
            }
        }
        if let Some(a) = self.boot_authorizations.lock().unwrap().get(&seal) {
            let holds_theirs = a.sandbox_id.is_some() && a.sandbox_id == sandbox;
            if a.owner == Some(live_owner) && (holds_theirs || a.enabled) {
                return Ok(if holds_theirs { None } else { sandbox });
            }
        }
        self.retire_row(d);
        Ok(sandbox)
    }

    async fn set_owner(&self, agent_id: AgentId, new_owner: Address) -> anyhow::Result<()> {
        let seal = match self.by_agent.lock().unwrap().get(&agent_id).copied() {
            Some(s) => s,
            None => return Ok(()),
        };
        self.mut_with(seal, |d| d.owner = new_owner)
    }

    async fn set_i_data_artifacts(
        &self,
        seal_id: SealId,
        artifacts: Vec<IDataArtifact>,
        agent_uri: String,
    ) -> anyhow::Result<()> {
        self.set_i_data_artifacts_calls
            .fetch_add(1, Ordering::SeqCst);
        self.mut_with(seal_id, |d| {
            d.i_data = artifacts;
            d.agent_uri = agent_uri;
        })
    }

    async fn update_i_data_artifacts(
        &self,
        seal_id: SealId,
        artifacts: Vec<IDataArtifact>,
    ) -> anyhow::Result<()> {
        self.update_i_data_artifacts_calls
            .fetch_add(1, Ordering::SeqCst);
        self.mut_with(seal_id, |d| d.i_data = artifacts)
    }

    async fn sync_chain_i_data(
        &self,
        seal_id: SealId,
        artifacts: Vec<ChainIDataArtifact>,
    ) -> anyhow::Result<()> {
        let mut rows = self.by_seal.lock().unwrap();
        let deployment = rows
            .get_mut(&seal_id)
            .ok_or_else(|| anyhow::anyhow!("InMemoryDeploymentRepo: unknown seal_id"))?;
        if let Some(merged) = crate::types::merge_chain_i_data(
            &deployment.storage_stage,
            &deployment.i_data,
            artifacts,
        ) {
            deployment.i_data = merged;
            deployment.updated_at = chrono::Utc::now();
        }
        Ok(())
    }

    async fn set_agent_uri_and_card(
        &self,
        seal_id: SealId,
        agent_uri: String,
        agent_card: serde_json::Value,
    ) -> anyhow::Result<()> {
        self.set_agent_uri_and_card_calls
            .fetch_add(1, Ordering::SeqCst);
        self.mut_with(seal_id, |d| {
            d.agent_uri = agent_uri;
            d.agent_card = agent_card;
        })
    }

    async fn set_sealed_keys(
        &self,
        agent_id: AgentId,
        keys: Vec<alloy::primitives::Bytes>,
    ) -> anyhow::Result<usize> {
        let seal = match self.by_agent.lock().unwrap().get(&agent_id).copied() {
            Some(s) => s,
            None => return Ok(0),
        };
        let mut count = 0usize;
        self.mut_with(seal, |d| {
            let n = std::cmp::min(keys.len(), d.i_data.len());
            for i in 0..n {
                d.i_data[i].sealed_key = keys[i].clone();
                count += 1;
            }
        })?;
        Ok(count)
    }

    async fn update_i_data_entry_at(
        &self,
        agent_id: AgentId,
        index: usize,
        description: String,
        data_hash: DataHash,
    ) -> anyhow::Result<()> {
        let seal = match self.by_agent.lock().unwrap().get(&agent_id).copied() {
            Some(s) => s,
            None => return Ok(()),
        };
        self.mut_with(seal, |d| {
            if let Some(art) = d.i_data.get_mut(index) {
                art.description = description;
                art.data_hash = data_hash;
            }
        })
    }

    async fn set_provision_deadline(
        &self,
        seal_id: SealId,
        deadline: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<String>,
    ) -> anyhow::Result<()> {
        self.set_provision_deadline_calls
            .fetch_add(1, Ordering::SeqCst);
        self.mut_with(seal_id, |d| {
            if deadline.is_none() || !self.status_bindings.lock().unwrap().contains_key(&seal_id) {
                d.provision_deadline = deadline;
                d.provision_timeout_reason = reason;
                d.last_provision_refusal = None;
            }
        })
    }

    async fn set_provision_timeout_reason(
        &self,
        seal_id: SealId,
        reason: Option<String>,
    ) -> anyhow::Result<()> {
        self.mut_with(seal_id, |d| {
            d.provision_timeout_reason = reason;
        })
    }

    async fn record_provision_error(
        &self,
        seal_id: SealId,
        reason: String,
        mark_failed: bool,
        generation: Option<i64>,
    ) -> anyhow::Result<bool> {
        self.record_provision_error_calls
            .fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(
            !self.fail_record_provision_error.load(Ordering::SeqCst),
            "row write unavailable"
        );
        if let Some(generation) = generation {
            let current = self
                .boot_authorizations
                .lock()
                .unwrap()
                .get(&seal_id)
                .is_some_and(|a| a.enabled && a.generation == generation);
            if !current {
                return Ok(false);
            }
        }
        let now = chrono::Utc::now();
        self.mut_with(seal_id, |d| {
            d.last_provision_error = Some(reason.clone());
            d.last_provision_error_at = Some(now);
            if mark_failed {
                d.provision_deadline = None;
                d.provision_timeout_reason = None;
            d.last_provision_refusal = None;
                d.start_seen_at = None;
                d.container_stage = StageStatus::Failed {
                    at: now,
                    reason: reason.clone(),
                };
                d.phase =
                    crate::types::derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
            }
        })?;
        Ok(true)
    }

    async fn record_provision_refusal(
        &self,
        seal_id: SealId,
        reason: String,
        generation: Option<i64>,
    ) -> anyhow::Result<bool> {
        if let Some(generation) = generation {
            let current = self
                .boot_authorizations
                .lock()
                .unwrap()
                .get(&seal_id)
                .is_some_and(|a| a.enabled && a.generation == generation);
            if !current {
                return Ok(false);
            }
        }
        let now = chrono::Utc::now();
        self.mut_with(seal_id, |d| {
            d.last_provision_error = Some(reason.clone());
            d.last_provision_error_at = Some(now);
            d.last_provision_refusal = Some(reason);
        })?;
        Ok(true)
    }

    async fn expired_provision_candidates(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Vec<crate::traits::ExpiredProvision>> {
        let provisioned = self.status_bindings.lock().unwrap().clone();
        let heartbeats = self.heartbeats.lock().unwrap().clone();
        let g = self.by_seal.lock().unwrap();
        Ok(g.values()
            .filter(|d| {
                d.provision_deadline.is_some_and(|dl| dl < now)
                    && matches!(d.container_stage, StageStatus::Submitted { .. })
            })
            .map(|d| crate::traits::ExpiredProvision {
                seal_id: d.seal_id,
                sandbox_id: d.sandbox_id.clone(),
                timeout_reason: d.provision_timeout_reason.clone(),
                start_seen_at: d.start_seen_at,
                deadline: d.provision_deadline.expect("expired rows carry a deadline"),
                provisioned: provisioned.contains_key(&d.seal_id),
                last_heartbeat: heartbeats.get(&d.seal_id).copied(),
            })
            .collect())
    }

    async fn set_provision_deadline_if(
        &self,
        seal_id: SealId,
        expected_deadline: chrono::DateTime<chrono::Utc>,
        expected_reason: Option<String>,
        new_deadline: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        let mut g = self.by_seal.lock().unwrap();
        let Some(d) = g.get_mut(&seal_id) else {
            return Ok(false);
        };
        if !matches!(d.container_stage, StageStatus::Submitted { .. })
            || d.provision_deadline != Some(expected_deadline)
            || d.provision_timeout_reason != expected_reason
        {
            return Ok(false);
        }
        d.provision_deadline = Some(new_deadline);
        Ok(true)
    }

    async fn set_provision_stage_if(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        expired_before: chrono::DateTime<chrono::Utc>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut g = self.by_seal.lock().unwrap();
        let Some(d) = g.get_mut(&seal_id) else {
            return Ok(false);
        };
        if d.sandbox_id.as_deref() != Some(sandbox_id)
            || !matches!(d.container_stage, StageStatus::Submitted { .. })
            || !d
                .provision_deadline
                .is_some_and(|deadline| deadline < expired_before)
        {
            return Ok(false);
        }
        d.provision_deadline = None;
        d.provision_timeout_reason = None;
            d.last_provision_refusal = None;
        d.start_seen_at = None;
        d.container_stage = stage;
        d.container_status = None;
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        Ok(true)
    }

    async fn set_start_seen_at(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> anyhow::Result<bool> {
        self.set_start_seen_at_calls.fetch_add(1, Ordering::SeqCst);
        let mut g = self.by_seal.lock().unwrap();
        let Some(d) = g.get_mut(&seal_id) else {
            return Ok(false);
        };
        if d.sandbox_id.as_deref() != Some(sandbox_id) {
            return Ok(false);
        }
        if at.is_some() && d.start_seen_at.is_some() {
            return Ok(false);
        }
        d.start_seen_at = at;
        Ok(true)
    }

    async fn clear_start_seen_at(&self, seal_id: SealId) -> anyhow::Result<()> {
        self.by_seal
            .lock()
            .unwrap()
            .get_mut(&seal_id)
            .map(|d| d.start_seen_at = None);
        Ok(())
    }

    async fn status_token_is_current(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
    ) -> anyhow::Result<bool> {
        Ok(self
            .status_bindings
            .lock()
            .unwrap()
            .get(&seal_id)
            .map(|h| *h == token_hash)
            .unwrap_or(false))
    }

    async fn set_container_warning(
        &self,
        seal_id: SealId,
        reason: String,
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        let mut g = self.by_seal.lock().unwrap();
        let Some(d) = g.get_mut(&seal_id) else {
            return Ok(false);
        };
        let unchanged = matches!(
            &d.container_status,
            Some(cs) if cs.level == crate::types::ContainerReportStatus::Warning
                && cs.reason.as_deref() == Some(reason.as_str())
        );
        if unchanged {
            return Ok(false);
        }
        d.container_status = Some(crate::types::ContainerStatus {
            level: crate::types::ContainerReportStatus::Warning,
            reason: Some(reason),
            at,
        });
        Ok(true)
    }

    async fn set_container_warning_for_boot(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
        expected_stage_tag: &'static str,
        reason: String,
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        let mut g = self.by_seal.lock().unwrap();
        let Some(d) = g.get_mut(&seal_id) else {
            return Ok(false);
        };
        if self
            .status_bindings
            .lock()
            .unwrap()
            .get(&seal_id)
            .map(|h| *h != token_hash)
            .unwrap_or(true)
        {
            return Ok(false);
        }
        if d.container_stage.state_tag() != expected_stage_tag {
            return Ok(false);
        }
        let unchanged = matches!(
            &d.container_status,
            Some(cs) if cs.level == crate::types::ContainerReportStatus::Warning
                && cs.reason.as_deref() == Some(reason.as_str())
        );
        if unchanged {
            return Ok(false);
        }
        d.container_status = Some(crate::types::ContainerStatus {
            level: crate::types::ContainerReportStatus::Warning,
            reason: Some(reason),
            at,
        });
        Ok(true)
    }

    async fn resolve_abandoned_stages(
        &self,
        seal_id: SealId,
        completes_identity: bool,
        reason: String,
        now: chrono::DateTime<chrono::Utc>,
        container_deadline: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<AbandonedStages> {
        if self.fail_resolve_abandoned_stages.load(Ordering::SeqCst) {
            anyhow::bail!("mock: resolve_abandoned_stages failed");
        }
        let provisioned = self.status_bindings.lock().unwrap().contains_key(&seal_id);
        let mut g = self.by_seal.lock().unwrap();
        let Some(d) = g.get_mut(&seal_id) else {
            return Ok(Default::default());
        };
        let _ = self.settle_identity(d);
        let was_open = completes_identity
            && matches!(
                d.storage_stage,
                StageStatus::NotStarted | StageStatus::Submitted { .. }
            );
        let was_unminted = completes_identity && matches!(d.mint_stage, StageStatus::NotStarted);
        let failed = StageStatus::Failed { at: now, reason };
        if was_open {
            d.storage_stage = failed.clone();
        }
        if was_unminted {
            d.mint_stage = failed;
        }
        let mut out = AbandonedStages::default();
        if was_open || was_unminted {
            let _ = self.settle_identity(d);
            out.storage_failed = was_open && d.storage_stage.is_failed();
            out.mint_failed = was_unminted && d.mint_stage.is_failed();
        }
        if !d.storage_stage.is_failed()
            && !d.mint_stage.is_failed()
            && matches!(d.container_stage, StageStatus::Submitted { .. })
            && d.provision_deadline.is_none()
            && !provisioned
        {
            d.provision_deadline = Some(container_deadline);
            out.container_deadline_set = true;
        }
        if out != Default::default() {
            d.updated_at = now;
        }
        Ok(out)
    }

    async fn set_settings(
        &self,
        seal_id: SealId,
        settings: serde_json::Value,
        base_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        let mut version = None;
        self.mut_with(seal_id, |d| {
            if d.settings_version == base_version {
                d.settings = Some(settings);
                d.settings_version += 1;
                d.settings_attempts = 0;
                version = Some(d.settings_version);
            }
        })?;
        Ok(version)
    }

    async fn retry_settings(&self, seal_id: SealId, version: i64) -> anyhow::Result<bool> {
        let mut reset = false;
        self.mut_with(seal_id, |d| {
            if d.settings_version == version && d.settings_version > d.settings_confirmed_version {
                d.settings_attempts = 0;
                reset = true;
            }
        })?;
        Ok(reset)
    }

    async fn prepare_status_boot(
        &self,
        seal: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(seal, ticket, owner, None, None)
    }

    async fn give_back_boot(
        &self,
        seal: SealId,
        failed_generation: i64,
        old: &crate::auth::status::BootAuthorization,
        reason: &str,
    ) -> anyhow::Result<bool> {
        let mut rows = self.by_seal.lock().unwrap();
        let mut auths = self.boot_authorizations.lock().unwrap();
        let Some(boot) = auths.get_mut(&seal) else {
            return Ok(false);
        };
        if boot.generation != failed_generation {
            return Ok(false);
        }
        *boot = crate::auth::status::BootAuthorization {
            generation: boot.generation + 1,
            ticket_hash: old.ticket_hash,
            ticket_issued_at: old.ticket_issued_at,
            enabled: false,
            started_at: 0,
            owner: old.owner,
            sandbox_id: old.sandbox_id.clone(),
            container_pubkey: old.container_pubkey.clone(),
            operator: old.operator,
            operator_version: old.operator_version,
        };
        let now = chrono::Utc::now();
        if let Some(d) = rows.get_mut(&seal) {
            let stopped = StageStatus::Stopped {
                at: now,
                reason: reason.to_string(),
            };
            d.container_stage = stopped.clone();
            d.last_provision_error = Some(reason.to_string());
            d.last_provision_error_at = Some(now);
            d.last_provision_refusal = None;
            d.provision_deadline = None;
            d.provision_timeout_reason = None;
            d.start_seen_at = None;
            d.container_status = None;
            d.updated_at = now;
        }
        Ok(true)
    }

    async fn boot_authorization(
        &self,
        seal: SealId,
    ) -> anyhow::Result<Option<crate::auth::status::BootAuthorization>> {
        Ok(self.boot_authorizations.lock().unwrap().get(&seal).cloned())
    }
    async fn bind_status_boot(
        &self,
        seal: SealId,
        record: &ContainerRecord,
        token_hash: [u8; 32],
        served: Option<crate::auth::status::ServedSettings>,
        claim: &crate::auth::status::BootClaim,
    ) -> anyhow::Result<bool> {
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal) else {
            return Ok(false);
        };
        if d.sandbox_id.as_deref().unwrap_or("").is_empty()
            || matches!(d.container_stage, StageStatus::Stopped { .. })
            || d.container_record.as_ref().is_some_and(|r| r != record)
        {
            return Ok(false);
        }
        let mut auths = self.boot_authorizations.lock().unwrap();
        let Some(a) = auths.get_mut(&seal) else {
            return Ok(false);
        };
        if !a.enabled
            || a.generation != claim.generation
            || a.ticket_hash != claim.ticket_hash
            || a.started_at >= claim.started_at
            || a.sandbox_id != d.sandbox_id
        {
            return Ok(false);
        }
        a.started_at = claim.started_at;
        if let Some(hears) = &*self.on_bind.lock().unwrap() {
            hears(seal);
        }
        d.container_record = Some(record.clone());
        d.provisioned_at.get_or_insert(chrono::Utc::now());
        let is_first = !self.status_bindings.lock().unwrap().contains_key(&seal);
        if matches!(d.container_stage, StageStatus::Submitted { .. }) {
            if is_first || d.provision_deadline.is_none() {
                d.provision_deadline = Some(
                    chrono::Utc::now()
                        + chrono::Duration::seconds(crate::traits::FIRST_REPORT_SECS),
                );
            }
        } else {
            d.provision_deadline = None;
            d.provision_timeout_reason = None;
        }
        d.last_provision_refusal = None;
        d.start_seen_at = None;
        let keeps_told_refusal = |d: &Deployment| {
            let at = match d.container_stage {
                StageStatus::Submitted { at, .. }
                | StageStatus::Confirmed { at }
                | StageStatus::Failed { at, .. }
                | StageStatus::Stopped { at, .. } => at,
                StageStatus::NotStarted => return false,
            };
            d.last_provision_error.as_deref().is_some_and(|text| {
                (text.starts_with("start refused: ")
                    || text.starts_with("stop refused: ")
                    || text.starts_with("reset refused: "))
                    && d.last_provision_error_at.is_some_and(|told| told >= at)
            })
        };
        if !keeps_told_refusal(&*d) {
            d.last_provision_error = None;
            d.last_provision_error_at = None;
        }
        d.container_status = None;
        self.status_bindings
            .lock()
            .unwrap()
            .insert(seal, token_hash);
        let mut served_settings = self.served_settings.lock().unwrap();
        match served {
            Some(served) => served_settings.insert(seal, served),
            None => served_settings.remove(&seal),
        };
        Ok(true)
    }

    async fn apply_status_report(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
        stage: StageStatus,
        applied_digest: Option<B256>,
        status: &ContainerStatus,
    ) -> anyhow::Result<bool> {
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal_id) else {
            return Ok(false);
        };
        if d.sandbox_id.as_deref().unwrap_or("").is_empty()
            || matches!(d.container_stage, StageStatus::Stopped { .. })
            || !self
                .boot_authorizations
                .lock()
                .unwrap()
                .get(&seal_id)
                .is_some_and(|a| a.enabled)
            || self.status_bindings.lock().unwrap().get(&seal_id) != Some(&token_hash)
        {
            return Ok(false);
        }
        let runs = matches!(stage, StageStatus::Confirmed { .. });
        if matches!(stage, StageStatus::Submitted { .. }) {
            d.settings_attempts = 0;
        } else {
            d.provision_deadline = None;
            d.provision_timeout_reason = None;
        }
        d.container_stage = stage;
        d.phase = derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
        d.container_status = Some(status.clone());
        let served = self.served_settings.lock().unwrap().get(&seal_id).copied();
        if applied_digest.is_some_and(|applied| served.is_some_and(|s| s.digest == applied))
            && served.map(|s| s.version) == Some(d.settings_version)
            && d.settings_confirmed_version < d.settings_version
            && d.settings.is_some()
        {
            d.settings_last_good = d.settings.clone();
            d.settings_confirmed_version = d.settings_version;
            d.settings_attempts = 0;
        }
        if runs {
            self.heartbeats
                .lock()
                .unwrap()
                .insert(seal_id, chrono::Utc::now());
            let _ = self.settle_identity(d);
        }
        self.mark_heartbeat_calls.fetch_add(1, Ordering::SeqCst);
        self.set_container_stage_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    async fn seed_settings(
        &self,
        seal_id: SealId,
        settings: serde_json::Value,
    ) -> anyhow::Result<Option<i64>> {
        let mut version = None;
        self.mut_with(seal_id, |d| {
            if d.settings_version == 0 && d.settings.is_none() {
                d.settings = Some(settings);
                d.settings_version += 1;
                d.settings_attempts = 0;
                version = Some(d.settings_version);
            }
        })?;
        Ok(version)
    }

    async fn promote_settings_last_good(&self, seal_id: SealId) -> anyhow::Result<Option<i64>> {
        let mut promoted = None;
        self.mut_with(seal_id, |d| {
            let served_the_current_document = d.settings_attempts >= 1
                && (d.settings_attempts == 1 || d.settings_last_good.is_none());
            if d.settings_confirmed_version < d.settings_version && served_the_current_document {
                d.settings_last_good = d.settings.clone();
                d.settings_confirmed_version = d.settings_version;
                d.settings_attempts = 0;
                promoted = Some(d.settings_version);
            }
        })?;
        Ok(promoted)
    }

    async fn note_settings_attempt(
        &self,
        seal: SealId,
        version: i64,
        generation: Option<i64>,
        boot: Option<SettingsBoot>,
    ) -> anyhow::Result<Option<i32>> {
        let mut rows = self.by_seal.lock().unwrap();
        let Some(d) = rows.get_mut(&seal) else {
            return Ok(None);
        };
        let auths = self.boot_authorizations.lock().unwrap();
        let allowed = match auths.get(&seal) {
            Some(a) => a.enabled && generation == Some(a.generation),
            None => {
                generation.is_none() && !self.status_bindings.lock().unwrap().contains_key(&seal)
            }
        };
        if allowed
            && d.settings_version == version
            && d.settings_version > d.settings_confirmed_version
        {
            let mut last = self.settings_attempt_boots.lock().unwrap();
            let continued =
                boot.zip(last.get(&seal))
                    .is_some_and(|(boot, (last_gen, last_boot))| {
                        (d.settings_attempts > 0
                            && boot.id == last_boot.id
                            && (last_gen.is_none() || generation == *last_gen))
                            || (d.settings_attempts == 1
                                && generation.is_some()
                                && generation == *last_gen
                                && boot.sealed.is_some()
                                && boot.sealed == last_boot.handover_to)
                    });
            if !continued {
                d.settings_attempts += 1;
            }
            if let Some(boot) = boot {
                last.insert(seal, (generation, boot));
            } else {
                last.remove(&seal);
            }
            Ok(Some(d.settings_attempts))
        } else {
            Ok(None)
        }
    }

    async fn confirmed_sandboxes(&self) -> anyhow::Result<Vec<(SealId, String)>> {
        let rows = self.by_seal.lock().unwrap();
        Ok(rows
            .values()
            .filter_map(|d| {
                matches!(
                    d.container_stage,
                    crate::types::StageStatus::Confirmed { .. }
                )
                .then(|| d.sandbox_id.clone())
                .flatten()
                .map(|sb| (d.seal_id, sb))
            })
            .collect())
    }

    async fn stale_running_candidates(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        threshold_secs: i64,
    ) -> anyhow::Result<Vec<crate::traits::StaleRunner>> {
        let cutoff = now - chrono::Duration::seconds(threshold_secs);
        let stale: Vec<(SealId, chrono::DateTime<chrono::Utc>)> = {
            let hb = self.heartbeats.lock().unwrap();
            hb.iter()
                .filter(|(_, t)| **t < cutoff)
                .map(|(id, t)| (*id, *t))
                .collect()
        };
        let g = self.by_seal.lock().unwrap();
        let mut out = Vec::new();
        for (seal_id, heartbeat) in stale {
            if let Some(d) = g.get(&seal_id) {
                if d.phase == crate::types::DeploymentPhase::Running {
                    out.push(crate::traits::StaleRunner {
                        seal_id,
                        sandbox_id: d.sandbox_id.clone(),
                        can_report: d.container_record.is_some(),
                        start_seen_at: d.start_seen_at,
                    });
                }
            }
        }
        Ok(out)
    }

    async fn mark_heartbeat(
        &self,
        seal_id: SealId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<()> {
        self.mark_heartbeat_calls.fetch_add(1, Ordering::SeqCst);
        self.heartbeats.lock().unwrap().insert(seal_id, now);
        Ok(())
    }

    async fn flip_stale_heartbeats(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        threshold_secs: i64,
        reason: String,
    ) -> anyhow::Result<Vec<SealId>> {
        self.flip_stale_heartbeats_calls
            .fetch_add(1, Ordering::SeqCst);
        let cutoff = now - chrono::Duration::seconds(threshold_secs);
        let stale: Vec<SealId> = {
            let hb = self.heartbeats.lock().unwrap();
            hb.iter()
                .filter(|(_, t)| **t < cutoff)
                .map(|(id, _)| *id)
                .collect()
        };
        let mut affected = Vec::new();
        let mut g = self.by_seal.lock().unwrap();
        for seal_id in stale {
            let Some(d) = g.get_mut(&seal_id) else {
                continue;
            };
            if d.phase != crate::types::DeploymentPhase::Running {
                continue;
            }
            // Failed, not Stopped: container disappeared on its own,
            // user must Recreate, not Resume. (Mirrors repo.rs reasoning.)
            d.container_stage = StageStatus::Failed {
                at: now,
                reason: reason.clone(),
            };
            d.phase = crate::types::DeploymentPhase::Failed;
            d.updated_at = now;
            affected.push(d.seal_id);
        }
        Ok(affected)
    }
}

// ── In-memory JobQueue ───────────────────────────────────────────────────
//
// Captures every `submit()` call so handlers can be asserted on the exact
// `JobPayload` variant they enqueued. Claim/complete/fail are stubs; the
// reaper side is scriptable: `reap` returns every `reapable` job not yet in
// `reap_settled`, and `heartbeat` reports a running job until
// `heartbeat_lost` is set.

pub struct InMemoryJobQueue {
    pub submitted: Mutex<Vec<JobPayload>>,
    pub reapable: Mutex<Vec<ReapedJob>>,
    pub reap_settled: Mutex<Vec<JobId>>,
    pub heartbeats: AtomicU64,
    pub heartbeat_lost: AtomicBool,
}

impl InMemoryJobQueue {
    pub fn new() -> Self {
        Self {
            submitted: Mutex::new(Vec::new()),
            reapable: Mutex::new(Vec::new()),
            reap_settled: Mutex::new(Vec::new()),
            heartbeats: AtomicU64::new(0),
            heartbeat_lost: AtomicBool::new(false),
        }
    }
}

impl Default for InMemoryJobQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl JobQueue for InMemoryJobQueue {
    async fn submit(&self, payload: JobPayload) -> anyhow::Result<JobId> {
        let seal = payload.seal_id();
        let mut submitted = self.submitted.lock().unwrap();
        if payload.kind() == "sandbox_stop" {
            if let JobPayload::SandboxStop { sandbox_envelope, .. } = &payload {
                let same = submitted.iter().any(|earlier| {
                    matches!(
                        earlier,
                        JobPayload::SandboxStop { sandbox_envelope: waiting, .. }
                            if waiting.signed_message_b64 == sandbox_envelope.signed_message_b64
                                && waiting.wallet_address == sandbox_envelope.wallet_address
                    )
                });
                if same {
                    return Ok(uuid::Uuid::new_v4());
                }
            }
            submitted.retain(|earlier| {
                earlier.seal_id() != seal
                    || !matches!(
                        earlier,
                        JobPayload::SandboxStart { .. }
                            | JobPayload::SandboxRecreate { .. }
                            | JobPayload::ResumeDeploy { .. }
                    )
            });
        }
        submitted.push(payload);
        Ok(uuid::Uuid::new_v4())
    }

    async fn claim_next(
        &self,
        _worker_id: &str,
        _lane: crate::traits::Lane,
    ) -> anyhow::Result<Option<(JobId, JobPayload)>> {
        Ok(None)
    }

    async fn complete(&self, _job_id: JobId) -> anyhow::Result<()> {
        Ok(())
    }

    async fn fail(&self, _job_id: JobId, _error: &str) -> anyhow::Result<()> {
        Ok(())
    }

    async fn sweep_expired(&self, _older_than_secs: i64) -> anyhow::Result<u64> {
        Ok(0)
    }

    async fn heartbeat(&self, _job_id: JobId) -> anyhow::Result<bool> {
        self.heartbeats.fetch_add(1, Ordering::SeqCst);
        Ok(!self.heartbeat_lost.load(Ordering::SeqCst))
    }

    async fn reap(&self, _abandoned_after_secs: i64) -> anyhow::Result<Vec<ReapedJob>> {
        let settled = self.reap_settled.lock().unwrap().clone();
        Ok(self
            .reapable
            .lock()
            .unwrap()
            .iter()
            .filter(|job| !settled.contains(&job.id))
            .cloned()
            .collect())
    }

    async fn mark_reap_settled(&self, job_id: JobId) -> anyhow::Result<()> {
        self.reap_settled.lock().unwrap().push(job_id);
        Ok(())
    }
}

// ── In-memory EventBus ───────────────────────────────────────────────────
//
// Records every published WsEvent. Subscribe is a stub that always
// returns an empty channel — the event bus itself is what we want to
// observe in handler tests, not the subscribe side.

pub struct InMemoryEventBus {
    pub events: Mutex<Vec<WsEvent>>,
}

impl InMemoryEventBus {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
}

impl Default for InMemoryEventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EventBus for InMemoryEventBus {
    async fn publish(&self, event: WsEvent) -> anyhow::Result<()> {
        self.events.lock().unwrap().push(event);
        Ok(())
    }

    async fn subscribe(
        &self,
        _seal_id: SealId,
    ) -> anyhow::Result<crate::traits::EventSubscription> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(rx)
    }
}

// ── In-memory IdempotencyStore ──────────────────────────────────────────
//
// First reservation wins; subsequent calls with the same key return the
// previously-stored seal_id. Tests that need to exercise both branches
// can prime the map with `seed()`.

pub struct InMemoryIdempotencyStore {
    pub map: Mutex<HashMap<String, SealId>>,
}

impl InMemoryIdempotencyStore {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryIdempotencyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl IdempotencyStore for InMemoryIdempotencyStore {
    async fn get(&self, key: &str) -> anyhow::Result<Option<SealId>> {
        Ok(self.map.lock().unwrap().get(key).copied())
    }

    async fn try_reserve(&self, key: &str, seal_id: SealId) -> anyhow::Result<Option<SealId>> {
        let mut m = self.map.lock().unwrap();
        if let Some(existing) = m.get(key).copied() {
            Ok(Some(existing))
        } else {
            m.insert(key.to_string(), seal_id);
            Ok(None)
        }
    }
}

#[cfg(test)]
mod job_queue_tests {
    use super::*;
    use crate::traits::JobQueue as _;

    fn blank_envelope() -> SandboxEnvelope {
        SandboxEnvelope {
            wallet_address: alloy::primitives::Address::ZERO,
            signed_message_b64: String::new(),
            wallet_signature: alloy::primitives::Bytes::new(),
        }
    }

    #[tokio::test]
    async fn a_stop_voids_the_waiting_start_reset_and_retry_of_its_agent() {
        let queue = InMemoryJobQueue::new();
        let seal = SealId::repeat_byte(0x21);
        let other = SealId::repeat_byte(0x22);
        let envelope = blank_envelope();
        for payload in [
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: envelope.clone(),
                delegation: None,
            },
            JobPayload::SandboxRecreate {
                seal_id: seal,
                sandbox_envelope: envelope.clone(),
            },
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: vec![],
                sandbox_envelope: Some(envelope.clone()),
            },
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: vec![],
                sandbox_envelope: None,
            },
            JobPayload::ResumeDeploy {
                seal_id: other,
                artifacts: vec![],
                sandbox_envelope: Some(envelope),
            },
        ] {
            queue.submit(payload).await.unwrap();
        }
        queue
            .submit(JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: blank_envelope(),
                delegation: None,
            })
            .await
            .unwrap();
        let left: Vec<&'static str> = queue
            .submitted
            .lock()
            .unwrap()
            .iter()
            .map(|job| job.kind())
            .collect();
        assert_eq!(
            left,
            vec!["resume_deploy", "sandbox_stop"],
            "the stop voids the waiting start, reset and retry of its agent"
        );
    }
}
