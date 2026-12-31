//! Real AgenticID chain client via alloy.
//!
//! `sol!` loads the canonical ABI JSON produced by `forge build` from
//! the crate-relative path
//! `../../../contracts/out/AgenticID.sol/AgenticID.json` (the Docker
//! build stages that same file under `/build/contracts/out/`), so the
//! generated Rust encoders/decoders exactly match the on-chain
//! contract. No hand-written signatures.
//!
//! Transactions leave through `wallet.rs`: nonce, price and signature are set
//! there. The gas limit is estimated explicitly before each tx.

use crate::auth::operator::OperatorCheckpoint;
use crate::nonce_submit::NonceLock;
use crate::traits::{
    ChainClient, ChainHead, OperatorContinuity, OperatorContinuityRejection, SentUpdate, Stuck, Tended,
    Update, MAX_OPERATOR_CHECKPOINT_SPAN, OPERATOR_TRANSFER_LOG_CHUNK,
};
use crate::types::*;
use crate::wallet::{PostgresBook, Wallet, WalletBook, MOST_OPEN_ENTRIES};
use alloy::eips::{BlockId, BlockNumberOrTag, RpcBlockHash};
use alloy::network::{Ethereum, EthereumWallet, TransactionBuilder};
use alloy::primitives::B256;
use alloy::primitives::{Address, Bytes, TxHash, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::state::{AccountOverride, StateOverride};
use alloy::rpc::types::{Filter, TransactionReceipt, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use alloy::sol_types::{SolCall, SolEvent};
use alloy::transports::Transport;
use async_trait::async_trait;
use std::marker::PhantomData;
use std::sync::Arc;

const SOON: std::time::Duration = std::time::Duration::from_secs(10);
const SOON_POLL: std::time::Duration = std::time::Duration::from_millis(300);
const LATER_POLL: std::time::Duration = std::time::Duration::from_secs(1);
const RECEIPT_WAIT: std::time::Duration = std::time::Duration::from_secs(300);
const RECEIPT_POLL: std::time::Duration = std::time::Duration::from_secs(10);

sol!(
    #[sol(rpc)]
    #[derive(Debug)]
    AgenticID,
    concat!(env!("OUT_DIR"), "/AgenticID.abi.json")
);

// Minimal TappRegistry interface for the owner acknowledgement preflight.
sol!(
    #[sol(rpc)]
    interface TappRegistry {
        struct AppInfo { bytes composeHash; bytes volumesHash; bytes[] imageHashes; address owner; uint256 registeredAt; }
        function getAppInfo(string calldata appId) external view returns (AppInfo memory);
        function isAcknowledged(address user, string calldata appId) external view returns (bool);
    }
);

sol!(
    #[sol(rpc)]
    interface IERC1271 {
        function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
    }
);

// SandboxServing — same inline-interface treatment as TappRegistry; only
// the balance read the deploy-edge preflight needs.
sol!(
    #[sol(rpc)]
    interface SandboxServing {
        function getBalance(address user, address provider) external view returns (uint256 balance, uint256 pendingRefund, uint256 refundUnlockAt);
    }
);

// ICloneAuthorizer (contracts/src/interfaces/ICloneAuthorizer.sol) — the
// per-token policy contract source owners configure for marketplace fork
// flows (issue #133). Inline interface (like TappRegistry above): the
// authorizer is an arbitrary third-party address, so its ABI must not ride
// the AgenticID JSON binding. Only the pre-check rides here; the
// authoritative consult happens inside the AgenticID `cloneFrom` tx.
sol!(
    #[sol(rpc)]
    interface ICloneAuthorizer {
        function canClone(uint256 sourceAgentId, address targetOwner, address caller, bytes calldata data) external view returns (bool allowed);
    }
);

// CloneGate (contracts/src/CloneGate.sol) — the cloning SATELLITE of
// AgenticID (the core contract sits at the EIP-170 bytecode ceiling, so clone
// policy, lineage and the upstream-merge verdict live in this companion).
// Inline interface: only the calls the attestor makes.
sol!(
    #[sol(rpc)]
    interface ICloneGate {
        function VERSION() external view returns (string memory);
        function cloneAuthorizerOf(uint256 tokenId) external view returns (address);
        function cloneSourceOf(uint256 agentId) external view returns (uint256);
        function mergeAllowed(uint256 cloneAgentId) external view returns (uint256 sourceAgentId, bool allowed);
        function cloneFrom(uint256 sourceAgentId, address to, bytes32[] calldata dataHashes, bytes[] calldata sealedKeys, address newAgentSeal, bytes32 newSealId, address caller, bytes calldata authData) external returns (uint256 agentId);
        function recordCloneSource(uint256 sourceAgentId, uint256 cloneAgentId, address to, address caller) external;
        event ClonedFrom(uint256 indexed sourceAgentId, uint256 indexed newAgentId, address indexed to, address caller);
    }
);

/// Whether a CloneGate `VERSION()` lets the source's current owner clone
/// without a policy and offers `mergeAllowed` / `recordCloneSource` (1.2.0
/// and later). An unparsable version answers false.
pub fn clone_gate_has_owner_path(version: &str) -> bool {
    let mut parts = version.trim().split('.').map(|p| p.parse::<u64>());
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (1, 2),
        _ => false,
    }
}

// TrustRegistry (contracts/src/TrustRegistry.sol), found through AgenticID's
// `trustRegistry()` — only the list read: the attestor checks the sealed
// program a layered boot names against the sealed list.
sol!(
    #[sol(rpc)]
    interface ITrustRegistry {
        function isListed(bytes32 kind, bytes32 hash) external view returns (bool);
    }
);

/// A trust-registry list kind: keccak256 of its name ("image", "sealed",
/// "harness").
pub fn trust_kind(name: &str) -> B256 {
    alloy::primitives::keccak256(name.as_bytes())
}

sol!(
    #[sol(rpc)]
    interface IMulticall3 {
        struct Question { address target; bytes callData; }
        struct Answer { bool success; bytes returnData; }
        function tryBlockAndAggregate(bool requireSuccess, Question[] calldata calls) external payable returns (uint256 blockNumber, bytes32 blockHash, Answer[] memory returnData);
    }
);

pub(crate) const MULTICALL3: Address = alloy::primitives::address!("cA11bde05977b3631167028862bE2a173976CA11");

// VerifiedFeedbackRegistry — only the anchor read the startup check makes
// (`check_verified_feedback_anchor`). The attestor never writes to it.
sol!(
    #[sol(rpc)]
    interface IVerifiedFeedbackAnchor {
        function getIdentityRegistry() external view returns (address);
    }
);

/// Attempts for the startup `getIdentityRegistry()` read; a definite
/// mismatch is not retried.
const ANCHOR_READ_ATTEMPTS: u32 = 3;

/// Why `ATTESTOR_VERIFIED_FEEDBACK_ADDR` was refused at startup.
#[derive(Debug, thiserror::Error)]
pub enum VerifiedFeedbackAnchorError {
    #[error(
        "ATTESTOR_VERIFIED_FEEDBACK_ADDR {registry:#x} is not a readable VerifiedFeedbackRegistry \
         proxy (getIdentityRegistry() failed: {reason}); set it to the proxy bound to \
         ATTESTOR_AGENTIC_ID_ADDR {agentic_id:#x}, or leave it blank"
    )]
    Unreadable {
        registry: Address,
        agentic_id: Address,
        reason: String,
    },
    #[error(
        "ATTESTOR_VERIFIED_FEEDBACK_ADDR {registry:#x} is anchored to AgenticID {anchored:#x}, \
         not ATTESTOR_AGENTIC_ID_ADDR {agentic_id:#x}: containers would sign ServeProofs that \
         no registry for this AgenticID redeems"
    )]
    Mismatch {
        registry: Address,
        anchored: Address,
        agentic_id: Address,
    },
}

/// Startup guard for `ATTESTOR_VERIFIED_FEEDBACK_ADDR` (worker and api): the
/// configured VerifiedFeedbackRegistry must report `getIdentityRegistry() ==
/// ATTESTOR_AGENTIC_ID_ADDR`. The address is injected into every new
/// container as its ServeProof validator and served on `GET /config`, and
/// every off-chain verifier takes both addresses from that same /config, so a
/// pasted impl/beacon address or another environment's proxy would otherwise
/// pass every check but the registry's own. `None` (unset) skips the check.
/// A read error is retried a few times before it fails startup.
pub async fn check_verified_feedback_anchor(
    chain: &dyn ChainClient,
    verified_feedback: Option<Address>,
    agentic_id: Address,
) -> Result<(), VerifiedFeedbackAnchorError> {
    let Some(registry) = verified_feedback else {
        return Ok(());
    };
    let mut reason = String::new();
    for attempt in 1..=ANCHOR_READ_ATTEMPTS {
        match chain.identity_registry_of(registry).await {
            Ok(anchored) if anchored == agentic_id => {
                tracing::info!(
                    registry = %format!("{registry:#x}"),
                    "VerifiedFeedbackRegistry anchored to ATTESTOR_AGENTIC_ID_ADDR"
                );
                return Ok(());
            }
            Ok(anchored) => {
                return Err(VerifiedFeedbackAnchorError::Mismatch {
                    registry,
                    anchored,
                    agentic_id,
                })
            }
            Err(e) => {
                reason = format!("{e:#}");
                if attempt < ANCHOR_READ_ATTEMPTS {
                    tracing::warn!(attempt, error = %reason, "getIdentityRegistry() read failed; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64))
                        .await;
                }
            }
        }
    }
    Err(VerifiedFeedbackAnchorError::Unreadable {
        registry,
        agentic_id,
        reason,
    })
}

/// Wall-time bound for the authorizer pre-check eth_call. A hostile or
/// looping authorizer must not pin an attestor worker thread indefinitely;
/// expiry maps to `Err` (fail-closed reject — the idempotency key is not
/// burned and the client may retry).
const CAN_CLONE_TIMEOUT_SECS: u64 = 5;

/// Try to decode a revert reason embedded in an alloy RPC error string.
/// Looks for `data: "0x<hex>"` and decodes against AgenticID's full set
/// of custom errors (AgenticID + inherited ERC-7857/8004/NonceRegistry).
/// Returns `Some(Debug-formatted variant)` or `None` if the error has no
/// data field or the selector doesn't match a known error.
pub fn decode_revert_data_in_error(err: &str) -> Option<String> {
    use alloy::sol_types::SolInterface;
    let key = "data: \"0x";
    let start = err.find(key)? + key.len();
    let rest = &err[start..];
    let end = rest.find('"')?;
    let bytes = alloy::hex::decode(&rest[..end]).ok()?;
    let decoded = AgenticID::AgenticIDErrors::abi_decode(&bytes, true).ok()?;
    Some(format!("{decoded:?}"))
}

fn summary_of(tx_hash: TxHash, receipt: &TransactionReceipt) -> ReceiptSummary {
    let success = receipt.status();
    let block_number = receipt.block_number.unwrap_or(0);
    let agent_id = receipt.inner.logs().iter().find_map(|log| {
        if let Ok(ev) = AgenticID::Registered::decode_log(&log.inner, true) {
            return Some(ev.data.agentId);
        }
        ICloneGate::ClonedFrom::decode_log(&log.inner, true)
            .ok()
            .map(|ev| ev.data.newAgentId)
    });
    tracing::info!(
        ?tx_hash,
        block_number,
        success,
        ?agent_id,
        "alloy: receipt mined"
    );
    ReceiptSummary {
        tx_hash,
        block_number,
        success,
        agent_id,
    }
}

/// Map any chain-RPC error to anyhow::Error, appending the decoded
/// revert name if present. Used on `.map_err(decode_err)` at every
/// `estimate_gas` / `send_transaction` call site.
pub(crate) fn decode_err<E: std::fmt::Display>(e: E) -> anyhow::Error {
    let s = e.to_string();
    match decode_revert_data_in_error(&s) {
        Some(d) => anyhow::anyhow!("{s} [{d}]"),
        None => anyhow::anyhow!(s),
    }
}

// Multiplicative buffer for estimate_gas — add 20%.
const GAS_LIMIT_BUFFER_NUMERATOR: u128 = 120;
const GAS_LIMIT_BUFFER_DENOMINATOR: u128 = 100;

const GWEI_TO_WEI: u128 = 1_000_000_000;

/// A checkpoint is a complete, already-existing block-end view. Hash checks
/// distinguish reorged/absent anchors from RPC failures without trusting clocks.
pub async fn operator_checkpoint_is_canonical<T, P>(
    provider: &P,
    checkpoint: &OperatorCheckpoint,
) -> anyhow::Result<bool>
where
    T: Transport + Clone,
    P: Provider<T>,
{
    let block = provider
        .get_block_by_number(BlockNumberOrTag::Number(checkpoint.number), false)
        .await?;
    let block = block.ok_or_else(|| {
        anyhow::anyhow!("operator checkpoint header unavailable; node may be behind")
    })?;
    anyhow::ensure!(
        block.header.number == checkpoint.number,
        "RPC returned a different checkpoint height"
    );
    Ok(block.header.hash == checkpoint.hash)
}

/// Real chain client backed by alloy. Generic over Transport and Provider.
pub struct AlloyChain<T, P>
where
    T: Transport + Clone,
    P: Provider<T> + Clone,
{
    provider: P,
    contract_addr: Address,
    /// CloneGate satellite (policy-mode cloning); None = feature not
    /// deployed in this environment — clone contract-mode calls fail with a
    /// named error.
    clone_gate: Option<Address>,
    wallet: Wallet<T, P>,
    /// AgenticID's `trustRegistry()` answer (`TRUST_REGISTRY_TTL`).
    trust_registry_answer: AnswerCache<Address>,
    may_update_answer: AnswerCache<bool>,
    owners: RecentAnswers<AgentId, Address>,
    _t: PhantomData<T>,
}

const OWNER_STANDS: std::time::Duration = std::time::Duration::from_secs(5);
const RECENT_ANSWERS_MAX: usize = 4096;

struct RecentAnswers<K, V> {
    ttl: std::time::Duration,
    slots: std::sync::Mutex<std::collections::HashMap<K, (std::time::Instant, V)>>,
}

impl<K: std::hash::Hash + Eq, V: Clone> RecentAnswers<K, V> {
    fn new(ttl: std::time::Duration) -> Self {
        Self {
            ttl,
            slots: Default::default(),
        }
    }

    fn get(&self, key: &K, now: std::time::Instant) -> Option<V> {
        let slots = self.slots.lock().unwrap();
        let (at, answer) = slots.get(key)?;
        (now.saturating_duration_since(*at) < self.ttl).then(|| answer.clone())
    }

    fn put(&self, key: K, asked: std::time::Instant, answer: V) {
        let mut slots = self.slots.lock().unwrap();
        if slots.len() >= RECENT_ANSWERS_MAX {
            slots.retain(|_, (at, _)| asked.saturating_duration_since(*at) < self.ttl);
        }
        let newer = slots.get(&key).is_none_or(|(at, _)| *at <= asked);
        if newer && (slots.len() < RECENT_ANSWERS_MAX || slots.contains_key(&key)) {
            slots.insert(key, (asked, answer));
        }
    }
}

/// How long `trust_registry` keeps the chain's answer. The address is fixed
/// in the AgenticID implementation and changes only with a beacon upgrade,
/// so the claims of the boots within a minute share one read.
const TRUST_REGISTRY_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// One chain answer, kept for `ttl` after it was asked for. A read that failed is
/// never kept, so the next caller asks the chain again.
struct AnswerCache<V> {
    ttl: std::time::Duration,
    slot: std::sync::Mutex<Option<(std::time::Instant, V)>>,
}

impl<V: Clone> AnswerCache<V> {
    fn new(ttl: std::time::Duration) -> Self {
        Self {
            ttl,
            slot: std::sync::Mutex::new(None),
        }
    }

    /// The answer read less than `ttl` before `now`, if any.
    fn get(&self, now: std::time::Instant) -> Option<V> {
        match &*self.slot.lock().unwrap() {
            Some((at, answer)) if now.saturating_duration_since(*at) < self.ttl => {
                Some(answer.clone())
            }
            _ => None,
        }
    }

    fn put(&self, asked: std::time::Instant, answer: V) {
        let mut slot = self.slot.lock().unwrap();
        if slot.as_ref().is_none_or(|(at, _)| *at <= asked) {
            *slot = Some((asked, answer));
        }
    }
}

/// Whether the node answered that the call reverted: JSON-RPC error code 3,
/// or an error whose message says "execution reverted" (nodes that use
/// another code for it). Any other error object the node returns — a missing
/// header, an internal error, a rate limit — says nothing about the contract.
fn is_execution_revert(e: &alloy::transports::TransportError) -> bool {
    e.as_error_resp().is_some_and(|resp| {
        resp.code == 3
            || resp
                .message
                .to_ascii_lowercase()
                .contains("execution reverted")
    })
}

/// The same for an error of a chain read, in either shape the reads come back
/// in: a bare transport error, or the same wrapped in `alloy::contract::Error`,
/// which the Solidity call builders use and which does not keep the inner
/// error in the chain of causes.
pub fn is_execution_revert_answer(error: &anyhow::Error) -> bool {
    if let Some(transport) = error.downcast_ref::<alloy::transports::TransportError>() {
        return is_execution_revert(transport);
    }
    match error.downcast_ref::<alloy::contract::Error>() {
        Some(alloy::contract::Error::TransportError(transport)) => is_execution_revert(transport),
        _ => false,
    }
}

fn entries_of(raw: Vec<AgenticID::IntelligentData>) -> Vec<IntelligentData> {
    raw.into_iter()
        .map(|d| IntelligentData {
            description: d.dataDescription,
            data_hash: d.dataHash,
        })
        .collect()
}

impl<T, P> AlloyChain<T, P>
where
    T: Transport + Clone + Send + Sync + 'static,
    P: Provider<T> + Clone + Send + Sync + 'static,
{
    async fn entries_and_block(
        &self,
        agent_id: AgentId,
    ) -> anyhow::Result<Option<(Vec<IntelligentData>, u64)>> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let question = IMulticall3::Question {
            target: self.contract_addr,
            callData: c.intelligentDatasOf(agent_id).calldata().clone(),
        };
        let told = IMulticall3::new(MULTICALL3, self.provider.clone())
            .tryBlockAndAggregate(false, vec![question])
            .call()
            .await;
        let told = match told {
            Ok(told) => told,
            Err(alloy::contract::Error::TransportError(away)) if away.as_error_resp().is_none() => {
                return Err(away.into())
            }
            Err(_) => return Ok(None),
        };
        let Some(answer) = told.returnData.first().filter(|answer| answer.success) else {
            return Ok(None);
        };
        let raw = c
            .intelligentDatasOf(agent_id)
            .decode_output(answer.returnData.clone(), true)
            .map(|raw| entries_of(raw._0));
        Ok(raw.ok().zip(told.blockNumber.try_into().ok()))
    }

    fn call_of(&self, update: &Update) -> TransactionRequest {
        let data = |d: &IntelligentData| AgenticID::IntelligentData {
            dataDescription: d.description.clone(),
            dataHash: d.data_hash,
        };
        let call = AgenticID::updateCall {
            tokenId: update.agent_id,
            newDatas: update.entries.iter().map(data).collect(),
            sealedKeys: update.sealed_keys.clone(),
        };
        TransactionRequest::default()
            .with_from(self.wallet.address())
            .with_to(self.contract_addr)
            .with_input(call.abi_encode())
    }

    async fn ask_for_the_trust_registry(&self) -> anyhow::Result<Address> {
        let asked = std::time::Instant::now();
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let answer = c.trustRegistry().call().await?._0;
        self.trust_registry_answer.put(asked, answer);
        Ok(answer)
    }

    async fn ask_whether_attestors_may_update(&self) -> anyhow::Result<bool> {
        let asked = std::time::Instant::now();
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let (version, trusted) = (c.VERSION(), c.isTrustedAttestor(self.wallet.address()));
        let (version, trusted) = tokio::join!(version.call(), trusted.call());
        let answer = agentic_id_lets_attestors_update(&version?._0) && trusted?._0;
        self.may_update_answer.put(asked, answer);
        Ok(answer)
    }

    pub fn new(
        provider: P,
        contract_addr: Address,
        clone_gate: Option<Address>,
        wallet: Wallet<T, P>,
    ) -> Arc<Self> {
        Arc::new(Self {
            provider,
            contract_addr,
            clone_gate,
            wallet,
            trust_registry_answer: AnswerCache::new(TRUST_REGISTRY_TTL),
            may_update_answer: AnswerCache::new(TRUST_REGISTRY_TTL),
            owners: RecentAnswers::new(OWNER_STANDS),
            _t: PhantomData,
        })
    }
}

pub fn connect_http(
    rpc_url: &str,
    contract_addr: Address,
    signer_priv: [u8; 32],
    priority_fee_gwei: u64,
    max_fee_gwei: u64,
    clone_gate: Option<Address>,
    submit_pool: sqlx::PgPool,
) -> anyhow::Result<Arc<dyn ChainClient>> {
    let url: reqwest::Url = rpc_url.parse()?;
    let transport = rpc_http_transport(url, crate::nonce_submit::RPC_TIMEOUT)?;
    let sender = PrivateKeySigner::from_slice(&signer_priv)?.address();
    tracing::info!(sender = %sender, "chain client ready");
    connect_over(
        transport,
        contract_addr,
        signer_priv,
        (priority_fee_gwei, max_fee_gwei),
        clone_gate,
        NonceLock::postgres(submit_pool.clone()),
        PostgresBook::new(submit_pool, sender),
    )
}

pub fn connect_over<T>(
    transport: T,
    contract_addr: Address,
    signer_priv: [u8; 32],
    (priority_fee_gwei, max_fee_gwei): (u64, u64),
    clone_gate: Option<Address>,
    lock: NonceLock,
    book: Arc<dyn WalletBook>,
) -> anyhow::Result<Arc<dyn ChainClient>>
where
    T: Transport + Clone + Send + Sync + 'static,
{
    let signer = PrivateKeySigner::from_slice(&signer_priv)?;
    let provider =
        ProviderBuilder::new().on_client(alloy::rpc::client::RpcClient::new(transport, false));
    let prices = (
        priority_fee_gwei as u128 * GWEI_TO_WEI,
        max_fee_gwei as u128 * GWEI_TO_WEI,
    );
    let address = signer.address();
    let wallet = Wallet::new(
        provider.clone(),
        EthereumWallet::from(signer),
        address,
        prices,
        lock,
        book,
    );
    Ok(AlloyChain::new(provider, contract_addr, clone_gate, wallet))
}

pub(crate) fn rpc_http_transport(
    url: reqwest::Url,
    timeout: std::time::Duration,
) -> anyhow::Result<alloy::transports::http::Http<reqwest::Client>> {
    let client = reqwest::Client::builder()
        .connect_timeout(crate::nonce_submit::CONNECT_TIMEOUT)
        .timeout(timeout)
        .build()?;
    Ok(alloy::transports::http::Http::with_client(client, url))
}

#[async_trait]
impl<T, P> ChainClient for AlloyChain<T, P>
where
    T: Transport + Clone + Send + Sync,
    P: Provider<T> + Clone + Send + Sync + 'static,
{
    async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<TxHash> {
        let metadata: Vec<AgenticID::MetadataEntry> = params
            .metadata
            .into_iter()
            .map(|m| AgenticID::MetadataEntry {
                metadataKey: m.key,
                metadataValue: m.value,
            })
            .collect();

        // NOTE: contract's IntelligentData field is `dataDescription`.
        let intelligent: Vec<AgenticID::IntelligentData> = params
            .intelligent_datas
            .into_iter()
            .map(|d| AgenticID::IntelligentData {
                dataDescription: d.description,
                dataHash: d.data_hash,
            })
            .collect();

        // Encode the call and construct the tx request from scratch so we
        // have full control over gas fields.
        let call_data = AgenticID::registerWithSealCall {
            to: params.to,
            agentURI: params.agent_uri,
            metadata,
            intelligentDatas: intelligent,
            sealedKeys: params.sealed_keys,
            agentSeal_: params.agent_seal,
            sealId: params.seal_id,
        }
        .abi_encode();

        let mut tx = TransactionRequest::default()
            .with_from(self.wallet.address())
            .with_to(self.contract_addr)
            .with_input(call_data);

        let gas_limit = self.gas_for_mint(&tx, params.to).await?;
        tx.set_gas_limit(gas_limit);

        tracing::info!(gas_limit, "alloy: sending registerWithSeal");

        let tx_hash = self.wallet.send("registerWithSeal", tx).await?;
        tracing::info!(?tx_hash, "alloy: registerWithSeal submitted");
        Ok(tx_hash)
    }

    async fn wait_receipt(&self, tx_hash: TxHash) -> anyhow::Result<ReceiptSummary> {
        let mut last_error = None;
        let began = tokio::time::Instant::now();
        let until = began + RECEIPT_WAIT;
        while tokio::time::Instant::now() < until {
            match tokio::time::timeout(RECEIPT_POLL, self.transaction_outcome(tx_hash)).await {
                Ok(Ok(TransactionOutcome::Mined(receipt))) => return Ok(receipt),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(?tx_hash, error = %e, "alloy: receipt poll failed; polling on");
                    last_error = Some(e.to_string());
                }
                Err(_) => {
                    tracing::warn!(?tx_hash, "alloy: receipt poll had no answer; polling on");
                    last_error = Some("no answer from the chain".to_string());
                }
            }
            let pause = if began.elapsed() < SOON { SOON_POLL } else { LATER_POLL };
            tokio::time::sleep(pause).await;
        }
        match last_error {
            Some(e) => anyhow::bail!("timeout waiting for tx receipt: {tx_hash:?} (last poll error: {e})"),
            None => anyhow::bail!("timeout waiting for tx receipt: {tx_hash:?}"),
        }
    }

    async fn transaction_outcome(&self, tx_hash: TxHash) -> anyhow::Result<TransactionOutcome> {
        let sent = self.wallet.outcome(tx_hash, summary_of);
        if let Some(outcome) = tokio::time::timeout(RECEIPT_POLL, sent).await?? {
            return Ok(outcome);
        }
        let receipt = self.provider.get_transaction_receipt(tx_hash);
        if let Some(receipt) = tokio::time::timeout(RECEIPT_POLL, receipt).await?? {
            return Ok(TransactionOutcome::Mined(summary_of(tx_hash, &receipt)));
        }
        let read = self.provider.get_transaction_by_hash(tx_hash);
        Ok(match tokio::time::timeout(RECEIPT_POLL, read).await?? {
            Some(_) => TransactionOutcome::Pending,
            None => TransactionOutcome::Unknown,
        })
    }

    async fn get_agent_id_by_seal_id(&self, seal_id: SealId) -> anyhow::Result<Option<AgentId>> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let id = c.getAgentIdBySealId(seal_id).call().await?._0;
        Ok(if id == U256::ZERO { None } else { Some(id) })
    }

    async fn owner_of(&self, agent_id: AgentId) -> anyhow::Result<Address> {
        let asked = std::time::Instant::now();
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let owner = c.ownerOf(agent_id).call().await?._0;
        self.owners.put(agent_id, asked, owner);
        Ok(owner)
    }

    async fn owner_lately(&self, agent_id: AgentId) -> anyhow::Result<Address> {
        match self.owners.get(&agent_id, std::time::Instant::now()) {
            Some(owner) => Ok(owner),
            None => self.owner_of(agent_id).await,
        }
    }

    async fn block_timestamp(&self, block: u64) -> anyhow::Result<i64> {
        let header = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Number(block), false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("block {block} is not readable"))?
            .header;
        i64::try_from(header.timestamp)
            .map_err(|_| anyhow::anyhow!("block {block} timestamp exceeds range"))
    }

    async fn operator_checkpoint(&self) -> anyhow::Result<OperatorCheckpoint> {
        let block = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Latest, false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("latest operator checkpoint is unavailable"))?;
        Ok(OperatorCheckpoint {
            number: block.header.number,
            hash: block.header.hash,
        })
    }

    async fn is_checkpoint_canonical(
        &self,
        checkpoint: &OperatorCheckpoint,
    ) -> anyhow::Result<bool> {
        operator_checkpoint_is_canonical(&self.provider, checkpoint).await
    }

    async fn verify_operator_continuity(
        &self,
        agent: AgentId,
        checkpoint: &OperatorCheckpoint,
        owner: Address,
    ) -> anyhow::Result<OperatorContinuity> {
        use OperatorContinuityRejection as Rejection;
        let reject = |reason| OperatorContinuity::RefreshRequired { reason };
        let snapshot = self.operator_checkpoint().await?;
        anyhow::ensure!(
            snapshot.number >= checkpoint.number,
            "operator checkpoint is ahead of this RPC node; retry on a current node"
        );
        let span = snapshot.number - checkpoint.number;
        if span > MAX_OPERATOR_CHECKPOINT_SPAN {
            return Ok(reject(Rejection::CheckpointTooOld {
                maximum_span: MAX_OPERATOR_CHECKPOINT_SPAN,
            }));
        }
        if (snapshot.number == checkpoint.number && snapshot.hash != checkpoint.hash)
            || (snapshot.number != checkpoint.number
                && !self.is_checkpoint_canonical(checkpoint).await?)
        {
            return Ok(reject(Rejection::NonCanonical));
        }

        // Only this fresh snapshot's state is read. An old H may be past the
        // node's historical-state retention window while its headers/logs remain.
        let contract = AgenticID::new(self.contract_addr, self.provider.clone());
        let observed_owner = match contract
            .ownerOf(agent)
            .block(BlockId::Hash(RpcBlockHash::from_hash(
                snapshot.hash,
                Some(true),
            )))
            .call()
            .await
        {
            Ok(result) => Some(result._0),
            Err(alloy::contract::Error::TransportError(error)) if is_execution_revert(&error) => {
                None
            }
            Err(error) => return Err(error.into()),
        };
        let mut reason = (observed_owner != Some(owner)).then_some(Rejection::OwnerChanged);
        if reason.is_none() && span != 0 {
            let token_topic = B256::from(agent.to_be_bytes::<32>());
            let mut from = checkpoint.number + 1;
            loop {
                let to = snapshot
                    .number
                    .min(from.saturating_add(OPERATOR_TRANSFER_LOG_CHUNK - 1));
                let logs = self
                    .provider
                    .get_logs(
                        &Filter::new()
                            .address(self.contract_addr)
                            .event_signature(AgenticID::Transfer::SIGNATURE_HASH)
                            .topic3(token_topic)
                            .from_block(from)
                            .to_block(to),
                    )
                    .await?;
                for log in &logs {
                    let block = log.block_number.ok_or_else(|| {
                        anyhow::anyhow!("Transfer history returned a log without a block number")
                    })?;
                    anyhow::ensure!(
                        !log.removed
                            && log.inner.address == self.contract_addr
                            && block >= from
                            && block <= to,
                        "Transfer history returned an inconsistent log"
                    );
                    let transfer =
                        AgenticID::Transfer::decode_log(&log.inner, true).map_err(|error| {
                            anyhow::anyhow!("Transfer history returned an invalid event: {error}")
                        })?;
                    anyhow::ensure!(
                        transfer.data.tokenId == agent,
                        "Transfer history returned another token"
                    );
                }
                if !logs.is_empty() {
                    reason = Some(Rejection::TransferObserved);
                    break;
                }
                if to == snapshot.number {
                    break;
                }
                from = to + 1;
            }
        }
        // A reorg while reading history makes this attempt unavailable rather
        // than proving either continuity or a definitive ownership rejection.
        anyhow::ensure!(
            self.is_checkpoint_canonical(&snapshot).await?,
            "operator ownership snapshot changed while checking history; retry"
        );
        Ok(match reason {
            Some(reason) => reject(reason),
            None => OperatorContinuity::Continuous { snapshot },
        })
    }

    async fn owner_at_checkpoint(
        &self,
        agent: AgentId,
        checkpoint: &OperatorCheckpoint,
    ) -> anyhow::Result<Option<Address>> {
        if !operator_checkpoint_is_canonical(&self.provider, checkpoint).await? {
            return Ok(None);
        }
        let contract = AgenticID::new(self.contract_addr, self.provider.clone());
        // Bind eth_call to the same block hash, including a canonicality
        // requirement, so a reorg between reads cannot substitute another state.
        match contract
            .ownerOf(agent)
            .block(BlockId::Hash(RpcBlockHash::from_hash(
                checkpoint.hash,
                Some(true),
            )))
            .call()
            .await
        {
            Ok(owner) => Ok(Some(owner._0)),
            // A canonical block can precede this token's mint. A definite
            // contract revert makes that checkpoint invalid; unavailable
            // historical state or other RPC failures remain dependency errors.
            Err(alloy::contract::Error::TransportError(error)) if is_execution_revert(&error) => {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn clone_authorizer_of(&self, agent_id: AgentId) -> anyhow::Result<Address> {
        let gate = self.clone_gate.ok_or_else(|| {
            anyhow::anyhow!("clone gate not configured (ATTESTOR_CLONE_GATE_ADDR unset)")
        })?;
        let c = ICloneGate::new(gate, self.provider.clone());
        Ok(c.cloneAuthorizerOf(agent_id).call().await?._0)
    }

    async fn can_clone(
        &self,
        authorizer: Address,
        source: AgentId,
        target: Address,
        caller: Address,
        data: Bytes,
    ) -> anyhow::Result<bool> {
        let c = ICloneAuthorizer::new(authorizer, self.provider.clone());
        // Fail-closed: revert, RPC error or timeout all surface as Err — the
        // route rejects and the idempotency key is not burned. (Deliberately
        // a wall-time bound rather than a call-gas cap: an eth_call charges
        // nobody, the protected resource is OUR wall clock + RPC worker.)
        match tokio::time::timeout(
            std::time::Duration::from_secs(CAN_CLONE_TIMEOUT_SECS),
            c.canClone(source, target, caller, data).call(),
        )
        .await
        {
            Ok(res) => Ok(res?.allowed),
            Err(_) => anyhow::bail!(
                "canClone pre-check timed out after {CAN_CLONE_TIMEOUT_SECS}s (fail-closed)"
            ),
        }
    }

    async fn clone_gate_version(&self) -> anyhow::Result<Option<String>> {
        let Some(gate) = self.clone_gate else {
            return Ok(None);
        };
        let c = ICloneGate::new(gate, self.provider.clone());
        Ok(Some(c.VERSION().call().await?._0))
    }

    async fn clone_source_of(&self, agent_id: AgentId) -> anyhow::Result<AgentId> {
        let gate = self.clone_gate.ok_or_else(|| {
            anyhow::anyhow!("clone gate not configured (ATTESTOR_CLONE_GATE_ADDR unset)")
        })?;
        let c = ICloneGate::new(gate, self.provider.clone());
        Ok(c.cloneSourceOf(agent_id).call().await?._0)
    }

    async fn merge_allowed(&self, clone_agent_id: AgentId) -> anyhow::Result<(AgentId, bool)> {
        let gate = self.clone_gate.ok_or_else(|| {
            anyhow::anyhow!("clone gate not configured (ATTESTOR_CLONE_GATE_ADDR unset)")
        })?;
        let c = ICloneGate::new(gate, self.provider.clone());
        let r = c.mergeAllowed(clone_agent_id).call().await?;
        Ok((r.sourceAgentId, r.allowed))
    }

    async fn merge_allowed_at(
        &self,
        clone_agent_id: AgentId,
        block: u64,
    ) -> anyhow::Result<(AgentId, bool)> {
        let gate = self.clone_gate.ok_or_else(|| {
            anyhow::anyhow!("clone gate not configured (ATTESTOR_CLONE_GATE_ADDR unset)")
        })?;
        let c = ICloneGate::new(gate, self.provider.clone());
        let r = c
            .mergeAllowed(clone_agent_id)
            .block(block.into())
            .call()
            .await?;
        Ok((r.sourceAgentId, r.allowed))
    }

    async fn idata_and_keys_at(
        &self,
        agent_id: AgentId,
        block: u64,
    ) -> anyhow::Result<(Vec<IntelligentData>, Vec<Bytes>)> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let datas = c
            .intelligentDatasOf(agent_id)
            .block(block.into())
            .call()
            .await?
            ._0;
        let keys = c
            .sealedKeysOf(agent_id)
            .block(block.into())
            .call()
            .await?
            ._0;
        let datas = datas
            .into_iter()
            .map(|d| IntelligentData {
                description: d.dataDescription,
                data_hash: d.dataHash,
            })
            .collect();
        Ok((datas, keys))
    }

    async fn record_clone_source(
        &self,
        source_agent_id: AgentId,
        clone_agent_id: AgentId,
        to: Address,
        caller: Address,
    ) -> anyhow::Result<TxHash> {
        let gate = self.clone_gate.ok_or_else(|| {
            anyhow::anyhow!("clone gate not configured (ATTESTOR_CLONE_GATE_ADDR unset)")
        })?;
        let call_data = ICloneGate::recordCloneSourceCall {
            sourceAgentId: source_agent_id,
            cloneAgentId: clone_agent_id,
            to,
            caller,
        }
        .abi_encode();
        let mut tx = TransactionRequest::default()
            .with_from(self.wallet.address())
            .with_to(gate)
            .with_input(call_data);
        let gas = self.provider.estimate_gas(&tx).await.map_err(decode_err)? as u128;
        let gas_limit = (gas * GAS_LIMIT_BUFFER_NUMERATOR) / GAS_LIMIT_BUFFER_DENOMINATOR;
        tx.set_gas_limit(gas_limit);
        tracing::info!(
            gas_limit,
            source = %source_agent_id,
            clone = %clone_agent_id,
            "alloy: sending recordCloneSource (lineage backfill)"
        );
        self.wallet.send("recordCloneSource", tx).await
    }

    async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<TxHash> {
        // Encode the call and construct the tx request from scratch — same
        // explicit-gas pattern as register_with_seal (20% gas buffer).
        let gate = self.clone_gate.ok_or_else(|| {
            anyhow::anyhow!("clone gate not configured (ATTESTOR_CLONE_GATE_ADDR unset)")
        })?;
        let call_data = ICloneGate::cloneFromCall {
            sourceAgentId: params.source_agent_id,
            to: params.to,
            dataHashes: params.data_hashes,
            sealedKeys: params.sealed_keys,
            newAgentSeal: params.agent_seal,
            newSealId: params.seal_id,
            caller: params.caller,
            authData: params.auth_data,
        }
        .abi_encode();

        let mut tx = TransactionRequest::default()
            .with_from(self.wallet.address())
            .with_to(gate)
            .with_input(call_data);

        let gas_limit = self.gas_for_mint(&tx, params.to).await?;
        tx.set_gas_limit(gas_limit);

        tracing::info!(
            gas_limit,
            authorizer = %params.authorizer,
            source = %params.source_agent_id,
            caller = %params.caller,
            "alloy: sending cloneFrom"
        );

        let tx_hash = self.wallet.send("cloneFrom", tx).await?;
        tracing::info!(?tx_hash, "alloy: cloneFrom submitted");
        Ok(tx_hash)
    }

    async fn is_valid_framework_hash(&self, hash: ImageHash) -> anyhow::Result<bool> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        Ok(c.isValidFrameworkHash(hash).call().await?._0)
    }

    async fn is_trusted_attestor(&self, addr: Address) -> anyhow::Result<bool> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        Ok(c.isTrustedAttestor(addr).call().await?._0)
    }

    async fn trust_registry(&self) -> anyhow::Result<Address> {
        match self.trust_registry_answer.get(std::time::Instant::now()) {
            Some(answer) => Ok(answer),
            None => self.ask_for_the_trust_registry().await,
        }
    }

    async fn renew_answers(&self) {
        let _ = tokio::join!(
            self.ask_for_the_trust_registry(),
            self.ask_whether_attestors_may_update(),
        );
    }

    async fn is_listed(&self, registry: Address, kind: B256, hash: B256) -> anyhow::Result<bool> {
        let r = ITrustRegistry::new(registry, self.provider.clone());
        Ok(r.isListed(kind, hash).call().await?._0)
    }

    async fn identity_registry_of(&self, registry: Address) -> anyhow::Result<Address> {
        let code = self.provider.get_code_at(registry).await?;
        if code.is_empty() {
            anyhow::bail!("no contract code at {registry:#x}");
        }
        let r = IVerifiedFeedbackAnchor::new(registry, self.provider.clone());
        Ok(r.getIdentityRegistry().call().await?._0)
    }

    async fn tapp_app_owner(&self, registry: Address, app_id: &str) -> anyhow::Result<Address> {
        let registry = TappRegistry::new(registry, self.provider.clone());
        Ok(registry
            .getAppInfo(app_id.to_string())
            .call()
            .await?
            ._0
            .owner)
    }

    async fn is_valid_contract_signature(
        &self,
        owner: Address,
        digest: [u8; 32],
        signature: &[u8],
    ) -> anyhow::Result<bool> {
        if self.provider.get_code_at(owner).await?.is_empty() {
            return Ok(false);
        }
        let wallet = IERC1271::new(owner, self.provider.clone());
        let result = wallet
            .isValidSignature(B256::from(digest), Bytes::copy_from_slice(signature))
            .call()
            .await?
            ._0;
        Ok(result.as_slice() == [0x16, 0x26, 0xba, 0x7e])
    }

    async fn is_acknowledged(
        &self,
        registry: Address,
        user: Address,
        app_id: &str,
    ) -> anyhow::Result<bool> {
        let r = TappRegistry::new(registry, self.provider.clone());
        Ok(r.isAcknowledged(user, app_id.to_string()).call().await?._0)
    }

    async fn sandbox_balance(
        &self,
        serving: Address,
        user: Address,
        provider: Address,
    ) -> anyhow::Result<alloy::primitives::U256> {
        let s = SandboxServing::new(serving, self.provider.clone());
        // Only the spendable balance is consumed here; the contract also
        // returns (pendingRefund, refundUnlockAt) — see issue #136.
        Ok(s.getBalance(user, provider).call().await?.balance)
    }

    async fn token_uri(&self, agent_id: AgentId) -> anyhow::Result<String> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        Ok(c.tokenURI(agent_id).call().await?._0)
    }

    async fn intelligent_datas_of(
        &self,
        agent_id: AgentId,
    ) -> anyhow::Result<Vec<IntelligentData>> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        Ok(entries_of(c.intelligentDatasOf(agent_id).call().await?._0))
    }

    async fn sealed_keys_of(&self, agent_id: AgentId) -> anyhow::Result<Vec<Bytes>> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        Ok(c.sealedKeysOf(agent_id).call().await?._0)
    }

    async fn set_agent_uri(&self, agent_id: AgentId, uri: String) -> anyhow::Result<TxHash> {
        let call_data = AgenticID::setAgentURICall {
            agentId: agent_id,
            newURI: uri,
        }
        .abi_encode();

        let mut tx = TransactionRequest::default()
            .with_from(self.wallet.address())
            .with_to(self.contract_addr)
            .with_input(call_data);

        let gas = self.provider.estimate_gas(&tx).await.map_err(decode_err)? as u128;
        let gas_limit = (gas * GAS_LIMIT_BUFFER_NUMERATOR) / GAS_LIMIT_BUFFER_DENOMINATOR;
        tx.set_gas_limit(gas_limit);

        tracing::info!(
            %agent_id,
            gas_limit,
            "alloy: sending setAgentURI"
        );

        let tx_hash = self.wallet.send("setAgentURI", tx).await?;
        tracing::info!(?tx_hash, %agent_id, "alloy: setAgentURI submitted");
        Ok(tx_hash)
    }

    async fn register_entry(&self, call: EntryCall) -> anyhow::Result<TxHash> {
        let mut tx = TransactionRequest::default()
            .with_from(self.wallet.address())
            .with_to(call.to)
            .with_value(call.value)
            .with_input(call.input);
        let gas = self.provider.estimate_gas(&tx).await.map_err(decode_err)? as u128;
        tx.set_gas_limit((gas * GAS_LIMIT_BUFFER_NUMERATOR) / GAS_LIMIT_BUFFER_DENOMINATOR);
        let tx_hash = self.wallet.send_beside("storage entry", tx, MOST_OPEN_ENTRIES).await?;
        tracing::info!(?tx_hash, value = %call.value, "alloy: storage entry submitted");
        Ok(tx_hash)
    }

    async fn attestor_may_update(&self) -> anyhow::Result<bool> {
        match self.may_update_answer.get(std::time::Instant::now()) {
            Some(answer) => Ok(answer),
            None => self.ask_whether_attestors_may_update().await,
        }
    }

    async fn head(&self) -> anyhow::Result<ChainHead> {
        let newest = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Latest, false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the newest block is not readable"))?;
        let made_at = i64::try_from(newest.header.timestamp)
            .ok()
            .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
            .ok_or_else(|| anyhow::anyhow!("the newest block has no time that can be read"))?;
        Ok(ChainHead {
            block: newest.header.number,
            made_at,
        })
    }

    async fn entries_since(
        &self,
        agent_id: AgentId,
        not_before: u64,
    ) -> anyhow::Result<(Vec<IntelligentData>, u64)> {
        let in_time = |head: u64| {
            anyhow::ensure!(
                head >= not_before,
                "the chain node is behind: at block {head}, and the agent's last save is in block {not_before}"
            );
            Ok(())
        };
        if let Some((entries, head)) = self.entries_and_block(agent_id).await? {
            in_time(head)?;
            return Ok((entries, head));
        }
        let head = self.provider.get_block_number().await?;
        in_time(head)?;
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        let raw = c
            .intelligentDatasOf(agent_id)
            .block(head.into())
            .call()
            .await?
            ._0;
        Ok((entries_of(raw), head))
    }

    async fn update_out(&self, update: &Update) -> anyhow::Result<Option<SentUpdate>> {
        let out = self.wallet.is_out("update", &self.call_of(update)).await?;
        Ok(out.map(|(tx_hash, limit)| SentUpdate {
            tx_hash,
            gas: (limit * GAS_LIMIT_BUFFER_DENOMINATOR / GAS_LIMIT_BUFFER_NUMERATOR) as u64,
        }))
    }

    async fn update_i_data(&self, update: Update) -> anyhow::Result<SentUpdate> {
        let mut tx = self.call_of(&update);
        let Update {
            agent_id, base, owner, not_before, ..
        } = update;
        let gas = match self.provider.estimate_gas(&tx).await {
            Ok(gas) => gas as u128,
            Err(e) if is_execution_revert(&e) => {
                let why = decode_err(e).to_string();
                return Err(if is_paused(&why) {
                    UpdateRefused::Paused
                } else if !self.ask_whether_attestors_may_update().await? {
                    UpdateRefused::NotAllowed
                } else {
                    UpdateRefused::Reverts(why)
                }
                .into());
            }
            Err(e) => return Err(decode_err(e)),
        };
        if gas > MOST_UPDATE_GAS {
            return Err(UpdateRefused::TooMuchGas(gas).into());
        }
        tx.set_gas_limit((gas * GAS_LIMIT_BUFFER_NUMERATOR) / GAS_LIMIT_BUFFER_DENOMINATOR);
        let still = || async move {
            let (live, block) = self.entries_since(agent_id, not_before).await?;
            if crate::commits::version_of(&live) != base {
                return Ok(Err(UpdateRefused::Moved));
            }
            if self.owner_at(agent_id, block).await? != owner {
                return Ok(Err(UpdateRefused::Sold));
            }
            Ok(Ok(()))
        };
        let tx_hash = self.wallet.send_if("update", tx, still).await??;
        tracing::info!(?tx_hash, %agent_id, gas, "alloy: update submitted");
        Ok(SentUpdate {
            tx_hash,
            gas: gas as u64,
        })
    }

    async fn owner_at(&self, agent_id: AgentId, block: u64) -> anyhow::Result<Address> {
        let c = AgenticID::new(self.contract_addr, self.provider.clone());
        Ok(c.ownerOf(agent_id).block(block.into()).call().await?._0)
    }

    async fn updates_left(&self) -> anyhow::Result<Option<u64>> {
        let balance = self.provider.get_balance(self.wallet.address()).await?;
        let price = U256::from(self.wallet.tip_now().await?) * U256::from(crate::commits::GAS_OF_A_SAVE);
        if price.is_zero() {
            return Ok(None);
        }
        Ok(Some((balance / price).try_into().unwrap_or(u64::MAX)))
    }

    async fn tend_wallet(&self, before: Option<Stuck>) -> anyhow::Result<Tended> {
        self.wallet.tend(before).await
    }
}

const MOST_UPDATE_GAS: u128 = 12_000_000;
const MOST_MINT_GAS: u128 = 9_000_000;
const GAS_FOR_THE_RECEIVER: u128 = 100_000;

impl<T, P> AlloyChain<T, P>
where
    T: Transport + Clone + Send + Sync,
    P: Provider<T> + Clone + Send + Sync + 'static,
{
    async fn gas_for_mint(&self, tx: &TransactionRequest, to: Address) -> anyhow::Result<u128> {
        let with_room = |gas: u128| {
            gas.saturating_mul(GAS_LIMIT_BUFFER_NUMERATOR) / GAS_LIMIT_BUFFER_DENOMINATOR
        };
        let gas = self.provider.estimate_gas(tx).await.map_err(decode_err)? as u128;
        let mut limit = with_room(gas);
        if !self.provider.get_code_at(to).await?.is_empty() {
            let no_code = AccountOverride {
                code: Some(Bytes::new()),
                ..Default::default()
            };
            let without = StateOverride::from_iter([(to, no_code)]);
            match self.provider.estimate_gas(tx).overrides(&without).await {
                Ok(plain) => {
                    let plain = plain as u128;
                    if gas > plain + GAS_FOR_THE_RECEIVER {
                        return Err(MintRefused::Receiver(gas).into());
                    }
                    limit = with_room(plain) + GAS_FOR_THE_RECEIVER;
                }
                Err(e) if is_execution_revert(&e) => {
                    return Err(MintRefused::Receiver(gas).into());
                }
                Err(e) => {
                    tracing::warn!(%to, error = %e, "no estimate of a mint without the receiver's code")
                }
            }
        }
        if limit > MOST_MINT_GAS {
            return Err(MintRefused::TooMuchGas(gas).into());
        }
        Ok(limit)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MintRefused {
    #[error("the mint takes {0} gas, more than one mint may: the agent brings too much data")]
    TooMuchGas(u128),
    #[error("the mint takes {0} gas and depends on this wallet's own code; use another wallet")]
    Receiver(u128),
}

fn is_paused(why: &str) -> bool {
    ["EnforcedPause", "0xd93c0665"].iter().any(|w| why.contains(w))
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateRefused {
    #[error("AgenticID refuses the update: {0}")]
    Reverts(String),
    #[error("AgenticID is paused")]
    Paused,
    #[error("AgenticID takes no saves from this attestor")]
    NotAllowed,
    #[error(transparent)]
    NoRoom(#[from] crate::wallet::NoRoom),
    #[error("the update takes {0} gas, more than one save may")]
    TooMuchGas(u128),
    #[error("the chain moved on since the save was made")]
    Moved,
    #[error("the agent has another owner than when the save was made")]
    Sold,
}

pub fn agentic_id_lets_attestors_update(version: &str) -> bool {
    let mut parts = version.trim().split('.').map(|p| p.parse::<u64>());
    matches!((parts.next(), parts.next()), (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (1, 5))
}

// Silence unused imports when generic bound uses them transitively.
#[allow(dead_code)]
fn _assert_ethereum<T, P>(_: &AlloyChain<T, P>)
where
    T: Transport + Clone,
    P: Provider<T, Ethereum> + Clone,
{
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestors_update_from_1_5_on() {
        for yes in ["1.5.0", "1.10.0", "2.0.0", " 1.5.1 "] {
            assert!(agentic_id_lets_attestors_update(yes), "{yes}");
        }
        for no in ["1.4.0", "1.4.9", "0.9.0", "", "1", "v1.5.0", "one.five"] {
            assert!(!agentic_id_lets_attestors_update(no), "{no}");
        }
    }

    #[test]
    fn clone_gate_owner_path_starts_at_1_2_0() {
        assert!(!clone_gate_has_owner_path("1.1.0"));
        assert!(!clone_gate_has_owner_path("1.0.1"));
        assert!(clone_gate_has_owner_path("1.2.0"));
        assert!(clone_gate_has_owner_path("1.10.0"));
        assert!(clone_gate_has_owner_path("2.0.0"));
        assert!(!clone_gate_has_owner_path(""));
        assert!(!clone_gate_has_owner_path("v1.2.0"));
    }

    #[tokio::test]
    async fn rpc_deadline_bounds_a_real_silent_http_peer() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (sent, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            assert!(socket.read(&mut bytes).await.unwrap() > 0);
            sent.send(()).unwrap();
            std::future::pending::<()>().await;
            drop(socket);
        });
        let transport = rpc_http_transport(url, Duration::from_millis(50)).unwrap();
        let provider = alloy::providers::RootProvider::<_, Ethereum>::new(
            alloy::rpc::client::RpcClient::new(transport, true),
        );
        let request = tokio::spawn(async move { provider.get_block_number().await });
        tokio::time::timeout(Duration::from_secs(2), received)
            .await
            .unwrap()
            .unwrap();
        let result = tokio::time::timeout(Duration::from_millis(300), request).await;
        server.abort();
        assert!(result
            .expect("Alloy RPC ignored the HTTP request deadline")
            .unwrap()
            .is_err());
    }

    /// `0x042a85a4` == selector of `AgenticIDNotTrustedAttestor()`.
    /// This is the exact error we saw in production (attestor EOA not
    /// registered in trustedAttestors). Tests the no-args path.
    #[test]
    fn decode_revert_no_args() {
        let err = r#"server returned an error response: error code 3: execution reverted, data: "0x042a85a4""#;
        let decoded = decode_revert_data_in_error(err).expect("should decode");
        assert!(
            decoded.contains("AgenticIDNotTrustedAttestor"),
            "got: {decoded}"
        );
    }

    /// `AgenticIDSealIdTaken(bytes32,uint256)` — non-empty args.
    /// Constructs the revert via the generated error struct so we don't
    /// hand-pack ABI bytes.
    #[test]
    fn decode_revert_with_args() {
        use alloy::sol_types::SolError;
        let err_struct = AgenticID::AgenticIDSealIdTaken {
            sealId: alloy::primitives::B256::repeat_byte(0xaa),
            existingAgentId: alloy::primitives::U256::from(42u64),
        };
        let data_hex = alloy::hex::encode(err_struct.abi_encode());
        let err = format!(r#"execution reverted, data: "0x{data_hex}""#);
        let decoded = decode_revert_data_in_error(&err).expect("should decode");
        assert!(decoded.contains("AgenticIDSealIdTaken"), "got: {decoded}");
        assert!(decoded.contains("42"), "args must be shown: {decoded}");
    }

    /// Plain error string without a `data:` field → None.
    #[test]
    fn decode_returns_none_when_no_data_field() {
        let err = "connection refused";
        assert!(decode_revert_data_in_error(err).is_none());
    }

    /// `data:` present but selector doesn't match any known AgenticID
    /// error → None (e.g., if a different contract's error leaked through).
    #[test]
    fn decode_returns_none_for_unknown_selector() {
        let err = r#"execution reverted, data: "0xdeadbeef""#;
        assert!(decode_revert_data_in_error(err).is_none());
    }

    // ── trust_registry ─────────────────────────────────────────────────

    #[test]
    fn an_answer_is_kept_for_its_ttl() {
        use std::time::Duration;
        let cache = AnswerCache::new(Duration::from_secs(60));
        let read_at = std::time::Instant::now();
        assert_eq!(cache.get(read_at), None::<u8>);
        cache.put(read_at, 7);
        assert_eq!(cache.get(read_at + Duration::from_secs(59)), Some(7));
        assert_eq!(cache.get(read_at + Duration::from_secs(60)), None);
    }

    #[test]
    fn recent_answers_age_one_by_one_and_an_older_one_never_wins() {
        use std::time::Duration;
        let recent = RecentAnswers::new(Duration::from_secs(5));
        let asked = std::time::Instant::now();
        assert_eq!(recent.get(&1, asked), None::<u8>);
        recent.put(1, asked, 7);
        recent.put(2, asked + Duration::from_secs(3), 8);
        assert_eq!(recent.get(&1, asked + Duration::from_millis(4999)), Some(7));
        assert_eq!(recent.get(&1, asked + Duration::from_secs(5)), None);
        assert_eq!(recent.get(&2, asked + Duration::from_secs(5)), Some(8));
        recent.put(2, asked + Duration::from_secs(1), 9);
        assert_eq!(recent.get(&2, asked + Duration::from_secs(5)), Some(8));
    }

    #[test]
    fn recent_answers_are_bounded_and_make_room_when_they_have_aged() {
        use std::time::Duration;
        let recent = RecentAnswers::new(Duration::from_secs(5));
        let asked = std::time::Instant::now();
        for key in 0..RECENT_ANSWERS_MAX {
            recent.put(key, asked, 1);
        }
        recent.put(RECENT_ANSWERS_MAX, asked, 1);
        assert_eq!(recent.slots.lock().unwrap().len(), RECENT_ANSWERS_MAX);
        assert_eq!(recent.get(&RECENT_ANSWERS_MAX, asked), None);
        recent.put(0, asked + Duration::from_secs(1), 2);
        assert_eq!(recent.get(&0, asked + Duration::from_secs(1)), Some(2));
        recent.put(RECENT_ANSWERS_MAX, asked + Duration::from_secs(5), 3);
        assert_eq!(recent.slots.lock().unwrap().len(), 2);
        assert_eq!(recent.get(&RECENT_ANSWERS_MAX, asked + Duration::from_secs(5)), Some(3));
    }

    #[tokio::test]
    async fn an_owner_read_a_moment_ago_is_handed_out_only_to_who_asks_for_it() {
        use std::sync::atomic::Ordering::SeqCst;
        let answer = |owner: Address| serde_json::json!({"result": format!("0x{}", hex::encode(owner.into_word()))});
        let (first, second, other) = (
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        );
        let (url, served, server) = jsonrpc_peer(vec![
            answer(first),
            answer(second),
            serde_json::json!({"error": {"code": -32000, "message": "header not found"}}),
            answer(other),
        ])
        .await;
        let chain = chain_at(url);
        let (agent, another) = (U256::from(7), U256::from(8));
        assert_eq!(chain.owner_of(agent).await.unwrap(), first);
        assert_eq!(chain.owner_lately(agent).await.unwrap(), first);
        assert_eq!(served.load(SeqCst), 1);
        assert_eq!(chain.owner_of(agent).await.unwrap(), second);
        assert_eq!(chain.owner_lately(agent).await.unwrap(), second);
        assert_eq!(served.load(SeqCst), 2);
        assert!(chain.owner_lately(another).await.is_err());
        assert_eq!(chain.owner_lately(another).await.unwrap(), other);
        assert_eq!(chain.owner_lately(another).await.unwrap(), other);
        assert_eq!(served.load(SeqCst), 4);
        server.await.unwrap();
    }

    /// A JSON-RPC endpoint that answers request n with `answers[n]` (its
    /// `result` or `error` member) under the request's id; the URL, and how
    /// many requests it served.
    async fn jsonrpc_peer(
        answers: Vec<serde_json::Value>,
    ) -> (
        reqwest::Url,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let (url, served, _, server) = jsonrpc_peer_with_requests(answers).await;
        (url, served, server)
    }

    async fn jsonrpc_peer_with_requests(
        answers: Vec<serde_json::Value>,
    ) -> (
        reqwest::Url,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = served.clone();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let server = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            for answer in answers {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0; 4096];
                let (body_at, body_len) = loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    bytes.extend_from_slice(&chunk[..n]);
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        break (end + 4, len);
                    }
                };
                while bytes.len() < body_at + body_len {
                    let n = socket.read(&mut chunk).await.unwrap();
                    bytes.extend_from_slice(&chunk[..n]);
                }
                let request: serde_json::Value =
                    serde_json::from_slice(&bytes[body_at..body_at + body_len]).unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                recorded.lock().unwrap().push(request.clone());
                let mut reply = serde_json::json!({"jsonrpc": "2.0", "id": request["id"]});
                reply
                    .as_object_mut()
                    .unwrap()
                    .extend(answer.as_object().unwrap().clone());
                let reply = reply.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            }).await.expect("JSON-RPC fixture exceeded its 5 second deadline");
        });
        (url, served, requests, server)
    }

    fn chain_at(url: reqwest::Url) -> Arc<impl ChainClient> {
        chain_within(url, std::time::Duration::from_secs(5))
    }

    fn chain_within(url: reqwest::Url, limit: std::time::Duration) -> Arc<impl ChainClient> {
        let transport = rpc_http_transport(url, limit).unwrap();
        let provider = alloy::providers::RootProvider::<_, Ethereum>::new(
            alloy::rpc::client::RpcClient::new(transport, true),
        );
        let wallet = Wallet::new(
            provider.clone(),
            EthereumWallet::default(),
            Address::ZERO,
            (GWEI_TO_WEI, 2 * GWEI_TO_WEI),
            NonceLock::in_memory(),
            crate::wallet::InMemoryBook::new(),
        );
        AlloyChain::new(provider, AGENTIC_ID, None, wallet)
    }

    fn checkpoint_block(checkpoint: OperatorCheckpoint) -> serde_json::Value {
        let mut block = alloy::rpc::types::Block::<alloy::rpc::types::Transaction>::default();
        block.header.number = checkpoint.number;
        block.header.hash = checkpoint.hash;
        serde_json::json!({"result":block})
    }

    #[tokio::test]
    async fn operator_checkpoint_binds_historical_owner_to_canonical_block_hash() {
        let checkpoint = OperatorCheckpoint {
            number: 123,
            hash: B256::repeat_byte(0x71),
        };
        let owner = Address::repeat_byte(0x72);
        let (url, served, requests, server) = jsonrpc_peer_with_requests(vec![
            checkpoint_block(checkpoint),
            checkpoint_block(checkpoint),
            serde_json::json!({"result":format!("0x{}",hex::encode(owner.into_word()))}),
        ])
        .await;
        let chain = chain_at(url);
        assert_eq!(chain.operator_checkpoint().await.unwrap(), checkpoint);
        assert_eq!(
            chain
                .owner_at_checkpoint(U256::from(7), &checkpoint)
                .await
                .unwrap(),
            Some(owner)
        );
        server.await.unwrap();
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 3);
        let requests = requests.lock().unwrap();
        assert_eq!(requests[0]["method"], "eth_getBlockByNumber");
        assert_eq!(requests[0]["params"], serde_json::json!(["latest", false]));
        assert_eq!(requests[1]["method"], "eth_getBlockByNumber");
        assert_eq!(requests[1]["params"], serde_json::json!(["0x7b", false]));
        assert_eq!(requests[2]["method"], "eth_call");
        assert_eq!(
            requests[2]["params"][0]["to"],
            serde_json::json!(AGENTIC_ID)
        );
        assert_eq!(
            requests[2]["params"][1],
            serde_json::json!({"blockHash":checkpoint.hash,"requireCanonical":true})
        );
    }

    fn told_at_once(block: u64, success: bool, entries: &[(&str, u8)]) -> serde_json::Value {
        use alloy::sol_types::SolValue;
        let entries: Vec<_> = entries
            .iter()
            .map(|(description, hash)| (description.to_string(), B256::repeat_byte(*hash)))
            .collect();
        let answer = (U256::from(block), B256::ZERO, vec![(success, Bytes::from((entries,).abi_encode_params()))]);
        serde_json::json!({"result": format!("0x{}", hex::encode(answer.abi_encode_params()))})
    }

    #[tokio::test]
    async fn an_agents_entries_and_their_block_come_with_one_question() {
        let (url, served, requests, server) = jsonrpc_peer_with_requests(vec![
            told_at_once(77, true, &[("persona", 1), ("memory", 2)]),
            told_at_once(76, true, &[("persona", 1)]),
        ])
        .await;
        let chain = chain_at(url);
        let (entries, block) = chain.entries_since(U256::from(7), 77).await.unwrap();
        assert_eq!(block, 77);
        let told: Vec<_> = entries.iter().map(|e| (e.description.as_str(), e.data_hash[0])).collect();
        assert_eq!(told, [("persona", 1), ("memory", 2)]);
        let behind = chain.entries_since(U256::from(7), 77).await.unwrap_err();
        assert!(behind.to_string().contains("behind"), "{behind}");
        server.await.unwrap();
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(requests.lock().unwrap()[0]["params"][0]["to"], serde_json::json!(MULTICALL3));
    }

    #[tokio::test]
    async fn a_silent_node_is_not_asked_for_the_entries_a_second_time() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let server = tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                open.push(listener.accept().await.unwrap());
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let chain = chain_within(url, std::time::Duration::from_millis(300));
        chain.entries_since(U256::from(7), 70).await.unwrap_err();
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn entries_are_asked_for_one_by_one_where_one_question_has_no_answer() {
        use alloy::sol_types::SolValue;
        let one = vec![("persona".to_string(), B256::repeat_byte(1))];
        let entries = serde_json::json!({"result": format!("0x{}", hex::encode((one,).abi_encode_params()))});
        let head = serde_json::json!({"result": "0x4d"});
        for no_answer in [
            serde_json::json!({"result": "0x"}),
            serde_json::json!({"error": {"code": -32000, "message": "not now"}}),
            told_at_once(77, false, &[]),
        ] {
            let (url, served, server) = jsonrpc_peer(vec![no_answer, head.clone(), entries.clone()]).await;
            let (told, block) = chain_at(url).entries_since(U256::from(7), 70).await.unwrap();
            assert_eq!((told.len(), block), (1, 77));
            server.await.unwrap();
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 3);
        }
        let (url, _, server) = jsonrpc_peer(vec![
            told_at_once(77, false, &[]),
            head,
            serde_json::json!({"error": {"code": 3, "message": "execution reverted", "data": "0x7e273289"}}),
        ])
        .await;
        let refused = chain_at(url).entries_since(U256::from(7), 70).await.unwrap_err();
        assert!(is_execution_revert_answer(&refused), "{refused:#}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn historical_owner_revert_is_invalid_but_rpc_failures_remain_errors() {
        let checkpoint = OperatorCheckpoint {
            number: 123,
            hash: B256::repeat_byte(0x73),
        };
        for (code, message, revert) in [
            (3, "execution reverted", true),
            (-32000, "execution reverted: ERC721NonexistentToken", true),
            (-32603, "internal error", false),
            (
                -32000,
                "missing trie node: historical state unavailable",
                false,
            ),
        ] {
            let (url, served, requests, server) = jsonrpc_peer_with_requests(vec![
                checkpoint_block(checkpoint),
                serde_json::json!({"error":{"code":code,"message":message,"data":"0x"}}),
            ])
            .await;
            let result = chain_at(url)
                .owner_at_checkpoint(U256::from(7), &checkpoint)
                .await;
            if revert {
                assert_eq!(result.unwrap(), None, "{message}");
            } else {
                assert!(
                    result.is_err(),
                    "{message} must not become an authorization rejection"
                );
            }
            server.await.unwrap();
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
            let requests = requests.lock().unwrap();
            assert_eq!(requests[0]["method"], "eth_getBlockByNumber");
            assert_eq!(requests[1]["method"], "eth_call");
            assert_eq!(
                requests[1]["params"][1],
                serde_json::json!({"blockHash":checkpoint.hash,"requireCanonical":true})
            );
        }
    }

    #[tokio::test]
    async fn noncanonical_or_missing_checkpoint_never_calls_historical_owner() {
        let checkpoint = OperatorCheckpoint {
            number: 123,
            hash: B256::repeat_byte(0x74),
        };
        for (answer, unavailable) in [
            (
                checkpoint_block(OperatorCheckpoint {
                    number: checkpoint.number,
                    hash: B256::repeat_byte(0x75),
                }),
                false,
            ),
            (
                checkpoint_block(OperatorCheckpoint {
                    number: 124,
                    hash: checkpoint.hash,
                }),
                true,
            ),
            (serde_json::json!({"result":null}), true),
        ] {
            let (url, served, requests, server) = jsonrpc_peer_with_requests(vec![answer]).await;
            let result = chain_at(url)
                .owner_at_checkpoint(U256::from(7), &checkpoint)
                .await;
            if unavailable {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), None);
            }
            server.await.unwrap();
            assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(
                requests.lock().unwrap()[0]["method"],
                "eth_getBlockByNumber"
            );
        }
        let (url, served, requests, server) = jsonrpc_peer_with_requests(vec![
            serde_json::json!({"error":{"code":-32603,"message":"internal error"}}),
        ])
        .await;
        assert!(chain_at(url)
            .owner_at_checkpoint(U256::from(7), &checkpoint)
            .await
            .is_err());
        server.await.unwrap();
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            requests.lock().unwrap()[0]["method"],
            "eth_getBlockByNumber"
        );
    }

    /// A failed read is an error and is not kept; an answer is.
    #[tokio::test]
    async fn trust_registry_keeps_the_answer_and_never_a_failure() {
        use std::sync::atomic::Ordering::SeqCst;
        // No answer: nothing listens there.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap())
            .parse()
            .unwrap();
        drop(closed);
        assert!(chain_at(url).trust_registry().await.is_err());

        let registry = Address::repeat_byte(0x77);
        let (url, served, server) = jsonrpc_peer(vec![
            serde_json::json!({"error": {"code": -32000, "message": "header not found"}}),
            serde_json::json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}}),
            serde_json::json!({"result": format!("0x{}", hex::encode(registry.into_word()))}),
        ])
        .await;
        let chain = chain_at(url);
        assert!(chain.trust_registry().await.is_err());
        assert!(chain.trust_registry().await.is_err());
        assert_eq!(chain.trust_registry().await.unwrap(), registry);
        assert_eq!(chain.trust_registry().await.unwrap(), registry);
        assert_eq!(served.load(SeqCst), 3, "errors are not kept; the answer is");
        server.await.unwrap();
    }

    #[test]
    fn an_answer_asked_for_earlier_does_not_replace_a_newer_one() {
        let kept = AnswerCache::new(TRUST_REGISTRY_TTL);
        let renewed = std::time::Instant::now();
        let claimed = renewed + std::time::Duration::from_secs(10);
        kept.put(claimed, false);
        kept.put(renewed, true);
        assert_eq!(kept.get(claimed), Some(false), "the slow renewal knew less");
        let again = claimed + std::time::Duration::from_secs(30);
        kept.put(again, true);
        assert_eq!(kept.get(again), Some(true));
        assert_eq!(kept.get(again + TRUST_REGISTRY_TTL), None);
    }

    #[tokio::test]
    async fn answers_renewed_ahead_are_there_when_a_boot_asks() {
        use crate::broker_http::standin::{Reaction, Standin};
        use alloy::sol_types::{SolCall, SolValue};
        let registry = Address::repeat_byte(0x77);
        let takes = std::time::Duration::from_millis(400);
        let peer = Standin::start(Arc::new(move |request| {
            let asked: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let call = &asked["params"][0];
            let data = call.get("input").or(call.get("data")).unwrap();
            let data = hex::decode(data.as_str().unwrap().trim_start_matches("0x")).unwrap();
            let answer = match <[u8; 4]>::try_from(&data[..4]).unwrap() {
                AgenticID::VERSIONCall::SELECTOR => ("1.5.0".to_string(),).abi_encode_params(),
                AgenticID::isTrustedAttestorCall::SELECTOR => true.abi_encode(),
                AgenticID::trustRegistryCall::SELECTOR => registry.abi_encode(),
                other => panic!("nobody asks for {other:?}"),
            };
            let answer = serde_json::json!({
                "jsonrpc": "2.0",
                "id": asked["id"],
                "result": format!("0x{}", hex::encode(answer)),
            });
            Reaction::Late {
                after: takes,
                body: answer.to_string().into_bytes(),
            }
        }))
        .await;
        let chain = chain_at(peer.url.parse().unwrap());

        let began = std::time::Instant::now();
        chain.renew_answers().await;
        assert!(began.elapsed() < takes * 2, "all at the same time: {:?}", began.elapsed());
        assert_eq!(peer.requests.lock().unwrap().len(), 3);

        assert_eq!(chain.trust_registry().await.unwrap(), registry);
        assert!(chain.attestor_may_update().await.unwrap());
        assert_eq!(peer.requests.lock().unwrap().len(), 3, "both were there");

        chain.renew_answers().await;
        assert_eq!(peer.requests.lock().unwrap().len(), 6, "asked again although they still stand");
    }

    fn continuity_answers(
        h: OperatorCheckpoint,
        t: OperatorCheckpoint,
        owner: Address,
    ) -> Vec<serde_json::Value> {
        let mut answers = vec![checkpoint_block(t)];
        if h.number != t.number {
            answers.push(checkpoint_block(h));
        }
        answers.push(serde_json::json!({"result":format!("0x{}",hex::encode(owner.into_word()))}));
        let span = t.number - h.number;
        for _ in 0..span.div_ceil(OPERATOR_TRANSFER_LOG_CHUNK) {
            answers.push(serde_json::json!({"result":[]}));
        }
        answers.push(checkpoint_block(t));
        answers
    }

    #[tokio::test]
    async fn operator_continuity_uses_current_state_and_bounded_transfer_history() {
        let h = OperatorCheckpoint {
            number: 10,
            hash: B256::repeat_byte(0x81),
        };
        let t = OperatorCheckpoint {
            number: 1035,
            hash: B256::repeat_byte(0x82),
        };
        let owner = Address::repeat_byte(0x83);
        let agent = U256::from(7);
        let (url, _, requests, server) =
            jsonrpc_peer_with_requests(continuity_answers(h, t, owner)).await;
        assert_eq!(
            chain_at(url)
                .verify_operator_continuity(agent, &h, owner)
                .await
                .unwrap(),
            OperatorContinuity::Continuous { snapshot: t }
        );
        server.await.unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 7);
        assert_eq!(requests[0]["params"], serde_json::json!(["latest", false]));
        assert_eq!(requests[1]["params"], serde_json::json!(["0xa", false]));
        assert_eq!(requests[2]["method"], "eth_call");
        assert_eq!(
            requests[2]["params"][1],
            serde_json::json!({"blockHash":t.hash,"requireCanonical":true})
        );
        for (position, (from, to)) in [(11, 522), (523, 1034), (1035, 1035)]
            .into_iter()
            .enumerate()
        {
            let request = &requests[position + 3];
            assert_eq!(request["method"], "eth_getLogs");
            let filter = &request["params"][0];
            assert_eq!(filter["address"], serde_json::json!(AGENTIC_ID));
            assert_eq!(filter["fromBlock"], format!("0x{from:x}"));
            assert_eq!(filter["toBlock"], format!("0x{to:x}"));
            assert_eq!(
                filter["topics"],
                serde_json::json!([
                    AgenticID::Transfer::SIGNATURE_HASH,
                    null,
                    null,
                    B256::from(agent.to_be_bytes::<32>())
                ])
            );
        }
        assert_eq!(requests[6]["method"], "eth_getBlockByNumber");
        assert_eq!(requests[6]["params"], serde_json::json!(["0x40b", false]));
    }

    #[tokio::test]
    async fn operator_continuity_rejects_aba_but_accepts_the_post_block_challenge() {
        let h = OperatorCheckpoint {
            number: 100,
            hash: B256::repeat_byte(0x84),
        };
        let t = OperatorCheckpoint {
            number: 102,
            hash: B256::repeat_byte(0x85),
        };
        let owner = Address::repeat_byte(0x86);
        let buyer = Address::repeat_byte(0x87);
        let agent = U256::from(8);
        let mut answers = continuity_answers(h, t, owner);
        let log = |from, to, block| alloy::rpc::types::Log {
            inner: alloy::primitives::Log {
                address: AGENTIC_ID,
                data: AgenticID::Transfer {
                    from,
                    to,
                    tokenId: agent,
                }
                .encode_log_data(),
            },
            block_number: Some(block),
            block_hash: Some(B256::repeat_byte(block as u8)),
            ..Default::default()
        };
        answers[3] = serde_json::json!({"result":[log(owner,buyer,101),log(buyer,owner,102)]});
        let (url, _, _, server) = jsonrpc_peer_with_requests(answers).await;
        assert_eq!(
            chain_at(url)
                .verify_operator_continuity(agent, &h, owner)
                .await
                .unwrap(),
            OperatorContinuity::RefreshRequired {
                reason: OperatorContinuityRejection::TransferObserved
            }
        );
        server.await.unwrap();
        // T's block-end checkpoint includes both transfers, even if they were
        // in this one block. No earlier logs are scanned for a new signature.
        let (url, _, requests, server) =
            jsonrpc_peer_with_requests(continuity_answers(t, t, owner)).await;
        assert_eq!(
            chain_at(url)
                .verify_operator_continuity(agent, &t, owner)
                .await
                .unwrap(),
            OperatorContinuity::Continuous { snapshot: t }
        );
        server.await.unwrap();
        assert!(requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request["method"] != "eth_getLogs"));
    }

    #[tokio::test]
    async fn operator_continuity_distinguishes_refresh_inputs_from_unavailable_rpc() {
        let h = OperatorCheckpoint {
            number: 100,
            hash: B256::repeat_byte(0x88),
        };
        let t = OperatorCheckpoint {
            number: 102,
            hash: B256::repeat_byte(0x89),
        };
        let owner = Address::repeat_byte(0x8a);
        let agent = U256::from(9);
        let (url, _, _, server) =
            jsonrpc_peer_with_requests(vec![checkpoint_block(OperatorCheckpoint {
                number: 99,
                ..t
            })])
            .await;
        assert!(chain_at(url)
            .verify_operator_continuity(agent, &h, owner)
            .await
            .is_err());
        server.await.unwrap();
        let old = OperatorCheckpoint { number: 0, ..h };
        let far = OperatorCheckpoint {
            number: MAX_OPERATOR_CHECKPOINT_SPAN + 1,
            ..t
        };
        let (url, _, requests, server) =
            jsonrpc_peer_with_requests(vec![checkpoint_block(far)]).await;
        assert_eq!(
            chain_at(url)
                .verify_operator_continuity(agent, &old, owner)
                .await
                .unwrap(),
            OperatorContinuity::RefreshRequired {
                reason: OperatorContinuityRejection::CheckpointTooOld {
                    maximum_span: MAX_OPERATOR_CHECKPOINT_SPAN
                }
            }
        );
        server.await.unwrap();
        assert_eq!(requests.lock().unwrap().len(), 1);
        let (url, _, _, server) = jsonrpc_peer_with_requests(vec![
            checkpoint_block(t),
            checkpoint_block(OperatorCheckpoint {
                hash: B256::repeat_byte(0xff),
                ..h
            }),
        ])
        .await;
        assert_eq!(
            chain_at(url)
                .verify_operator_continuity(agent, &h, owner)
                .await
                .unwrap(),
            OperatorContinuity::RefreshRequired {
                reason: OperatorContinuityRejection::NonCanonical
            }
        );
        server.await.unwrap();
        for failure in [1, 2, 3, 4] {
            let mut answers = continuity_answers(h, t, owner);
            answers[failure] = if failure == 4 {
                checkpoint_block(OperatorCheckpoint {
                    hash: B256::repeat_byte(0xff),
                    ..t
                })
            } else if failure == 1 {
                serde_json::json!({"result":null})
            } else {
                serde_json::json!({"error":{"code":-32603,"message":"RPC unavailable"}})
            };
            answers.truncate(failure + 1);
            let (url, _, _, server) = jsonrpc_peer_with_requests(answers).await;
            assert!(
                chain_at(url)
                    .verify_operator_continuity(agent, &h, owner)
                    .await
                    .is_err(),
                "failure at RPC {failure} must not become an invalid-checkpoint rejection"
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn mock_operator_continuity_never_needs_pruned_historical_state() {
        let chain = crate::mocks::MockChain::new();
        let owner = Address::repeat_byte(0x8b);
        chain.set_owner_of(owner);
        let h = chain.operator_checkpoint().await.unwrap();
        let t = OperatorCheckpoint {
            number: 1000,
            hash: B256::repeat_byte(0x8c),
        };
        chain.set_operator_checkpoint(t);
        chain.set_checkpoint_owner_failure(true);
        assert_eq!(
            chain
                .verify_operator_continuity(U256::from(1), &h, owner)
                .await
                .unwrap(),
            OperatorContinuity::Continuous { snapshot: t }
        );
        chain.set_operator_transfers(U256::from(1), vec![2, 3]);
        assert_eq!(
            chain
                .verify_operator_continuity(U256::from(1), &h, owner)
                .await
                .unwrap(),
            OperatorContinuity::RefreshRequired {
                reason: OperatorContinuityRejection::TransferObserved
            }
        );
    }

    // ── check_verified_feedback_anchor ─────────────────────────────────

    use crate::mocks::MockChain;

    const AGENTIC_ID: Address = Address::repeat_byte(0xa9);
    const VF: Address = Address::repeat_byte(0xb7);

    #[tokio::test]
    async fn anchor_check_skipped_when_unset() {
        // The mock would fail the read — unset never reaches it.
        let chain = MockChain::new();
        check_verified_feedback_anchor(&chain, None, AGENTIC_ID)
            .await
            .expect("unset validator skips the check");
    }

    #[tokio::test]
    async fn anchor_check_passes_when_anchored() {
        let chain = MockChain::new();
        chain.set_identity_registry(Some(AGENTIC_ID));
        check_verified_feedback_anchor(&chain, Some(VF), AGENTIC_ID)
            .await
            .expect("anchored registry passes");
    }

    #[tokio::test]
    async fn anchor_check_rejects_other_identity_registry() {
        let chain = MockChain::new();
        let other = Address::repeat_byte(0xc3);
        chain.set_identity_registry(Some(other));
        let err = check_verified_feedback_anchor(&chain, Some(VF), AGENTIC_ID)
            .await
            .expect_err("a registry bound to another AgenticID must fail startup");
        assert!(
            matches!(err, VerifiedFeedbackAnchorError::Mismatch { anchored, .. } if anchored == other),
            "got {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("ATTESTOR_VERIFIED_FEEDBACK_ADDR"), "{msg}");
        assert!(msg.contains(&format!("{AGENTIC_ID:#x}")), "{msg}");
        assert!(msg.contains(&format!("{other:#x}")), "{msg}");
    }

    #[tokio::test]
    async fn anchor_check_rejects_unreadable_registry() {
        // No code / revert / RPC down: refused after the retries (~1.5s of
        // backoff).
        let chain = MockChain::new();
        let err = check_verified_feedback_anchor(&chain, Some(VF), AGENTIC_ID)
            .await
            .expect_err("an unreadable registry must fail startup");
        assert!(
            matches!(err, VerifiedFeedbackAnchorError::Unreadable { .. }),
            "got {err:?}"
        );
        assert!(err.to_string().contains("getIdentityRegistry()"), "{err}");
    }
}
