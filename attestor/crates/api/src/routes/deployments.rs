//! GET /deployments — list deployments this attestor has handled.
//!
//! Two response shapes, by privacy tier (issue #64):
//!
//! - **No query param → public, minimal.** Anyone can list, but each row
//!   carries only non-sensitive fields (seal_id, agent_id, owner-when-minted,
//!   agent_seal_addr-when-minted, framework, agent_card, phase, created_at).
//!   Used by the Discovery page. `owner` and `agent_seal_addr` appear only
//!   for MINTED rows — both chain-public once the agent exists (ownerOf /
//!   getAgentSeal) anyway; unminted rows keep them withheld. Deliberately
//!   omits `sandbox_id` and provisioning stages/errors — those leaked
//!   fleet/URL enumeration to the whole world.
//! - **`?owner=0x…` → authenticated, full(er).** Gated by an EIP-191 owner
//!   signature (`X-Auth-Message` = `0GDeployments:<owner>:<ts>`,
//!   `X-Auth-Signature`); the recovered signer must equal `<owner>` and the
//!   timestamp must be fresh. Returns the operational fields an owner needs for
//!   their own agents (stages, sandbox_id, provision error, the container's
//!   last status report, …).
//!
//! Neither shape ever serializes the container record (key, image and
//! provider instance recorded at provision), nor `i_data` /
//! `provision_deadline` / `updated_at` (unused by any client).

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Address;
use attestor_shared::broker::Placement;
use attestor_shared::releases::{self, MigrationNotice};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::{AgentId, ContainerStatus, Deployment, DeploymentPhase, SealId, StageStatus};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Freshness window for the owner-auth signature (seconds, ±).
const AUTH_WINDOW_SECS: i64 = 300;

#[derive(Deserialize)]
pub struct Params {
    #[serde(default)]
    owner: Option<String>,
    /// `slim=1` drops `agent_card.image` from every row: the embedded avatar
    /// data-URI is ~95% of the listing payload and terminal/CLI consumers
    /// never render it (the avatar stays available at /avatar/:seed and in
    /// the single-deployment detail).
    #[serde(default)]
    slim: Option<String>,
}

/// Strip the heavyweight avatar from a card when `slim` was requested.
fn slim_card(mut card: serde_json::Value, slim: bool) -> serde_json::Value {
    if slim {
        if let Some(obj) = card.as_object_mut() {
            obj.remove("image");
        }
    }
    card
}

/// Public tier — safe to hand anyone. No owner, no sandbox_id, no internals.
#[derive(Serialize)]
struct PublicDeployment {
    seal_id: SealId,
    agent_id: Option<AgentId>,
    /// Present only for MINTED rows: ownership is chain-public once the
    /// agent exists (ERC-721 ownerOf), so withholding it here was privacy
    /// theater. Unminted rows keep it withheld — nothing is on chain yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<Address>,
    /// Present only for MINTED rows (same gate as `owner`): the agent's
    /// on-chain signing address, chain-public via getAgentSeal once the
    /// agent exists. Lets listing consumers spot agent-owned agents
    /// (an owner that is another listed row's agentSeal) without N×
    /// per-row chain reads. Unminted rows keep it withheld.
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_seal_addr: Option<Address>,
    #[serde(skip_serializing_if = "Option::is_none")]
    framework: Option<String>,
    agent_card: serde_json::Value,
    phase: DeploymentPhase,
    created_at: DateTime<Utc>,
}

impl From<Deployment> for PublicDeployment {
    fn from(d: Deployment) -> Self {
        Self {
            seal_id: d.seal_id,
            owner: d.agent_id.is_some().then_some(d.owner),
            agent_seal_addr: d.agent_id.is_some().then_some(d.agent_seal_addr),
            agent_id: d.agent_id,
            framework: d.framework,
            agent_card: d.agent_card,
            phase: d.phase,
            created_at: d.created_at,
        }
    }
}

/// Owner tier — returned only to a signature-proven owner, for their own rows.
/// Public fields + the operational detail the owner/dashboard actually uses.
/// Still omits the provision-binding material and the unused fields.
#[derive(Serialize)]
struct OwnerDeployment {
    seal_id: SealId,
    agent_id: Option<AgentId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    framework: Option<String>,
    agent_card: serde_json::Value,
    phase: DeploymentPhase,
    created_at: DateTime<Utc>,
    owner: Address,
    agent_seal_addr: Address,
    agent_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_id: Option<String>,
    /// Who pays for the sandbox and where it runs, when a 0G account bought
    /// it; null when it was paid from a deposit.
    placement: Option<PlacementView>,
    /// How the agent's storage is paid; null when no card pays for it or
    /// nothing can be said. The public tier carries none of this.
    storage: Option<attestor_shared::agent_storage::ListedStorage>,
    storage_stage: StageStatus,
    mint_stage: StageStatus,
    container_stage: StageStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    provisioned_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_provision_error: Option<String>,
    /// When that was: how a client tells a new refusal from an older one.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_provision_error_at: Option<DateTime<Utc>>,
    /// The current container's last `/status` report (`level`, `reason`,
    /// `at`): `phase` shows a `warning` as running, so this is where a
    /// running agent that cannot do its work shows.
    #[serde(skip_serializing_if = "Option::is_none")]
    container_status: Option<ContainerStatus>,
    /// The release that asks this agent to move to a newer image, and by
    /// when (`ATTESTOR_RELEASES_FILE`); absent when its image is current.
    #[serde(skip_serializing_if = "Option::is_none")]
    migrate: Option<MigrationNotice>,
    // Deliberately no `settings`: the owner's configuration document is
    // served by `GET /settings` alone, which proves the caller is the LIVE
    // on-chain owner. This tier authenticates against the `owner` query
    // parameter matched to the indexed column, which lags a transfer — good
    // enough for stage bookkeeping, not for the owner's own document.
}

#[derive(Serialize)]
struct PlacementView {
    payer: Address,
    provider_app_id: String,
    /// The sandbox's public addresses by port, without a path.
    preview_urls: BTreeMap<u16, String>,
    hourly_micros: Option<i64>,
    stopped_hourly_micros: Option<i64>,
}

impl From<Placement> for PlacementView {
    fn from(p: Placement) -> Self {
        Self {
            payer: p.payer,
            provider_app_id: p.provider_app_id,
            preview_urls: p.preview_urls,
            hourly_micros: p.hourly_micros,
            stopped_hourly_micros: p.stopped_hourly_micros,
        }
    }
}

impl From<Deployment> for OwnerDeployment {
    fn from(d: Deployment) -> Self {
        Self {
            seal_id: d.seal_id,
            agent_id: d.agent_id,
            framework: d.framework.clone(),
            agent_card: d.agent_card,
            phase: d.phase,
            created_at: d.created_at,
            owner: d.owner,
            agent_seal_addr: d.agent_seal_addr,
            agent_uri: d.agent_uri,
            sandbox_id: d.sandbox_id,
            placement: None,
            storage: None,
            storage_stage: d.storage_stage,
            mint_stage: d.mint_stage,
            container_stage: d.container_stage,
            provisioned_at: d.provisioned_at,
            last_provision_error: d.last_provision_error,
            last_provision_error_at: d.last_provision_error_at,
            container_status: d.container_status,
            migrate: None,
        }
    }
}

pub async fn handle(
    State(state): State<AppState>,
    Query(p): Query<Params>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    match p.owner {
        Some(account_str) => {
            let account: Address = account_str.parse().map_err(|_| {
                ApiError::bad_request("owner must be 0x-prefixed 20-byte hex")
            })?;
            {
                let signer = verify_deployments_auth(&state, &headers, account)?;
                if signer == account {
                    let rows = state.deployments.list_by_owner(account).await?;
                    return owner_view(&state, rows, p.slim.as_deref()).await;
                }
                if let Some(presented) = super::lifecycle_auth::presented_delegation(&headers)? {
                    let rows = delegation_scoped_rows(&state, &presented, account, signer).await?;
                    return owner_view(&state, rows, p.slim.as_deref()).await;
                }
                return Err(ApiError::unauthorized("signer is not the owner"));
            }
        }
        None => {
            let rows = state.deployments.list_all().await?;
            let slim = matches!(p.slim.as_deref(), Some("1" | "true"));
            let dtos: Vec<PublicDeployment> = rows
                .into_iter()
                .map(PublicDeployment::from)
                .map(|mut d| {
                    d.agent_card = slim_card(d.agent_card, slim);
                    d
                })
                .collect();
            Ok(Json(serde_json::to_value(dtos).map_err(|e| {
                anyhow::anyhow!("serialize public deployments: {e}")
            })?))
        }
    }
}

/// An owner's rows as the owner reads them. One query finds the placements of
/// all their sandboxes; one more says how each agent's storage is paid. A list
/// never fails because of storage: an unsayable one is null everywhere and a
/// warning in the log.
async fn owner_view(
    state: &AppState,
    rows: Vec<Deployment>,
    slim: Option<&str>,
) -> ApiResult<Json<serde_json::Value>> {
    let sandboxes: Vec<String> = rows
        .iter()
        .filter_map(|d| d.sandbox_id.clone())
        .filter(|id| !id.is_empty())
        .collect();
    let owners: Vec<(SealId, Address)> = rows.iter().map(|d| (d.seal_id, d.owner)).collect();
    let (placements, listed) = tokio::join!(
        state.ways.placements(&sandboxes),
        state.storage.listed(&owners)
    );
    let placements = placements?;
    let listed = listed.unwrap_or_else(|error| {
        tracing::warn!(%error, "the storage of these agents cannot be said");
        Default::default()
    });
    let slim = matches!(slim, Some("1" | "true"));
    let releases = releases::load(&state.cfg.releases_file);
    let now = Utc::now();
    let dtos: Vec<OwnerDeployment> = rows
        .into_iter()
        .map(|d| {
            let migrate = d
                .container_record
                .as_ref()
                .and_then(|r| releases::migration_for(&releases, r.image_hash, now));
            let placement = d
                .sandbox_id
                .as_deref()
                .and_then(|id| placements.get(id).cloned())
                .map(PlacementView::from);
            let seal_id = d.seal_id;
            let storage = listed.get(&seal_id).cloned();
            OwnerDeployment {
                migrate,
                placement,
                storage,
                ..OwnerDeployment::from(d.for_everybody())
            }
        })
        .map(|mut d| {
            d.agent_card = slim_card(d.agent_card, slim);
            d
        })
        .collect();
    Ok(Json(serde_json::to_value(dtos).map_err(|e| {
        anyhow::anyhow!("serialize owner deployments: {e}")
    })?))
}

async fn delegation_scoped_rows(
    state: &AppState,
    presented: &attestor_shared::auth::delegation::PresentedDelegation,
    account: Address,
    signer: Address,
) -> ApiResult<Vec<Deployment>> {
    let record = &presented.record;
    let rows = super::lifecycle_auth::authorize_listing_record(
        &state,
        presented,
        signer,
        account,
        attestor_shared::auth::delegation::route::DEPLOYMENTS.as_str(),
        false,
        false,
    )
    .await?
    .unwrap_or_default();
    Ok(rows)
}

fn verify_deployments_auth(state: &AppState, headers: &HeaderMap, owner: Address) -> ApiResult<Address> {
    let msg = headers
        .get("X-Auth-Message")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Auth-Message"))?;
    let sig_hex = headers
        .get("X-Auth-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Auth-Signature"))?;

    let parts: Vec<&str> = msg.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0] != "0GDeployments" {
        return Err(ApiError::bad_request(
            "X-Auth-Message must be \"0GDeployments:<owner>:<ts>\"",
        ));
    }
    let msg_owner: Address = parts[1]
        .parse()
        .map_err(|_| ApiError::bad_request("bad owner in X-Auth-Message"))?;
    if msg_owner != owner {
        return Err(ApiError::unauthorized(
            "address in message != query address",
        ));
    }
    let ts: i64 = parts[2]
        .parse()
        .map_err(|_| ApiError::bad_request("bad timestamp in X-Auth-Message"))?;
    let now = Utc::now().timestamp();
    if (now - ts).abs() > AUTH_WINDOW_SECS {
        return Err(ApiError::unauthorized(
            "stale or future X-Auth-Message timestamp",
        ));
    }

    let sig = hex::decode(sig_hex.trim_start_matches("0x"))
        .map_err(|_| ApiError::bad_request("X-Auth-Signature must be hex"))?;
    let digest = eip191_digest(msg.as_bytes());
    let recovered = state
        .crypto
        .recover_signer(&digest, &sig)
        .map_err(|e| ApiError::unauthorized(format!("signature recover failed: {e}")))?;
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use attestor_shared::{Deployment, DeploymentPhase, StageStatus};
    use chrono::Utc;

    fn row(minted: bool) -> Deployment {
        let now = Utc::now();
        Deployment {
            seal_id: alloy::primitives::B256::from([7u8; 32]),
            agent_seal_addr: Address::from([1u8; 20]),
            owner: Address::from([2u8; 20]),
            agent_id: minted.then(|| alloy::primitives::U256::from(42u64)),
            agent_uri: String::new(),
            agent_card: serde_json::json!({}),
            i_data: Vec::new(),
            framework: Some("0g-harness".into()),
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

    mod delegation_listing {
        use super::*;
        use attestor_shared::agent_storage::mocks::MockAgentStorage;
        use attestor_shared::auth::delegation::{DelegationWire, SESSION_PRESET};
        use attestor_shared::auth::delegation_store::in_memory;
        use attestor_shared::crypto::RealCrypto;
        use attestor_shared::mocks::{
            InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
            MockChain, MockSandbox,
        };
        use attestor_shared::auth::delegation::route::DEPLOYMENTS;
        use alloy::primitives::U256;
        use base64::Engine as _;
        use tower::util::ServiceExt;
        use attestor_shared::{Config, DeploymentPhase, SealId};
        use alloy::primitives::B256;
        use alloy::signers::local::PrivateKeySigner;
        use alloy::signers::SignerSync;
        use chrono::Utc;
        use std::sync::Arc;

        const OWNER_PRIV: [u8; 32] = [0x11; 32];
        const HOLDER_PRIV: [u8; 32] = [0x55; 32];
        const OTHER_PRIV: [u8; 32] = [0x66; 32];

        fn cap_record_signature(
            record: &DelegationWire,
            owner: &PrivateKeySigner,
        ) -> Vec<u8> {
            let digest = record.signing_hash(1, Address::ZERO).unwrap();
            owner.sign_hash_sync(&digest).unwrap().into()
        }

        fn key(priv_bytes: &[u8; 32]) -> PrivateKeySigner {
            PrivateKeySigner::from_bytes(&B256::from(*priv_bytes)).unwrap()
        }

        fn state() -> (AppState, PrivateKeySigner) {
            let delegations = in_memory();
            let owner = key(&OWNER_PRIV);
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            let now = Utc::now();
            repo.seed(Deployment {
                seal_id: SealId::repeat_byte(9),
                agent_seal_addr: Address::repeat_byte(3),
                owner: owner.address(),
                agent_id: None,
                agent_uri: String::new(),
                agent_card: serde_json::Value::Object(Default::default()),
                i_data: Vec::new(),
                framework: None,
                clone_params: None,
                phase: DeploymentPhase::Running,
                storage_stage: StageStatus::Confirmed { at: now },
                mint_stage: StageStatus::Confirmed { at: now },
                container_stage: StageStatus::Confirmed { at: now },
                sandbox_id: Some("sbx".into()),
                provisioned_at: Some(now),
                container_record: None,
                provision_deadline: None,
                provision_timeout_reason: None,
                start_seen_at: None,
                last_provision_error: None, last_provision_refusal: None,
                last_provision_error_at: None,
                container_status: None,
                settings: None,
                settings_last_good: None,
                settings_version: 1,
                settings_confirmed_version: 1,
                settings_attempts: 0,
                created_at: now,
                updated_at: now,
            });
            let config = Config {
                chain_rpc: "http://localhost:0".into(),
                chain_id: 1,
                agentic_id_addr: Address::ZERO,
                canonical_addr: Address::ZERO,
                tapp_registry_addr: Address::ZERO,
                storage_indexer: "indexer".into(),
                sandbox_endpoint: "http://localhost:0".into(),
                mock_sandbox: true,
                attestor_public_url: String::new(),
                db_url: String::new(),
                bind: "0.0.0.0:0".into(),
                job_retention_seconds: 3600,
                mock_tee: true,
                mock_app_private_key: None,
                mock_app_eth_address: None,
                mock_kms: true,
                mock_app_secret: None,
                mock_storage: true,
                tapp_ip: "127.0.0.1".into(),
                tapp_port: 0,
                app_id: None,
                kms_app_id: None,
                sandbox_app_id: None,
                sandbox_provider_addr: None,
                sandbox_serving_addr: None,
                sandbox_broker: None,
                storage_accounts: None,
                reputation_registry_addr: None,
                verified_feedback_addr: None,
                feedback_batcher_addr: None,
                standard_clone_authorizer_addr: None,
                tee_data_verifier_addr: None,
                clone_gate_addr: None,
                console_enabled: false,
                console_origins: vec![],
                secret_env_enabled: false,
                pq_keys_enabled: false,
                pq_data_keys_enabled: false,
                cli_latest: String::new(),
                cli_notes: String::new(),
                releases_file: String::new(),
                frameworks: vec![],
                sandbox_snapshot: "0g-test-sealed".into(),
                sandbox_public_ports: vec![],
                tapp_socket: None,
                chain_priority_fee_gwei: 2,
                chain_max_fee_gwei: 10,
                indexer_start_block: None,
                oss_key_prefix: "test".into(),
                sandbox_proxy_addr: "h.local:80".into(),
                agent_serve_port: 8080,
                agent_serve_path: "/hello".into(),
                agent_dashboard_port: 8080,
                agent_dashboard_path: "/dashboard".into(),
            };
            (
                AppState {
                    providers: Arc::new(
                        attestor_shared::provider_registry::MemoryProviderRegistry::default(),
                    ),
                    cfg: config,
                    crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
                    chain: Arc::new(MockChain::new()),
                    sandbox: Arc::new(MockSandbox),
                    deployments: repo.clone(),
                    credentials: attestor_shared::credentials_repo::in_memory(),
                    notify: None,
                    idempotency: Arc::new(InMemoryIdempotencyStore::new()),
                    jobs: Arc::new(InMemoryJobQueue::new()),
                    events: Arc::new(InMemoryEventBus::new()),
                    delegations,
                    ways: attestor_shared::mocks::deposit_only(),
                    sandbox_grantee: None,
                    storage: Arc::new(attestor_shared::agent_storage::NoStorage),
                    commits: attestor_shared::commits::InMemoryCommitStore::new(),
                    first_data: attestor_shared::first_data::InMemoryFirstData::new(),
                },
                owner,
            )
        }

        fn record(owner: &PrivateKeySigner, holder: &PrivateKeySigner, kind: &str) -> DelegationWire {
            let now = Utc::now().timestamp();
            DelegationWire {
                owner: owner.address(),
                holder: holder.address(),
                kind: kind.into(),
                agents: match kind {
                    "operator" => vec![format!("{:#x}", SealId::repeat_byte(9))],
                    _ => vec![],
                },
                permissions: if kind == "operator" {
                    vec!["status".into()]
                } else {
                    SESSION_PRESET
                        .iter()
                        .map(|p| p.as_str().to_string())
                        .collect()
                },
                expires_at: if kind == "operator" { 0 } else { now + 86_400 },
                issued_at: now,
                id: B256::repeat_byte(0xd1),
            }
        }

        fn auth_headers(
            signer: &PrivateKeySigner,
            owner: &PrivateKeySigner,
            at: i64,
            record: &DelegationWire,
        ) -> HeaderMap {
            let msg = format!("0GDeployments:{:#x}:{at}", owner.address());
            let sig: Vec<u8> = signer
                .sign_hash_sync(&B256::from(eip191_digest(msg.as_bytes())))
                .unwrap()
                .into();
            let digest = record.signing_hash(1, Address::ZERO).unwrap();
            let record_sig: Vec<u8> = owner.sign_hash_sync(&digest).unwrap().into();
            let raw = serde_json::to_vec(record).unwrap();
            let mut h = HeaderMap::new();
            h.insert("X-Auth-Message", msg.parse().unwrap());
            h.insert("X-Auth-Signature", format!("0x{}", hex::encode(sig)).parse().unwrap());
            h.insert(
                "X-Delegation-Record",
                base64::engine::general_purpose::STANDARD
                    .encode(&raw)
                    .parse()
                    .unwrap(),
            );
            h.insert(
                "X-Delegation-Signature",
                format!("0x{}", hex::encode(record_sig)).parse().unwrap(),
            );
            h
        }

        fn mismatched_auth_headers(
            owner: &PrivateKeySigner,
            record: &DelegationWire,
            record_signer: &PrivateKeySigner,
            at: i64,
        ) -> HeaderMap {
            let msg = format!("0GDeployments:{:#x}:{at}", owner.address());
            let other = key(&OTHER_PRIV);
            let sig: Vec<u8> = other
                .sign_hash_sync(&B256::from(eip191_digest(msg.as_bytes())))
                .unwrap()
                .into();
            let digest = record.signing_hash(1, Address::ZERO).unwrap();
            let record_sig: Vec<u8> = record_signer.sign_hash_sync(&digest).unwrap().into();
            let raw = serde_json::to_vec(record).unwrap();
            let mut h = HeaderMap::new();
            h.insert("X-Auth-Message", msg.parse().unwrap());
            h.insert("X-Auth-Signature", format!("0x{}", hex::encode(sig)).parse().unwrap());
            h.insert(
                "X-Delegation-Record",
                base64::engine::general_purpose::STANDARD
                    .encode(&raw)
                    .parse()
                    .unwrap(),
            );
            h.insert(
                "X-Delegation-Signature",
                format!("0x{}", hex::encode(record_sig)).parse().unwrap(),
            );
            h
        }

        async fn list_with(
            state: &AppState,
            owner: &PrivateKeySigner,
            headers: HeaderMap,
        ) -> Result<serde_json::Value, crate::error::ApiError> {
            handle(
                State(state.clone()),
                Query(Params {
                    owner: Some(format!("{:#x}", owner.address())),
                    slim: None,
                }),
                headers,
            )
            .await
            .map(|Json(v)| v)
        }

        #[tokio::test]
        async fn a_listing_holder_signs_the_same_deployments_message_as_the_owner() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let out = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the holder lists with its own fresh signature");
            assert_eq!(out.as_array().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn an_owner_signed_listing_with_stray_record_headers_answers_the_owner_tier() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let out = list_with(
                &state,
                &owner,
                auth_headers(&owner, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the owner's own signature ignores the record headers");
            assert_eq!(out.as_array().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn a_record_first_seen_beyond_the_500_row_cap_is_refused_with_429() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let mut cap_record = record(&owner, &holder, "operator");
            for n in 0..500 {
                let mut id = [(n % 256) as u8; 32];
                id[0] = (n >> 8) as u8;
                id[1] = (n & 0xff) as u8;
                cap_record.id = B256::from(id);
                state
                    .delegations
                    .record_seen(
                        &cap_record,
                        &cap_record_signature(&cap_record, &owner),
                        Utc::now(),
                    )
                    .await
                    .unwrap();
            }
            let one_too_many = record(&owner, &holder, "operator");
            let err = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &one_too_many),
            )
            .await
            .err()
            .expect("a record past the cap cannot act");
            assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(err.code, "too_many_records");
            assert!(
                state
                    .delegations
                    .get(one_too_many.owner, one_too_many.id)
                    .await
                    .unwrap()
                    .is_none(),
                "the capped record is not stored"
            );
        }

        #[tokio::test]
        async fn a_record_first_seen_on_the_listing_is_stored_below_the_cap() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let out = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the record authorizes the listing");
            assert_eq!(out.as_array().unwrap().len(), 1);
            assert!(
                state
                    .delegations
                    .get(rec.owner, rec.id)
                    .await
                    .unwrap()
                    .is_some(),
                "a record first seen on the listing is stored"
            );
        }

        #[tokio::test]
        async fn a_revoked_record_is_refused_on_the_deployments_listing_before_any_answer() {
            let (state, _) = state();
            let ownerless = PrivateKeySigner::random();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&ownerless, &holder, "session");
            state
                .delegations
                .revoke(rec.id, ownerless.address(), Utc::now())
                .await
                .unwrap();
            let err = list_with(
                &state,
                &ownerless,
                auth_headers(&holder, &ownerless, Utc::now().timestamp(), &rec),
            )
            .await
            .err()
            .expect("a revoked record cannot read the deployments listing");
            assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
            assert_eq!(err.code, "revoked");
        }

        fn many_rows(
            storage: Arc<attestor_shared::agent_storage::mocks::MockAgentStorage>,
            rows: u64,
        ) -> (AppState, PrivateKeySigner) {
            let (base, owner) = state();
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            let now = Utc::now();
            for n in 0..rows {
                repo.seed(Deployment {
                    seal_id: B256::from(U256::from(n + 1)),
                    agent_seal_addr: Address::repeat_byte(3),
                    owner: owner.address(),
                    agent_id: Some(alloy::primitives::U256::from(n + 1)),
                    agent_uri: String::new(),
                    agent_card: serde_json::Value::Object(Default::default()),
                    i_data: Vec::new(),
                    framework: None,
                    clone_params: None,
                    phase: DeploymentPhase::Running,
                    storage_stage: StageStatus::Confirmed { at: now },
                    mint_stage: StageStatus::Confirmed { at: now },
                    container_stage: StageStatus::Confirmed { at: now },
                    sandbox_id: Some("sbx".into()),
                    provisioned_at: Some(now),
                    container_record: None,
                    provision_deadline: None,
                    provision_timeout_reason: None,
                    start_seen_at: None,
                    last_provision_error: None,
                    last_provision_refusal: None,
                    last_provision_error_at: None,
                    container_status: None,
                    settings: None,
                    settings_last_good: None,
                    settings_version: 0,
                    settings_confirmed_version: 0,
                    settings_attempts: 0,
                    created_at: now,
                    updated_at: now,
                });
            }
            let mut state = base;
            state.deployments = repo;
            state.storage = storage;
            (state, owner)
        }

        fn listed_of(agent: u64) -> attestor_shared::agent_storage::ListedStorage {
            attestor_shared::agent_storage::ListedStorage {
                state: attestor_shared::agent_storage::CardStanding::Active,
                cap_micros: Some(1_000_000),
                ends_at: Some(1_800_000_000i64 + agent as i64),
            }
        }

        #[tokio::test]
        async fn sixty_rows_are_the_storage_of_one_call() {
            let storage =
                attestor_shared::agent_storage::mocks::MockAgentStorage::new();
            for agent in 1..=60u64 {
                storage
                    .list
                    .lock()
                    .unwrap()
                    .insert(B256::from(U256::from(agent)), listed_of(agent).into());
            }
            let (state, owner) = many_rows(storage.clone(), 60);
            let out = list_with(
                &state,
                &owner,
                auth_headers(&owner, &owner, Utc::now().timestamp(), &record(&owner, &key(&HOLDER_PRIV), "session")),
            )
            .await
            .expect("the owner lists their own agents");
            let rows = out.as_array().unwrap();
            assert_eq!(rows.len(), 60);
            let listed = storage.list.lock().unwrap().clone();
            for row in rows {
                let seal: SealId = row["seal_id"].as_str().unwrap().parse().unwrap();
                assert_eq!(
                    row["storage"],
                    serde_json::to_value(listed.get(&seal).unwrap()).unwrap(),
                    "{}",
                    row["seal_id"]
                );
            }
            assert_eq!(
                storage.calls().len(),
                1,
                "the list asks once, whatever its length: {:?}",
                storage.calls()
            );
        }

        #[tokio::test]
        async fn a_broken_storage_never_fails_a_list_and_says_null() {
            let storage =
                attestor_shared::agent_storage::mocks::MockAgentStorage::new();
            storage.refuse(
                "listed",
                attestor_shared::agent_storage::StorageError::Unavailable(
                    "not at the moment".into(),
                ),
            );
            let (state, owner) = many_rows(storage.clone(), 3);
            let out = list_with(
                &state,
                &owner,
                auth_headers(&owner, &owner, Utc::now().timestamp(), &record(&owner, &key(&HOLDER_PRIV), "session")),
            )
            .await
            .expect("a list never fails because of storage");
            for row in out.as_array().unwrap() {
                assert_eq!(row["storage"], serde_json::Value::Null, "{}", row["seal_id"]);
            }
        }

        #[tokio::test]
        async fn a_login_listing_carries_the_storage_too() {
            let storage =
                attestor_shared::agent_storage::mocks::MockAgentStorage::new();
            storage.list.lock().unwrap().insert(B256::from(U256::from(1u64)), listed_of(1).into());
            let (state, owner) = many_rows(storage, 60);
            let holder = key(&HOLDER_PRIV);
            let out = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &record(&owner, &holder, "session")),
            )
            .await
            .expect("the holder lists the owner's agents");
            let first = out
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["seal_id"] == serde_json::json!("0x0000000000000000000000000000000000000000000000000000000000000001"))
                .unwrap();
            assert_eq!(
                first["storage"],
                serde_json::to_value(listed_of(1)).unwrap(),
                "{out}"
            );
        }

        #[tokio::test]
        async fn the_public_tier_says_nothing_of_storage() {
            let storage =
                attestor_shared::agent_storage::mocks::MockAgentStorage::new();
            storage.list.lock().unwrap().insert(B256::from(U256::from(1u64)), listed_of(1).into());
            let (state, _) = many_rows(storage, 2);
            let response = crate::routes::router(state)
                .oneshot(
                    axum::http::Request::get("/deployments")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            for row in body.as_array().unwrap() {
                assert!(
                    row.get("storage").is_none(),
                    "the public tier carries no storage: {row}"
                );
            }
        }

        #[tokio::test]
        async fn an_unparseable_presented_record_is_refused_as_malformed_record() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let mut long = record(&owner, &holder, "session");
            long.agents = (0..65)
                .map(|n| format!("{:#x}", alloy::primitives::B256::from([n; 32])))
                .collect();
            let err = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &long),
            )
            .await
            .err()
            .expect("a malformed presented record is refused, not authorized");
            assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
            assert_eq!(
                err.code, "malformed_record",
                "the refusal names the parser: {}",
                err.message
            );
        }

        #[tokio::test]
        async fn an_expired_record_is_refused_before_the_store_is_read() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let mut expired = record(&owner, &holder, "session");
            expired.expires_at = Utc::now().timestamp() - 1;
            let state = AppState {
                delegations: Arc::new(FailingRevocations::wrap(state.delegations.clone())),
                ..state
            };
            let err = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &expired),
            )
            .await
            .err()
            .expect("the expired record is refused");
            assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
            assert!(
                err.message.contains("expired"),
                "the record's rules refuse before any read: {}",
                err.message
            );
        }

        #[tokio::test]
        async fn a_record_held_by_the_agentseal_of_any_agent_of_the_owner_is_refused() {
            let (base, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let now = Utc::now();
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            for (seal_byte, seal_addr) in [
                (9u8, holder.address()),
                (10u8, Address::repeat_byte(4)),
            ] {
                repo.seed(Deployment {
                    seal_id: SealId::repeat_byte(seal_byte),
                    agent_seal_addr: seal_addr,
                    owner: owner.address(),
                    agent_id: None,
                    agent_uri: String::new(),
                    agent_card: serde_json::Value::Object(Default::default()),
                    i_data: Vec::new(),
                    framework: None,
                    clone_params: None,
                    phase: DeploymentPhase::Running,
                    storage_stage: StageStatus::Confirmed { at: now },
                    mint_stage: StageStatus::Confirmed { at: now },
                    container_stage: StageStatus::Confirmed { at: now },
                    sandbox_id: Some("sbx".into()),
                    provisioned_at: Some(now),
                    container_record: None,
                    provision_deadline: None,
                    provision_timeout_reason: None,
                    start_seen_at: None,
                    last_provision_error: None, last_provision_refusal: None,
                    last_provision_error_at: None,
                    container_status: None,
                    settings: None,
                    settings_last_good: None,
                    settings_version: 1,
                    settings_confirmed_version: 1,
                    settings_attempts: 0,
                    created_at: now,
                    updated_at: now,
                });
            }
            let state = AppState {
                deployments: repo,
                ..base
            };
            let rec = record(&owner, &holder, "session");
            let err = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .err()
            .expect("a record held by one of the owner's agentSeals lists nothing");
            assert_eq!(err.code, "holder_is_agent_seal", "{}", err.message);
        }


        #[tokio::test]
        async fn a_bought_back_seal_whose_transfer_time_is_unread_is_left_out_of_a_record_listing_until_the_backfill() {
            let (mut state, owner) = state();
            let chain = Arc::new(MockChain::new());
            state.chain = chain.clone();
            let seal = SealId::repeat_byte(9);
            state
                .credentials
                .advance_ownership_epoch(seal, 100, 0)
                .await
                .unwrap();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let under_record = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the record still lists the owner's deployments");
            assert!(
                under_record
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r["seal_id"] != serde_json::json!(seal)),
                "a seal whose latest transfer time is unread is left out of a record listing"
            );
            let owner_signed = list_with(
                &state,
                &owner,
                auth_headers(&owner, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the owner's own signature still lists everything");
            assert!(
                owner_signed
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["seal_id"] == serde_json::json!(seal)),
                "the owner-signed listing is unchanged by an unknown transfer time"
            );
            chain.set_block_timestamp(100, 1_000);
            attestor_shared::credentials_repo::epoch_time_backfilled(
                state.chain.as_ref(),
                state.credentials.as_ref(),
                seal,
            )
            .await
            .unwrap();
            let backfilled = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("a seal with a known transfer time lists again");
            assert!(
                backfilled
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["seal_id"] == serde_json::json!(seal)),
                "the backfill restores the seal to the record listing"
            );
        }

        #[tokio::test]
        async fn a_40_agent_listing_under_a_record_reads_no_chain_and_no_row_of_another_owner_fails_it() {
            let (mut state, owner) = state();
            let chain = Arc::new(MockChain::new());
            state.chain = chain.clone();
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            let now = Utc::now();
            for n in 1..=40u8 {
                repo.seed(Deployment {
                    seal_id: SealId::repeat_byte(n),
                    agent_seal_addr: Address::repeat_byte(0x40),
                    owner: owner.address(),
                    agent_id: Some(alloy::primitives::U256::from(n as u64)),
                    agent_uri: String::new(),
                    agent_card: serde_json::Value::Object(Default::default()),
                    i_data: Vec::new(),
                    framework: None,
                    clone_params: None,
                    phase: DeploymentPhase::Running,
                    storage_stage: StageStatus::Confirmed { at: now },
                    mint_stage: StageStatus::Confirmed { at: now },
                    container_stage: StageStatus::Confirmed { at: now },
                    sandbox_id: Some(format!("sbx-{n}")),
                    provisioned_at: Some(now),
                    container_record: None,
                    provision_deadline: None,
                    provision_timeout_reason: None,
                    start_seen_at: None,
                    last_provision_error: None, last_provision_refusal: None,
                    last_provision_error_at: None,
                    container_status: None,
                    settings: None,
                    settings_last_good: None,
                    settings_version: 1,
                    settings_confirmed_version: 1,
                    settings_attempts: 0,
                    created_at: now,
                    updated_at: now,
                });
            }
            let stray = key(&OTHER_PRIV);
            repo.seed(Deployment {
                seal_id: SealId::repeat_byte(0x81),
                agent_seal_addr: Address::repeat_byte(0x40),
                owner: stray.address(),
                agent_id: Some(alloy::primitives::U256::from(999u64)),
                agent_uri: String::new(),
                agent_card: serde_json::Value::Object(Default::default()),
                i_data: Vec::new(),
                framework: None,
                clone_params: None,
                phase: DeploymentPhase::Running,
                storage_stage: StageStatus::Confirmed { at: now },
                mint_stage: StageStatus::Confirmed { at: now },
                container_stage: StageStatus::Confirmed { at: now },
                sandbox_id: Some("sbx-stray".into()),
                provisioned_at: Some(now),
                container_record: None,
                provision_deadline: None,
                provision_timeout_reason: None,
                start_seen_at: None,
                last_provision_error: None, last_provision_refusal: None,
                last_provision_error_at: None,
                container_status: None,
                settings: None,
                settings_last_good: None,
                settings_version: 1,
                settings_confirmed_version: 1,
                settings_attempts: 0,
                created_at: now,
                updated_at: now,
            });
            let creds = Arc::new(
                attestor_shared::credentials_repo::InMemoryCredentialRepo::default(),
            );
            let state = AppState {
                deployments: repo,
                credentials: creds.clone(),
                ..state
            };
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            chain.set_owner_of_failure(true);
            let out = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("a failing chain read drops a row, never the listing");
            let rows = out.as_array().unwrap();
            assert_eq!(rows.len(), 40, "the 40 owned rows list, the stray row does not");
            assert!(
                !rows
                    .iter()
                    .any(|r| r["seal_id"] == serde_json::json!(SealId::repeat_byte(0x81))),
                "the other owner's row is left out"
            );
            assert_eq!(chain.owner_of_calls(), 0, "the listing never calls owner_of");
            assert_eq!(
                chain.block_timestamp_calls(),
                0,
                "the listing reads epoch times in one store query, not from the chain"
            );
        }


        #[tokio::test]
        async fn a_record_signed_listing_carries_the_migration_notice() {
            let (mut base, owner) = state();
            base.cfg.releases_file = std::env::temp_dir()
                .join(format!("releases-{}.json", Utc::now().timestamp_nanos_opt().unwrap()))
                .to_str()
                .unwrap()
                .to_string();
            let until = Utc::now() + chrono::Duration::days(30);
            std::fs::write(
                &base.cfg.releases_file,
                serde_json::json!({
                    "releases": [{
                        "version": "0.7.0",
                        "published_at": (Utc::now() - chrono::Duration::days(1)).to_rfc3339(),
                        "notes": "move",
                        "migrate": [{
                            "framework": "0g-harness",
                            "image_hash": format!("{:#x}", B256::repeat_byte(0x11)),
                            "until": until.to_rfc3339()
                        }]
                    }]
                })
                .to_string(),
            )
            .unwrap();
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            let now = Utc::now();
            repo.seed(Deployment {
                seal_id: SealId::repeat_byte(9),
                agent_seal_addr: Address::repeat_byte(3),
                owner: owner.address(),
                agent_id: None,
                agent_uri: String::new(),
                agent_card: serde_json::Value::Object(Default::default()),
                i_data: Vec::new(),
                framework: None,
                clone_params: None,
                phase: DeploymentPhase::Running,
                storage_stage: StageStatus::Confirmed { at: now },
                mint_stage: StageStatus::Confirmed { at: now },
                container_stage: StageStatus::Confirmed { at: now },
                sandbox_id: Some("sbx".into()),
                provisioned_at: Some(now),
                container_record: Some(attestor_shared::ContainerRecord {
                    pubkey: alloy::primitives::Bytes::from(vec![2u8; 33]),
                    image_hash: B256::repeat_byte(0x11),
                    provider: attestor_shared::ProviderInstance {
                        chain_id: 1,
                        registry_address: Address::ZERO,
                        app_id: "sandbox".into(),
                        registered_at: 100,
                        signer: Address::ZERO,
                    },
                }),
                provision_deadline: None,
                provision_timeout_reason: None,
                start_seen_at: None,
                last_provision_error: None, last_provision_refusal: None,
                last_provision_error_at: None,
                container_status: None,
                settings: None,
                settings_last_good: None,
                settings_version: 1,
                settings_confirmed_version: 1,
                settings_attempts: 0,
                created_at: now,
                updated_at: now,
            });
            let state = AppState {
                deployments: repo,
                ..base
            };
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let out = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the record lists the owner's agents");
            let rows = out.as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert!(
                rows[0]["migrate"].is_object(),
                "a console signed in with a login sees the same move-by notice"
            );
            let _ = std::fs::remove_file(state.cfg.releases_file.clone());
        }

        struct FailingRevocations {
            inner: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
        }

        impl FailingRevocations {
            fn wrap(
                inner: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
            ) -> Self {
                Self { inner }
            }
        }

        #[async_trait::async_trait]
        impl attestor_shared::auth::delegation_store::DelegationRepo for FailingRevocations {
            async fn kind_cutoffs(
                &self,
                owner: Address,
            ) -> anyhow::Result<attestor_shared::auth::delegation_store::KindCutoffs> {
                self.inner.kind_cutoffs(owner).await
            }
            async fn record_seen(
                &self,
                record: &DelegationWire,
                signature: &[u8],
                at: chrono::DateTime<Utc>,
            ) -> anyhow::Result<attestor_shared::auth::delegation_store::RecordInsert> {
                self.inner.record_seen(record, signature, at).await
            }
            async fn get(
                &self,
                owner: Address,
                id: alloy::primitives::B256,
            ) -> anyhow::Result<Option<attestor_shared::auth::delegation_store::SeenDelegation>>
            {
                self.inner.get(owner, id).await
            }
            async fn list_by_owner(
                &self,
                owner: Address,
            ) -> anyhow::Result<Vec<attestor_shared::auth::delegation_store::SeenDelegation>>
            {
                self.inner.list_by_owner(owner).await
            }
            async fn by_holder_for_agent(
                &self,
                holder: Address,
                seal_id: alloy::primitives::B256,
            ) -> anyhow::Result<Vec<attestor_shared::auth::delegation_store::SeenDelegation>>
            {
                self.inner.by_holder_for_agent(holder, seal_id).await
            }
            async fn revoke(
                &self,
                id: alloy::primitives::B256,
                owner: Address,
                at: chrono::DateTime<Utc>,
            ) -> anyhow::Result<attestor_shared::auth::delegation_store::RecordInsert> {
                self.inner.revoke(id, owner, at).await
            }
            async fn revoke_of_kind(&self, owner: Address, kind: &str, at: chrono::DateTime<Utc>) -> anyhow::Result<()> {
                self.inner.revoke_of_kind(owner, kind, at).await
            }
            async fn session_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>> {
                self.inner.session_cutoff(owner).await
            }
            async fn set_session_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()> {
                self.inner.set_session_cutoff(owner, cutoff).await
            }
            async fn operator_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>> {
                self.inner.operator_cutoff(owner).await
            }
            async fn set_operator_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()> {
                self.inner.set_operator_cutoff(owner, cutoff).await
            }
            async fn last_revoke_all_request(
                &self,
                owner: Address,
                kind: &str,
            ) -> anyhow::Result<Option<i64>> {
                self.inner.last_revoke_all_request(owner, kind).await
            }
            async fn record_revoke_all_request(
                &self,
                owner: Address,
                kind: &str,
                ts: i64,
            ) -> anyhow::Result<()> {
                self.inner.record_revoke_all_request(owner, kind, ts).await
            }
            async fn stored_count(&self, owner: Address) -> anyhow::Result<usize> {
                self.inner.stored_count(owner).await
            }
            async fn remember_envelope_nonce(&self, nonce: &str) -> anyhow::Result<bool> {
                self.inner.remember_envelope_nonce(nonce).await
            }
            async fn is_revoked(
                &self,
                owner: Address,
                kind: &str,
                issued_at: i64,
                id: alloy::primitives::B256,
            ) -> anyhow::Result<bool> {
                anyhow::bail!("the store must not be read before the record's rules")
            }
            async fn revocations(
                &self,
                owner: Address,
                since: i64,
            ) -> anyhow::Result<(Vec<alloy::primitives::B256>, Option<i64>, Option<i64>)> {
                self.inner.revocations(owner, since).await
            }
        }

        #[tokio::test]
        async fn a_listing_record_without_auth_headers_is_refused() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let mut headers = auth_headers(&holder, &owner, Utc::now().timestamp(), &rec);
            headers.remove("X-Auth-Message");
            headers.remove("X-Auth-Signature");
            let err = list_with(&state, &owner, headers)
                .await
                .err()
                .expect("copied delegation headers are not a bearer token");
            assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn a_listing_record_signed_by_another_key_is_refused() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let err = list_with(
                &state,
                &owner,
                mismatched_auth_headers(&owner, &rec, &owner, Utc::now().timestamp()),
            )
            .await
            .err()
            .expect("the recovered signer must be the holder");
            assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
            assert!(
                err.message.contains("signer_not_holder"),
                "the refusal names signer_not_holder: {}",
                err.message
            );
        }

        #[tokio::test]
        async fn a_listing_record_with_a_stale_timestamp_is_refused() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let rec = record(&owner, &holder, "session");
            let stale = Utc::now().timestamp() - AUTH_WINDOW_SECS - 5;
            let err = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, stale, &rec),
            )
            .await
            .err()
            .expect("a logged signature cannot be replayed forever");
            assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn a_self_signed_record_of_an_owner_without_deployments_is_never_stored() {
            let (state, _) = state();
            let recordless_owner = PrivateKeySigner::random();
            let holder = PrivateKeySigner::random();
            let rec = record(&recordless_owner, &holder, "session");
            let out = list_with(
                &state,
                &recordless_owner,
                auth_headers(&holder, &recordless_owner, Utc::now().timestamp(), &rec),
            )
            .await
            .expect("the listing answers with the owner's (empty) rows");
            assert_eq!(out.as_array().unwrap().len(), 0);
            assert!(
                state
                    .delegations
                    .get(recordless_owner.address(), rec.id)
                    .await
                    .unwrap()
                    .is_none(),
                "presenting a record on a route of an owner without deployments stores nothing"
            );
        }

        #[tokio::test]
        async fn an_operator_listing_record_without_agents_is_refused() {
            let (state, owner) = state();
            let holder = key(&HOLDER_PRIV);
            let mut rec = record(&owner, &holder, "operator");
            rec.agents = vec![];
            let err = list_with(
                &state,
                &owner,
                auth_headers(&holder, &owner, Utc::now().timestamp(), &rec),
            )
            .await
            .err()
            .expect("an operator record with empty agents is all agents, which the listing refuses");
            assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
            assert!(
                err.message.contains("empty_agents_operator"),
                "the refusal names empty_agents_operator: {}",
                err.message
            );
        }
    }

    #[test]
    fn public_tier_owner_only_when_minted() {
        // Ownership is chain-public once minted (ownerOf); before mint it is
        // withheld — the ONLY genuinely private case (review #154 F4/F9).
        let minted = serde_json::to_value(PublicDeployment::from(row(true))).unwrap();
        assert!(minted.get("owner").is_some(), "minted rows expose owner");
        assert_eq!(minted["framework"], "0g-harness");
        let unminted = serde_json::to_value(PublicDeployment::from(row(false))).unwrap();
        assert!(
            unminted.get("owner").is_none(),
            "unminted rows withhold owner"
        );
    }

    #[test]
    fn public_tier_agent_seal_only_when_minted() {
        // Same gate as `owner`: the agentSeal address is chain-public via
        // getAgentSeal once minted (#183-c4 — lets listings show agent-owned
        // agents without per-row chain reads); before mint nothing is on
        // chain, so it is withheld. The VALUE is asserted, not just presence
        // — `then_some(d.owner)` (a copy-paste of the owner line) would pass
        // an is_some() check while leaking the wrong address.
        let minted = serde_json::to_value(PublicDeployment::from(row(true))).unwrap();
        // serde serializes Address lowercase ({:#x}, not EIP-55 to_string) —
        // compare against the same form so the assertion holds for addresses
        // that actually contain a–f letters.
        let expect = format!("{:#x}", Address::from([1u8; 20]));
        assert_eq!(
            minted.get("agent_seal_addr").and_then(|v| v.as_str()),
            Some(expect.as_str()),
            "minted rows expose agent_seal_addr — the deployment's seal, not the owner"
        );
        let unminted = serde_json::to_value(PublicDeployment::from(row(false))).unwrap();
        assert!(
            unminted.get("agent_seal_addr").is_none(),
            "unminted rows withhold agent_seal_addr"
        );
    }

    #[test]
    fn no_tier_of_this_listing_carries_the_settings_document() {
        // Not even the owner tier: it authenticates against the `owner`
        // QUERY parameter matched to the indexed column, which lags a
        // transfer. The document is served by `GET /settings` alone, gated
        // on the live on-chain owner.
        let mut d = row(true);
        d.settings = Some(serde_json::json!({"model": "the-owners-business"}));
        let owner_tier = serde_json::to_value(OwnerDeployment::from(d.clone())).unwrap();
        assert!(owner_tier.get("settings").is_none());
        let public_tier = serde_json::to_value(PublicDeployment::from(d)).unwrap();
        assert!(public_tier.get("settings").is_none());
    }

    #[test]
    fn the_owner_tier_carries_the_last_container_status() {
        // A warning shows as phase running; the owner reads why here. The
        // public listing keeps omitting container detail.
        let mut d = row(true);
        d.container_status = Some(ContainerStatus {
            level: attestor_shared::ContainerReportStatus::Warning,
            reason: Some("owner settings unusable".into()),
            at: Utc::now(),
        });
        let owner_tier = serde_json::to_value(OwnerDeployment::from(d.clone())).unwrap();
        assert_eq!(owner_tier["container_status"]["level"], "warning");
        assert_eq!(
            owner_tier["container_status"]["reason"],
            "owner settings unusable"
        );
        assert!(owner_tier["container_status"]["at"].is_string());
        let public_tier = serde_json::to_value(PublicDeployment::from(d)).unwrap();
        assert!(public_tier.get("container_status").is_none());
        let none = serde_json::to_value(OwnerDeployment::from(row(true))).unwrap();
        assert!(none.get("container_status").is_none());
    }

    #[test]
    fn the_owner_tier_says_why_a_request_was_refused_and_when() {
        // Without its time a client cannot tell a new refusal from the one
        // it has already shown, nor from one older than the last boot.
        let at = Utc::now();
        let mut d = row(true);
        d.last_provision_error = Some("reset refused: no provider has room".into());
        d.last_provision_error_at = Some(at);
        let owner_tier = serde_json::to_value(OwnerDeployment::from(d.clone())).unwrap();
        assert_eq!(
            owner_tier["last_provision_error"],
            "reset refused: no provider has room"
        );
        assert_eq!(
            owner_tier["last_provision_error_at"],
            serde_json::to_value(at).unwrap()
        );
        let public_tier = serde_json::to_value(PublicDeployment::from(d)).unwrap();
        assert!(public_tier.get("last_provision_error").is_none());
        assert!(public_tier.get("last_provision_error_at").is_none());
        let none = serde_json::to_value(OwnerDeployment::from(row(true))).unwrap();
        assert!(none.get("last_provision_error_at").is_none());
    }
}

#[cfg(test)]
mod everybody_tests {
    use super::*;
    use crate::state::state_for_tests;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::mocks::InMemoryDeploymentRepo;
    use std::sync::Arc;

    fn seeded_row(raw: &str) -> Deployment {
        let now = Utc::now();
        let mut d = Deployment {
            seal_id: alloy::primitives::B256::from([7u8; 32]),
            agent_seal_addr: Address::from([1u8; 20]),
            owner: Address::from([2u8; 20]),
            agent_id: Some(alloy::primitives::U256::from(42u64)),
            agent_uri: String::new(),
            agent_card: serde_json::json!({}),
            i_data: Vec::new(),
            framework: Some("0g-harness".into()),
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
        };
        d.mint_stage = StageStatus::Failed {
            at: Utc::now(),
            reason: raw.into(),
        };
        d
    }

    fn owner_headers(key: [u8; 32]) -> HeaderMap {
        let signer = PrivateKeySigner::from_bytes(&alloy::primitives::B256::from(key)).unwrap();
        let msg = format!("0GDeployments:{}:{}", signer.address(), Utc::now().timestamp());
        let digest = attestor_shared::sandbox::eip191_digest(msg.as_bytes());
        let sig: Vec<u8> = signer
            .sign_hash_sync(&alloy::primitives::B256::from(digest))
            .unwrap()
            .into();
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Message", msg.parse().unwrap());
        headers.insert(
            "X-Auth-Signature",
            format!("0x{}", hex::encode(sig)).parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn the_owners_rows_carry_no_address_of_the_attestor() {
        let raw = "mint submit: error sending request for url (https://rpc.example/)";
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let mut d = seeded_row(raw);
        let signer = PrivateKeySigner::from_bytes(&alloy::primitives::B256::from([0x02u8; 32])).unwrap();
        d.owner = signer.address();
        repo.seed(d);
        let base = state_for_tests();
        let state = AppState {
            deployments: repo,
            ..base
        };
        let owner = signer.address();
        let answer = handle(
            State(state.clone()),
            Query(Params {
                owner: Some(format!("{owner:#x}")),
                slim: None,
            }),
            owner_headers([0x02u8; 32]),
        )
        .await
        .unwrap();
        let text = serde_json::to_string(&answer.0).unwrap();
        assert!(text.contains("mint submit: error sending request for url (…)"), "{text}");
        assert!(!text.contains("rpc.example"), "{text}");
    }
}
