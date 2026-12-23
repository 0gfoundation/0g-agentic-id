use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::{Address, B256};
use attestor_shared::auth::delegation_store::{delegation_states, KindCutoffs};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::SealId;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

pub(crate) const AUTH_WINDOW_SECS: i64 = 300;

thread_local! {
    static MOCK_NOW: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn freeze_now(ts: i64) {
    MOCK_NOW.with(|now| now.set(ts));
}

fn now_unix() -> i64 {
    #[cfg(test)]
    {
        let mocked = MOCK_NOW.with(std::cell::Cell::get);
        if mocked != 0 {
            return mocked;
        }
    }
    Utc::now().timestamp()
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(register))
        .route("/revoke", post(revoke))
        .route("/revoke-all", post(revoke_all))
        .route("/revoked", get(revoked))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    pub record: Box<serde_json::value::RawValue>,
    pub signature: String,
}

pub const MAX_DELEGATION_RECORDS: usize = 500;

pub(crate) async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    for header in ["X-Auth-Message", "X-Auth-Signature", "X-Delegation-Record"] {
        if headers.contains_key(header) {
            return Err(ApiError::bad_request(format!(
                "registration carries the record and its signature in the body, not {header}"
            )));
        }
    }
    let raw = req.record.get().as_bytes().to_vec();
    let record =
        attestor_shared::auth::delegation::DelegationWire::parse_strict(&raw).map_err(|e| {
            ApiError::with_code(
                axum::http::StatusCode::BAD_REQUEST,
                "malformed_record",
                e.to_string(),
            )
        })?;
    let signature = attestor_shared::auth::delegation::parse_delegation_signature(&req.signature)
        .map_err(|e| {
        ApiError::with_code(
            axum::http::StatusCode::BAD_REQUEST,
            "malformed_record",
            e.to_string(),
        )
    })?;
    attestor_shared::auth::delegation::verify_delegation_signature(
        &record,
        &signature,
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
    )
    .map_err(|r| super::lifecycle_auth::delegation_refused(axum::http::StatusCode::FORBIDDEN, r))?;
    if state
        .deployments
        .list_by_owner(record.owner)
        .await?
        .iter()
        .any(|d| d.agent_seal_addr == record.holder)
    {
        return Err(super::lifecycle_auth::delegation_refused(
            axum::http::StatusCode::BAD_REQUEST,
            attestor_shared::auth::delegation::DelegationRefusal::HolderIsAgentSeal,
        ));
    }
    let now = now_unix();
    attestor_shared::auth::delegation::check_registration_rules(&record, now).map_err(|r| {
        super::lifecycle_auth::delegation_refused(axum::http::StatusCode::BAD_REQUEST, r)
    })?;
    let cutoffs = state.delegations.kind_cutoffs(record.owner).await?;
    if cutoffs
        .of_kind(&record.kind)
        .is_some_and(|cutoff| record.issued_at < cutoff)
    {
        return Err(super::lifecycle_auth::delegation_refused(
            axum::http::StatusCode::BAD_REQUEST,
            attestor_shared::auth::delegation::DelegationRefusal::Revoked,
        ));
    }
    if let Some(existing) = state.delegations.get(record.owner, record.id).await? {
        let row = delegation_states(vec![existing], now, &cutoffs)
            .pop()
            .expect("one row");
        return Ok(Json(serde_json::to_value(row).map_err(|e| {
            ApiError::internal(format!("serialize delegation row: {e}"))
        })?));
    }
    if state.delegations.stored_count(record.owner).await? >= MAX_DELEGATION_RECORDS {
        return Err(ApiError::too_many(
            "too_many_records",
            format!("the owner already holds {} records", MAX_DELEGATION_RECORDS),
        ));
    }
    let mut seals: Vec<attestor_shared::SealId> = Vec::new();
    for agent in &record.agents {
        let seal_id: attestor_shared::SealId = agent
            .parse()
            .map_err(|_| ApiError::bad_request("agents must be 0x-prefixed 32-byte hex"))?;
        if !seals.contains(&seal_id) {
            seals.push(seal_id);
        }
    }
    if record.agents.is_empty() {
        if state
            .deployments
            .list_by_owner(record.owner)
            .await?
            .is_empty()
        {
            return Err(ApiError::with_code(
                axum::http::StatusCode::FORBIDDEN,
                "owner_has_no_deployment",
                "the owner of this record has no deployment",
            ));
        }
    } else {
        for seal_id in &seals {
            let d =
                state.deployments.get(*seal_id).await?.ok_or_else(|| {
                    ApiError::forbidden("a listed agent is unknown to the attestor")
                })?;
            match d.agent_id {
                Some(agent_id) => {
                    let live = state
                        .chain
                        .owner_of(agent_id)
                        .await
                        .map_err(|e| ApiError::unavailable(format!("owner_of: {e}")))?;
                    if live != record.owner {
                        return Err(super::lifecycle_auth::delegation_refused(
                            axum::http::StatusCode::FORBIDDEN,
                            attestor_shared::auth::delegation::DelegationRefusal::OwnerNotLiveOwner,
                        ));
                    }
                }
                None if d.owner != record.owner => {
                    return Err(super::lifecycle_auth::delegation_refused(
                        axum::http::StatusCode::FORBIDDEN,
                        attestor_shared::auth::delegation::DelegationRefusal::OwnerNotLiveOwner,
                    ));
                }
                None => {}
            }
        }
    }
    let at = chrono::DateTime::<chrono::Utc>::from_timestamp(now, 0)
        .ok_or_else(|| ApiError::internal("now is not a valid timestamp"))?;
    match state
        .delegations
        .record_seen(&record, &signature, at)
        .await?
    {
        attestor_shared::auth::delegation_store::RecordInsert::Capped => {
            return Err(ApiError::too_many(
                "too_many_records",
                format!("the owner already holds {} records", MAX_DELEGATION_RECORDS),
            ));
        }
        _ => {}
    }
    let stored = state
        .delegations
        .get(record.owner, record.id)
        .await?
        .ok_or_else(|| ApiError::internal("the registered record is not stored"))?;
    let row = delegation_states(vec![stored], now, &cutoffs)
        .pop()
        .expect("one row");
    Ok(Json(serde_json::to_value(row).map_err(|e| {
        ApiError::internal(format!("serialize delegation row: {e}"))
    })?))
}

#[derive(Deserialize)]
pub struct OwnerParams {
    pub owner: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub owner: String,
    pub id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAllRequest {
    pub owner: String,
    pub kind: String,
}

async fn signer_of(state: &AppState, msg: &str, sig: &[u8]) -> ApiResult<Address> {
    state
        .crypto
        .recover_signer(&eip191_digest(msg.as_bytes()), sig)
        .map_err(|e| {
            ApiError::with_code(
                axum::http::StatusCode::UNAUTHORIZED,
                "not_owner_signed",
                format!("signature recover failed: {e}"),
            )
        })
}

fn header_parts(headers: &HeaderMap) -> ApiResult<(String, Vec<u8>)> {
    let msg = headers
        .get("X-Auth-Message")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Auth-Message"))?
        .to_string();
    let sig_hex = headers
        .get("X-Auth-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Auth-Signature"))?;
    let sig =
        attestor_shared::auth::delegation::parse_delegation_signature(sig_hex).map_err(|e| {
            ApiError::with_code(
                axum::http::StatusCode::BAD_REQUEST,
                "malformed_record",
                e.to_string(),
            )
        })?;
    Ok((msg, sig))
}

fn fresh(timestamp: i64) -> ApiResult<()> {
    if (now_unix() - timestamp).abs() > AUTH_WINDOW_SECS {
        return Err(ApiError::unauthorized(
            "stale or future X-Auth-Message timestamp",
        ));
    }
    Ok(())
}

fn network_matches(state: &AppState, chain: &str, contract: &str) -> ApiResult<()> {
    if chain != state.cfg.chain_id.to_string() {
        return Err(ApiError::bad_request(
            "X-Auth-Message names another chain than this attestor",
        ));
    }
    if contract != format!("{:#x}", state.cfg.agentic_id_addr) {
        return Err(ApiError::bad_request(
            "X-Auth-Message names another AgenticID contract than this attestor",
        ));
    }
    Ok(())
}

fn parse_listing_message(state: &AppState, msg: &str) -> ApiResult<(Address, i64)> {
    let parts: Vec<&str> = msg.splitn(5, ':').collect();
    if parts.len() != 5 || parts[0] != "0GDelegations" {
        return Err(ApiError::bad_request(
            "X-Auth-Message must be \"0GDelegations:<chainId>:<contract>:<owner>:<ts>\"",
        ));
    }
    network_matches(state, parts[1], parts[2])?;
    let owner: Address = parts[3]
        .parse()
        .map_err(|_| ApiError::bad_request("bad owner in X-Auth-Message"))?;
    let ts: i64 = parts[4]
        .parse()
        .map_err(|_| ApiError::bad_request("bad timestamp in X-Auth-Message"))?;
    Ok((owner, ts))
}

async fn authorize_listing(state: &AppState, headers: &HeaderMap, owner: Address) -> ApiResult<()> {
    let (msg, sig) = header_parts(&headers)?;
    let (msg_owner, ts) = parse_listing_message(state, &msg)?;
    if msg_owner != owner {
        return Err(ApiError::unauthorized(
            "address in message != query address",
        ));
    }
    fresh(ts)?;
    let signer = signer_of(state, &msg, &sig).await?;
    if signer == owner {
        return Ok(());
    }
    let Some(presented) = super::lifecycle_auth::presented_delegation(headers)? else {
        return Err(ApiError::unauthorized("signer is not the owner"));
    };
    super::lifecycle_auth::authorize_listing_record(
        &state, &presented, signer, owner, "status", true, true,
    )
    .await?;
    Ok(())
}

pub(crate) async fn list(
    State(state): State<AppState>,
    Query(p): Query<OwnerParams>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let owner: Address = p
        .owner
        .parse()
        .map_err(|_| ApiError::bad_request("owner must be 0x-prefixed 20-byte hex"))?;
    authorize_listing(&state, &headers, owner).await?;
    let rows = state.delegations.list_by_owner(owner).await?;
    let cutoffs = state.delegations.kind_cutoffs(owner).await?;
    let states = delegation_states(rows, now_unix(), &cutoffs);
    Ok(Json(json!({
        "owner": format!("{owner:#x}"),
        "delegations": states,
    })))
}

fn parse_revoke_message(state: &AppState, msg: &str) -> ApiResult<(Address, B256, i64)> {
    let parts: Vec<&str> = msg.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "0GDelegationRevoke" {
        return Err(ApiError::bad_request(
            "X-Auth-Message must be \"0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<ts>\"",
        ));
    }
    network_matches(state, parts[1], parts[2])?;
    let owner: Address = parts[3]
        .parse()
        .map_err(|_| ApiError::bad_request("bad owner in X-Auth-Message"))?;
    let id: B256 = parts[4]
        .parse()
        .map_err(|_| ApiError::bad_request("bad id in X-Auth-Message"))?;
    let ts: i64 = parts[5]
        .parse()
        .map_err(|_| ApiError::bad_request("bad timestamp in X-Auth-Message"))?;
    Ok((owner, id, ts))
}

pub(crate) async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let (msg, sig) = header_parts(&headers)?;
    let (msg_owner, msg_id, ts) = parse_revoke_message(&state, &msg)?;
    fresh(ts)?;
    let signer = signer_of(&state, &msg, &sig).await?;
    let owner: Address = req
        .owner
        .parse()
        .map_err(|_| ApiError::bad_request("owner must be 0x-prefixed 20-byte hex"))?;
    let id: B256 = req
        .id
        .parse()
        .map_err(|_| ApiError::bad_request("id must be 0x-prefixed 32-byte hex"))?;
    if msg_owner != owner || msg_id != id {
        return Err(ApiError::unauthorized(
            "owner or id in X-Auth-Message does not match the body",
        ));
    }
    if signer != owner {
        let Some(presented) = super::lifecycle_auth::presented_delegation(&headers)? else {
            return Err(ApiError::unauthorized(
                "revoking another record needs the owner's signature",
            ));
        };
        let record = &presented.record;
        attestor_shared::auth::delegation::verify_delegation_signature(
            record,
            &presented.signature,
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
        )
        .map_err(|e| {
            super::lifecycle_auth::delegation_refused(axum::http::StatusCode::UNAUTHORIZED, e)
        })?;
        if record.holder != signer {
            return Err(super::lifecycle_auth::delegation_refused(
                axum::http::StatusCode::UNAUTHORIZED,
                attestor_shared::auth::delegation::DelegationRefusal::SignerNotHolder,
            ));
        }
        if record.id != id || record.owner != owner {
            return Err(ApiError::unauthorized(
                "revoking another record needs the owner's signature",
            ));
        }
        if !state.deployments.list_by_owner(owner).await?.is_empty() {
            state
                .delegations
                .record_seen(record, &presented.signature, Utc::now())
                .await?;
        }
    }
    if state.delegations.get(owner, id).await?.is_none()
        && state.deployments.list_by_owner(owner).await?.is_empty()
    {
        return Err(ApiError::with_code(
            axum::http::StatusCode::FORBIDDEN,
            "owner_has_no_deployment",
            "the owner of this record has no deployment",
        ));
    }
    if matches!(
        state.delegations.revoke(id, owner, Utc::now()).await?,
        attestor_shared::auth::delegation_store::RecordInsert::Capped
    ) {
        return Err(ApiError::too_many(
            "too_many_records",
            format!("the owner already holds {} records", MAX_DELEGATION_RECORDS),
        ));
    }
    tracing::info!(?id, %owner, "delegation revoked");
    Ok(Json(
        json!({"ok": true, "id": format!("{id:#x}"), "revoked": true}),
    ))
}

pub(crate) async fn revoke_all(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RevokeAllRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let (msg, sig) = header_parts(&headers)?;
    let parts: Vec<&str> = msg.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "0GDelegationRevokeAll" {
        return Err(ApiError::bad_request(
            "X-Auth-Message must be \"0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<ts>\"",
        ));
    }
    network_matches(&state, parts[1], parts[2])?;
    let owner: Address = req
        .owner
        .parse()
        .map_err(|_| ApiError::bad_request("owner must be 0x-prefixed 20-byte hex"))?;
    if parts[3].parse::<Address>().map(|a| a == owner) != Ok(true) {
        return Err(ApiError::unauthorized("address in message != body owner"));
    }
    let kind = parts[4];
    if kind != attestor_shared::auth::delegation::KIND_SESSION
        && kind != attestor_shared::auth::delegation::KIND_OPERATOR
    {
        return Err(ApiError::bad_request(
            "kind in X-Auth-Message must be \"session\" or \"operator\"",
        ));
    }
    if kind != req.kind {
        return Err(ApiError::unauthorized(
            "kind in X-Auth-Message != body kind",
        ));
    }
    let ts: i64 = parts[5]
        .parse()
        .map_err(|_| ApiError::bad_request("bad timestamp in X-Auth-Message"))?;
    fresh(ts)?;
    let signer = signer_of(&state, &msg, &sig).await?;
    if signer != owner {
        return Err(ApiError::unauthorized(
            "revoking a kind of record needs the owner's signature",
        ));
    }
    if state
        .delegations
        .last_revoke_all_request(owner, kind)
        .await?
        .is_some_and(|last| ts <= last)
    {
        return Err(ApiError::unauthorized(format!(
            "this {kind} revocation request was already accepted; sign a fresh one"
        )));
    }
    state
        .delegations
        .record_revoke_all_request(owner, kind, ts)
        .await?;
    let cutoff = now_unix();
    match kind {
        attestor_shared::auth::delegation::KIND_OPERATOR => {
            state.delegations.set_operator_cutoff(owner, cutoff).await?;
        }
        _ => {
            state.delegations.set_session_cutoff(owner, cutoff).await?;
        }
    }
    state
        .delegations
        .revoke_of_kind(owner, kind, Utc::now())
        .await?;
    tracing::info!(%owner, kind, cutoff, "every record of this kind issued before the cutoff is refused");
    Ok(Json(
        json!({"ok": true, "owner": format!("{owner:#x}"), "kind": kind, "cutoff": cutoff}),
    ))
}

pub(crate) async fn revoked(
    State(state): State<AppState>,
    Query(p): Query<RevokedParams>,
) -> ApiResult<Json<serde_json::Value>> {
    let owner: Address = p
        .owner
        .parse()
        .map_err(|_| ApiError::bad_request("owner must be 0x-prefixed 20-byte hex"))?;
    let since: i64 = p
        .since
        .parse()
        .map_err(|_| ApiError::bad_request("since must be a unix timestamp"))?;
    let (ids, session_cutoff, operator_cutoff) =
        state.delegations.revocations(owner, since).await?;
    let mut out = json!({
        "owner": format!("{owner:#x}"),
        "revoked": ids.iter().map(|id| format!("{id:#x}")).collect::<Vec<_>>(),
        "session_cutoff": session_cutoff,
        "operator_cutoff": operator_cutoff,
    });
    if let Some(seal) = p.seal {
        let seal_id: SealId = seal
            .parse()
            .map_err(|_| ApiError::bad_request("seal must be 0x-prefixed 32-byte hex"))?;
        let owner_since = attestor_shared::credentials_repo::epoch_time_backfilled(
            state.chain.as_ref(),
            state.credentials.as_ref(),
            seal_id,
        )
        .await;
        out["owner_since"] = match owner_since {
            Ok(at) => json!(at),
            Err(e) => {
                tracing::warn!(seal_id = ?seal_id, error = %e, "the transfer block time is unreadable");
                serde_json::Value::Null
            }
        };
    }
    out["as_of"] = json!(now_unix());
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct RevokedParams {
    pub owner: String,
    pub since: String,
    #[serde(default)]
    pub seal: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;
    use alloy::primitives::{B256, U256};
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::delegation::{DelegationWire, SESSION_PRESET};
    use attestor_shared::auth::delegation_store::in_memory;
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain, MockSandbox,
    };
    use attestor_shared::{Config, Deployment, SealId, StageStatus};
    use axum::http::HeaderValue;
    use base64::Engine as _;
    use chrono::Utc;
    use std::sync::Arc;

    fn test_config() -> Config {
        Config {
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
            reputation_registry_addr: None,
            verified_feedback_addr: None,
            feedback_batcher_addr: None,
            standard_clone_authorizer_addr: None,
            tee_data_verifier_addr: None,
            clone_gate_addr: None,
            console_enabled: true,
            console_origins: vec![],
            secret_env_enabled: false,
            cli_latest: String::new(),
            cli_notes: String::new(),
            releases_file: String::new(),
            frameworks: vec![attestor_shared::Framework {
                name: "0g-harness".into(),
                image: None,
            }],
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
        }
    }

    fn record(
        owner: &PrivateKeySigner,
        holder: &PrivateKeySigner,
        kind: &str,
        permissions: Vec<String>,
        issued_at: i64,
        id: [u8; 32],
    ) -> DelegationWire {
        DelegationWire {
            owner: owner.address(),
            holder: holder.address(),
            kind: kind.into(),
            agents: vec![],
            permissions,
            expires_at: if kind == "session" {
                issued_at + 86_400
            } else {
                0
            },
            issued_at,
            id: B256::from(id),
        }
    }

    fn delegation_signature(record: &DelegationWire, owner: &PrivateKeySigner) -> Vec<u8> {
        let digest = record.signing_hash(1, Address::ZERO).unwrap();
        owner.sign_hash_sync(&digest).unwrap().into()
    }

    fn owner_fixture() -> &'static alloy::primitives::Address {
        static OWNER: std::sync::OnceLock<alloy::primitives::Address> = std::sync::OnceLock::new();
        OWNER.get_or_init(|| key_from(&owner_fixture_priv()).address())
    }

    fn owner_fixture_priv() -> &'static [u8; 32] {
        static PRIV: [u8; 32] = [0x5f; 32];
        &PRIV
    }

    fn key_from(priv_bytes: &[u8; 32]) -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::from(*priv_bytes)).unwrap()
    }

    fn state_with(
        delegations: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
    ) -> AppState {
        state_with_owner(delegations, &Address::repeat_byte(9))
    }

    fn state_with_owner(
        delegations: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
        owner: &Address,
    ) -> AppState {
        let now = Utc::now();
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        repo.seed(Deployment {
            seal_id: SealId::repeat_byte(1),
            agent_seal_addr: Address::repeat_byte(3),
            owner: *owner,
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: attestor_shared::DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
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
        AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: test_config(),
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
        }
    }

    fn signed_headers(
        signer: &PrivateKeySigner,
        msg: &str,
        record: Option<(&DelegationWire, &PrivateKeySigner)>,
    ) -> HeaderMap {
        let sig: Vec<u8> = signer
            .sign_hash_sync(&B256::from(eip191_digest(msg.as_bytes())))
            .unwrap()
            .into();
        let mut h = HeaderMap::new();
        h.insert("X-Auth-Message", HeaderValue::from_str(msg).unwrap());
        h.insert(
            "X-Auth-Signature",
            HeaderValue::from_str(&format!("0x{}", hex::encode(sig))).unwrap(),
        );
        if let Some((record, owner)) = record {
            h.insert(
                "X-Delegation-Record",
                base64::engine::general_purpose::STANDARD
                    .encode(serde_json::to_vec(record).unwrap())
                    .parse()
                    .unwrap(),
            );
            h.insert(
                "X-Delegation-Signature",
                format!("0x{}", hex::encode(delegation_signature(record, owner)))
                    .parse()
                    .unwrap(),
            );
        }
        h
    }

    fn register_body(record: &DelegationWire, signature: &[u8]) -> RegisterRequest {
        RegisterRequest {
            record: serde_json::value::RawValue::from_string(
                serde_json::to_string(record).unwrap(),
            )
            .unwrap(),
            signature: format!("0x{}", hex::encode(signature)),
        }
    }

    async fn register_one(
        state: &AppState,
        record: &DelegationWire,
        signature: &[u8],
    ) -> ApiResult<Json<serde_json::Value>> {
        register(
            State(state.clone()),
            HeaderMap::new(),
            Json(register_body(record, signature)),
        )
        .await
    }

    #[tokio::test]
    async fn a_record_with_a_repeated_key_is_refused_at_registration() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x24u8; 32],
        );
        let sig = delegation_signature(&rec, &owner);
        let base = serde_json::to_string(&rec).unwrap();
        let sig_hex = format!("0x{}", hex::encode(sig));
        let raw = format!(
            "{{\"record\":{},\"agents\":[]}},\"signature\":\"{}\"}}",
            base.strip_suffix('}').unwrap(),
            sig_hex
        );
        let req: RegisterRequest = serde_json::from_str(&raw)
            .expect("the register body deserializes before the strict parse");
        let err = register(State(state), HeaderMap::new(), Json(req))
            .await
            .err()
            .expect("a repeated key never reaches the store");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn registration_where_the_owner_is_not_the_live_owner_is_named() {
        let delegations = in_memory();
        let mut state = state_with_owner(delegations.clone(), owner_fixture());
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id: SealId::repeat_byte(2),
            agent_seal_addr: Address::repeat_byte(3),
            owner: *owner_fixture(),
            agent_id: Some(U256::from(1u64)),
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: attestor_shared::DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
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
        state.deployments = repo;
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = DelegationWire {
            agents: vec![format!("{:#x}", SealId::repeat_byte(2))],
            ..record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                Utc::now().timestamp(),
                [0x25u8; 32],
            )
        };
        let err = register_one(&state, &rec, &delegation_signature(&rec, &owner))
            .await
            .err()
            .expect("a record whose owner is not the live owner registers nothing");
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(err.code, "owner_not_live_owner", "{}", err.message);
    }

    #[tokio::test]
    async fn an_array_record_with_the_owners_signature_is_refused_at_registration() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x26u8; 32],
        );
        let sig = delegation_signature(&rec, &owner);
        let array = serde_json::json!([
            rec.owner,
            rec.holder,
            rec.kind,
            rec.agents,
            rec.permissions,
            rec.expires_at,
            rec.issued_at,
            format!("{:#x}", rec.id),
        ]);
        let req = RegisterRequest {
            record: serde_json::value::RawValue::from_string(array.to_string()).unwrap(),
            signature: format!("0x{}", hex::encode(&sig)),
        };
        let err = register(
            axum::extract::State(state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("only a JSON object is a record, whatever the signature");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn a_recovery_byte_outside_27_28_0_1_is_malformed_at_registration() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x27u8; 32],
        );
        let sig = delegation_signature(&rec, &owner);
        let mut v37 = sig.clone();
        v37[64] = 37;
        let err = register_one(&state, &rec, &v37)
            .await
            .err()
            .expect("a recovery byte of 37 is no signature");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn a_high_s_signature_is_not_owner_signed_at_registration() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x28u8; 32],
        );
        let sig = delegation_signature(&rec, &owner);
        let n = alloy::primitives::U256::from_str_radix(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            16,
        )
        .unwrap();
        let mut high = sig.clone();
        let s = alloy::primitives::U256::from_be_slice(&sig[32..64]);
        let flipped = n - s;
        high[32..64].copy_from_slice(&flipped.to_be_bytes::<32>());
        high[64] = match sig[64] {
            27 => 28,
            _ => 27,
        };
        let err = register_one(&state, &rec, &high)
            .await
            .err()
            .expect("the n-minus-s twin is not accepted");
        assert_eq!(err.code, "not_owner_signed", "{}", err.message);
    }

    #[tokio::test]
    async fn the_owner_registers_a_record_and_the_same_id_answers_the_same_row() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x21u8; 32],
        );
        let sig = delegation_signature(&rec, &owner);
        let first = register_one(&state, &rec, &sig).await.unwrap().0;
        assert_eq!(first["id"], format!("{:#x}", rec.id));
        assert_eq!(first["state"], "active");
        let second = register_one(&state, &rec, &sig).await.unwrap().0;
        assert_eq!(first, second, "re-registration answers the same stored row");
        assert_eq!(
            delegations
                .list_by_owner(owner.address())
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn a_record_signed_by_a_non_owner_is_refused() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let other = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x22u8; 32],
        );
        let forgery = delegation_signature(&rec, &other);
        let err = register_one(&state, &rec, &forgery).await.err().unwrap();
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(err.code, "not_owner_signed", "{}", err.message);
    }

    #[tokio::test]
    async fn the_registration_rules_answer_their_name_in_the_error_code() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let beyond = DelegationWire {
            expires_at: Utc::now().timestamp()
                + attestor_shared::auth::delegation::SESSION_MAX_SECONDS
                + 100,
            ..record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                Utc::now().timestamp(),
                [0x33u8; 32],
            )
        };
        let err = register_one(&state, &beyond, &delegation_signature(&beyond, &owner))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            err.code, "session_expires_beyond_seven_days",
            "{}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_recovery_byte_outside_27_28_0_1_is_malformed_on_the_revoke_path() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x36u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        let mut sig: Vec<u8> = owner
            .sign_hash_sync(&B256::from(eip191_digest(msg.as_bytes())))
            .unwrap()
            .into();
        sig[64] = 37;
        let mut headers = signed_headers(&owner, &msg, None);
        headers.insert(
            "X-Auth-Signature",
            format!("0x{}", hex::encode(&sig)).parse().unwrap(),
        );
        let err = revoke(
            State(state.clone()),
            headers,
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .err()
        .expect("a recovery byte of 37 is no signature");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn a_high_s_signature_is_not_owner_signed_on_the_revoke_path() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x37u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        let sig: Vec<u8> = owner
            .sign_hash_sync(&B256::from(eip191_digest(msg.as_bytes())))
            .unwrap()
            .into();
        let n = alloy::primitives::U256::from_str_radix(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            16,
        )
        .unwrap();
        let s = alloy::primitives::U256::from_be_slice(&sig[32..64]);
        let mut high = sig.clone();
        high[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
        high[64] = match sig[64] {
            27 => 28,
            _ => 27,
        };
        let mut headers = signed_headers(&owner, &msg, None);
        headers.insert(
            "X-Auth-Signature",
            format!("0x{}", hex::encode(&high)).parse().unwrap(),
        );
        let err = revoke(
            State(state.clone()),
            headers,
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .err()
        .expect("the n-minus-s twin is not the owner's signature");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "not_owner_signed", "{}", err.message);
    }

    #[tokio::test]
    async fn a_holder_revoking_with_a_forged_record_is_named_not_owner_signed() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let forger = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x34u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        let err = revoke(
            State(state.clone()),
            signed_headers(&holder, &msg, Some((&rec, &forger))),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "not_owner_signed", "{}", err.message);
    }

    #[tokio::test]
    async fn a_holder_revoke_signed_by_another_key_is_named_signer_not_holder() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let intruder = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x35u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        let err = revoke(
            State(state),
            signed_headers(&intruder, &msg, Some((&rec, &owner))),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .err()
        .expect("another key revokes nothing");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "signer_not_holder", "{}", err.message);
    }

    #[tokio::test]
    async fn an_operator_record_without_agents_or_outside_the_operator_set_is_refused() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let empty_agents = DelegationWire {
            agents: vec![],
            ..record(
                &owner,
                &holder,
                "operator",
                vec!["status".into()],
                Utc::now().timestamp(),
                [0x23u8; 32],
            )
        };
        let err = register_one(
            &state,
            &empty_agents,
            &delegation_signature(&empty_agents, &owner),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        let outside_set = record(
            &owner,
            &holder,
            "operator",
            vec!["status".into(), "credentials".into()],
            Utc::now().timestamp(),
            [0x24u8; 32],
        );
        let err = register_one(
            &state,
            &outside_set,
            &delegation_signature(&outside_set, &owner),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_session_record_beyond_seven_days_or_issued_in_the_future_is_refused() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        let beyond = DelegationWire {
            expires_at: now + 604_801,
            ..record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [0x25u8; 32],
            )
        };
        let err = register_one(&state, &beyond, &delegation_signature(&beyond, &owner))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        let future = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            now + 400,
            [0x26u8; 32],
        );
        let err = register_one(&state, &future, &delegation_signature(&future, &owner))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn an_owner_with_no_deployment_cannot_register_an_agent_less_session_record() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x27u8; 32],
        );
        let err = register_one(&state, &rec, &delegation_signature(&rec, &owner))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(
            err.code, "owner_has_no_deployment",
            "the SDK keeps a first-time owner's login when it sees this code"
        );
    }

    #[tokio::test]
    async fn a_listed_agent_the_owner_does_not_own_is_refused() {
        let delegations = in_memory();
        let state = state_with(delegations);
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = DelegationWire {
            agents: vec![format!("{:#x}", SealId::repeat_byte(1))],
            ..record(
                &owner,
                &holder,
                "operator",
                vec!["status".into()],
                Utc::now().timestamp(),
                [0x28u8; 32],
            )
        };
        let err = register_one(&state, &rec, &delegation_signature(&rec, &owner))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn an_expired_record_is_refused_at_registration() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        let expired = DelegationWire {
            expires_at: now - 1,
            agents: vec![format!("{:#x}", SealId::repeat_byte(1))],
            ..record(
                &owner,
                &holder,
                "operator",
                vec!["status".into()],
                now - 100,
                [0x33u8; 32],
            )
        };
        let err = register_one(&state, &expired, &delegation_signature(&expired, &owner))
            .await
            .err()
            .expect("an expired record registers nothing");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert!(delegations
            .list_by_owner(owner.address())
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn an_operators_agent_list_beyond_64_or_with_duplicates_is_refused_at_registration() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        let mut long = record(
            &owner,
            &holder,
            "operator",
            vec!["status".into()],
            now,
            [0x34u8; 32],
        );
        long.agents = (0..65)
            .map(|n| format!("{:#x}", B256::from([n; 32])))
            .collect();
        let err = register_one(&state, &long, &delegation_signature(&long, &owner))
            .await
            .err()
            .expect("65 agents register nothing");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        let mut duplicated = record(
            &owner,
            &holder,
            "operator",
            vec!["status".into()],
            now,
            [0x35u8; 32],
        );
        duplicated.agents = vec![
            format!("{:#x}", SealId::repeat_byte(1)),
            format!("{:#x}", SealId::repeat_byte(1)),
        ];
        let err = register_one(
            &state,
            &duplicated,
            &delegation_signature(&duplicated, &owner),
        )
        .await
        .err()
        .expect("a duplicated agent registers nothing");
        assert_eq!(
            err.status,
            axum::http::StatusCode::BAD_REQUEST,
            "the duplicate is refused before the agent list is resolved"
        );
    }

    #[tokio::test]
    async fn the_500_cap_counts_every_stored_row_expired_and_revoked_included() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        for n in 0..MAX_DELEGATION_RECORDS {
            let row = record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [(n % 256) as u8; 32],
            );
            let mut id = row.id;
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            let row = DelegationWire { id, ..row };
            delegations
                .record_seen(&row, &delegation_signature(&row, &owner), Utc::now())
                .await
                .unwrap();
            if n % 2 == 0 {
                delegations
                    .revoke(row.id, owner.address(), Utc::now())
                    .await
                    .unwrap();
            }
        }
        let one_too_many = DelegationWire {
            id: B256::repeat_byte(0x98),
            ..record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [0x98u8; 32],
            )
        };
        let err = register_one(
            &state,
            &one_too_many,
            &delegation_signature(&one_too_many, &owner),
        )
        .await
        .err()
        .expect("250 revoked rows still count toward the cap");
        assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
    }

    #[tokio::test]
    async fn a_listing_message_that_names_the_attestor_s_network_is_the_only_one_accepted() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x81u8; 32],
        );
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            now
        );
        let resp = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&owner, &msg, None),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            resp["delegations"].as_array().unwrap().len(),
            1,
            "the message that names this chain and contract lists"
        );
        let other_chain = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id + 999,
            state.cfg.agentic_id_addr,
            owner.address(),
            now
        );
        let err = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&owner, &other_chain, None),
        )
        .await
        .err()
        .expect("a message bound to another chain is refused");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        let other_contract = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            PrivateKeySigner::random().address(),
            owner.address(),
            now
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&owner, &other_contract, None),
        )
        .await
        .err()
        .expect("a message bound to another contract is refused");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_revoke_message_that_names_the_attestor_s_network_is_the_only_one_accepted() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x82u8; 32],
        );
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            now
        );
        revoke(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .expect("the message that names this chain and contract revokes");
        assert!(
            delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        let second = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x83u8; 32],
        );
        delegations
            .record_seen(&second, &delegation_signature(&second, &owner), Utc::now())
            .await
            .unwrap();
        let other_chain = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id + 999,
            state.cfg.agentic_id_addr,
            owner.address(),
            second.id,
            now
        );
        let err = revoke(
            State(state),
            signed_headers(&owner, &other_chain, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", second.id),
            }),
        )
        .await
        .err()
        .expect("a revoke message bound to another chain is refused");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_stored_record_at_the_row_cap_is_revocable() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        for n in 0..MAX_DELEGATION_RECORDS - 1 {
            let row = record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [(n % 256) as u8; 32],
            );
            let mut id = row.id;
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            let row = DelegationWire { id, ..row };
            delegations
                .record_seen(&row, &delegation_signature(&row, &owner), Utc::now())
                .await
                .unwrap();
        }
        let rec = DelegationWire {
            agents: vec![format!("{:#x}", SealId::repeat_byte(1))],
            ..record(
                &owner,
                &holder,
                "operator",
                vec!["status".into()],
                now,
                [0x61u8; 32],
            )
        };
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        assert_eq!(
            delegations.list_by_owner(rec.owner).await.unwrap().len(),
            MAX_DELEGATION_RECORDS
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .expect("revoking a stored record at the cap stores no new row");
        assert!(
            delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
    }

    #[tokio::test]
    async fn the_501st_active_record_is_refused_with_429_too_many_records() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        for n in 0..MAX_DELEGATION_RECORDS {
            let row = record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [(n % 256) as u8; 32],
            );
            let mut id = row.id;
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            let row = DelegationWire { id, ..row };
            delegations
                .record_seen(&row, &delegation_signature(&row, &owner), Utc::now())
                .await
                .unwrap();
        }
        let one_too_many = DelegationWire {
            id: B256::repeat_byte(0x99),
            ..record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [0x99u8; 32],
            )
        };
        let err = register_one(
            &state,
            &one_too_many,
            &delegation_signature(&one_too_many, &owner),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
    }

    #[tokio::test]
    async fn the_owner_lists_their_records_with_states() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let active = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [1u8; 32],
        );
        delegations
            .record_seen(&active, &delegation_signature(&active, &owner), Utc::now())
            .await
            .unwrap();
        let old = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp() - 2 * 86_400,
            [2u8; 32],
        );
        delegations
            .record_seen(&old, &delegation_signature(&old, &owner), Utc::now())
            .await
            .unwrap();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let resp = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&owner, &msg, None),
        )
        .await
        .unwrap()
        .0;
        let rows = resp["delegations"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let old_row = rows
            .iter()
            .find(|r| r["id"] == format!("{:#x}", B256::from([2u8; 32])))
            .unwrap()
            .clone();
        let active_row = rows
            .iter()
            .find(|r| r["id"] == format!("{:#x}", B256::from([1u8; 32])))
            .unwrap()
            .clone();
        assert_eq!(old_row["state"], "expired");
        assert_eq!(active_row["state"], "active");
        assert_eq!(active_row["holder"], format!("{:#x}", holder.address()));
        assert_eq!(active_row["first_seen"], active_row["last_seen"]);
    }

    #[tokio::test]
    async fn a_holder_with_status_lists_the_owner_s_records() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [3u8; 32],
        );
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let resp = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(resp["delegations"].as_array().unwrap().len(), 1);
        delegations
            .revoke(rec.id, owner.address(), Utc::now())
            .await
            .unwrap();
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("the same record, once revoked, is refused");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "revoked");
    }

    fn state_whose_only_agent_is_held_by(
        delegations: std::sync::Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
        owner: &PrivateKeySigner,
        holder: &PrivateKeySigner,
    ) -> AppState {
        let base = state_with(delegations);
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id: SealId::repeat_byte(1),
            agent_seal_addr: holder.address(),
            owner: owner.address(),
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: attestor_shared::DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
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
        AppState {
            deployments: repo,
            ..base
        }
    }

    #[tokio::test]
    async fn a_record_revoked_by_id_does_not_read_the_delegation_list() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [4u8; 32],
        );
        let state = state_with_owner(delegations.clone(), &owner.address());
        delegations
            .revoke(rec.id, owner.address(), Utc::now())
            .await
            .unwrap();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("a revoked record does not read the delegation list");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "revoked");
    }

    #[tokio::test]
    async fn a_session_cutoff_stops_a_revoked_key_from_reading_the_delegation_list() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [5u8; 32],
        );
        let state = state_with_owner(delegations.clone(), &owner.address());
        delegations
            .set_session_cutoff(owner.address(), Utc::now().timestamp() + 1)
            .await
            .unwrap();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("a record issued before the session cutoff does not read the delegation list");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "revoked");
    }

    #[tokio::test]
    async fn a_record_held_by_the_owner_s_agent_seal_cannot_read_the_delegation_list() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [6u8; 32],
        );
        let state = state_whose_only_agent_is_held_by(delegations.clone(), &owner, &holder);
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("the agentSeal of the owner's agent does not read the delegation list by record");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "holder_is_agent_seal");
        assert!(
            delegations.get(rec.owner, rec.id).await.unwrap().is_none(),
            "the refused record is not stored"
        );
    }

    #[tokio::test]
    async fn a_record_revoked_and_without_the_route_permission_is_named_revoked() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["logs".into()],
            Utc::now().timestamp(),
            [7u8; 32],
        );
        delegations
            .revoke(rec.id, owner.address(), Utc::now())
            .await
            .unwrap();
        let state = state_with(delegations);
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("the record is refused");
        assert_eq!(err.code, "revoked", "{}", err.message);
    }

    #[tokio::test]
    async fn a_non_base64_record_header_on_the_listing_is_refused_as_malformed_record() {
        let delegations = in_memory();
        let state = state_with(delegations);
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let mut headers = signed_headers(&holder, &msg, None);
        headers.insert(
            "X-Delegation-Record",
            HeaderValue::from_static("!!!not-base64!!!"),
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            headers,
        )
        .await
        .err()
        .expect("a non-base64 record header is refused");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn an_empty_record_header_on_the_listing_is_refused_as_malformed_record() {
        let delegations = in_memory();
        let state = state_with(delegations);
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let mut headers = signed_headers(&holder, &msg, None);
        headers.insert("X-Delegation-Record", HeaderValue::from_static(""));
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            headers,
        )
        .await
        .err()
        .expect("a present but empty record header is refused");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn a_record_header_outside_visible_ascii_is_refused_as_malformed_record() {
        let delegations = in_memory();
        let state = state_with(delegations);
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let mut headers = signed_headers(&holder, &msg, None);
        headers.insert(
            "X-Delegation-Record",
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        let err = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            headers,
        )
        .await
        .err()
        .expect("a record header outside visible ASCII is refused");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn an_unparseable_registration_record_is_refused_as_malformed_record() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        let mut duplicated = record(
            &owner,
            &holder,
            "operator",
            vec!["status".into()],
            now,
            [0x51u8; 32],
        );
        duplicated.agents = vec![
            format!("{:#x}", SealId::repeat_byte(1)),
            format!("{:#x}", SealId::repeat_byte(1)),
        ];
        let err = register_one(
            &state,
            &duplicated,
            &delegation_signature(&duplicated, &owner),
        )
        .await
        .err()
        .expect("a record the parser refuses registers nothing");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            err.code, "malformed_record",
            "the refusal names the parser: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_forged_operator_record_is_named_not_owner_signed_before_its_kind() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "operator",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x52u8; 32],
        );
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &PrivateKeySigner::random()))),
        )
        .await
        .err()
        .expect("a forged record is refused");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert!(
            err.message.contains("not_owner_signed"),
            "the signature is verified before the kind: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_holder_s_session_record_lists_and_is_stored_below_the_cap() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x53u8; 32],
        );
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let resp = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .unwrap()
        .0;
        let rows = resp["delegations"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "the stored record lists itself");
        assert_eq!(rows[0]["id"], format!("{:#x}", rec.id));
        assert!(
            delegations.get(rec.owner, rec.id).await.unwrap().is_some(),
            "a record first seen on the delegation listing is stored"
        );
    }

    #[tokio::test]
    async fn a_holder_listing_beyond_the_row_cap_answers_429() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        for n in 0..MAX_DELEGATION_RECORDS {
            let row = record(
                &owner,
                &holder,
                "session",
                vec!["status".into()],
                now,
                [(n % 256) as u8; 32],
            );
            let mut id = row.id;
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            let row = DelegationWire { id, ..row };
            delegations
                .record_seen(&row, &delegation_signature(&row, &owner), Utc::now())
                .await
                .unwrap();
        }
        let one_too_many = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            now,
            [0x54u8; 32],
        );
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&one_too_many, &owner))),
        )
        .await
        .err()
        .expect("a record past the cap cannot act");
        assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
        assert!(delegations
            .get(one_too_many.owner, one_too_many.id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_session_record_of_an_owner_without_deployments_lists_without_storing() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x55u8; 32],
        );
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let resp = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(resp["delegations"].as_array().unwrap().len(), 0);
        assert!(
            delegations.get(rec.owner, rec.id).await.unwrap().is_none(),
            "no row can be stored for an owner without a deployment"
        );
    }

    #[tokio::test]
    async fn an_operator_record_with_status_cannot_list_the_delegations() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let mut rec = record(
            &owner,
            &holder,
            "operator",
            vec!["status".into()],
            Utc::now().timestamp(),
            [13u8; 32],
        );
        rec.agents = vec![format!("{:#x}", B256::from([13u8; 32]))];
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("only a session record lists the delegations");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "session_record_required", "{}", err.message);
    }

    #[tokio::test]
    async fn a_holder_without_status_cannot_list() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["settings".into()],
            Utc::now().timestamp(),
            [4u8; 32],
        );
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = list(
            State(state.clone()),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
        )
        .await
        .err()
        .expect("the record must carry status");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_owner_and_the_record_s_own_holder_revoke_it() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [5u8; 32],
        );
        let body = RevokeRequest {
            owner: format!("{:#x}", owner.address()),
            id: format!("{:#x}", rec.id),
        };
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: body.owner.clone(),
                id: body.id.clone(),
            }),
        )
        .await
        .expect("the owner revokes");
        assert!(
            delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        let second = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [6u8; 32],
        );
        delegations
            .record_seen(&second, &delegation_signature(&second, &owner), Utc::now())
            .await
            .unwrap();
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            second.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state.clone()),
            signed_headers(&holder, &msg, Some((&second, &owner))),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", second.id),
            }),
        )
        .await
        .expect("a holder revokes itself with its own record presented");
        assert!(
            delegations
                .get(second.owner, second.id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
    }

    #[tokio::test]
    async fn a_holder_cannot_revoke_another_record() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder_a = PrivateKeySigner::random();
        let holder_b = PrivateKeySigner::random();
        let rec_a = record(
            &owner,
            &holder_a,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [7u8; 32],
        );
        delegations
            .record_seen(&rec_a, &delegation_signature(&rec_a, &owner), Utc::now())
            .await
            .unwrap();
        let rec_b = record(
            &owner,
            &holder_b,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [8u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec_a.id,
            Utc::now().timestamp()
        );
        let err = revoke(
            State(state.clone()),
            signed_headers(&holder_b, &msg, Some((&rec_b, &owner))),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec_a.id),
            }),
        )
        .await
        .err()
        .expect("revoking another record needs the owner");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        assert!(
            !delegations
                .get(rec_a.owner, rec_a.id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
    }

    #[tokio::test]
    async fn sign_out_everywhere_refuses_older_session_records_including_unseen() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let before = Utc::now().timestamp() - 1_000;
        let older = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            before,
            [9u8; 32],
        );
        delegations
            .record_seen(&older, &delegation_signature(&older, &owner), Utc::now())
            .await
            .unwrap();
        let msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:session:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let resp = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "session".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        let cutoff = resp["cutoff"].as_i64().unwrap();
        assert!(cutoff >= before, "the cutoff is the call's time");
        assert!(
            delegations
                .is_revoked(owner.address(), "session", older.issued_at, older.id)
                .await
                .unwrap(),
            "the seen older session record is refused"
        );
        assert!(
            delegations
                .is_revoked(
                    owner.address(),
                    "session",
                    cutoff - 5,
                    B256::repeat_byte(0xfe)
                )
                .await
                .unwrap(),
            "an unseen session record issued before the cutoff would be refused"
        );
        assert!(
            !delegations
                .is_revoked(
                    owner.address(),
                    "session",
                    cutoff + 5,
                    B256::repeat_byte(0xff)
                )
                .await
                .unwrap(),
            "a session record issued after the cutoff is accepted"
        );
        let (ids, stored_cutoff, _) = delegations.revocations(owner.address(), 0).await.unwrap();
        assert_eq!(stored_cutoff, Some(cutoff));
        assert_eq!(
            ids,
            vec![older.id],
            "the cutoff refuses unseen records and the seen ones are revoked by id"
        );
    }

    #[tokio::test]
    async fn the_same_id_under_two_owners_is_scoped_to_its_owner() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let b = key_from(&owner_fixture_priv());
        let m = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        let squatted = record(
            &m,
            &holder,
            "session",
            vec!["status".into()],
            now,
            [0x41u8; 32],
        );
        delegations
            .record_seen(&squatted, &delegation_signature(&squatted, &m), Utc::now())
            .await
            .unwrap();
        let real = record(
            &b,
            &holder,
            "session",
            vec!["status".into()],
            now,
            [0x41u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            b.address(),
            real.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state),
            signed_headers(&b, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", b.address()),
                id: format!("{:#x}", real.id),
            }),
        )
        .await
        .expect("the squatted row under another owner never stops the owner's revoke");
        assert!(
            delegations
                .is_revoked(b.address(), "session", real.issued_at, real.id)
                .await
                .unwrap(),
            "the owner's revoked id is refused when its real record is presented"
        );
        assert!(
            !delegations
                .is_revoked(m.address(), "session", squatted.issued_at, squatted.id)
                .await
                .unwrap(),
            "the other owner's row with the same id is untouched"
        );
        let (b_ids, _, _) = delegations.revocations(b.address(), 0).await.unwrap();
        assert_eq!(b_ids, vec![real.id]);
        let (m_ids, _, _) = delegations.revocations(m.address(), 0).await.unwrap();
        assert!(m_ids.is_empty(), "the squatter's feed stays empty");
    }

    #[tokio::test]
    async fn a_holder_revoke_stores_the_presented_record_before_revoking_it() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x32u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .expect("the holder revokes with the record presented");
        let stored = delegations
            .get(rec.owner, rec.id)
            .await
            .unwrap()
            .expect("stored");
        assert_eq!(stored.owner, owner.address());
        assert_eq!(stored.holder, holder.address());
        assert!(stored.revoked);
    }

    #[tokio::test]
    async fn an_owner_revoke_of_an_unseen_id_without_a_deployment_is_refused() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let id = B256::repeat_byte(0x52);
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            id,
            Utc::now().timestamp()
        );
        let err = revoke(
            State(state),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", id),
            }),
        )
        .await
        .err()
        .expect("a tombstone needs an owner who holds a deployment");
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(err.code, "owner_has_no_deployment");
        assert!(
            delegations
                .get(owner.address(), id)
                .await
                .unwrap()
                .is_none(),
            "no row is stored for the refusal"
        );
    }

    #[tokio::test]
    async fn a_tombstone_at_the_500_row_cap_is_refused_with_429() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        for n in 0..MAX_DELEGATION_RECORDS {
            let row = record(
                &owner,
                &holder,
                "operator",
                vec!["status".into()],
                now,
                [(n % 256) as u8; 32],
            );
            let mut id = row.id;
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            let row = DelegationWire { id, ..row };
            delegations
                .record_seen(&row, &delegation_signature(&row, &owner), Utc::now())
                .await
                .unwrap();
        }
        let id = B256::repeat_byte(0x53);
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            id,
            Utc::now().timestamp()
        );
        let err = revoke(
            State(state),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", id),
            }),
        )
        .await
        .err()
        .expect("a tombstone beyond 500 stored rows is refused");
        assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
        assert!(
            delegations
                .get(owner.address(), id)
                .await
                .unwrap()
                .is_none(),
            "the capped tombstone is not stored"
        );
    }

    #[tokio::test]
    async fn an_owner_revoke_of_an_unseen_id_stores_the_row_under_the_signer() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let id = B256::repeat_byte(0x41);
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            id,
            Utc::now().timestamp()
        );
        revoke(
            State(state),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", id),
            }),
        )
        .await
        .unwrap();
        let stored = delegations
            .get(owner.address(), id)
            .await
            .unwrap()
            .expect("a tombstone row");
        assert_eq!(stored.owner, owner.address());
        assert!(stored.revoked, "the unseen id is refused when seen later");
    }

    #[tokio::test]
    async fn sign_out_everywhere_is_owner_only() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [10u8; 32],
        );
        let msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:session:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let err = revoke_all(
            State(state.clone()),
            signed_headers(&holder, &msg, Some((&rec, &owner))),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "session".into(),
            }),
        )
        .await
        .err()
        .expect("only the owner signs out everywhere");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn registration_refuses_a_record_whose_holder_is_the_agent_seal_of_any_agent_the_owner_holds(
    ) {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let state = state_whose_only_agent_is_held_by(delegations.clone(), &owner, &holder);
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x92u8; 32],
        );
        let err = register_one(&state, &rec, &delegation_signature(&rec, &owner))
            .await
            .err()
            .expect("a record held by one of the owner's agentSeals registers nothing");
        assert_eq!(err.code, "holder_is_agent_seal");
        assert!(
            delegations.get(rec.owner, rec.id).await.unwrap().is_none(),
            "the refused record is not stored"
        );
    }

    #[tokio::test]
    async fn the_agentseal_holder_rule_is_named_before_revocation_or_permission() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let state = state_whose_only_agent_is_held_by(delegations.clone(), &owner, &holder);
        let now = Utc::now().timestamp();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["logs".into()],
            now,
            [0x93u8; 32],
        );
        delegations
            .revoke(rec.id, owner.address(), Utc::now())
            .await
            .unwrap();
        let presented = attestor_shared::auth::delegation::PresentedDelegation {
            record: rec.clone(),
            signature: delegation_signature(&rec, &owner),
        };
        let err = crate::routes::lifecycle_auth::authorize_listing_record(
            &state,
            &presented,
            holder.address(),
            owner.address(),
            "status",
            false,
            true,
        )
        .await
        .err()
        .expect("the record is refused");
        assert_eq!(
            err.code, "holder_is_agent_seal",
            "rule 3 is named even when the record is also revoked and lacks the permission: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_per_agent_route_refuses_a_record_held_by_the_agent_seal_of_another_agent_of_the_owner(
    ) {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let target_agent_seal = PrivateKeySigner::random();
        let other_agent_seal = PrivateKeySigner::random();
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let now = Utc::now();
        for (seal, agent_seal_addr) in [
            (SealId::repeat_byte(1), target_agent_seal.address()),
            (SealId::repeat_byte(2), other_agent_seal.address()),
        ] {
            repo.seed(Deployment {
                seal_id: seal,
                agent_seal_addr,
                owner: owner.address(),
                agent_id: None,
                agent_uri: String::new(),
                agent_card: serde_json::Value::Object(Default::default()),
                i_data: Vec::new(),
                framework: None,
                clone_params: None,
                phase: attestor_shared::DeploymentPhase::Deploying,
                storage_stage: StageStatus::NotStarted,
                mint_stage: StageStatus::NotStarted,
                container_stage: StageStatus::NotStarted,
                sandbox_id: None,
                provisioned_at: None,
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
        let state = AppState {
            deployments: repo.clone(),
            ..state_with(delegations)
        };
        let rec = record(
            &owner,
            &other_agent_seal,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [0x94u8; 32],
        );
        let presented = attestor_shared::auth::delegation::PresentedDelegation {
            record: rec.clone(),
            signature: delegation_signature(&rec, &owner),
        };
        let d = state
            .deployments
            .get(SealId::repeat_byte(1))
            .await
            .unwrap()
            .unwrap();
        let err = crate::routes::lifecycle_auth::presented_authorized(
            &state,
            &d,
            owner.address(),
            &presented,
            other_agent_seal.address(),
            attestor_shared::auth::delegation::Permission::Status,
        )
        .await
        .err()
        .expect("agent B's agentSeal cannot act on agent A");
        assert!(
            err.message.contains("holder_is_agent_seal"),
            "the refusal names the rule: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_replayed_sign_out_everywhere_request_is_refused_and_keeps_the_cutoff() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:session:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let body = RevokeAllRequest {
            owner: format!("{:#x}", owner.address()),
            kind: "session".into(),
        };
        let resp = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeAllRequest {
                owner: body.owner.clone(),
                kind: "session".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        let cutoff = resp["cutoff"].as_i64().unwrap();
        let err = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeAllRequest {
                owner: body.owner.clone(),
                kind: "session".into(),
            }),
        )
        .await
        .err()
        .expect("the same signed request must not sign the owner out again");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        let (_, stored, _) = delegations.revocations(owner.address(), 0).await.unwrap();
        assert_eq!(stored, Some(cutoff));
        let restarted = state_with(delegations.clone());
        let err = revoke_all(
            State(restarted),
            signed_headers(&owner, &msg, None),
            Json(body),
        )
        .await
        .err()
        .expect("a restarted attestor still refuses the request the first one accepted");
        assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
        let (_, stored, _) = delegations.revocations(owner.address(), 0).await.unwrap();
        assert_eq!(stored, Some(cutoff), "the cutoff does not move");
    }

    #[tokio::test]
    async fn a_fresh_sign_out_everywhere_request_with_a_later_timestamp_is_accepted() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let first_ts = Utc::now().timestamp();
        freeze_now(first_ts);
        let first_msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:session:{first_ts}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address()
        );
        let first_resp = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &first_msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "session".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(first_resp["cutoff"].as_i64().unwrap(), first_ts);
        let second_ts = first_ts + 1;
        freeze_now(second_ts);
        let second_msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:session:{second_ts}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address()
        );
        let resp = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &second_msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "session".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        freeze_now(0);
        assert_eq!(resp["cutoff"].as_i64().unwrap(), second_ts);
    }

    #[tokio::test]
    async fn an_operator_revoke_all_at_the_same_timestamp_as_a_session_revoke_all_is_accepted_and_each_replay_is_refused_by_kind(
    ) {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let ts = Utc::now().timestamp();
        freeze_now(ts);
        let session_msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:session:{ts}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address()
        );
        let operator_msg = format!(
            "0GDelegationRevokeAll:{}:{:#x}:{:#x}:operator:{ts}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address()
        );
        revoke_all(
            State(state.clone()),
            signed_headers(&owner, &session_msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "session".into(),
            }),
        )
        .await
        .unwrap();
        let operator_resp = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &operator_msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "operator".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(operator_resp["cutoff"].as_i64().unwrap(), ts);
        let (_, session_cutoff, operator_cutoff) =
            delegations.revocations(owner.address(), 0).await.unwrap();
        assert_eq!(session_cutoff, Some(ts));
        assert_eq!(operator_cutoff, Some(ts));
        let session_replay = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &session_msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "session".into(),
            }),
        )
        .await
        .err()
        .expect("a replayed session revoke-all is refused");
        assert_eq!(session_replay.status, axum::http::StatusCode::UNAUTHORIZED);
        assert!(session_replay.message.contains("session"));
        let operator_replay = revoke_all(
            State(state.clone()),
            signed_headers(&owner, &operator_msg, None),
            Json(RevokeAllRequest {
                owner: format!("{:#x}", owner.address()),
                kind: "operator".into(),
            }),
        )
        .await
        .err()
        .expect("a replayed operator revoke-all is refused");
        assert_eq!(operator_replay.status, axum::http::StatusCode::UNAUTHORIZED);
        assert!(operator_replay.message.contains("operator"));
        freeze_now(0);
    }

    #[tokio::test]
    async fn a_record_issued_before_its_kind_cutoff_is_revoked_in_the_listing() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let issued = Utc::now().timestamp();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            issued,
            [0x41u8; 32],
        );
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        let cutoff = issued + 1;
        delegations
            .set_session_cutoff(owner.address(), cutoff)
            .await
            .unwrap();
        let msg = format!(
            "0GDelegations:{}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            Utc::now().timestamp()
        );
        let out = list(
            State(state),
            Query(OwnerParams {
                owner: format!("{:#x}", owner.address()),
            }),
            signed_headers(&owner, &msg, None),
        )
        .await
        .unwrap()
        .0;
        let row = &out["delegations"][0];
        assert_eq!(
            row["state"],
            "revoked",
            "{}",
            serde_json::to_string(&row).unwrap()
        );
        assert_eq!(row["revoked"], true);
        assert_eq!(
            row["revoked_at"],
            serde_json::json!(chrono::DateTime::<Utc>::from_timestamp(cutoff, 0).unwrap())
        );
    }

    #[tokio::test]
    async fn registration_refuses_a_record_issued_before_its_kind_cutoff_as_revoked() {
        let delegations = in_memory();
        let state = state_with_owner(delegations.clone(), owner_fixture());
        let owner = key_from(&owner_fixture_priv());
        let holder = PrivateKeySigner::random();
        let issued = Utc::now().timestamp();
        let cutoff = issued + 1;
        delegations
            .set_session_cutoff(owner.address(), cutoff)
            .await
            .unwrap();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            issued,
            [0x42u8; 32],
        );
        let err = register_one(&state, &rec, &delegation_signature(&rec, &owner))
            .await
            .err()
            .expect("a cut-off record is refused at registration");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "revoked", "{}", err.message);
        assert!(
            delegations.get(rec.owner, rec.id).await.unwrap().is_none(),
            "the cut-off record is not stored"
        );
    }

    #[tokio::test]
    async fn revocations_survive_a_fresh_process_on_the_same_store() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [11u8; 32],
        );
        delegations
            .record_seen(&rec, &delegation_signature(&rec, &owner), Utc::now())
            .await
            .unwrap();
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .unwrap();
        let restarted = state_with(delegations.clone());
        let resp = revoked(
            State(restarted.clone()),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: "0".into(),
                seal: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            resp["revoked"][0].as_str().unwrap(),
            format!("{:#x}", rec.id)
        );
        assert!(
            restarted
                .delegations
                .is_revoked(owner.address(), "session", rec.issued_at, rec.id)
                .await
                .unwrap(),
            "a restarted attestor reading the same store still refuses the record"
        );
    }

    #[tokio::test]
    async fn revoked_answers_the_operator_cutoff_beside_the_session_cutoff() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let resp = revoked(
            State(state),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: "0".into(),
                seal: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(resp["session_cutoff"], serde_json::json!(null));
        assert_eq!(
            resp["operator_cutoff"],
            serde_json::json!(null),
            "no operator revoke-all has been accepted for this owner"
        );
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        delegations
            .set_session_cutoff(owner.address(), 1_000)
            .await
            .unwrap();
        delegations
            .set_operator_cutoff(owner.address(), 2_000)
            .await
            .unwrap();
        let resp = revoked(
            State(state),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: "0".into(),
                seal: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(resp["session_cutoff"], serde_json::json!(1_000));
        assert_eq!(resp["operator_cutoff"], serde_json::json!(2_000));
    }

    #[tokio::test]
    async fn the_operator_cutoff_refuses_a_record_of_that_kind_on_every_check() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let holder = PrivateKeySigner::random();
        let before = Utc::now().timestamp() - 500;
        let rec = DelegationWire {
            agents: vec![format!("{:#x}", SealId::repeat_byte(1))],
            ..record(
                &owner,
                &holder,
                "operator",
                vec!["status".into()],
                before,
                [0x91u8; 32],
            )
        };
        let presented = attestor_shared::auth::delegation::PresentedDelegation {
            record: rec.clone(),
            signature: delegation_signature(&rec, &owner),
        };
        delegations
            .set_operator_cutoff(owner.address(), before + 1)
            .await
            .unwrap();
        let err = crate::routes::lifecycle_auth::authorize_listing_record(
            &state,
            &presented,
            holder.address(),
            owner.address(),
            "status",
            false,
            false,
        )
        .await
        .err()
        .expect("an operator record issued before the operator cutoff is refused");
        assert_eq!(err.code, "revoked");
    }

    #[tokio::test]
    async fn revoked_carries_the_agent_s_owner_since_and_a_failing_block_read_answers_null() {
        let delegations = in_memory();
        let mut state = state_with(delegations.clone());
        let chain = std::sync::Arc::new(attestor_shared::mocks::MockChain::new());
        state.chain = chain.clone();
        let owner = PrivateKeySigner::random();
        let seal = SealId::repeat_byte(4);
        state.credentials.set_epoch(seal, 5).await.unwrap();
        let first = revoked(
            State(state.clone()),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: "0".into(),
                seal: Some(format!("{:#x}", seal)),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            first.get("owner_since"),
            Some(&serde_json::json!(null)),
            "an unreadable transfer block answers null, never a fresh refusal time"
        );
        chain.set_block_timestamp(5, 987_654_321);
        let later = revoked(
            State(state),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: "0".into(),
                seal: Some(format!("{:#x}", seal)),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(later["owner_since"], serde_json::json!(987_654_321));
    }

    #[tokio::test]
    async fn revoked_without_a_seal_answers_no_owner_since() {
        let delegations = in_memory();
        let state = state_with(delegations.clone());
        let owner = PrivateKeySigner::random();
        let resp = revoked(
            State(state),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: "0".into(),
                seal: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert!(
            resp.get("owner_since").is_none(),
            "the owner_since half is carried only when seal= asks for it"
        );
    }
    #[tokio::test]
    async fn revoked_lists_only_ids_revoked_since_the_request() {
        let delegations = in_memory();
        let owner = PrivateKeySigner::random();
        let state = state_with_owner(delegations.clone(), &owner.address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &owner,
            &holder,
            "session",
            vec!["status".into()],
            Utc::now().timestamp(),
            [12u8; 32],
        );
        let msg = format!(
            "0GDelegationRevoke:{}:{:#x}:{:#x}:{:#x}:{}",
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
            owner.address(),
            rec.id,
            Utc::now().timestamp()
        );
        revoke(
            State(state.clone()),
            signed_headers(&owner, &msg, None),
            Json(RevokeRequest {
                owner: format!("{:#x}", owner.address()),
                id: format!("{:#x}", rec.id),
            }),
        )
        .await
        .unwrap();
        let resp = revoked(
            State(state.clone()),
            Query(RevokedParams {
                owner: format!("{:#x}", owner.address()),
                since: (Utc::now().timestamp() + 100).to_string(),
                seal: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(resp["revoked"].as_array().unwrap().len(), 0);
    }
}
