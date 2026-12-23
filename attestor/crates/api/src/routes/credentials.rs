use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::{Address, B256};
use attestor_shared::auth::credentials::{
    parse_notify_message, parse_owner_message, parse_pending_message, validate_document,
    verify_writeback, Document, Expect, Writeback, CREDENTIALS_DOMAIN, MAX_DOCUMENT_BYTES,
};
use attestor_shared::auth::delegation::{route, Permission};
use attestor_shared::auth::operator::RuntimeAuthorizationError;
use attestor_shared::auth::settings::settings_digest_hex;
use attestor_shared::credentials_repo::StoredCredentials;
use attestor_shared::crypto::recover_prehash_signer;
use attestor_shared::notify::{expiry_notice, pending_notice, valid_email};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::{Deployment, SealId};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::Engine as _;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::str::FromStr;

const AUTH_WINDOW_SECS: i64 = 300;

fn header_str(headers: &HeaderMap, name: &'static str) -> ApiResult<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| ApiError::unauthorized(format!("missing {name}")))
}

fn header_sig(headers: &HeaderMap) -> ApiResult<Vec<u8>> {
    hex::decode(header_str(headers, "X-Auth-Signature")?.trim_start_matches("0x"))
        .map_err(|_| ApiError::bad_request("X-Auth-Signature must be hex"))
}

fn fresh(ts: i64) -> ApiResult<()> {
    if (Utc::now().timestamp() - ts).abs() > AUTH_WINDOW_SECS {
        return Err(ApiError::unauthorized(
            "stale or future X-Auth-Message timestamp",
        ));
    }
    Ok(())
}

async fn load(state: &AppState, seal_id: SealId) -> ApiResult<Deployment> {
    state
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))
}

/// The agent's owner: the live on-chain owner once minted (never the indexed
/// column). Before the mint, the owner its deployment row records — the
/// address the mint goes to (for a clone, the target owner) — so a key can
/// go into the set as the agent is created. That set stays good after the mint
/// (the mint starts no new credential epoch, indexer `watcher.rs`), and sealed
/// checks its signer against the chain again before it loads it.
pub(crate) async fn live_owner(state: &AppState, d: &Deployment) -> ApiResult<Address> {
    let Some(agent_id) = d.agent_id else {
        return Ok(d.owner);
    };
    state
        .chain
        .owner_of(agent_id)
        .await
        .map_err(|e| ApiError::internal(format!("owner_of: {e}")))
}

async fn signer_of(state: &AppState, msg: &str, sig: &[u8]) -> ApiResult<Address> {
    state
        .crypto
        .recover_signer(&eip191_digest(msg.as_bytes()), sig)
        .map_err(|e| ApiError::unauthorized(format!("signature recover failed: {e}")))
}

#[derive(Deserialize)]
pub struct ReadParams {
    seal_id: String,
}

pub async fn handle_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReadParams>,
) -> ApiResult<Json<serde_json::Value>> {
    let seal_id = B256::from_str(&q.seal_id).map_err(|_| ApiError::bad_request("bad seal_id"))?;
    let msg = header_str(&headers, "X-Auth-Message")?;
    let sig = header_sig(&headers)?;
    let parsed = parse_owner_message(CREDENTIALS_DOMAIN, &msg)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    fresh(parsed.timestamp)?;
    if parsed.seal_id != seal_id || parsed.digest_hex.is_some() {
        return Err(ApiError::bad_request(
            "X-Auth-Message is not a read of this seal",
        ));
    }
    let d = load(&state, seal_id).await?;
    let signer = signer_of(&state, &msg, &sig).await?;
    let owner = live_owner(&state, &d).await?;
    if signer != owner {
        super::lifecycle_auth::authorize_operator(
            &state,
            &d,
            owner,
            signer,
            route::CREDENTIALS,
            &headers,
        )
        .await?;
    }
    let epoch = state.credentials.epoch(seal_id).await?;
    let current = state
        .credentials
        .get(seal_id)
        .await?
        .filter(|c| c.owner_epoch == epoch);
    let out = match current {
        Some(c) => json!({
            "version": c.version, "owner_epoch": epoch,
            "document": c.document, "writebacks": c.writebacks,
        }),
        None => json!({"version": 0, "owner_epoch": epoch, "document": null, "writebacks": {}}),
    };
    Ok(Json(out))
}

fn set_signer(doc: &Document, chain_id: u64, contract: Address) -> anyhow::Result<Address> {
    let digest = doc.set.signing_hash(chain_id, contract)?;
    let raw = doc.signature.strip_prefix("0x").unwrap_or(&doc.signature);
    let bytes = hex::decode(raw)?;
    Ok(recover_prehash_signer(&digest.0, &bytes)?)
}

pub async fn handle_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    if body.len() > MAX_DOCUMENT_BYTES {
        return Err(ApiError::bad_request("credential set too large"));
    }
    let msg = header_str(&headers, "X-Auth-Message")?;
    let sig = header_sig(&headers)?;
    let parsed = parse_owner_message(CREDENTIALS_DOMAIN, &msg)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    fresh(parsed.timestamp)?;
    let digest = parsed.digest_hex.as_deref().ok_or_else(|| {
        ApiError::bad_request("X-Auth-Message for a write must end with the body digest")
    })?;
    if settings_digest_hex(&body) != digest {
        return Err(ApiError::bad_request(
            "body digest in X-Auth-Message does not match the body",
        ));
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WriteRequest {
        pub(crate) seal_id: SealId,
        base_version: i64,
        document: Document,
    }
    let req: WriteRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid credential write: {e}")))?;
    if req.seal_id != parsed.seal_id || req.base_version != parsed.base_version {
        return Err(ApiError::bad_request(
            "seal_id or base_version in the body does not match X-Auth-Message",
        ));
    }
    let d = load(&state, req.seal_id).await?;
    let owner = live_owner(&state, &d).await?;
    let signer = signer_of(&state, &msg, &sig).await?;
    if signer != owner {
        super::lifecycle_auth::authorize_operator(
            &state,
            &d,
            owner,
            signer,
            route::CREDENTIALS,
            &headers,
        )
        .await?;
    }
    match set_signer(&req.document, state.cfg.chain_id, state.cfg.agentic_id_addr) {
        Ok(signer_of_set) if signer_of_set == owner => {}
        Ok(_) => {
            return Err(ApiError::with_code(
                axum::http::StatusCode::FORBIDDEN,
                "owner_signature_required",
                "a credential set is signed by the agent's owner only",
            ));
        }
        Err(e) => return Err(ApiError::bad_request(e.to_string())),
    }
    let epoch = state.credentials.epoch(req.seal_id).await?;
    let current = state
        .credentials
        .get(req.seal_id)
        .await?
        .filter(|c| c.owner_epoch == epoch);
    let base = current.as_ref().map_or(0, |c| c.version);
    if state
        .credentials
        .get(req.seal_id)
        .await?
        .is_some_and(|c| c.owner_epoch != epoch)
        && base == 0
    {
        state.credentials.clear(req.seal_id).await?;
    }
    if req.base_version != base {
        return Err(ApiError::conflict(format!(
            "credentials have moved on: this write was made against {}, the current version is {base}",
            req.base_version
        ))
        .with_details(json!({"version": base, "owner_epoch": epoch})));
    }
    validate_document(
        &req.document,
        &Expect {
            seal_id: req.seal_id,
            chain_id: state.cfg.chain_id,
            contract: state.cfg.agentic_id_addr,
            owner,
            owner_epoch: epoch as u64,
            base_version: base as u64,
        },
    )
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    // Writebacks (a rotated refresh token, a login) carry over for entries
    // the new set keeps with writebacks allowed. Whether one still stands
    // for the new definition (the same value or login) sealed decides at
    // boot by its binding; the rest end with their entry.
    let mut carried = serde_json::Map::new();
    if let Some(c) = current.as_ref() {
        if let Some(wbs) = c.writebacks.as_object() {
            for (name, w) in wbs {
                if allows_writeback(&req.document, name) {
                    carried.insert(name.clone(), w.clone());
                }
            }
        }
    }
    let doc = serde_json::to_value(&req.document).map_err(|e| ApiError::internal(e.to_string()))?;
    match state
        .credentials
        .put(
            req.seal_id,
            owner,
            epoch,
            base,
            doc,
            serde_json::Value::Object(carried),
        )
        .await?
    {
        Some(version) => {
            tracing::info!(seal_id = ?req.seal_id, version, entries = req.document.set.entries.len(), "credential set stored");
            Ok((
                StatusCode::OK,
                Json(json!({"ok": true, "version": version, "owner_epoch": epoch})),
            ))
        }
        None => Err(ApiError::conflict(
            "credentials changed while this write was checked; re-read and retry",
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WritebackRequest {
    seal_id: SealId,
    name: String,
    writeback: Writeback,
}

pub async fn handle_writeback(
    State(state): State<AppState>,
    Json(req): Json<WritebackRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let d = load(&state, req.seal_id).await?;
    verify_writeback(req.seal_id, &req.name, &req.writeback, d.agent_seal_addr)
        .map_err(|e| ApiError::unauthorized(e.to_string()))?;
    // A retained agentSeal signature and boot ID do not extend an operator's
    // authority after grant expiry, revocation or NFT ownership changes.
    // Owner-managed legacy boots keep their existing authorization path.
    if let Some(auth) = state.deployments.boot_authorization(req.seal_id).await? {
        if auth.operator.is_some() {
            attestor_shared::auth::operator::validate_boot_operator(
                state.chain.as_ref(),
                state.crypto.as_ref(),
                state.deployments.as_ref(),
                state.cfg.chain_id,
                state.cfg.agentic_id_addr,
                &d,
                &auth,
            )
            .await
            .map_err(super::lifecycle_auth::boot_authorization_error)?;
        }
    }
    let boot = state.credentials.current_boot_id(req.seal_id).await?;
    if boot.map(|b| format!("{b:#x}")).as_deref()
        != Some(req.writeback.boot_id.to_ascii_lowercase().as_str())
    {
        return Err(ApiError::forbidden(
            "not_current_boot: the writeback is from a container that is not the current one",
        ));
    }
    let stored = state
        .credentials
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("no credential set for this agent"))?;
    let doc: Document =
        serde_json::from_value(stored.document).map_err(|e| ApiError::internal(e.to_string()))?;
    if !doc.set.entries.iter().any(|e| e.name == req.name) {
        return Err(ApiError::not_found("no such credential in the current set"));
    }
    if !allows_writeback(&doc, &req.name) {
        return Err(ApiError::forbidden(
            "writeback_not_allowed: the holder did not allow writebacks for this credential",
        ));
    }
    let w = serde_json::to_value(&req.writeback).map_err(|e| ApiError::internal(e.to_string()))?;
    if !state
        .credentials
        .put_writeback(req.seal_id, &req.name, stored.version, w)
        .await?
    {
        return Err(ApiError::conflict(
            "stale_manifest: the credential set changed",
        ));
    }
    tracing::info!(seal_id = ?req.seal_id, name = %req.name, "credential writeback stored");
    Ok(Json(json!({"ok": true})))
}

/// Whether `doc` defines `name` with writebacks allowed.
fn allows_writeback(doc: &Document, name: &str) -> bool {
    let Some(def_b64) = doc.defs.get(name) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(def_b64) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|d| d.get("writeback").and_then(|v| v.as_bool()))
        == Some(true)
}

pub async fn handle_pending(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let msg = header_str(&headers, "X-Auth-Message")?;
    let sig = header_sig(&headers)?;
    let (account, ts) =
        parse_pending_message(&msg).map_err(|e| ApiError::bad_request(e.to_string()))?;
    fresh(ts)?;
    let signer = signer_of(&state, &msg, &sig).await?;
    let presented = if signer == account {
        None
    } else {
        super::lifecycle_auth::presented_delegation(&headers)?
    };
    if presented.is_none() && signer != account {
        return Err(ApiError::unauthorized(
            "signer does not match the owner in X-Auth-Message",
        ));
    }
    if let Some(presented) = presented {
        let record = &presented.record;
        let rows = super::lifecycle_auth::authorize_listing_record(
            &state,
            &presented,
            signer,
            account,
            route::CREDENTIALS.as_str(),
            true,
            false,
        )
        .await?
        .unwrap_or_default();
        let seals: Vec<SealId> = rows.iter().map(|d| d.seal_id).collect();
        let mut pending_rows = state.credentials.pending_counts(&seals).await?;
        pending_rows.retain(|p| p.pending > 0);
        let out: Vec<serde_json::Value> = pending_rows
            .iter()
            .map(|p| {
                let d = rows
                    .iter()
                    .find(|d| d.seal_id == p.seal_id)
                    .expect("a pending row's agent is in the scoped rows");
                json!({
                    "seal_id": p.seal_id, "agent_id": d.agent_id.map(|a| a.to_string()),
                    "pending": p.pending, "updated_at": p.updated_at,
                })
            })
            .collect();
        return Ok(Json(json!(out)));
    }
    let rows: Vec<Deployment> = state.deployments.list_by_owner(account).await?;
    let seals: Vec<SealId> = rows.iter().map(|d| d.seal_id).collect();
    let mut out = Vec::new();
    for p in state.credentials.pending_counts(&seals).await? {
        let Some(d) = rows.iter().find(|d| d.seal_id == p.seal_id) else {
            continue;
        };
        if d.owner != account {
            continue;
        }
        out.push(json!({
            "seal_id": p.seal_id, "agent_id": d.agent_id.map(|a| a.to_string()),
            "pending": p.pending, "updated_at": p.updated_at,
        }));
    }
    Ok(Json(json!(out)))
}

/// Owner-signed read of the notification address, and whether this
/// attestor sends notifications at all.
pub async fn handle_notify_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let msg = header_str(&headers, "X-Auth-Message")?;
    let sig = header_sig(&headers)?;
    let (owner, ts, digest) =
        parse_notify_message(&msg).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if digest.is_some() {
        return Err(ApiError::bad_request(
            "X-Auth-Message for a read carries no digest",
        ));
    }
    fresh(ts)?;
    let signer = signer_of(&state, &msg, &sig).await?;
    if signer != owner {
        let Some(presented) = super::lifecycle_auth::presented_delegation(&headers)? else {
            return Err(ApiError::unauthorized(
                "signer does not match the owner in X-Auth-Message",
            ));
        };
        super::lifecycle_auth::authorize_listing_record(
            &state,
            &presented,
            signer,
            owner,
            attestor_shared::auth::delegation::route::DEPLOYMENTS.as_str(),
            true,
            true,
        )
        .await?;
    }
    Ok(Json(json!({
        "email": state.credentials.notify_address(owner).await?,
        "enabled": state.notify.is_some(),
    })))
}

/// Owner-signed write of the notification address: `{"email": "…"}` sets
/// it, `{"email": null}` removes it.
pub async fn handle_notify_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    if body.len() > 1024 {
        return Err(ApiError::bad_request("body too large"));
    }
    let msg = header_str(&headers, "X-Auth-Message")?;
    let sig = header_sig(&headers)?;
    let (owner, ts, digest) =
        parse_notify_message(&msg).map_err(|e| ApiError::bad_request(e.to_string()))?;
    fresh(ts)?;
    if digest.as_deref() != Some(settings_digest_hex(&body).as_str()) {
        return Err(ApiError::bad_request(
            "X-Auth-Message for a write must end with the digest of this body",
        ));
    }
    if signer_of(&state, &msg, &sig).await? != owner {
        return Err(ApiError::unauthorized(
            "signer does not match the owner in X-Auth-Message",
        ));
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NotifyRequest {
        email: Option<String>,
    }
    let req: NotifyRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid request: {e}")))?;
    let email = req.email.map(|e| e.trim().to_string());
    if let Some(e) = &email {
        if !valid_email(e) {
            return Err(ApiError::bad_request("not a single email address"));
        }
    }
    state
        .credentials
        .set_notify_address(owner, email.as_deref())
        .await?;
    Ok(Json(
        json!({"email": email, "enabled": state.notify.is_some()}),
    ))
}

pub fn notify_pending(state: &AppState, seal_id: SealId) {
    let Some(notify) = state.notify.clone() else {
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        let Ok(Some(pending)) = state
            .credentials
            .claim_notification(seal_id, notify.cooldown_secs)
            .await
        else {
            return;
        };
        let Ok(Some(d)) = state.deployments.get(seal_id).await else {
            return;
        };
        let Ok(owner) = live_owner(&state, &d).await else {
            return;
        };
        let agent = d
            .agent_id
            .map(|a| a.to_string())
            .unwrap_or_else(|| format!("{seal_id:#x}"));
        if let Ok(Some(to)) = state.credentials.notify_address(owner).await {
            let (subject, text) = pending_notice(&agent, pending);
            if let Err(e) = notify.notifier.send(&to, &subject, &text).await {
                tracing::warn!(seal_id = ?seal_id, error = %e, "pending notification not sent");
            }
        }
    });
}

/// How far ahead an owner is reminded that a credential expires.
const EXPIRY_NOTICE_SECS: i64 = 7 * 24 * 3600;

pub async fn remind_expiring(state: &AppState) -> anyhow::Result<usize> {
    let Some(notify) = state.notify.clone() else {
        return Ok(0);
    };
    let now = Utc::now().timestamp();
    let mut sent = 0;
    for (seal_id, set) in state.credentials.all_sets().await? {
        let soon: Vec<(String, i64)> = definition_expiries(&set.document)
            .into_iter()
            .filter(|(_, at)| *at > now && *at <= now + EXPIRY_NOTICE_SECS)
            .collect();
        if soon.is_empty() || set.owner_epoch != state.credentials.epoch(seal_id).await? {
            continue;
        }
        let Some(d) = state.deployments.get(seal_id).await? else {
            continue;
        };
        if live_owner(state, &d).await.ok() != Some(set.owner) {
            continue;
        }
        let Some(to) = state.credentials.notify_address(set.owner).await? else {
            continue;
        };
        let agent = d
            .agent_id
            .map(|a| a.to_string())
            .unwrap_or_else(|| format!("{seal_id:#x}"));
        for (name, at) in soon {
            if !state
                .credentials
                .claim_reminder(seal_id, &name, set.version, at)
                .await?
            {
                continue;
            }
            let (subject, text) = expiry_notice(&agent, &name, at);
            match notify.notifier.send(&to, &subject, &text).await {
                Ok(()) => sent += 1,
                Err(e) => {
                    tracing::warn!(seal_id = ?seal_id, error = %e, "expiry reminder not sent")
                }
            }
        }
    }
    Ok(sent)
}

/// `(name, expires_at)` of every definition in a stored document that has
/// an expiry. Definitions are not secret; values are never read here.
fn definition_expiries(document: &serde_json::Value) -> Vec<(String, i64)> {
    let Some(defs) = document.get("defs").and_then(|d| d.as_object()) else {
        return Vec::new();
    };
    defs.iter()
        .filter_map(|(name, b64)| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_str()?)
                .ok()?;
            let def: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            Some((name.clone(), def.get("expires_at")?.as_i64()?))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::routes::provision::tests::test_config;
    use alloy::primitives::keccak256;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::credentials::{
        notify_message, owner_message, pending_message, writeback_message, SetEntry, SetWire,
    };
    use attestor_shared::auth::settings::settings_digest_hex;
    use attestor_shared::credentials_repo::{CredentialRepo, InMemoryCredentialRepo};
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain, MockSandbox,
    };
    use attestor_shared::notify::{OwnerNotify, RecordingNotifier};
    use attestor_shared::{derive_phase, StageStatus};
    use axum::http::HeaderValue;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    const SEAL: [u8; 32] = [0xaa; 32];

    pub(crate) struct Setup {
        pub(crate) state: AppState,
        pub(crate) owner: PrivateKeySigner,
        pub(crate) agent_seal: PrivateKeySigner,
        pub(crate) seal_id: SealId,
        pub(crate) chain: Arc<MockChain>,
        pub(crate) creds: Arc<InMemoryCredentialRepo>,
        pub(crate) sent: Arc<RecordingNotifier>,
    }

    pub(crate) fn setup() -> Setup {
        setup_with(Some(alloy::primitives::U256::from(7u64)))
    }

    /// `setup`, with the agent minted (`Some`) or not yet (`None`).
    pub(crate) fn setup_with(agent_id: Option<alloy::primitives::U256>) -> Setup {
        let owner = PrivateKeySigner::random();
        let agent_seal = PrivateKeySigner::random();
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let seal_id = B256::from_slice(&SEAL);
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id,
            agent_seal_addr: agent_seal.address(),
            owner: owner.address(),
            agent_id,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: derive_phase(
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: Some("sb-1".into()),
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
        let chain = Arc::new(MockChain::new());
        chain.set_owner_of(owner.address());
        let creds = Arc::new(InMemoryCredentialRepo::default());
        let sent = Arc::new(RecordingNotifier::default());
        let state = AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: test_config(),
            crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
            chain: chain.clone(),
            sandbox: Arc::new(MockSandbox),
            deployments: repo,
            credentials: creds.clone(),
            notify: Some(Arc::new(OwnerNotify {
                notifier: sent.clone(),
                cooldown_secs: 0,
            })),
            idempotency: Arc::new(InMemoryIdempotencyStore::new()),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            ways: attestor_shared::mocks::deposit_only(),
            sandbox_grantee: None,
            jobs: Arc::new(InMemoryJobQueue::new()),
            events: Arc::new(InMemoryEventBus::new()),
        };
        Setup {
            state,
            owner,
            agent_seal,
            seal_id,
            chain,
            creds,
            sent,
        }
    }

    pub(crate) fn headers(signer: &PrivateKeySigner, msg: &str) -> HeaderMap {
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
        h
    }

    pub(crate) fn b64e(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    /// A document with one entry, signed by `signer` for `version`/`epoch`.
    pub(crate) fn document(
        s: &Setup,
        signer: &PrivateKeySigner,
        version: u64,
        epoch: u64,
        writeback: bool,
    ) -> Document {
        document_described(s, signer, version, epoch, writeback, "")
    }

    /// `document`, with gcp's definition carrying `description`.
    pub(crate) fn document_described(
        s: &Setup,
        signer: &PrivateKeySigner,
        version: u64,
        epoch: u64,
        writeback: bool,
        description: &str,
    ) -> Document {
        let ct = b"ciphertext sealed to the agent".to_vec();
        let def = json!({"v":1,"name":"gcp","hosts":["oauth2.googleapis.com"],"use":"token_only",
            "value_hash": format!("{}", keccak256(&ct)), "writeback": writeback, "description": description});
        let raw = serde_json::to_vec(&def).unwrap();
        let set = SetWire {
            seal_id: format!("{:#x}", s.seal_id),
            owner_epoch: epoch,
            version,
            entries: vec![SetEntry {
                name: "gcp".into(),
                def_hash: format!("{}", keccak256(&raw)),
            }],
        };
        let digest = set
            .signing_hash(s.state.cfg.chain_id, s.state.cfg.agentic_id_addr)
            .unwrap();
        Document {
            set,
            signature: format!(
                "0x{}",
                hex::encode(signer.sign_hash_sync(&digest).unwrap().as_bytes())
            ),
            defs: [("gcp".to_string(), b64e(&raw))].into(),
            values: [("gcp".to_string(), b64e(&ct))].into(),
            writebacks: BTreeMap::new(),
        }
    }

    pub(crate) async fn write(
        s: &Setup,
        signer: &PrivateKeySigner,
        base: i64,
        doc: &Document,
    ) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
        let body = serde_json::to_vec(
            &json!({"seal_id": format!("{:#x}", s.seal_id), "base_version": base, "document": doc}),
        )
        .unwrap();
        let msg = owner_message(
            CREDENTIALS_DOMAIN,
            s.seal_id,
            Utc::now().timestamp(),
            base,
            Some(&settings_digest_hex(&body)),
        );
        handle_post(
            State(s.state.clone()),
            headers(signer, &msg),
            Bytes::from(body),
        )
        .await
    }

    #[tokio::test]
    async fn owner_writes_and_reads_the_set() {
        let s = setup();
        let (status, resp) = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();
        assert_eq!(
            (status, resp.0["version"].as_i64()),
            (StatusCode::OK, Some(1))
        );
        let msg = owner_message(
            CREDENTIALS_DOMAIN,
            s.seal_id,
            Utc::now().timestamp(),
            0,
            None,
        );
        let read = handle_get(
            State(s.state.clone()),
            headers(&s.owner, &msg),
            Query(ReadParams {
                seal_id: format!("{:#x}", s.seal_id),
            }),
        )
        .await
        .unwrap();
        assert_eq!(read.0["version"], 1);
        assert_eq!(read.0["document"]["set"]["entries"][0]["name"], "gcp");
    }

    /// Before the mint the deployment row's owner writes the set (a key given
    /// as the agent is created); anyone else is refused, as after it.
    #[tokio::test]
    async fn the_deploying_owner_writes_the_set_before_the_mint() {
        let s = setup_with(None);
        let (status, resp) = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();
        assert_eq!(
            (status, resp.0["version"].as_i64()),
            (StatusCode::OK, Some(1))
        );
        let stranger = PrivateKeySigner::random();
        assert!(
            write(&s, &stranger, 1, &document(&s, &stranger, 2, 0, false))
                .await
                .is_err(),
            "not the deploying owner"
        );
        // The chain is not asked: it would name nobody yet.
        s.chain.set_owner_of(stranger.address());
        assert!(
            write(&s, &stranger, 1, &document(&s, &stranger, 2, 0, false))
                .await
                .is_err(),
            "the row decides before the mint"
        );
    }

    #[tokio::test]
    async fn refusals() {
        let s = setup();
        let stranger = PrivateKeySigner::random();
        assert!(
            write(&s, &stranger, 0, &document(&s, &stranger, 1, 0, false))
                .await
                .is_err(),
            "not the owner"
        );
        assert!(
            write(&s, &s.owner, 0, &document(&s, &stranger, 1, 0, false))
                .await
                .is_err(),
            "set signed by a stranger"
        );
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();
        let err = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT, "stale base");
        // After a transfer the epoch moves: a set for the old epoch is refused
        // and the old set is no longer served.
        s.creds.set_epoch(s.seal_id, 123).await.unwrap();
        assert!(
            write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
                .await
                .is_err(),
            "old epoch"
        );
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 123, false))
            .await
            .unwrap();
    }

    pub(crate) fn writeback(s: &Setup, key: &PrivateKeySigner, boot: &str) -> WritebackRequest {
        let binding = format!("value:{}", keccak256(b"ciphertext sealed to the agent"));
        let ct = b"rotated refresh token, sealed".to_vec();
        let msg = writeback_message(s.seal_id, "gcp", &binding, boot, &ct);
        let sig = key.sign_hash_sync(&keccak256(msg.as_bytes())).unwrap();
        WritebackRequest {
            seal_id: s.seal_id,
            name: "gcp".into(),
            writeback: Writeback {
                ciphertext: b64e(&ct),
                binding,
                boot_id: boot.into(),
                signature: format!("0x{}", hex::encode(sig.as_bytes())),
            },
        }
    }

    #[tokio::test]
    async fn writeback_from_the_current_boot_is_stored() {
        let s = setup();
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, true))
            .await
            .unwrap();
        let boot = B256::repeat_byte(0x42);
        s.creds.set_boot_id(s.seal_id, boot);
        let boot_hex = format!("{boot:#x}");
        let _ = handle_writeback(
            State(s.state.clone()),
            Json(writeback(&s, &s.agent_seal, &boot_hex)),
        )
        .await
        .unwrap();
        let stored = s.creds.get(s.seal_id).await.unwrap().unwrap();
        assert_eq!(stored.writebacks["gcp"]["boot_id"], boot_hex);

        // The owner stores a new set that edits gcp (its description): the
        // writeback carries over, and sealed keeps it while its binding
        // holds. One that withdraws writebacks ends it.
        let _ = write(
            &s,
            &s.owner,
            1,
            &document_described(&s, &s.owner, 2, 0, true, "edited"),
        )
        .await
        .unwrap();
        let stored = s.creds.get(s.seal_id).await.unwrap().unwrap();
        assert_eq!(
            stored.writebacks["gcp"]["boot_id"], boot_hex,
            "carried over"
        );
        let _ = write(&s, &s.owner, 2, &document(&s, &s.owner, 3, 0, false))
            .await
            .unwrap();
        let stored = s.creds.get(s.seal_id).await.unwrap().unwrap();
        assert!(
            stored.writebacks.get("gcp").is_none(),
            "ended when writebacks were withdrawn"
        );
        let err = handle_writeback(
            State(s.state.clone()),
            Json(writeback(&s, &s.agent_seal, &boot_hex)),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let other_boot = format!("{:#x}", B256::repeat_byte(0x43));
        assert!(
            handle_writeback(
                State(s.state.clone()),
                Json(writeback(&s, &s.agent_seal, &other_boot))
            )
            .await
            .is_err(),
            "old boot"
        );
        assert!(
            handle_writeback(
                State(s.state.clone()),
                Json(writeback(&s, &s.owner, &boot_hex))
            )
            .await
            .is_err(),
            "not the seal"
        );
    }

    #[tokio::test]
    async fn writeback_needs_the_owners_permission() {
        let s = setup();
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();
        let boot = B256::repeat_byte(0x42);
        s.creds.set_boot_id(s.seal_id, boot);
        let err = handle_writeback(
            State(s.state.clone()),
            Json(writeback(&s, &s.agent_seal, &format!("{boot:#x}"))),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
    }

    /// Model a running operator-funded boot, including one whose grant has
    /// elapsed since startup. The credentials repository deliberately retains
    /// the boot ID so the tests exercise the grant gate rather than only its
    /// existing current-boot guard.
    async fn delegated_writeback_setup(expires_at: i64) -> (Setup, String) {
        use attestor_shared::auth::operator::OperatorGrant;
        let s = setup();
        write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, true))
            .await
            .unwrap();
        let operator = PrivateKeySigner::random().address();
        let canonical = json!({
            "domain": "AgenticID.Operator.v1", "chain_id": s.state.cfg.chain_id,
            "contract": s.state.cfg.agentic_id_addr, "seal_id": s.seal_id,
            "owner": s.owner.address(), "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": expires_at,
            "issued_at": Utc::now().timestamp() - 60,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap();
        let signature: Vec<u8> = s
            .owner
            .sign_hash_sync(&B256::from(eip191_digest(&bytes)))
            .unwrap()
            .into();
        s.state
            .deployments
            .compare_and_swap_operator(
                s.seal_id,
                0,
                OperatorGrant {
                    version: 1,
                    owner: s.owner.address(),
                    signed_message_b64: b64e(&bytes),
                    signature: signature.into(),
                    checkpoint_acceptance: None,
                },
            )
            .await
            .unwrap()
            .unwrap();
        let generation = s
            .state
            .deployments
            .prepare_operator_boot(s.seal_id, Some([9; 32]), s.owner.address(), operator, 1)
            .await
            .unwrap()
            .unwrap();
        assert!(s
            .state
            .deployments
            .bind_runtime_sandbox(
                s.seal_id,
                "operator-runtime".into(),
                generation,
                Some(vec![2; 33]),
            )
            .await
            .unwrap());
        let boot = B256::repeat_byte(0x42);
        s.creds.set_boot_id(s.seal_id, boot);
        (s, format!("{boot:#x}"))
    }

    #[tokio::test]
    async fn active_operator_boot_may_writeback_owner_allowed_credentials() {
        let (s, boot) = delegated_writeback_setup(0).await;
        handle_writeback(
            State(s.state.clone()),
            Json(writeback(&s, &s.agent_seal, &boot)),
        )
        .await
        .unwrap();
        assert!(s
            .creds
            .get(s.seal_id)
            .await
            .unwrap()
            .unwrap()
            .writebacks
            .get("gcp")
            .is_some());
    }

    #[tokio::test]
    async fn delegated_writeback_rejects_expired_revoked_or_transferred_authority() {
        use attestor_shared::auth::operator::OperatorGrant;
        for cause in ["expired", "revoked", "transferred"] {
            let expiry = if cause == "expired" {
                Utc::now().timestamp() - 1
            } else {
                0
            };
            let (s, boot) = delegated_writeback_setup(expiry).await;
            if cause == "transferred" {
                s.chain.set_owner_of(PrivateKeySigner::random().address());
            } else if cause == "revoked" {
                let canonical = json!({
                    "domain": "AgenticID.Operator.v1", "chain_id": s.state.cfg.chain_id,
                    "contract": s.state.cfg.agentic_id_addr, "seal_id": s.seal_id,
                    "owner": s.owner.address(), "base_version": 1, "operator": null,
                    "allow_recreate": false, "expires_at": 0, "issued_at": Utc::now().timestamp(),
                });
                let bytes = serde_json::to_vec(&canonical).unwrap();
                let signature: Vec<u8> = s
                    .owner
                    .sign_hash_sync(&B256::from(eip191_digest(&bytes)))
                    .unwrap()
                    .into();
                s.state
                    .deployments
                    .compare_and_swap_operator(
                        s.seal_id,
                        1,
                        OperatorGrant {
                            version: 2,
                            owner: s.owner.address(),
                            signed_message_b64: b64e(&bytes),
                            signature: signature.into(),
                            checkpoint_acceptance: None,
                        },
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
            let error = handle_writeback(
                State(s.state.clone()),
                Json(writeback(&s, &s.agent_seal, &boot)),
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.status,
                StatusCode::FORBIDDEN,
                "writeback accepted after {cause}"
            );
            assert!(s
                .creds
                .get(s.seal_id)
                .await
                .unwrap()
                .unwrap()
                .writebacks
                .get("gcp")
                .is_none());
        }
    }

    #[tokio::test]
    async fn pending_counts_only_for_agents_the_signer_owns() {
        // No set stored: an agent can ask for its first credential.
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let out = handle_pending(State(s.state.clone()), headers(&s.owner, &msg))
            .await
            .unwrap();
        assert_eq!(out.0[0]["pending"], 2);
        let buyer = PrivateKeySigner::random().address();
        s.chain.set_owner_of(buyer);
        s.state
            .deployments
            .set_owner(alloy::primitives::U256::from(7u64), buyer)
            .await
            .unwrap();
        let out = handle_pending(State(s.state.clone()), headers(&s.owner, &msg))
            .await
            .unwrap();
        assert_eq!(out.0.as_array().unwrap().len(), 0);
    }

    async fn set_notify(
        s: &Setup,
        signer: &PrivateKeySigner,
        body: &str,
    ) -> ApiResult<Json<serde_json::Value>> {
        let msg = notify_message(
            s.owner.address(),
            Utc::now().timestamp(),
            Some(&settings_digest_hex(body.as_bytes())),
        );
        handle_notify_post(
            State(s.state.clone()),
            headers(signer, &msg),
            Bytes::from(body.to_string()),
        )
        .await
    }

    #[tokio::test]
    async fn owner_sets_reads_and_removes_the_notify_address() {
        let s = setup();
        let _ = set_notify(&s, &s.owner, r#"{"email":" owner@example.org "}"#)
            .await
            .unwrap();
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let got = handle_notify_get(State(s.state.clone()), headers(&s.owner, &msg))
            .await
            .unwrap();
        assert_eq!(got.0["email"], "owner@example.org");
        assert_eq!(got.0["enabled"], true);

        let err = set_notify(
            &s,
            &PrivateKeySigner::random(),
            r#"{"email":"x@example.org"}"#,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        for bad in [
            r#"{"email":"a@example.org, b@example.com"}"#,
            r#"{"email":"nope"}"#,
            r#"{"to":"a@example.org"}"#,
        ] {
            assert_eq!(
                set_notify(&s, &s.owner, bad).await.unwrap_err().status,
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
        let _ = set_notify(&s, &s.owner, r#"{"email":null}"#).await.unwrap();
        assert_eq!(
            s.creds.notify_address(s.owner.address()).await.unwrap(),
            None
        );
    }

    pub(crate) async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    #[tokio::test]
    async fn a_rising_pending_count_notifies_the_owner_once() {
        let s = setup();
        s.creds
            .set_notify_address(s.owner.address(), Some("owner@example.org"))
            .await
            .unwrap();
        s.creds.set_pending(s.seal_id, 1).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        {
            let sent = s.sent.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            let (to, subject, text) = &sent[0];
            assert_eq!(to, "owner@example.org");
            assert!(subject.contains("Agent 7") && text.contains("0g-agentdna cred 7 pending"));
        }
        // The same count again: nothing new to say.
        s.creds.set_pending(s.seal_id, 1).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        assert_eq!(s.sent.sent.lock().unwrap().len(), 1);
        // Down to zero, then a new request: told again.
        s.creds.set_pending(s.seal_id, 0).await.unwrap();
        s.creds.set_pending(s.seal_id, 1).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        assert_eq!(s.sent.sent.lock().unwrap().len(), 2);
        // A sold agent's requests are not the seller's to hear about.
        s.chain.set_owner_of(PrivateKeySigner::random().address());
        s.creds.set_pending(s.seal_id, 3).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        assert_eq!(s.sent.sent.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn owners_are_reminded_once_of_credentials_that_expire_within_a_week() {
        let s = setup();
        let now = Utc::now().timestamp();
        let def = |name: &str, at: i64| {
            b64e(&serde_json::to_vec(&json!({"v":1,"name":name,"expires_at":at})).unwrap())
        };
        let doc = json!({"defs": {
            "soon": def("soon", now + 3 * 86400),
            "later": def("later", now + 30 * 86400),
            "gone": def("gone", now - 60),
        }});
        s.creds
            .put(s.seal_id, s.owner.address(), 0, 0, doc, json!({}))
            .await
            .unwrap();
        // No address yet: nothing sent, and nothing spent.
        assert_eq!(remind_expiring(&s.state).await.unwrap(), 0);
        s.creds
            .set_notify_address(s.owner.address(), Some("owner@example.org"))
            .await
            .unwrap();
        assert_eq!(remind_expiring(&s.state).await.unwrap(), 1);
        assert_eq!(remind_expiring(&s.state).await.unwrap(), 0);
        let sent = s.sent.sent.lock().unwrap();
        assert!(
            sent[0].1.contains("credential soon")
                && sent[0].2.contains("0g-agentdna cred 7 set soon")
        );
    }
}

#[cfg(test)]
mod record_tests {
    use super::tests::{document, headers, setup, write};
    use super::*;
    use alloy::primitives::B256;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::credentials::{notify_message, owner_message, pending_message};
    use attestor_shared::auth::delegation::{DelegationWire, KIND_SESSION, SESSION_PRESET};
    use attestor_shared::credentials_repo::CredentialRepo as _;

    fn with_record(
        signer: &PrivateKeySigner,
        msg: &str,
        record: &DelegationWire,
        owner: &PrivateKeySigner,
    ) -> HeaderMap {
        let mut h = headers(signer, msg);
        let digest = record.signing_hash(1, Address::ZERO).unwrap();
        let sig: Vec<u8> = owner.sign_hash_sync(&digest).unwrap().into();
        h.insert(
            "X-Delegation-Record",
            base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&record).unwrap())
                .parse()
                .unwrap(),
        );
        h.insert(
            "X-Delegation-Signature",
            format!("0x{}", hex::encode(sig)).parse().unwrap(),
        );
        h
    }

    fn record(
        owner: &PrivateKeySigner,
        holder: &PrivateKeySigner,
        kind: &str,
        permissions: Vec<&str>,
    ) -> DelegationWire {
        let now = Utc::now().timestamp();
        DelegationWire {
            owner: owner.address(),
            holder: holder.address(),
            kind: kind.into(),
            agents: vec![],
            permissions: permissions.into_iter().map(str::to_string).collect(),
            expires_at: if kind == KIND_SESSION {
                now + 86_400
            } else {
                0
            },
            issued_at: now,
            id: B256::repeat_byte(0x6b),
        }
    }

    fn read_query(s: &super::tests::Setup) -> Query<ReadParams> {
        Query(ReadParams {
            seal_id: format!("{:#x}", s.seal_id),
        })
    }

    #[tokio::test]
    async fn a_session_record_with_credentials_reads_and_writes_the_owner_s_set() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let (status, _) = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK);
        let msg = owner_message(
            CREDENTIALS_DOMAIN,
            s.seal_id,
            Utc::now().timestamp(),
            0,
            None,
        );
        let out = handle_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
            read_query(&s),
        )
        .await
        .expect("a session holder with credentials reads the owner's set");
        assert_eq!(out.0["version"], 1);
        assert!(
            s.state
                .delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .is_some(),
            "the presented record is remembered"
        );
    }

    #[tokio::test]
    async fn an_operator_record_never_carries_the_credentials_permission() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let mut rec = record(&s.owner, &holder, "operator", vec!["credentials"]);
        rec.agents = vec![format!("{:#x}", s.seal_id)];
        let msg = owner_message(
            CREDENTIALS_DOMAIN,
            s.seal_id,
            Utc::now().timestamp(),
            0,
            None,
        );
        let err = handle_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
            read_query(&s),
        )
        .await
        .err()
        .expect("an operator record never cites credentials");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(
            err.message.contains("outside_operator_set"),
            "{}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_session_record_reads_the_pending_counts() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let out = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .expect("a session holder reads the pending counts");
        assert_eq!(out.0[0]["seal_id"], serde_json::json!(s.seal_id));
        assert_eq!(out.0[0]["pending"], 2);
    }

    #[tokio::test]
    async fn under_a_record_the_pending_answer_lists_only_seals_with_pending_rows() {
        let s = setup();
        let repo = std::sync::Arc::new(attestor_shared::mocks::InMemoryDeploymentRepo::new());
        let now = Utc::now();
        let pending_seal = B256::from_slice(&[0xaa; 32]);
        for (seal, agent_seal_addr) in [
            (pending_seal, alloy::primitives::Address::repeat_byte(1)),
            (
                B256::repeat_byte(0x99),
                alloy::primitives::Address::repeat_byte(2),
            ),
        ] {
            repo.seed(Deployment {
                seal_id: seal,
                agent_seal_addr,
                owner: s.owner.address(),
                agent_id: None,
                agent_uri: String::new(),
                agent_card: serde_json::Value::Object(Default::default()),
                i_data: Vec::new(),
                framework: None,
                clone_params: None,
                phase: attestor_shared::DeploymentPhase::Running,
                storage_stage: attestor_shared::StageStatus::Confirmed { at: now },
                mint_stage: attestor_shared::StageStatus::Confirmed { at: now },
                container_stage: attestor_shared::StageStatus::Confirmed { at: now },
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
        s.creds.set_pending(pending_seal, 3).await.unwrap();
        let state = AppState {
            deployments: repo,
            credentials: s.creds.clone(),
            ..s.state.clone()
        };
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let out = handle_pending(State(state), with_record(&holder, &msg, &rec, &s.owner))
            .await
            .expect("the record reads the pending counts");
        let rows = out.0.as_array().unwrap();
        assert_eq!(rows.len(), 1, "only the seal with pending rows answers");
        assert_eq!(rows[0]["seal_id"], serde_json::json!(pending_seal));
        assert_eq!(rows[0]["pending"], 3);
    }

    #[tokio::test]
    async fn a_self_signed_record_listing_a_foreign_seal_reads_no_pending_counts() {
        let s = setup();
        let victim = PrivateKeySigner::random();
        s.chain.set_owner_of(victim.address());
        s.creds.set_pending(s.seal_id, 4).await.unwrap();
        let attacker = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let mut rec = record(
            &attacker,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        rec.agents = vec![format!("{:#x}", s.seal_id)];
        let msg = pending_message(attacker.address(), Utc::now().timestamp());
        let out = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &attacker),
        )
        .await
        .expect("the listing answers");
        assert!(
            out.0.as_array().unwrap().is_empty(),
            "an agent whose live owner is not the record's owner has no count for the holder"
        );
    }

    #[tokio::test]
    async fn a_record_beyond_64_agents_or_with_a_duplicate_is_refused_before_any_read() {
        let s = setup();
        s.creds.set_epoch(s.seal_id, 7).await.unwrap();
        let holder = PrivateKeySigner::random();
        let mut long = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        long.agents = (0..65)
            .map(|n| format!("{:#x}", B256::from([n; 32])))
            .collect();
        long.agents[0] = format!("{:#x}", s.seal_id);
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let err = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &long, &s.owner),
        )
        .await
        .err()
        .expect("65 agents are refused before any read");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        let mut duplicated = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        duplicated.agents = vec![format!("{:#x}", s.seal_id), format!("{:#x}", s.seal_id)];
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let err = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &duplicated, &s.owner),
        )
        .await
        .err()
        .expect("a duplicated agent is refused before any read");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        for record in [&long, &duplicated] {
            assert!(
                s.state
                    .delegations
                    .get(record.owner, record.id)
                    .await
                    .unwrap()
                    .is_none(),
                "a refused record is never remembered"
            );
        }
    }

    #[tokio::test]
    async fn an_owner_signed_pending_read_with_stray_record_headers_answers_the_owner_tier() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 3).await.unwrap();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let out = handle_pending(
            State(s.state.clone()),
            with_record(&s.owner, &msg, &rec, &s.owner),
        )
        .await
        .expect("the owner's own signature ignores the record headers");
        assert_eq!(out.0[0]["pending"], 3);
    }

    #[tokio::test]
    async fn an_operator_record_cannot_read_the_pending_counts() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let holder = PrivateKeySigner::random();
        let mut rec = record(&s.owner, &holder, "operator", vec!["status"]);
        rec.agents = vec![format!("{:#x}", s.seal_id)];
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let err = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .err()
        .expect("the pending count belongs to the owner and its browser session");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "session_record_required", "{}", err.message);
    }

    #[tokio::test]
    async fn a_session_record_with_status_reads_the_notify_address() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let out = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .expect("a session holder with status reads the notification address");
        assert_eq!(out.0["email"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn an_operator_record_cannot_read_the_notify_address() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let mut rec = record(&s.owner, &holder, "operator", vec!["status"]);
        rec.agents = vec![format!("{:#x}", s.seal_id)];
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let err = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .err()
        .expect("the notification address stays between the owner and the browser session");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "session_record_required", "{}", err.message);
    }

    #[tokio::test]
    async fn a_non_hex_delegation_signature_header_is_refused_as_malformed_record() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let mut headers = with_record(&holder, &msg, &rec, &s.owner);
        headers.insert("X-Delegation-Signature", "not-hex".parse().unwrap());
        let err = handle_pending(State(s.state.clone()), headers)
            .await
            .err()
            .expect("a signature header that is not hex refuses the carried record");
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn a_session_record_cannot_write_the_notify_address() {
        let s = setup();
        {
            let body = br#"{"email":"owner@example.org"}"#;
            let msg = notify_message(
                s.owner.address(),
                Utc::now().timestamp(),
                Some(&settings_digest_hex(body)),
            );
            let holder = PrivateKeySigner::random();
            let rec = record(
                &s.owner,
                &holder,
                "session",
                SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
            );
            let err = handle_notify_post(
                State(s.state.clone()),
                with_record(&holder, &msg, &rec, &s.owner),
                axum::body::Bytes::from(body.to_vec()),
            )
            .await
            .err()
            .expect("POST /credentials/notify is the owner's own signature");
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert!(
                s.creds
                    .notify_address(s.owner.address())
                    .await
                    .unwrap()
                    .is_none(),
                "nothing was stored"
            );
        }
    }

    #[tokio::test]
    async fn a_set_signed_by_anyone_but_the_owner_is_refused_even_with_a_record() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let other = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let doc = document(&s, &other, 1, 0, false);
        let body = serde_json::to_vec(
            &serde_json::json!({"seal_id": format!("{:#x}", s.seal_id), "base_version": 0, "document": doc}),
        )
        .unwrap();
        let msg = owner_message(
            CREDENTIALS_DOMAIN,
            s.seal_id,
            Utc::now().timestamp(),
            0,
            Some(&settings_digest_hex(&body)),
        );
        let err = handle_post(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
            axum::body::Bytes::from(body),
        )
        .await
        .err()
        .expect("a set is signed by the owner's wallet only");
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "owner_signature_required");
        assert!(
            s.creds.get(s.seal_id).await.unwrap().is_none(),
            "nothing was stored"
        );
    }

    #[tokio::test]
    async fn a_session_record_reading_the_pending_counts_is_stored_below_the_cap() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let holder = PrivateKeySigner::random();
        let mut rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        rec.id = B256::repeat_byte(0x7c);
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let out = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .expect("a session holder reads the pending counts");
        assert_eq!(out.0[0]["pending"], 2);
        assert!(
            s.state
                .delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .is_some(),
            "a record first seen on the pending route is stored"
        );
    }

    #[tokio::test]
    async fn a_session_record_reading_the_pending_counts_beyond_the_cap_answers_429() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let holder = PrivateKeySigner::random();
        let mut filler = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let now = Utc::now().timestamp();
        for n in 0..500 {
            let mut id = [(n % 256) as u8; 32];
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            filler.id = B256::from(id);
            let digest = filler.signing_hash(1, Address::ZERO).unwrap();
            let sig: Vec<u8> = s.owner.sign_hash_sync(&digest).unwrap().into();
            s.state
                .delegations
                .record_seen(&filler, &sig, Utc::now())
                .await
                .unwrap();
        }
        let mut one_too_many = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        one_too_many.id = B256::repeat_byte(0x7d);
        let msg = pending_message(s.owner.address(), now);
        let err = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &one_too_many, &s.owner),
        )
        .await
        .err()
        .expect("a record past the cap cannot act");
        assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
        assert!(s
            .state
            .delegations
            .get(one_too_many.owner, one_too_many.id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_session_record_of_an_owner_without_deployments_reads_no_pending_and_stores_nothing()
    {
        let s = setup();
        let ownerless = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &ownerless,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = pending_message(ownerless.address(), Utc::now().timestamp());
        let out = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &ownerless),
        )
        .await
        .expect("the listing answers");
        assert!(out.0.as_array().unwrap().is_empty());
        assert!(
            s.state
                .delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .is_none(),
            "no row can be stored for an owner without a deployment"
        );
    }

    #[tokio::test]
    async fn a_session_record_reading_the_notify_address_is_stored_below_the_cap() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let out = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .expect("a session holder with status reads the notification address");
        assert_eq!(out.0["email"], serde_json::Value::Null);
        assert!(
            s.state
                .delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .is_some(),
            "a record first seen on the notify route is stored"
        );
    }

    #[tokio::test]
    async fn a_session_record_reading_the_notify_address_beyond_the_cap_answers_429() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let mut filler = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let now = Utc::now().timestamp();
        for n in 0..500 {
            let mut id = [(n % 256) as u8; 32];
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            filler.id = B256::from(id);
            let digest = filler.signing_hash(1, Address::ZERO).unwrap();
            let sig: Vec<u8> = s.owner.sign_hash_sync(&digest).unwrap().into();
            s.state
                .delegations
                .record_seen(&filler, &sig, Utc::now())
                .await
                .unwrap();
        }
        let mut one_too_many = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        one_too_many.id = B256::repeat_byte(0x7e);
        let msg = notify_message(s.owner.address(), now, None);
        let err = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &one_too_many, &s.owner),
        )
        .await
        .err()
        .expect("a record past the cap cannot act");
        assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
    }

    #[tokio::test]
    async fn a_session_record_of_an_owner_without_deployments_reads_the_notify_address_without_storing(
    ) {
        let s = setup();
        let ownerless = PrivateKeySigner::random();
        let holder = PrivateKeySigner::random();
        let rec = record(
            &ownerless,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = notify_message(ownerless.address(), Utc::now().timestamp(), None);
        let out = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &ownerless),
        )
        .await
        .expect("the route answers");
        assert_eq!(out.0["email"], serde_json::Value::Null);
        assert!(
            s.state
                .delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .is_none(),
            "no row can be stored for an owner without a deployment"
        );
    }

    #[tokio::test]
    async fn a_forged_operator_record_is_named_not_owner_signed_before_its_kind() {
        for route_forged in ["pending", "notify"] {
            let s = setup();
            s.creds.set_pending(s.seal_id, 2).await.unwrap();
            let holder = PrivateKeySigner::random();
            let rec = record(&s.owner, &holder, "operator", vec!["status"]);
            let msg = if route_forged == "pending" {
                pending_message(s.owner.address(), Utc::now().timestamp())
            } else {
                notify_message(s.owner.address(), Utc::now().timestamp(), None)
            };
            let result = if route_forged == "pending" {
                handle_pending(
                    State(s.state.clone()),
                    with_record(&holder, &msg, &rec, &PrivateKeySigner::random()),
                )
                .await
            } else {
                handle_notify_get(
                    State(s.state.clone()),
                    with_record(&holder, &msg, &rec, &PrivateKeySigner::random()),
                )
                .await
            };
            let err = result.err().expect("a forged record is refused");
            assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{route_forged}");
            assert!(
                err.message.contains("not_owner_signed"),
                "{route_forged}: the signature is verified before the kind: {}",
                err.message
            );
        }
    }

    #[tokio::test]
    async fn the_notify_owner_comparison_runs_after_the_record_rules() {
        let s = setup();
        let holder = PrivateKeySigner::random();
        let other_owner = PrivateKeySigner::random();
        let now = Utc::now().timestamp();
        let expired = DelegationWire {
            expires_at: now - 1,
            issued_at: now - 100,
            ..record(
                &other_owner,
                &holder,
                "session",
                SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
            )
        };
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let err = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &expired, &other_owner),
        )
        .await
        .err()
        .expect("the expired record is refused");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(
            err.message.contains("expired"),
            "the rules run before the owner comparison: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_record_revoked_by_id_does_not_read_the_notify_address() {
        let s = setup();
        s.chain.set_owner_of(PrivateKeySigner::random().address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        s.state
            .delegations
            .revoke(rec.id, s.owner.address(), Utc::now())
            .await
            .unwrap();
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let err = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .err()
        .expect("a revoked record does not read the notify address");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "revoked");
    }

    #[tokio::test]
    async fn a_session_cutoff_stops_a_revoked_key_from_reading_the_notify_address() {
        let s = setup();
        s.chain.set_owner_of(PrivateKeySigner::random().address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        s.state
            .delegations
            .set_session_cutoff(s.owner.address(), Utc::now().timestamp() + 1)
            .await
            .unwrap();
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let err = handle_notify_get(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .err()
        .expect("a record issued before the cutoff does not read the notify address");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "revoked");
    }

    #[tokio::test]
    async fn a_record_held_by_the_owner_s_agent_seal_cannot_read_the_notify_address() {
        let s = setup();
        let rec = record(
            &s.owner,
            &s.agent_seal,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        let err = handle_notify_get(
            State(s.state.clone()),
            with_record(&s.agent_seal, &msg, &rec, &s.owner),
        )
        .await
        .err()
        .expect("the agentSeal of the owner's agent does not read the notify address by record");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "holder_is_agent_seal");
        assert!(
            s.state
                .delegations
                .get(rec.owner, rec.id)
                .await
                .unwrap()
                .is_none(),
            "the refused record is not stored"
        );
    }

    #[tokio::test]
    async fn a_record_revoked_by_id_does_not_read_the_pending_counts() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        s.chain.set_owner_of(PrivateKeySigner::random().address());
        let holder = PrivateKeySigner::random();
        let rec = record(
            &s.owner,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        s.state
            .delegations
            .revoke(rec.id, s.owner.address(), Utc::now())
            .await
            .unwrap();
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let err = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &s.owner),
        )
        .await
        .err()
        .expect("a revoked record does not read the pending counts");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "revoked");
    }

    #[tokio::test]
    async fn a_pending_read_whose_record_names_another_owner_is_refused() {
        let s = setup();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let holder = PrivateKeySigner::random();
        let other = PrivateKeySigner::random();
        let rec = record(
            &other,
            &holder,
            "session",
            SESSION_PRESET.iter().map(|p| p.as_str()).collect(),
        );
        let msg = pending_message(s.owner.address(), Utc::now().timestamp());
        let err = handle_pending(
            State(s.state.clone()),
            with_record(&holder, &msg, &rec, &other),
        )
        .await
        .err()
        .expect("a record of another owner does not read this owner's pending counts");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(
            err.message
                .contains("the record's owner is not the queried owner"),
            "{}",
            err.message
        );
    }
}
