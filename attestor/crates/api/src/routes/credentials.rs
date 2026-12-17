//! Credential sets for sealed's credential proxy (`auth::credentials`). Each
//! holder keeps its own set: the agent's owner, and the operator whose
//! current grant lists `credentials` (`auth::operator::authorize_delegate`).
//!
//! - `GET  /credentials?seal_id=`  holder-signed read: the signer's own set,
//!   its writebacks, and the ownership epoch the next set must be signed
//!   for; the owner also sees the operator's set (`others`).
//! - `POST /credentials`           holder-signed write of the signer's own
//!   set, which the signer signed too; compare-and-swap on that set's
//!   version (settings grammar under `AgenticID.Credentials.v1`).
//! - `POST /credentials/writeback` the container: a value sealed obtained
//!   (rotated refresh token, login), signed by agentSeal, from the current
//!   boot, for an entry in its holder's set with writebacks allowed.
//! - `GET  /credentials/pending`   owner-signed: pending-request counts of
//!   every agent the signer owns, and of every agent whose current operator
//!   grant names the signer with `credentials`.
//! - `GET|POST /credentials/notify` owner-signed: read or set the address the
//!   owner is told at when an agent's pending count rises. Never delegated.
//!
//! attestor never sees a value: definitions are checked against the signed
//! hashes, values only by the hash of their ciphertext.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::{Address, B256};
use attestor_shared::auth::credentials::{
    parse_notify_message, parse_owner_message, parse_pending_message, set_signer,
    validate_document, verify_writeback, Document, Expect, Writeback, CREDENTIALS_DOMAIN,
    MAX_DOCUMENT_BYTES,
};
use attestor_shared::auth::operator::{route, Permission, RuntimeAuthorizationError};
use attestor_shared::auth::settings::settings_digest_hex;
use attestor_shared::credentials_repo::StoredCredentials;
use attestor_shared::notify::{
    expiry_notice, operator_pending_notice, pending_notice, valid_email,
};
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
    let current: Vec<StoredCredentials> = state
        .credentials
        .sets(seal_id)
        .await?
        .into_iter()
        .filter(|c| c.owner_epoch == epoch)
        .collect();
    let mut out = match current.iter().find(|c| c.holder == signer) {
        Some(c) => json!({
            "version": c.version, "owner_epoch": epoch,
            "document": c.document, "writebacks": c.writebacks,
        }),
        None => json!({"version": 0, "owner_epoch": epoch, "document": null, "writebacks": {}}),
    };
    if signer == owner {
        let others = match current.iter().any(|c| c.holder != owner) {
            true => active_credentials_operator(&state, &d, owner).await,
            false => Ok(None),
        };
        match others {
            Ok(others) => {
                out["others"] = json!(current
                    .iter()
                    .filter(|c| Some(c.holder) == others)
                    .map(|c| json!({"holder": c.holder, "version": c.version, "document": c.document}))
                    .collect::<Vec<_>>());
            }
            Err(error) => {
                tracing::warn!(seal_id = ?seal_id, error = %error.message, "operator grant check unavailable; the owner's set is read without the operator's");
            }
        }
    }
    Ok(Json(out))
}

pub(crate) async fn active_credentials_operator(
    state: &AppState,
    d: &Deployment,
    owner: Address,
) -> ApiResult<Option<Address>> {
    active_operator(state, d, owner, route::CREDENTIALS).await
}

pub(crate) async fn active_operator(
    state: &AppState,
    d: &Deployment,
    owner: Address,
    permission: Permission,
) -> ApiResult<Option<Address>> {
    if d.agent_id.is_none() {
        return Ok(None);
    }
    match attestor_shared::auth::operator::active_grant(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        d,
        owner,
    )
    .await
    {
        Ok(grant) => Ok(grant.permits(permission).then_some(grant.operator)),
        Err(RuntimeAuthorizationError::Denied(_)) => Ok(None),
        Err(error) => Err(super::lifecycle_auth::runtime_authorization_error(error)),
    }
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
        seal_id: SealId,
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
    if set_signer(&req.document, state.cfg.chain_id, state.cfg.agentic_id_addr)
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        != signer
    {
        return Err(ApiError::bad_request(
            "the credential set must be signed by the wallet that posts it: each holder writes only its own set",
        ));
    }
    let epoch = state.credentials.epoch(req.seal_id).await?;
    let current = state
        .credentials
        .get(req.seal_id, signer)
        .await?
        .filter(|c| c.owner_epoch == epoch);
    let base = current.as_ref().map_or(0, |c| c.version);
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
            holder: signer,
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
            signer,
            owner,
            epoch,
            base,
            doc,
            serde_json::Value::Object(carried),
        )
        .await?
    {
        Some(version) => {
            tracing::info!(seal_id = ?req.seal_id, version, entries = req.document.set.entries.len(), holder = %signer, by_operator = signer != owner, "credential set stored");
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
    #[serde(default)]
    holder: Option<Address>,
    writeback: Writeback,
}

pub async fn handle_writeback(
    State(state): State<AppState>,
    Json(req): Json<WritebackRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let d = load(&state, req.seal_id).await?;
    verify_writeback(
        req.seal_id,
        req.holder,
        &req.name,
        &req.writeback,
        d.agent_seal_addr,
    )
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
    let owner = live_owner(&state, &d).await?;
    let holder = req.holder.unwrap_or(owner);
    if holder != owner && active_credentials_operator(&state, &d, owner).await? != Some(holder) {
        return Err(ApiError::forbidden(
            "holder_not_authorized: the set's holder is neither the owner nor the operator holding credentials",
        ));
    }
    let epoch = state.credentials.epoch(req.seal_id).await?;
    let stored = state
        .credentials
        .get(req.seal_id, holder)
        .await?
        .filter(|c| c.owner_epoch == epoch)
        .ok_or_else(|| ApiError::not_found("no credential set of this holder for this agent"))?;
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
        .put_writeback(req.seal_id, holder, &req.name, stored.version, w)
        .await?
    {
        return Err(ApiError::conflict(
            "stale_manifest: the credential set changed",
        ));
    }
    tracing::info!(seal_id = ?req.seal_id, name = %req.name, %holder, "credential writeback stored");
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
    if signer_of(&state, &msg, &sig).await? != account {
        return Err(ApiError::unauthorized(
            "signer does not match the owner in X-Auth-Message",
        ));
    }
    if let Some(presented) = super::lifecycle_auth::presented_delegation(&headers)? {
        let record = &presented.record;
        attestor_shared::auth::delegation::verify_delegation_signature(
            record,
            &presented.signature,
            state.cfg.chain_id,
            state.cfg.agentic_id_addr,
        )
        .map_err(|e| ApiError::unauthorized(format!("delegation: {e}")))?;
        let revoked = state
            .delegations
            .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
            .await?;
        attestor_shared::auth::delegation::check_delegation_listing(
            record,
            account,
            record.owner,
            super::lifecycle_auth::owner_since_of_record(&state, record).await?,
            route::CREDENTIALS.as_str(),
            chrono::Utc::now().timestamp(),
            |id| id == record.id && revoked,
        )
        .map_err(|e| ApiError::unauthorized(format!("delegation: {e}")))?;
        let rows: Vec<Deployment> = if record.agents.is_empty() {
            state.deployments.list_by_owner(record.owner).await?
        } else {
            let mut out = Vec::new();
            for agent in &record.agents {
                if let Ok(seal) = agent.parse() {
                    if let Some(d) = state.deployments.get(seal).await? {
                        out.push(d);
                    }
                }
            }
            out
        };
        state
            .delegations
            .record_seen(record, &presented.signature, chrono::Utc::now())
            .await?;
        let seals: Vec<SealId> = rows.iter().map(|d| d.seal_id).collect();
        let mut out = Vec::new();
        for p in state.credentials.pending_counts(&seals).await? {
            let Some(d) = rows.iter().find(|d| d.seal_id == p.seal_id) else {
                continue;
            };
            out.push(json!({
                "seal_id": p.seal_id, "agent_id": d.agent_id.map(|a| a.to_string()),
                "pending": p.pending, "updated_at": p.updated_at,
            }));
        }
        return Ok(Json(json!(out)));
    }
    let rows: Vec<Deployment> = state.deployments.list_by_owner(account).await?;
    let operated = match attestor_shared::auth::operator::operated_deployments(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.delegations.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        account,
        route::CREDENTIALS_PENDING,
    )
    .await
    {
        Ok(operated) => operated,
        Err(error) if !rows.is_empty() => {
            tracing::warn!(%account, %error, "operated agents left out of the pending counts");
            Vec::new()
        }
        Err(error) => return Err(super::lifecycle_auth::runtime_authorization_error(error)),
    };
    let mut seals: Vec<SealId> = rows.iter().map(|d| d.seal_id).collect();
    seals.extend(
        operated
            .iter()
            .map(|d| d.seal_id)
            .filter(|seal| !rows.iter().any(|d| d.seal_id == *seal)),
    );
    let mut out = Vec::new();
    for p in state.credentials.pending_counts(&seals).await? {
        let d = if let Some(d) = operated.iter().find(|d| d.seal_id == p.seal_id) {
            d
        } else {
            // Only agents the signer still owns: a sold agent's count is not
            // the seller's to see, even before the index catches up.
            let Some(d) = rows.iter().find(|d| d.seal_id == p.seal_id) else {
                continue;
            };
            if live_owner(&state, d).await.ok() != Some(account) {
                continue;
            }
            d
        };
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
    if signer_of(&state, &msg, &sig).await? != owner {
        return Err(ApiError::unauthorized(
            "signer does not match the owner in X-Auth-Message",
        ));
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

/// After a status report: tell the owner, and the operator whose grant lists
/// `credentials`, when the agent's pending count rose (at most once per
/// cooldown per agent). Best effort and off the
/// report's path; a failure is logged, never retried here (the next report
/// claims again while the count stays above what was notified).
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
        let operator = match active_credentials_operator(&state, &d, owner).await {
            Ok(Some(operator)) => operator,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(seal_id = ?seal_id, error = %e.message, "pending notification: operator grant unreadable; the operator is not told");
                return;
            }
        };
        if let Ok(Some(to)) = state.credentials.notify_address(operator).await {
            let (subject, text) = operator_pending_notice(&agent, pending);
            if let Err(e) = notify.notifier.send(&to, &subject, &text).await {
                tracing::warn!(seal_id = ?seal_id, error = %e, "operator pending notification not sent");
            }
        }
    });
}

/// How far ahead an owner is reminded that a credential expires.
const EXPIRY_NOTICE_SECS: i64 = 7 * 24 * 3600;

/// Remind each holder of its credentials that expire within a week: once per
/// entry, set version and expiry; only sets of the current ownership, the
/// owner's while it is the live owner, the operator's while its grant lists
/// `credentials`, and only once the holder has an address (a reminder not
/// sent is not spent). Returns how many were sent.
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
        let held_by_operator = set.holder != set.owner;
        if held_by_operator
            && active_credentials_operator(state, &d, set.owner)
                .await
                .ok()
                .flatten()
                != Some(set.holder)
        {
            continue;
        }
        let Some(to) = state.credentials.notify_address(set.holder).await? else {
            continue;
        };
        let agent = d
            .agent_id
            .map(|a| a.to_string())
            .unwrap_or_else(|| format!("{seal_id:#x}"));
        for (name, at) in soon {
            if !state
                .credentials
                .claim_reminder(
                    seal_id,
                    &reminder_key(set.holder, held_by_operator, &name),
                    set.version,
                    at,
                )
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

fn reminder_key(holder: Address, held_by_operator: bool, name: &str) -> String {
    match held_by_operator {
        true => format!("{holder:#x}/{name}"),
        false => name.to_string(),
    }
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
mod tests {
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

    struct Setup {
        state: AppState,
        owner: PrivateKeySigner,
        agent_seal: PrivateKeySigner,
        seal_id: SealId,
        chain: Arc<MockChain>,
        creds: Arc<InMemoryCredentialRepo>,
        sent: Arc<RecordingNotifier>,
    }

    fn setup() -> Setup {
        setup_with(Some(alloy::primitives::U256::from(7u64)))
    }

    /// `setup`, with the agent minted (`Some`) or not yet (`None`).
    fn setup_with(agent_id: Option<alloy::primitives::U256>) -> Setup {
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
            last_provision_error: None,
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
            jobs: Arc::new(InMemoryJobQueue::new()),
            events: Arc::new(InMemoryEventBus::new()),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            sandbox_grantee: None,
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

    fn headers(signer: &PrivateKeySigner, msg: &str) -> HeaderMap {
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

    fn b64e(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    /// A document with one entry, signed by `signer` for `version`/`epoch`.
    fn document(
        s: &Setup,
        signer: &PrivateKeySigner,
        version: u64,
        epoch: u64,
        writeback: bool,
    ) -> Document {
        document_described(s, signer, version, epoch, writeback, "")
    }

    /// `document`, with gcp's definition carrying `description`.
    fn document_described(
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

    async fn write(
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

    fn writeback(s: &Setup, key: &PrivateKeySigner, boot: &str) -> WritebackRequest {
        writeback_of(s, key, boot, None)
    }

    fn writeback_of(
        s: &Setup,
        key: &PrivateKeySigner,
        boot: &str,
        holder: Option<Address>,
    ) -> WritebackRequest {
        let binding = format!("value:{}", keccak256(b"ciphertext sealed to the agent"));
        let ct = b"rotated refresh token, sealed".to_vec();
        let msg = writeback_message(s.seal_id, holder, "gcp", &binding, boot, &ct);
        let sig = key.sign_hash_sync(&keccak256(msg.as_bytes())).unwrap();
        WritebackRequest {
            seal_id: s.seal_id,
            name: "gcp".into(),
            holder,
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
        let stored = s
            .creds
            .get(s.seal_id, s.owner.address())
            .await
            .unwrap()
            .unwrap();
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
        let stored = s
            .creds
            .get(s.seal_id, s.owner.address())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.writebacks["gcp"]["boot_id"], boot_hex,
            "carried over"
        );
        let _ = write(&s, &s.owner, 2, &document(&s, &s.owner, 3, 0, false))
            .await
            .unwrap();
        let stored = s
            .creds
            .get(s.seal_id, s.owner.address())
            .await
            .unwrap()
            .unwrap();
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
            .get(s.seal_id, s.owner.address())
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
                .get(s.seal_id, s.owner.address())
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
        // Sold: the seller no longer sees it.
        s.chain.set_owner_of(PrivateKeySigner::random().address());
        let out = handle_pending(State(s.state.clone()), headers(&s.owner, &msg))
            .await
            .unwrap();
        assert_eq!(out.0.as_array().unwrap().len(), 0);
    }

    async fn read(s: &Setup, signer: &PrivateKeySigner) -> ApiResult<Json<serde_json::Value>> {
        let msg = owner_message(
            CREDENTIALS_DOMAIN,
            s.seal_id,
            Utc::now().timestamp(),
            0,
            None,
        );
        handle_get(
            State(s.state.clone()),
            headers(signer, &msg),
            Query(ReadParams {
                seal_id: format!("{:#x}", s.seal_id),
            }),
        )
        .await
    }

    async fn appoint(s: &Setup, base: i64, operator: &PrivateKeySigner, permissions: &[&str]) {
        crate::routes::operator::test_support::appoint_v2(
            &s.state,
            s.seal_id,
            &s.owner,
            base,
            operator.address(),
            permissions,
        )
        .await;
    }

    #[tokio::test]
    async fn each_holder_reads_and_writes_only_its_own_set() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        appoint(&s, 0, &operator, &["start", "stop", "session"]).await;
        assert_eq!(
            read(&s, &operator).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            write(&s, &operator, 0, &document(&s, &operator, 1, 0, false))
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();

        appoint(&s, 1, &operator, &["credentials"]).await;
        let mine = read(&s, &operator).await.unwrap().0;
        assert_eq!(
            (mine["version"].clone(), mine["document"].clone()),
            (json!(0), json!(null))
        );
        assert!(
            mine.get("others").is_none(),
            "the operator never sees the owner's set"
        );
        let (_, resp) = write(&s, &operator, 0, &document(&s, &operator, 1, 0, false))
            .await
            .unwrap();
        assert_eq!(resp.0["version"], 1);
        let (_, resp) = write(
            &s,
            &operator,
            1,
            &document_described(&s, &operator, 2, 0, false, "op"),
        )
        .await
        .unwrap();
        assert_eq!(resp.0["version"], 2);
        assert_eq!(
            write(&s, &operator, 2, &document(&s, &s.owner, 3, 0, false))
                .await
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST,
            "the operator cannot store a set the owner signed"
        );
        assert_eq!(
            write(&s, &s.owner, 1, &document(&s, &operator, 2, 0, false))
                .await
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST,
            "nor the owner one the operator signed"
        );
        let owner_view = read(&s, &s.owner).await.unwrap().0;
        assert_eq!(owner_view["version"], 1);
        assert_eq!(owner_view["others"].as_array().unwrap().len(), 1);
        assert_eq!(owner_view["others"][0]["holder"], json!(operator.address()));
        assert_eq!(owner_view["others"][0]["version"], 2);
        assert_eq!(read(&s, &operator).await.unwrap().0["version"], 2);
        let op = s
            .creds
            .get(s.seal_id, operator.address())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (op.holder, op.owner, op.version),
            (operator.address(), s.owner.address(), 2)
        );
        assert_eq!(
            s.creds
                .get(s.seal_id, s.owner.address())
                .await
                .unwrap()
                .unwrap()
                .version,
            1
        );

        appoint(&s, 2, &operator, &["start"]).await;
        assert_eq!(
            read(&s, &operator).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(read(&s, &s.owner).await.unwrap().0["others"], json!([]));
        assert!(
            s.creds
                .get(s.seal_id, operator.address())
                .await
                .unwrap()
                .is_some(),
            "kept, though no longer served"
        );
        let stranger = PrivateKeySigner::random();
        assert_eq!(
            read(&s, &stranger).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        appoint(&s, 3, &operator, &["credentials"]).await;
        s.chain.set_owner_of(stranger.address());
        assert_eq!(
            read(&s, &operator).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn the_owner_reads_its_own_set_while_the_grant_cannot_be_checked() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        appoint(&s, 0, &operator, &["credentials"]).await;
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, false))
            .await
            .unwrap();
        let _ = write(&s, &operator, 0, &document(&s, &operator, 1, 0, false))
            .await
            .unwrap();
        s.chain.set_checkpoint_canonical_failure(true);
        let read_back = read(&s, &s.owner).await.unwrap().0;
        assert_eq!(read_back["version"], 1);
        assert!(read_back.get("others").is_none());
        assert_eq!(
            read(&s, &operator).await.unwrap_err().status,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn owned_pending_counts_survive_an_operated_check_that_fails() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        appoint(&s, 0, &operator, &["credentials"]).await;
        let mut own = s.state.deployments.get(s.seal_id).await.unwrap().unwrap();
        let owned_seal = B256::repeat_byte(0xbb);
        own.seal_id = owned_seal;
        own.owner = operator.address();
        own.agent_id = None;
        let repo = s.state.deployments.clone();
        let msg = pending_message(operator.address(), Utc::now().timestamp());
        let pending = || handle_pending(State(s.state.clone()), headers(&operator, &msg));
        assert_eq!(pending().await.unwrap().0.as_array().unwrap().len(), 1);
        s.chain.set_checkpoint_canonical_failure(true);
        assert_eq!(
            pending().await.unwrap_err().status,
            StatusCode::SERVICE_UNAVAILABLE,
            "nothing could be counted"
        );
        repo.insert(&own).await.unwrap();
        s.creds.set_pending(owned_seal, 5).await.unwrap();
        let out = pending().await.unwrap().0;
        assert_eq!(out.as_array().unwrap().len(), 1);
        assert_eq!(out[0]["seal_id"], json!(owned_seal));
        assert_eq!(out[0]["pending"], 5);
        s.chain.set_checkpoint_canonical_failure(false);
        assert_eq!(pending().await.unwrap().0.as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_writeback_lands_in_its_holders_set() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        appoint(&s, 0, &operator, &["credentials"]).await;
        let _ = write(&s, &s.owner, 0, &document(&s, &s.owner, 1, 0, true))
            .await
            .unwrap();
        let _ = write(&s, &operator, 0, &document(&s, &operator, 1, 0, true))
            .await
            .unwrap();
        let boot = B256::repeat_byte(0x42);
        s.creds.set_boot_id(s.seal_id, boot);
        let boot = format!("{boot:#x}");
        let _ = handle_writeback(
            State(s.state.clone()),
            Json(writeback_of(
                &s,
                &s.agent_seal,
                &boot,
                Some(operator.address()),
            )),
        )
        .await
        .unwrap();
        assert!(s
            .creds
            .get(s.seal_id, operator.address())
            .await
            .unwrap()
            .unwrap()
            .writebacks
            .get("gcp")
            .is_some());
        assert!(s
            .creds
            .get(s.seal_id, s.owner.address())
            .await
            .unwrap()
            .unwrap()
            .writebacks
            .get("gcp")
            .is_none());
        let _ = handle_writeback(
            State(s.state.clone()),
            Json(writeback_of(
                &s,
                &s.agent_seal,
                &boot,
                Some(s.owner.address()),
            )),
        )
        .await
        .unwrap();
        assert!(s
            .creds
            .get(s.seal_id, s.owner.address())
            .await
            .unwrap()
            .unwrap()
            .writebacks
            .get("gcp")
            .is_some());

        let mut mislabeled = writeback_of(&s, &s.agent_seal, &boot, Some(operator.address()));
        mislabeled.holder = Some(s.owner.address());
        assert_eq!(
            handle_writeback(State(s.state.clone()), Json(mislabeled))
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED,
            "the holder is part of what agentSeal signed"
        );
        let stranger = PrivateKeySigner::random().address();
        assert_eq!(
            handle_writeback(
                State(s.state.clone()),
                Json(writeback_of(&s, &s.agent_seal, &boot, Some(stranger)))
            )
            .await
            .unwrap_err()
            .status,
            StatusCode::FORBIDDEN
        );
        appoint(&s, 1, &operator, &["start"]).await;
        assert_eq!(
            handle_writeback(
                State(s.state.clone()),
                Json(writeback_of(
                    &s,
                    &s.agent_seal,
                    &boot,
                    Some(operator.address())
                ))
            )
            .await
            .unwrap_err()
            .status,
            StatusCode::FORBIDDEN,
            "the operator no longer holds credentials"
        );
    }

    #[tokio::test]
    async fn pending_counts_cover_the_agents_the_signer_operates_with_credentials() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        let pending = |signer: &PrivateKeySigner| {
            let msg = pending_message(signer.address(), Utc::now().timestamp());
            handle_pending(State(s.state.clone()), headers(signer, &msg))
        };
        assert_eq!(pending(&operator).await.unwrap().0, json!([]));
        appoint(&s, 0, &operator, &["start", "session"]).await;
        assert_eq!(pending(&operator).await.unwrap().0, json!([]));
        appoint(&s, 1, &operator, &["credentials"]).await;
        let out = pending(&operator).await.unwrap().0;
        assert_eq!(out.as_array().unwrap().len(), 1);
        assert_eq!(out[0]["seal_id"], json!(s.seal_id));
        assert_eq!(out[0]["pending"], 2);
        assert_eq!(pending(&s.owner).await.unwrap().0[0]["pending"], 2);
        let revoke = crate::routes::operator::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner.address(),
            2,
            None,
            &[],
        )
        .await;
        crate::routes::operator::test_support::put_signed(&s.state, s.seal_id, &s.owner, &revoke)
            .await
            .unwrap();
        assert_eq!(pending(&operator).await.unwrap().0, json!([]));
    }

    #[tokio::test]
    async fn notify_stays_owner_only() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        appoint(&s, 0, &operator, &["credentials"]).await;
        let msg = notify_message(s.owner.address(), Utc::now().timestamp(), None);
        assert_eq!(
            handle_notify_get(State(s.state.clone()), headers(&operator, &msg))
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );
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

        // Someone else cannot point the owner's notifications elsewhere.
        let err = set_notify(
            &s,
            &PrivateKeySigner::random(),
            r#"{"email":"x@example.org"}"#,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        // One plain address only.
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

    async fn settle() {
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
            .put(
                s.seal_id,
                s.owner.address(),
                s.owner.address(),
                0,
                0,
                doc,
                json!({}),
            )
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

    #[tokio::test]
    async fn an_operator_with_credentials_hears_of_pending_requests_too() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        s.creds
            .set_notify_address(operator.address(), Some("op@example.org"))
            .await
            .unwrap();
        appoint(&s, 0, &operator, &["start", "stop", "session"]).await;
        s.creds.set_pending(s.seal_id, 1).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        assert!(s.sent.sent.lock().unwrap().is_empty());

        appoint(&s, 1, &operator, &["credentials"]).await;
        s.creds.set_pending(s.seal_id, 0).await.unwrap();
        s.creds.set_pending(s.seal_id, 2).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        {
            let sent = s.sent.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, "op@example.org");
            assert!(sent[0].2.contains("as its operator") && sent[0].2.contains("cred 7 pending"));
        }

        s.creds
            .set_notify_address(s.owner.address(), Some("owner@example.org"))
            .await
            .unwrap();
        s.creds.set_pending(s.seal_id, 0).await.unwrap();
        s.creds.set_pending(s.seal_id, 1).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        {
            let sent = s.sent.sent.lock().unwrap();
            let to: Vec<&str> = sent[1..].iter().map(|m| m.0.as_str()).collect();
            assert_eq!(to, ["owner@example.org", "op@example.org"]);
        }

        let revoke = crate::routes::operator::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner.address(),
            2,
            None,
            &[],
        )
        .await;
        crate::routes::operator::test_support::put_signed(&s.state, s.seal_id, &s.owner, &revoke)
            .await
            .unwrap();
        s.creds.set_pending(s.seal_id, 0).await.unwrap();
        s.creds.set_pending(s.seal_id, 1).await.unwrap();
        notify_pending(&s.state, s.seal_id);
        settle().await;
        let sent = s.sent.sent.lock().unwrap();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[3].0, "owner@example.org");
    }

    #[tokio::test]
    async fn each_holder_is_reminded_of_its_own_expiring_credentials() {
        let s = setup();
        let operator = PrivateKeySigner::random();
        appoint(&s, 0, &operator, &["credentials"]).await;
        let at = Utc::now().timestamp() + 3 * 86400;
        let def = |name: &str| {
            b64e(&serde_json::to_vec(&json!({"v":1,"name":name,"expires_at":at})).unwrap())
        };
        s.creds
            .put(
                s.seal_id,
                s.owner.address(),
                s.owner.address(),
                0,
                0,
                json!({"defs": {"key": def("key")}}),
                json!({}),
            )
            .await
            .unwrap();
        s.creds
            .put(
                s.seal_id,
                operator.address(),
                s.owner.address(),
                0,
                0,
                json!({"defs": {"key": def("key")}}),
                json!({}),
            )
            .await
            .unwrap();
        s.creds
            .set_notify_address(s.owner.address(), Some("owner@example.org"))
            .await
            .unwrap();
        s.creds
            .set_notify_address(operator.address(), Some("op@example.org"))
            .await
            .unwrap();
        assert_eq!(remind_expiring(&s.state).await.unwrap(), 2);
        assert_eq!(remind_expiring(&s.state).await.unwrap(), 0);
        {
            let mut to: Vec<String> = s
                .sent
                .sent
                .lock()
                .unwrap()
                .iter()
                .map(|m| m.0.clone())
                .collect();
            to.sort();
            assert_eq!(to, ["op@example.org", "owner@example.org"]);
        }

        appoint(&s, 1, &operator, &["start"]).await;
        s.creds
            .put(
                s.seal_id,
                operator.address(),
                s.owner.address(),
                0,
                1,
                json!({"defs": {"key": def("key"), "other": def("other")}}),
                json!({}),
            )
            .await
            .unwrap();
        assert_eq!(remind_expiring(&s.state).await.unwrap(), 0);
    }
}
