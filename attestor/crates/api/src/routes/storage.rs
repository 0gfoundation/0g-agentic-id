//! The routes of storage paid from a 0G account (`docs/storage-accounts.md`).
//!
//! Three of them are the owner's: they read, open and take the card that
//! pays for an agent's storage, with the owner-signature headers of
//! `/settings` — the message is `AgenticID.Storage.v1:…` (`auth::storage`),
//! so a captured request does what it did and nothing else. The fourth is the
//! operator's: it binds the e-mail address the storage service takes no
//! upload without, with a document signed by the tapp app's owner as
//! `/admin/inference/providers` takes one. The address is never stored,
//! logged or answered.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Address;
use attestor_shared::agent_storage::{StorageError, StorageView, Whose};
use attestor_shared::auth::storage::{
    parse_storage_message, storage_message, StorageAct, StorageMessage,
};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::{Deployment, SealId};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

/// Freshness window for the owner-signed message (seconds, ±). Matches
/// `/settings`.
const AUTH_WINDOW_SECS: i64 = 300;

/// What the tapp app's owner signs over the notices document.
const NOTICES_DOMAIN: &str = "AgentDNA.StorageNotices.v1";
const NOTICES_MAX_BYTES: usize = 2 * 1024;

/// The one answer every route gives a [`StorageError`]: its own `Display` is
/// the message, the code and the fields beside `error` say what a client can
/// do.
pub(crate) fn refused(error: StorageError) -> ApiError {
    let message = error.to_string();
    match error {
        StorageError::CardMissing(state) => ApiError::precondition("storage_card_missing", message)
            .with_details(json!({
                "state": serde_json::to_value(state).unwrap_or(json!("none")),
            })),
        StorageError::Refused {
            whose,
            reason,
            resets_at,
        } => ApiError::precondition("storage_refused", message).with_details(json!({
            "reason": reason,
            "resets_at": resets_at,
            "whose": match whose {
                Whose::Own => json!("own"),
                Whose::Agent(seal) => json!(format!("{seal:#x}")),
            },
        })),
        StorageError::NoSuchOffer => {
            ApiError::with_code(StatusCode::NOT_FOUND, "no_such_offer", message)
        }
        StorageError::WalletNeeded => {
            ApiError::with_code(StatusCode::FORBIDDEN, "wallet_signature_needed", message)
        }
        StorageError::CardRefused { reason, now } => {
            ApiError::with_code(StatusCode::CONFLICT, "card_refused", message).with_details(json!({
                "reason": reason,
                "storage": serde_json::to_value(&*now).unwrap_or(json!(null)),
            }))
        }
        StorageError::NoticesRefused(reason) => {
            ApiError::with_code(StatusCode::CONFLICT, "notices_refused", message)
                .with_details(json!({ "reason": reason }))
        }
        StorageError::Busy => ApiError::with_code(StatusCode::CONFLICT, "storage_busy", message),
        StorageError::NotReady => ApiError::with_code(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_not_ready",
            message,
        ),
        StorageError::Off => ApiError::with_code(StatusCode::NOT_FOUND, "storage_off", message),
        StorageError::Unavailable(_) => ApiError::with_code(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_unavailable",
            message,
        ),
    }
}

/// Load the row, or 404.
async fn load(state: &AppState, seal_id: SealId) -> ApiResult<Deployment> {
    state
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))
}

/// Pull the owner-auth headers of `/settings`, parse the storage message and
/// check it is fresh.
fn storage_auth_parts(headers: &HeaderMap) -> ApiResult<(String, Vec<u8>, StorageMessage)> {
    let msg = super::settings::header_str(headers, "X-Auth-Message")?;
    let sig = super::settings::header_sig(headers, "X-Auth-Signature")?;
    let parsed = parse_storage_message(&msg).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let skew = (super::lifecycle_auth::delegation_now() - parsed.timestamp).abs();
    if skew > AUTH_WINDOW_SECS {
        return Err(ApiError::unauthorized(
            "stale or future X-Auth-Message timestamp",
        ));
    }
    Ok((msg, sig, parsed))
}

/// The message has to name this request's agent and ask for exactly this
/// route's act — an `accept` message for another offer than the body's is
/// refused here, before anybody is asked.
fn message_matches(seal_id: SealId, parsed: &StorageMessage, act: &StorageAct) -> ApiResult<()> {
    if parsed.seal_id != seal_id || &parsed.act != act {
        return Err(ApiError::bad_request(
            "X-Auth-Message does not ask for what this request does",
        ));
    }
    Ok(())
}

/// Who asked: the owner's own wallet, or an operator with `settings` — one
/// function for `/settings` and these routes. An owner that cannot be read
/// is 503 here.
async fn authorize_storage_owner(
    state: &AppState,
    d: &Deployment,
    msg: &str,
    sig: &[u8],
    headers: &HeaderMap,
) -> ApiResult<super::settings::OwnerSigner> {
    super::settings::authorize_signer(state, d, msg, sig, headers, |e| {
        ApiError::unavailable(format!("the agent's owner on chain cannot be read: {e}"))
    })
    .await
}

#[derive(Deserialize)]
pub struct ReadParams {
    seal_id: String,
}

/// GET /storage/account?seal_id=0x… — how the agent's storage stands.
pub async fn handle_get(
    State(state): State<AppState>,
    Query(p): Query<ReadParams>,
    headers: HeaderMap,
) -> ApiResult<(StatusCode, Json<StorageView>)> {
    let seal_id: SealId = p
        .seal_id
        .parse()
        .map_err(|_| ApiError::bad_request("seal_id must be 0x-prefixed 32-byte hex"))?;
    let (msg, sig, parsed) = storage_auth_parts(&headers)?;
    message_matches(seal_id, &parsed, &StorageAct::Read)?;
    let d = load(&state, seal_id).await?;
    let signer = authorize_storage_owner(&state, &d, &msg, &sig, &headers).await?;
    let view = state
        .storage
        .look(seal_id, signer.owner)
        .await
        .map_err(refused)?;
    tracing::info!(seal_id = ?seal_id, "storage account read");
    Ok((StatusCode::OK, Json(view)))
}

#[derive(Deserialize)]
pub struct OpenRequest {
    pub seal_id: SealId,
}

/// POST /storage/account — make the agent's storage account when there is
/// none, and answer as the read.
pub async fn handle_open(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenRequest>,
) -> ApiResult<(StatusCode, Json<StorageView>)> {
    let (msg, sig, parsed) = storage_auth_parts(&headers)?;
    message_matches(req.seal_id, &parsed, &StorageAct::Open)?;
    let d = load(&state, req.seal_id).await?;
    let signer = authorize_storage_owner(&state, &d, &msg, &sig, &headers).await?;
    let view = state
        .storage
        .open(req.seal_id, signer.owner)
        .await
        .map_err(refused)?;
    tracing::info!(seal_id = ?req.seal_id, "storage account opened");
    Ok((StatusCode::OK, Json(view)))
}

#[derive(Deserialize)]
pub struct AcceptRequest {
    pub seal_id: SealId,
    pub sponsorship: String,
}

/// POST /storage/account/accept — take an offer in the owner's name. A live
/// card of the owner's may be replaced with their wallet's signature only.
pub async fn handle_accept(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AcceptRequest>,
) -> ApiResult<(StatusCode, Json<StorageView>)> {
    let (msg, sig, parsed) = storage_auth_parts(&headers)?;
    message_matches(
        req.seal_id,
        &parsed,
        &StorageAct::Accept(req.sponsorship.clone()),
    )?;
    let d = load(&state, req.seal_id).await?;
    let signer = authorize_storage_owner(&state, &d, &msg, &sig, &headers).await?;
    let view = state
        .storage
        .accept(
            req.seal_id,
            signer.owner,
            &req.sponsorship,
            signer.wallet_signed,
        )
        .await
        .map_err(refused)?;
    tracing::info!(seal_id = ?req.seal_id, "storage offer taken");
    Ok((StatusCode::OK, Json(view)))
}

#[derive(Deserialize)]
pub struct NoticesRequest {
    /// Exact UTF-8 JSON bytes covered by the signature. Never re-serialize.
    pub document: String,
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoticesDocument {
    schema: u8,
    chain_id: u64,
    agentic_id_addr: Address,
    tapp_registry_addr: Address,
    attestor_app_id: String,
    expires_at: i64,
    address: String,
    code: Option<String>,
}

/// What the tapp app's owner signs over the notices document: the hex sha256
/// of its exact bytes.
fn notices_signing_message(document: &str) -> String {
    format!(
        "{NOTICES_DOMAIN}:{}",
        hex::encode(Sha256::digest(document.as_bytes()))
    )
}

/// An address has one `@`, no space or control character, and at most 254
/// characters; a code is 4 to 12 digits. The address itself is never in an
/// error message.
fn notices_parts_ok(doc: &NoticesDocument) -> bool {
    let address = doc.address.as_str();
    let code_ok = doc.code.as_deref().is_none_or(|code| {
        code.len() >= 4 && code.len() <= 12 && code.bytes().all(|b| b.is_ascii_digit())
    });
    address.len() <= 254
        && address.matches('@').count() == 1
        && !address
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && code_ok
}

/// POST /storage/notices — the operator's own two steps, once for a network:
/// the e-mail address without which the storage service takes no upload.
/// Without `code` it has a sign-in code mailed (202), with it the address is
/// bound (204). The address is neither stored nor logged.
pub async fn handle_notices(
    State(state): State<AppState>,
    Json(req): Json<NoticesRequest>,
) -> ApiResult<axum::response::Response> {
    if req.document.len() > NOTICES_MAX_BYTES {
        return Err(ApiError::bad_request(
            "the notices document is at most 2 KiB",
        ));
    }
    let doc: NoticesDocument = serde_json::from_str(&req.document).map_err(|_| {
        ApiError::bad_request("the notices document is not the schema this route takes")
    })?;
    if doc.schema != 1
        || doc.chain_id != state.cfg.chain_id
        || doc.agentic_id_addr != state.cfg.agentic_id_addr
        || doc.tapp_registry_addr != state.cfg.tapp_registry_addr
        || state.cfg.app_id.as_deref() != Some(doc.attestor_app_id.as_str())
    {
        return Err(ApiError::bad_request(
            "notices document belongs to another chain/contract",
        ));
    }
    let now = super::lifecycle_auth::delegation_now();
    if doc.expires_at <= now || doc.expires_at > now + AUTH_WINDOW_SECS {
        return Err(ApiError::unauthorized(
            "notices document must expire within the next 300 seconds",
        ));
    }
    if !notices_parts_ok(&doc) {
        return Err(ApiError::bad_request(
            "the address or the code is not formed",
        ));
    }
    super::providers::check_tapp_owner_signature(
        &state,
        &notices_signing_message(&req.document),
        &req.signature,
    )
    .await?;
    match &doc.code {
        None => {
            state
                .storage
                .send_notices_code(&doc.address)
                .await
                .map_err(refused)?;
            tracing::info!("storage notices: a sign-in code was asked for");
            Ok((StatusCode::ACCEPTED, Json(json!({"ok": true}))).into_response())
        }
        Some(code) => {
            state
                .storage
                .bind_notices(&doc.address, code)
                .await
                .map_err(refused)?;
            tracing::info!("storage notices: the address was bound");
            // A 204 answers nothing; the body would only be dropped on the wire.
            Ok(StatusCode::NO_CONTENT.into_response())
        }
    }
}
