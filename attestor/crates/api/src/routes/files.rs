use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::{Address, Bytes};
use attestor_shared::agent_storage::FileAhead;
use attestor_shared::auth::files::verify_files_signature;
use attestor_shared::auth::status::{binding_hash, is_status_token};
use attestor_shared::SealId;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderName};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;

const UNBUFFERED: HeaderName = HeaderName::from_static("x-accel-buffering");

#[derive(Deserialize)]
pub struct FilesRequest {
    seal_id: SealId,
    status_binding: String,
    agent_seal_signature: Bytes,
}

pub async fn handle(
    State(state): State<AppState>,
    Json(req): Json<FilesRequest>,
) -> ApiResult<Response> {
    let agent = state
        .deployments
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;
    if !is_status_token(&req.status_binding) {
        return Err(ApiError::bad_request("invalid status token"));
    }
    verify_files_signature(
        req.seal_id,
        &req.status_binding,
        &req.agent_seal_signature,
        agent.agent_seal_addr,
        state.crypto.as_ref(),
    )
    .map_err(|e| ApiError::unauthorized(format!("agent_seal_signature: {e}")))?;
    if !state
        .deployments
        .status_token_is_current(req.seal_id, binding_hash(&req.status_binding))
        .await?
    {
        return Err(ApiError::forbidden(
            "another boot of the agent is the current one",
        ));
    }
    let files = state
        .storage
        .files_ahead(req.seal_id)
        .ok_or_else(|| ApiError::not_found("no file of the agent was read ahead"))?;
    let parts = files.flat_map(|file| {
        futures::stream::iter([head_of(&file), file.file.bytes].map(Ok::<_, Infallible>))
    });
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (UNBUFFERED, "no"),
        ],
        Body::from_stream(parts),
    )
        .into_response())
}

fn head_of(file: &FileAhead) -> axum::body::Bytes {
    let head = json!({
        "hash": file.hash,
        "account": file.account,
        "size": file.file.bytes.len(),
        "chunk_size": file.file.chunk_size,
    });
    format!("{head}\n").into()
}

pub(super) fn begin_to_read(state: &AppState, seal_id: SealId, owner: Address) {
    let storage = state.storage.clone();
    tokio::spawn(async move {
        match storage.for_boot(seal_id, owner).await {
            Ok(Some(access)) => {
                storage.read_ahead(seal_id, &access);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::info!(?seal_id, %error, "no file is read ahead for this start")
            }
        }
    });
}
