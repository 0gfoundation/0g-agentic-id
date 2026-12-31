use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::B256;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;

static AT_ONCE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
const TURN_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

pub async fn handle(
    State(state): State<AppState>,
    Path(root): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let root: B256 = root
        .parse()
        .map_err(|_| ApiError::bad_request("the name of a file is 0x and 64 hex digits"))?;
    let _turn = tokio::time::timeout(TURN_WITHIN, AT_ONCE.acquire())
        .await
        .map_err(|_| ApiError::unavailable("too many files are being read at once; retry"))?;
    let content = state
        .first_data
        .content(root)
        .await?
        .ok_or_else(|| ApiError::not_found("the attestor does not keep this file"))?;
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        content.to_vec(),
    ))
}
