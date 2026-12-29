use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::B256;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;

pub async fn handle(
    State(state): State<AppState>,
    Path(root): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let root: B256 = root
        .parse()
        .map_err(|_| ApiError::bad_request("the name of a file is 0x and 64 hex digits"))?;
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
