//! `GET /sandbox-offer?snapshot=<name>` — what an agent costs on the account
//! way now, from the list this attestor holds. Nobody signs for it.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct OfferParams {
    pub snapshot: Option<String>,
}

pub(crate) async fn handle(
    State(_state): State<AppState>,
    Query(_params): Query<OfferParams>,
) -> ApiResult<Response> {
    Err(ApiError::internal("the offer is not answered yet"))
}

#[allow(dead_code)]
fn with_cache_control(answer: serde_json::Value) -> Response {
    let mut response = Json(answer).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("max-age=10"));
    response
}
