//! `GET /sandbox-offer?snapshot=<name>` — what an agent costs on the account
//! way now, from the list this attestor holds. Nobody signs for it.

use super::ways;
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

/// Like the other names a query names: not empty, at most 64 bytes, of
/// lowercase letters, digits and '-'.
fn name_fits(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(crate) async fn handle(
    State(state): State<AppState>,
    Query(params): Query<OfferParams>,
) -> ApiResult<Response> {
    let snapshot = params
        .snapshot
        .unwrap_or_else(|| state.cfg.sandbox_snapshot.clone());
    if !name_fits(&snapshot) {
        return Err(ApiError::bad_request(
            "snapshot must be 1 to 64 bytes of lowercase letters, digits and '-'",
        ));
    }
    if state.ways.account().is_none() {
        return Err(ApiError::bad_request("this attestor has no sandbox broker"));
    }
    let offered = state
        .ways
        .what_an_hour_costs(&snapshot)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "the sandbox broker's list could not be read");
            ways::broker_unavailable()
        })?;
    let answer = serde_json::json!({
        "snapshot": snapshot,
        "hourly_micros": offered.hourly_micros,
        "stopped_hourly_micros": offered.stopped_hourly_micros,
        "providers": offered.providers,
    });
    let mut response = Json(answer).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("max-age=10"));
    Ok(response)
}
