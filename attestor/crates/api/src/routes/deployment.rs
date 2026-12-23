//! GET /deployment/:seal_id — fetch the current state of a deployment.
//!
//! Unauthenticated, and `/deployments` publishes every seal_id, so whatever
//! the row serializes is readable fleet-wide. What must stay inside the
//! process is kept out at the type (`#[serde(skip_serializing)]` on
//! `Deployment`): the owner's settings document, the container pubkey and
//! its master-secret-derived MAC, and the iData retry material.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::B256;
use attestor_shared::Deployment;
use axum::extract::{Path, State};
use axum::Json;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct DeploymentView {
    #[serde(flatten)]
    deployment: Deployment,
    /// Who sold the sandbox (`deposit` or `account`), for whoever is about to
    /// sign a start or a stop: that names the seller. Absent without a
    /// sandbox. Who pays and which provider runs it is the owner's to know
    /// (`/deployments`).
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_way: Option<&'static str>,
    /// Where the sandbox answers, by port, when its seller is the broker: every
    /// provider has addresses of its own. The one it serves at stands in the
    /// agent's card for everybody anyway.
    #[serde(skip_serializing_if = "Option::is_none")]
    preview_urls: Option<BTreeMap<u16, String>>,
}

pub async fn handle(
    State(state): State<AppState>,
    Path(seal_id_hex): Path<String>,
) -> ApiResult<Json<DeploymentView>> {
    let seal_id: B256 = seal_id_hex
        .parse()
        .map_err(|_| ApiError::bad_request("seal_id must be 0x-prefixed 32-byte hex"))?;
    let d = state
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("deployment not found"))?;
    let (sandbox_way, preview_urls) = match d.sandbox_id.as_deref().filter(|id| !id.is_empty()) {
        Some(id) => match state.ways.placement(id).await? {
            Some(placement) => (Some("account"), Some(placement.preview_urls)),
            None => (Some("deposit"), None),
        },
        None => (None, None),
    };
    Ok(Json(DeploymentView {
        deployment: d,
        sandbox_way,
        preview_urls,
    }))
}
