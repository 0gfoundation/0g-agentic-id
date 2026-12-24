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
        deployment: d.for_everybody(),
        sandbox_way,
        preview_urls,
    }))
}

#[cfg(test)]
mod everybody_tests {
    use super::*;
    use crate::state::state_for_tests;
    use attestor_shared::mocks::InMemoryDeploymentRepo;
    use attestor_shared::{DeploymentPhase, StageStatus};
    use chrono::Utc;
    use std::sync::Arc;

    #[tokio::test]
    async fn the_deployment_route_carries_no_address_of_the_attestor() {
        let raw = "mint submit: error sending request for url (https://rpc.example/)";
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id: alloy::primitives::B256::from([7u8; 32]),
            agent_seal_addr: Default::default(),
            owner: Default::default(),
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::Failed {
                at: now,
                reason: raw.into(),
            },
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
        let state = AppState {
            deployments: repo.clone(),
            ..state_for_tests()
        };
        let answer = handle(State(state), Path(format!("{:#x}", alloy::primitives::B256::from([7u8; 32]))))
            .await
            .unwrap();
        let text = serde_json::to_string(&answer.0).unwrap();
        assert!(text.contains("mint submit: error sending request for url (…)"), "{text}");
        assert!(!text.contains("rpc.example"), "{text}");
    }
}
