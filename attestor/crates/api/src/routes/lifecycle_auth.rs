//! Owner and operator authorization for the attestor routes.
//!
//! Lifecycle envelopes (`/start`, `/stop`, `/reset`, `/retry`) are checked
//! against the CURRENT on-chain owner, read live via `owner_of` rather than
//! the cached `deployment.owner` (the unsigned `req.owner` field is never
//! trusted, and an indexer that lags cannot be exploited). The chain read
//! fails closed. Pre-mint (no `agent_id` on chain yet) the only known
//! authority is the deployer recorded at `/deploy`.
//!
//! A signer that is not the live owner is accepted only as the operator the
//! owner's current grant names, for a permission the grant lists
//! (`attestor_shared::auth::operator::authorize_delegate`): the same check
//! for lifecycle envelopes, settings, credentials and the listings.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Address;
use attestor_shared::auth::operator::{
    ActiveGrant, LifecyclePermission, Permission, RuntimeAuthorizationError, RuntimePrincipal,
};
use attestor_shared::sandbox::verify_envelope;
use attestor_shared::{Deployment, SandboxEnvelope};

/// `/retry`'s gate. The current owner's signed envelope passes as before;
/// another signer must be the operator holding `retry` (and the create's
/// permission when the retry creates a sandbox), with an operator create
/// envelope. `401` for a bad signature or any other signer, `500` when the
/// on-chain owner can't be read (fail closed).
pub(super) async fn authorize_retry_lifecycle(
    state: &AppState,
    d: &Deployment,
    envelope: &SandboxEnvelope,
) -> ApiResult<RuntimePrincipal> {
    // 1. The envelope must be a valid EIP-191 signature by its declared
    //    wallet_address (defeats a forged "wallet = owner" claim).
    verify_envelope(envelope, state.crypto.as_ref())
        .map_err(|e| ApiError::unauthorized(format!("envelope: {e}")))?;

    // 2. That wallet must be the current on-chain owner. Read live so the
    //    gate doesn't depend on indexer freshness; pre-mint there is no
    //    on-chain owner, so fall back to the deployer recorded at /deploy.
    let owner = match d.agent_id {
        Some(agent_id) => state
            .chain
            .owner_of(agent_id)
            .await
            .map_err(|e| ApiError::internal(format!("owner_of: {e}")))?,
        None => d.owner,
    };
    if envelope.wallet_address == owner {
        return Ok(RuntimePrincipal {
            owner,
            actor: owner,
            operator_version: None,
        });
    }
    if d.agent_id.is_none() {
        return Err(ApiError::unauthorized(
            "envelope signer is not the current owner",
        ));
    }
    attestor_shared::auth::operator::authorize_retry(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        d,
        envelope,
    )
    .await
    .map_err(runtime_authorization_error)
}

pub(crate) async fn authorize_operator(
    state: &AppState,
    d: &Deployment,
    owner: Address,
    signer: Address,
    permission: Permission,
) -> ApiResult<ActiveGrant> {
    attestor_shared::auth::operator::authorize_delegate(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        d,
        owner,
        signer,
        permission,
    )
    .await
    .map_err(|error| match error {
        RuntimeAuthorizationError::Denied(error) => ApiError::unauthorized(format!(
            "signer is not the current owner of this agent, nor its operator holding {permission}: {error}"
        )),
        error => runtime_authorization_error(error),
    })
}

pub(super) async fn authorize_runtime_lifecycle(
    state: &AppState,
    d: &Deployment,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
) -> ApiResult<RuntimePrincipal> {
    attestor_shared::auth::operator::authorize_runtime(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        d,
        envelope,
        permission,
    )
    .await
    .map_err(runtime_authorization_error)
}

pub(super) fn runtime_authorization_error(error: RuntimeAuthorizationError) -> ApiError {
    match error {
        RuntimeAuthorizationError::Denied(error) => {
            ApiError::unauthorized(format!("runtime authorization: {error}"))
        }
        RuntimeAuthorizationError::ChainUnavailable(error) => {
            ApiError::unavailable(format!("runtime owner verification unavailable: {error}"))
        }
        RuntimeAuthorizationError::StoreUnavailable(error) => {
            ApiError::internal(format!("runtime authorization storage: {error}"))
        }
    }
}

pub(super) fn boot_authorization_error(error: RuntimeAuthorizationError) -> ApiError {
    match error {
        RuntimeAuthorizationError::Denied(error) => {
            ApiError::forbidden(format!("boot authorization: {error}"))
        }
        error => runtime_authorization_error(error),
    }
}

/// Delegating compute management does not let an operator change the agent's
/// framework or select a different runtime image. The worker repeats this
/// validation against its configuration immediately before creating compute.
pub(super) fn validate_operator_create(
    state: &AppState,
    deployment: &Deployment,
    principal: &RuntimePrincipal,
    framework: Option<&str>,
    payload: &serde_json::Value,
) -> ApiResult<()> {
    if principal.actor == principal.owner {
        return Ok(());
    }
    // LEGACY(framework-migration): an agent recorded on a retired framework is
    // created on 0g-harness, which is no change of framework.
    let recorded = attestor_shared::retired_frameworks::created_on(deployment.framework.as_deref());
    if framework.is_some_and(|fw| recorded != Some(fw)) {
        return Err(ApiError::forbidden(
            "an operator cannot change the agent's framework",
        ));
    }
    attestor_shared::auth::operator::validate_operator_snapshot(
        &state.cfg,
        deployment.framework.as_deref(),
        payload,
    )
    .map_err(|error| ApiError::forbidden(format!("operator provisioning: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn dependency_outages_are_not_reported_as_invalid_authorization() {
        let rpc = runtime_authorization_error(RuntimeAuthorizationError::ChainUnavailable(
            anyhow::anyhow!("RPC unavailable"),
        ));
        assert_eq!(rpc.status, StatusCode::SERVICE_UNAVAILABLE);
        let storage = runtime_authorization_error(RuntimeAuthorizationError::StoreUnavailable(
            anyhow::anyhow!("database unavailable"),
        ));
        assert_eq!(storage.status, StatusCode::INTERNAL_SERVER_ERROR);
        let denied = runtime_authorization_error(RuntimeAuthorizationError::Denied(
            anyhow::anyhow!("operator authorization expired"),
        ));
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    }
}
