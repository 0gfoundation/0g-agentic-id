//! Owner and operator authorization for the attestor routes.
//!
//! Lifecycle envelopes (`/start`, `/stop`, `/reset`, `/retry`) are checked
//! against the CURRENT on-chain owner, read live via `owner_of` rather than
//! the cached `deployment.owner` (the unsigned `req.owner` field is never
//! trusted, and an indexer that lags cannot be exploited). The chain read
//! fails closed. Pre-mint (no `agent_id` on chain yet) the only known
//! authority is the deployer recorded at `/deploy`.
//!

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Address;
use attestor_shared::auth::delegation::{DelegationWire, PresentedDelegation};
use attestor_shared::auth::delegation::{DelegatedSigner, Permission};
use attestor_shared::auth::operator::{
    LifecyclePermission, RuntimeAuthorizationError, RuntimePrincipal,
};
use attestor_shared::sandbox::verify_envelope;
use attestor_shared::{Deployment, SandboxEnvelope, SealId};
use axum::http::HeaderMap;
use base64::Engine;

thread_local! {
    static MOCK_DELEGATION_NOW: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn freeze_delegation_now(ts: i64) {
    MOCK_DELEGATION_NOW.with(|now| now.set(ts));
}

pub(crate) fn delegation_now() -> i64 {
    #[cfg(test)]
    {
        let mocked = MOCK_DELEGATION_NOW.with(std::cell::Cell::get);
        if mocked != 0 {
            return mocked;
        }
    }
    chrono::Utc::now().timestamp()
}

pub(crate) fn presented_delegation(headers: &HeaderMap) -> ApiResult<Option<PresentedDelegation>> {
    let Some(record_b64) = headers.get("X-Delegation-Record") else {
        return Ok(None);
    };
    let record_b64 = record_b64.to_str().map_err(|e| {
        ApiError::with_code(
            axum::http::StatusCode::BAD_REQUEST,
            "malformed_record",
            format!("X-Delegation-Record is not visible ASCII: {e}"),
        )
    })?;
    let record_raw = base64::engine::general_purpose::STANDARD
        .decode(record_b64.as_bytes())
        .map_err(|e| {
            ApiError::with_code(
                axum::http::StatusCode::BAD_REQUEST,
                "malformed_record",
                format!("X-Delegation-Record base64: {e}"),
            )
        })?;
    let record = DelegationWire::parse_strict(&record_raw).map_err(|e| {
        ApiError::with_code(
            axum::http::StatusCode::BAD_REQUEST,
            "malformed_record",
            e.to_string(),
        )
    })?;
    let sig = headers
        .get("X-Delegation-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::with_code(
                axum::http::StatusCode::BAD_REQUEST,
                "malformed_record",
                "missing X-Delegation-Signature",
            )
        })?;
    let signature = attestor_shared::auth::delegation::parse_delegation_signature(sig).map_err(|e| {
        ApiError::with_code(
            axum::http::StatusCode::BAD_REQUEST,
            "malformed_record",
            e.to_string(),
        )
    })?;
    Ok(Some(PresentedDelegation { record, signature }))
}

pub(super) async fn authorize_lifecycle(
    state: &AppState,
    d: &Deployment,
    envelope: &SandboxEnvelope,
) -> ApiResult<Address> {
    verify_envelope(envelope, state.crypto.as_ref())
        .map_err(|e| ApiError::unauthorized(format!("envelope: {e}")))?;
    let owner = attestor_shared::auth::operator::live_owner(state.chain.as_ref(), d)
        .await
        .map_err(|e| ApiError::internal(format!("owner_of: {e}")))?;
    if envelope.wallet_address != owner {
        return Err(ApiError::unauthorized(
            "envelope signer is not the current owner",
        ));
    }
    // The live owner this signature was compared with: the one whose card
    // the agent's storage needs, read again by nobody.
    Ok(owner)
}

pub(crate) async fn presented_authorized(
    state: &AppState,
    d: &Deployment,
    owner: Address,
    presented: &PresentedDelegation,
    signer: Address,
    permission: Permission,
) -> ApiResult<()> {
    attestor_shared::auth::delegation::verify_delegation_signature(
        &presented.record,
        &presented.signature,
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
    )
    .map_err(|e| delegation_refused(axum::http::StatusCode::UNAUTHORIZED, e))?;
    let held = state
        .deployments
        .list_by_owner(presented.record.owner)
        .await?;
    if held
        .iter()
        .any(|d| d.agent_seal_addr == presented.record.holder)
    {
        return Err(delegation_refused(
            axum::http::StatusCode::UNAUTHORIZED,
            attestor_shared::auth::delegation::DelegationRefusal::HolderIsAgentSeal,
        ));
    }
    attestor_shared::auth::delegation::check_delegation_pre_store(
        &presented.record,
        signer,
        d.seal_id,
        d.agent_seal_addr,
        owner,
        permission.as_str(),
        delegation_now(),
    )
    .map_err(|e| delegation_refused(axum::http::StatusCode::UNAUTHORIZED, e))?;
    Ok(())
}

fn start_stop(permission: LifecyclePermission) -> Permission {
    match permission {
        LifecyclePermission::Stop => Permission::Stop,
        _ => Permission::Start,
    }
}

pub(crate) async fn owner_since(state: &AppState, seals: &[SealId]) -> ApiResult<i64> {
    let mut latest = 0i64;
    for seal_id in seals {
        let at = attestor_shared::credentials_repo::epoch_time_backfilled(
            state.chain.as_ref(),
            state.credentials.as_ref(),
            *seal_id,
        )
        .await
        .map_err(|e| ApiError::internal(format!("ownership epoch time: {e}")))?;
        latest = latest.max(at);
    }
    Ok(latest)
}

pub(crate) fn delegation_refused(
    status: axum::http::StatusCode,
    refusal: attestor_shared::auth::delegation::DelegationRefusal,
) -> ApiError {
    ApiError::with_code(status, refusal.as_str(), format!("delegation: {refusal}"))
}

pub(crate) fn listing_refusal(
    refusal: attestor_shared::auth::delegation::DelegationRefusal,
) -> ApiError {
    delegation_refused(axum::http::StatusCode::UNAUTHORIZED, refusal)
}

pub(crate) async fn authorize_listing_record(
    state: &AppState,
    presented: &PresentedDelegation,
    signer: Address,
    owner: Address,
    permission: &str,
    session_only: bool,
    owner_level: bool,
) -> ApiResult<Option<Vec<Deployment>>> {
    let record = &presented.record;
    attestor_shared::auth::delegation::verify_delegation_signature(
        record,
        &presented.signature,
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
    )
    .map_err(listing_refusal)?;
    let all = state.deployments.list_by_owner(record.owner).await?;
    if all.iter().any(|d| d.agent_seal_addr == record.holder) {
        return Err(listing_refusal(
            attestor_shared::auth::delegation::DelegationRefusal::HolderIsAgentSeal,
        ));
    }
    attestor_shared::auth::delegation::check_delegation_record_rules(
        record,
        signer,
        permission,
        delegation_now(),
    )
    .map_err(listing_refusal)?;
    if session_only && record.kind != attestor_shared::auth::delegation::KIND_SESSION {
        return Err(listing_refusal(
            attestor_shared::auth::delegation::DelegationRefusal::SessionRecordRequired,
        ));
    }
    if record.owner != owner {
        return Err(ApiError::unauthorized(
            "the record's owner is not the queried owner",
        ));
    }
    let revoked = state
        .delegations
        .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
        .await?;
    if revoked {
        return Err(listing_refusal(
            attestor_shared::auth::delegation::DelegationRefusal::Revoked,
        ));
    }
    attestor_shared::auth::delegation::check_route_permission(record, permission)
        .map_err(listing_refusal)?;
    if owner_level {
        if !state
            .deployments
            .list_by_owner(owner)
            .await?
            .is_empty()
        {
            store_seen_record(state, presented).await?;
        }
        return Ok(None);
    }
    if all.is_empty() {
        return Ok(None);
    }
    let scoped: Vec<Deployment> = if record.agents.is_empty() {
        all
    } else {
        all.into_iter()
            .filter(|d| {
                record
                    .agents
                    .iter()
                    .any(|a| a.parse().map(|s: SealId| s == d.seal_id).unwrap_or(false))
            })
            .collect()
    };
    let mut since_by_seal = state
        .credentials
        .epoch_times(&scoped.iter().map(|d| d.seal_id).collect::<Vec<_>>())
        .await
        .map_err(|e| ApiError::internal(format!("ownership epoch times: {e}")))?;
    let mut visible = Vec::new();
    for d in scoped {
        if d.owner != record.owner {
            continue;
        }
        let since = match since_by_seal.get(&d.seal_id) {
            None => 0,
            Some(None) => {
                tracing::warn!(
                    seal_id = ?d.seal_id,
                    "a seal whose latest transfer time is unread is left out of the record listing"
                );
                continue;
            }
            Some(Some(since)) => *since,
        };
        if since > 0 && record.issued_at < since {
            continue;
        }
        visible.push(d);
    }
    store_seen_record(state, presented).await?;
    Ok(Some(visible))
}

async fn store_seen_record(state: &AppState, presented: &PresentedDelegation) -> ApiResult<()> {
    match state
        .delegations
        .record_seen(&presented.record, &presented.signature, chrono::Utc::now())
        .await?
    {
        attestor_shared::auth::delegation_store::RecordInsert::Capped => Err(ApiError::too_many(
            "too_many_records",
            format!(
                "the owner already holds {} records",
                attestor_shared::auth::delegation_store::MAX_STORED_RECORDS
            ),
        )),
        _ => Ok(()),
    }
}

pub(crate) async fn authorize_operator(
    state: &AppState,
    d: &Deployment,
    owner: Address,
    signer: Address,
    permission: Permission,
    headers: &HeaderMap,
) -> ApiResult<DelegatedSigner> {
    let presented = presented_delegation(headers)?;
    let record_owner_since = match &presented {
        Some(p) => {
            presented_authorized(state, d, owner, p, signer, permission).await?;
            owner_since(state, &[d.seal_id]).await?
        }
        None => 0,
    };
    attestor_shared::auth::delegation::authorize_record(
        state.delegations.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        d,
        owner,
        record_owner_since,
        signer,
        permission,
        presented.as_ref(),
        delegation_now(),
    )
    .await
    .map_err(|error| match error {
        RuntimeAuthorizationError::Denied(error) => {
            let message = format!(
                "signer is not the current owner of this agent, nor its operator holding {permission}: {error}"
            );
            ApiError::with_code(
                axum::http::StatusCode::UNAUTHORIZED,
                delegated_refusal_code(&message),
                message,
            )
        }
        RuntimeAuthorizationError::Refused(words) => {
            let message =
                format!("signer is not the current owner of this agent, nor its operator holding {permission}: {words}");
            ApiError::with_code(
                axum::http::StatusCode::UNAUTHORIZED,
                delegated_refusal_code(&message),
                message,
            )
        }
        error => runtime_authorization_error(error),
    })
}

pub(super) async fn authorize_runtime_lifecycle(
    state: &AppState,
    d: &Deployment,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
    headers: &HeaderMap,
) -> ApiResult<RuntimePrincipal> {
    attestor_shared::sandbox::verify_envelope(envelope, state.crypto.as_ref())
        .map_err(|e| ApiError::unauthorized(format!("envelope: {e}")))?;
    let live = attestor_shared::auth::operator::live_owner(state.chain.as_ref(), d)
        .await
        .map_err(|e| ApiError::unavailable(format!("owner_of: {e}")))?;
    let presented = if envelope.wallet_address == live {
        None
    } else {
        presented_delegation(headers)?
    };
    let record_owner_since = match &presented {
        Some(p) => {
            presented_authorized(
                state,
                d,
                live,
                p,
                envelope.wallet_address,
                start_stop(permission),
            )
            .await?;
            owner_since(state, &[d.seal_id]).await?
        }
        None => 0,
    };
    attestor_shared::auth::operator::authorize_runtime(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.delegations.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        d,
        live,
        envelope,
        permission,
        record_owner_since,
        presented.as_ref(),
        true,
        false,
    )
    .await
    .map_err(runtime_authorization_error)
}

pub(super) async fn check_sandbox_grant(
    state: &AppState,
    principal: &RuntimePrincipal,
    action: &str,
) -> ApiResult<()> {
    let grantee = state.sandbox_grantee.clone().ok_or_else(|| {
        ApiError::with_code(
            axum::http::StatusCode::CONFLICT,
            "sandbox_grant_missing",
            format!(
                "sandbox_grant_missing: this attestor has no app identity to {action} with"
            ),
        )
    })?;
    let grantee_addr: Address = grantee
        .parse()
        .map_err(|e| ApiError::internal(format!("sandbox_grantee: {e}")))?;
    let grant = state
        .sandbox
        .grant_lookup(principal.owner, grantee_addr)
        .await
        .map_err(|_| ApiError::unavailable("sandbox grant check unavailable"))?;
    if grant.is_none_or(|g| {
        !g.actions
            .iter()
            .any(|a| a.eq_ignore_ascii_case(action))
    }) {
        return Err(ApiError::with_code(
            axum::http::StatusCode::CONFLICT,
            "sandbox_grant_missing",
            format!("sandbox_grant_missing: {grantee} may not {action} this owner's sandboxes"),
        ));
    }
    Ok(())
}

pub(super) fn runtime_authorization_error(error: RuntimeAuthorizationError) -> ApiError {
    match error {
        RuntimeAuthorizationError::Denied(error) => {
            let message = format!("runtime authorization: {error}");
            ApiError::with_code(
                axum::http::StatusCode::UNAUTHORIZED,
                delegated_refusal_code(&message),
                message,
            )
        }
        RuntimeAuthorizationError::ChainUnavailable(error) => {
            ApiError::unavailable(format!("runtime owner verification unavailable: {error}"))
        }
        RuntimeAuthorizationError::Refused(words) => ApiError::with_code(
            axum::http::StatusCode::UNAUTHORIZED,
            delegated_refusal_code(&format!("runtime authorization: {words}")),
            format!("runtime authorization: {words}"),
        ),
        RuntimeAuthorizationError::StoreUnavailable(error) => {
            ApiError::internal(format!("runtime authorization storage: {error}"))
        }
        RuntimeAuthorizationError::TooManyRecords => ApiError::too_many(
            "too_many_records",
            "the owner's delegation rows are at the cap; this record was never stored and cannot act",
        ),
        RuntimeAuthorizationError::BadEnvelopeRequest(error) => {
            ApiError::bad_request(error.to_string())
        }
    }
}

fn delegated_refusal_code(message: &str) -> &'static str {
    for refusal in attestor_shared::auth::delegation::DelegationRefusal::ALL {
        if message.contains(&format!("delegation: {refusal}")) {
            return refusal.as_str();
        }
    }
    "unauthorized"
}

pub(super) fn boot_authorization_error(error: RuntimeAuthorizationError) -> ApiError {
    match error {
        RuntimeAuthorizationError::Denied(error) => {
            ApiError::forbidden(format!("boot authorization: {error}"))
        }
        RuntimeAuthorizationError::Refused(words) => {
            ApiError::forbidden(format!("boot authorization: {words}"))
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

    #[tokio::test(start_paused = true)]
    async fn the_owner_of_an_agent_minted_a_moment_ago_may_stop_and_reset_it() {
        use std::sync::atomic::Ordering::SeqCst;
        let key = [0x21; 32];
        let chain = std::sync::Arc::new(attestor_shared::mocks::MockChain::new());
        let mut state = crate::state::state_for_tests();
        state.chain = chain.clone();
        let mut d = attestor_shared::mocks::deployment_fixture(alloy::primitives::B256::repeat_byte(1));
        d.agent_id = Some(alloy::primitives::U256::from(7u64));
        d.sandbox_id = Some("sb-1".into());
        d.mint_stage = attestor_shared::StageStatus::Confirmed { at: attestor_shared::clock::now() };
        let stop = attestor_shared::mocks::signed_envelope_for(&key, "stop", "sb-1");
        chain.set_owner_of(stop.wallet_address);
        chain.owner_of_reverts_first.store(2, SeqCst);
        assert_eq!(authorize_lifecycle(&state, &d, &stop).await.unwrap(), stop.wallet_address);
        chain.owner_of_reverts_first.store(2, SeqCst);
        let headers = HeaderMap::new();
        let who = authorize_runtime_lifecycle(&state, &d, &stop, LifecyclePermission::Stop, &headers);
        assert_eq!(who.await.unwrap().owner, stop.wallet_address);
    }

    fn presented_headers(record_json: &str, signature_header: &str) -> HeaderMap {
        use base64::Engine as _;
        let mut h = HeaderMap::new();
        h.insert(
            "X-Delegation-Record",
            base64::engine::general_purpose::STANDARD
                .encode(record_json)
                .parse()
                .unwrap(),
        );
        h.insert(
            "X-Delegation-Signature",
            signature_header.parse().unwrap(),
        );
        h
    }

    fn session_record_json() -> String {
        serde_json::json!({
            "owner": "0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A",
            "holder": "0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7",
            "kind": "session",
            "agents": [],
            "permissions": ["status", "session", "logs", "settings", "credentials", "merge", "start", "stop"],
            "expires_at": 1_766_369_800,
            "issued_at": 1_765_851_400,
            "id": "0x1111111111111111111111111111111111111111111111111111111111111101"
        })
        .to_string()
    }

    #[test]
    fn a_signature_header_of_hex_but_not_65_bytes_is_malformed() {
        let err = presented_delegation(&presented_headers(
            &session_record_json(),
            &format!("0x{}", "ab".repeat(64)),
        ))
        .err()
        .expect("a 64-byte signature is not a signature");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[test]
    fn a_signature_header_without_0x_is_malformed() {
        let err = presented_delegation(&presented_headers(
            &session_record_json(),
            &"ab".repeat(130),
        ))
        .err()
        .expect("a header without the 0x prefix is not accepted");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    const OWNER_SIGNED_ARRAY_RECORD: &str = "[\"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A\",\"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7\",\"session\",[],[\"status\",\"session\",\"logs\",\"settings\",\"credentials\",\"merge\",\"start\",\"stop\"],1766369800,1765851400,\"0x1111111111111111111111111111111111111111111111111111111111111101\"]";
    const OWNER_SIGNATURE: &str = "0x137d22d113326ae12f0773f5af009c91e981d051ce120d408bfe60bb883e84ad19cd7d6cc2ddca7c555bd4a712b4a9176c6af43b2490eedb1f02e3330e08e88c1b";

    const RECOVERY_BYTE_37_SIGNATURE: &str = "0x137d22d113326ae12f0773f5af009c91e981d051ce120d408bfe60bb883e84ad19cd7d6cc2ddca7c555bd4a712b4a9176c6af43b2490eedb1f02e3330e08e88c25";
    const HIGH_S_SIGNATURE: &str = "0x137d22d113326ae12f0773f5af009c91e981d051ce120d408bfe60bb883e84ade63282933d223583aaa42b58ed4b56e74e43e8ab8ab7b160a0cf7b59c22d58b51c";

    #[test]
    fn a_recovery_byte_outside_27_28_0_1_is_malformed_on_the_header_path() {
        let err = presented_delegation(&presented_headers(
            &session_record_json(),
            RECOVERY_BYTE_37_SIGNATURE,
        ))
        .err()
        .expect("a recovery byte of 37 is no signature");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[test]
    fn a_high_s_signature_is_parsed_but_not_owner_signed_on_the_header_path() {
        let presented = presented_delegation(&presented_headers(
            &session_record_json(),
            HIGH_S_SIGNATURE,
        ))
        .expect("a high-S signature parses; the recovery refuses it")
        .expect("the record itself parses");
        assert_eq!(presented.signature.len(), 65);
        let contract: alloy::primitives::Address =
            "0x5BB5000000000000000000000000000000000001".parse().unwrap();
        let err = attestor_shared::auth::delegation::verify_delegation_signature(
            &presented.record,
            &presented.signature,
            16602,
            contract,
        )
        .err()
        .expect("the low-S rule refuses the n-minus-s twin");
        assert_eq!(err.as_str(), "not_owner_signed");
    }

    #[test]
    fn an_empty_record_header_is_malformed() {
        let mut h = HeaderMap::new();
        h.insert("X-Delegation-Record", "".parse().unwrap());
        h.insert(
            "X-Delegation-Signature",
            OWNER_SIGNATURE.parse().unwrap(),
        );
        let err = presented_delegation(&h)
            .err()
            .expect("a present but empty record header is not a record");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[test]
    fn an_array_record_with_the_owners_signature_is_malformed_on_the_header_path() {
        let err = presented_delegation(&presented_headers(
            OWNER_SIGNED_ARRAY_RECORD,
            OWNER_SIGNATURE,
        ))
        .err()
        .expect("only a JSON object is a record, whatever the signature");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }
}
