//! `/sandbox-grant`: an owner lets this attestor act on the sandboxes the owner
//! pays for. The grant is kept by the seller: the deposit provider, or the
//! sandbox broker for sandboxes paid from a 0G account. The owner's envelope
//! names which of them it is for; this attestor hands it on as it was signed.

use super::ways::{
    broker_unavailable, refused, turned_away, unavailable, within, RELAY_WAITS,
};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::sandbox_ways::Way;
use attestor_shared::SandboxEnvelope;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine as _;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct OwnerParams {
    pub owner: String,
    /// `deposit` (the default) or `account`.
    pub way: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    pub sandbox_envelope: SandboxEnvelope,
    pub body: Option<String>,
}

pub(crate) async fn lookup(
    State(state): State<AppState>,
    Query(p): Query<OwnerParams>,
) -> ApiResult<Json<serde_json::Value>> {
    let grantee = app_identity(&state)?;
    let owner: alloy::primitives::Address = p
        .owner
        .parse()
        .map_err(|_| ApiError::bad_request("owner must be 0x-prefixed 20-byte hex"))?;
    let grantee_addr: alloy::primitives::Address = grantee
        .parse()
        .map_err(|e| ApiError::internal(format!("sandbox_grantee: {e}")))?;
    let grant = match p.way.as_deref() {
        None | Some("deposit") => state
            .sandbox
            .grant_lookup(owner, grantee_addr)
            .await
            .map_err(|_| ApiError::unavailable("sandbox grant check unavailable"))?,
        Some("account") => {
            let account = state
                .ways
                .account()
                .ok_or_else(|| ApiError::bad_request("this attestor has no sandbox broker"))?;
            within(account.broker.grant(owner)).await.map_err(|error| {
                tracing::warn!(%owner, %error, "grant at the sandbox broker not read");
                turned_away(&error).unwrap_or_else(broker_unavailable)
            })?
        }
        Some(_) => return Err(ApiError::bad_request("way must be deposit or account")),
    };
    Ok(Json(serde_json::json!({
        "grantee": grantee,
        "grant": grant,
    })))
}

fn app_identity(state: &AppState) -> ApiResult<String> {
    state
        .sandbox_grantee
        .clone()
        .ok_or_else(|| ApiError::unavailable("sandbox grants unavailable: no app identity"))
}

async fn discovered_provider(state: &AppState) -> ApiResult<Option<alloy::primitives::Address>> {
    let connection = state
        .sandbox
        .service_identity()
        .await
        .map_err(|_| ApiError::unavailable("sandbox identity lookup unavailable"))?;
    Ok(connection
        .map(|(provider, _)| Some(provider))
        .unwrap_or(state.cfg.sandbox_provider_addr))
}

pub(super) fn canonical_of(envelope: &SandboxEnvelope) -> ApiResult<attestor_shared::sandbox::CanonicalSignedMessage> {
    let msg_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())
        .map_err(|e| ApiError::bad_request(format!("envelope base64: {e}")))?;
    attestor_shared::sandbox::parse_signed_object(&msg_bytes)
        .map_err(|e| ApiError::malformed_record(format!("envelope JSON: {e}")))
}

fn provider_matches(
    canonical: &attestor_shared::sandbox::CanonicalSignedMessage,
    provider: Option<alloy::primitives::Address>,
) -> ApiResult<()> {
    match provider {
        Some(expected) => {
            let expected = format!("{expected:#x}");
            if canonical
                .provider
                .as_deref()
                .is_none_or(|p| !p.eq_ignore_ascii_case(&expected))
            {
                return Err(ApiError::bad_request(
                    "envelope provider must be the discovered sandbox provider",
                ));
            }
        }
        None => {
            if canonical.provider.as_deref().is_none_or(str::is_empty) {
                return Err(ApiError::bad_request(
                    "envelope provider must be non-empty",
                ));
            }
        }
    }
    Ok(())
}

fn refuse_legacy_action(action: &str) -> ApiResult<()> {
    if !action.contains(':') {
        return Err(ApiError::with_code(
            StatusCode::BAD_REQUEST,
            "request_binding_required",
            "grant endpoints take a request-bound envelope: action \"METHOD:path\" and body_sha256",
        ));
    }
    Ok(())
}

pub(super) fn body_hash_matches(
    canonical: &attestor_shared::sandbox::CanonicalSignedMessage,
    body: &str,
) -> ApiResult<()> {
    if !canonical
        .body_sha256
        .as_deref()
        .is_some_and(|signed| attestor_shared::sandbox::sha256_hex_matches(signed, body.as_bytes()))
    {
        return Err(ApiError::bad_request(
            "the signed body hash must be the relayed body's",
        ));
    }
    Ok(())
}

/// The seller the owner's envelope names, once everything else about it has
/// been checked: nobody waits for a seller over a request that is refused
/// anyway.
async fn seller(
    state: &AppState,
    canonical: &attestor_shared::sandbox::CanonicalSignedMessage,
) -> ApiResult<Way> {
    let way = state.ways.way_of_create(canonical).await.map_err(refused)?;
    if way == Way::Deposit {
        provider_matches(canonical, discovered_provider(state).await?)?;
    }
    Ok(way)
}

/// Hands the envelope on as it was signed, and the seller's answer back with
/// its status, a refusal too.
async fn relay(
    state: &AppState,
    way: Way,
    envelope: &SandboxEnvelope,
    body: Option<&str>,
    revoke: bool,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let (status, out) = match (way, state.ways.account()) {
        (Way::Account, Some(account)) => tokio::time::timeout(
            RELAY_WAITS,
            account.broker.relay_grant(envelope, body, revoke),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in time")))
        .map_err(|error| {
            tracing::warn!(owner = %envelope.wallet_address, revoke, %error, "grant not handed to the sandbox broker");
            unavailable(
                "the sandbox broker did not answer; it may have taken the request, so look at the permission before you sign again",
            )
        })?,
        _ => state
            .sandbox
            .relay_grant(envelope, body, revoke)
            .await
            .map_err(|_| ApiError::unavailable("sandbox grant relay unavailable"))?,
    };
    let code = StatusCode::from_u16(status)
        .map_err(|e| ApiError::internal(format!("provider status {status}: {e}")))?;
    let value = serde_json::from_str(&out).unwrap_or(serde_json::Value::String(out));
    Ok((code, Json(value)))
}

pub(crate) async fn grant(
    State(state): State<AppState>,
    Json(req): Json<GrantRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let grantee = app_identity(&state)?;
    let canonical = canonical_of(&req.sandbox_envelope)?;
    refuse_legacy_action(&canonical.action)?;
    let body = req.body.as_deref().ok_or_else(|| {
        ApiError::bad_request("a grant carries the body the owner signed")
    })?;
    if canonical.action != "POST:/api/grants" {
        return Err(ApiError::bad_request(format!(
            "envelope action must be \"POST:/api/grants\", got {:?}",
            canonical.action
        )));
    }
    body_hash_matches(&canonical, body)?;
    if !canonical.resource_id.eq_ignore_ascii_case(&grantee) {
        return Err(ApiError::bad_request(
            "envelope resource_id must be the attestor's app identity",
        ));
    }
    attestor_shared::sandbox::verify_envelope(&req.sandbox_envelope, state.crypto.as_ref())
        .map_err(|e| ApiError::unauthorized(format!("envelope: {e}")))?;
    let way = seller(&state, &canonical).await?;
    relay(&state, way, &req.sandbox_envelope, Some(body), false).await
}

pub(crate) async fn revoke(
    State(state): State<AppState>,
    Json(req): Json<GrantRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let grantee = app_identity(&state)?;
    let canonical = canonical_of(&req.sandbox_envelope)?;
    refuse_legacy_action(&canonical.action)?;
    if !canonical.resource_id.eq_ignore_ascii_case(&grantee) {
        return Err(ApiError::bad_request(
            "envelope resource_id must be the attestor's app identity",
        ));
    }
    if canonical.action != format!("DELETE:/api/grants/{}", canonical.resource_id) {
        return Err(ApiError::bad_request(
            "the signed action must name the same grantee the envelope carries",
        ));
    }
    body_hash_matches(&canonical, "")?;
    attestor_shared::sandbox::verify_envelope(&req.sandbox_envelope, state.crypto.as_ref())
        .map_err(|e| ApiError::unauthorized(format!("envelope: {e}")))?;
    let way = seller(&state, &canonical).await?;
    relay(&state, way, &req.sandbox_envelope, None, true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::Address;
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        ConfigurableSandbox, InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore,
        InMemoryJobQueue, MockChain,
    };
    use attestor_shared::sandbox::{AdminSigner, SandboxGrant};
    use std::str::FromStr;
    use std::sync::Arc;

    const OWNER_PRIV: [u8; 32] = [0x11; 32];
    const PROVIDER: Address = Address::repeat_byte(0x33);

    fn test_config() -> attestor_shared::Config {
        attestor_shared::Config {
            chain_rpc: "http://localhost:0".into(),
            chain_id: 1,
            agentic_id_addr: Address::ZERO,
            canonical_addr: Address::ZERO,
            tapp_registry_addr: Address::ZERO,
            storage_indexer: "indexer".into(),
            sandbox_endpoint: "http://localhost:0".into(),
            mock_sandbox: true,
            attestor_public_url: String::new(),
            db_url: String::new(),
            bind: "0.0.0.0:0".into(),
            job_retention_seconds: 3600,
            mock_tee: true,
            mock_app_private_key: None,
            mock_app_eth_address: None,
            mock_kms: true,
            mock_app_secret: None,
            mock_storage: true,
            tapp_ip: "127.0.0.1".into(),
            tapp_port: 0,
            app_id: None,
            kms_app_id: None,
            sandbox_app_id: None,
            sandbox_provider_addr: Some(PROVIDER),
            sandbox_serving_addr: None,
            sandbox_broker: None,
            storage_accounts: None,
            reputation_registry_addr: None,
            verified_feedback_addr: None,
            feedback_batcher_addr: None,
            clone_gate_addr: None,
            standard_clone_authorizer_addr: None,
            tee_data_verifier_addr: None,
            console_enabled: true,
            console_origins: vec![],
            secret_env_enabled: false,
            pq_keys_enabled: false,
            pq_data_keys_enabled: false,
            cli_latest: String::new(),
            cli_notes: String::new(),
            releases_file: String::new(),
            sandbox_snapshot: "0g-test-sealed".into(),
            sandbox_public_ports: vec![],
            frameworks: vec![attestor_shared::Framework {
                name: "0g-harness".into(),
                image: None,
            }],
            tapp_socket: None,
            chain_priority_fee_gwei: 2,
            chain_max_fee_gwei: 10,
            indexer_start_block: None,
            oss_key_prefix: "test".into(),
            sandbox_proxy_addr: "h.local:80".into(),
            agent_serve_port: 8080,
            agent_serve_path: "/result".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    fn admin_address() -> Address {
        AdminSigner::from_priv([0x77; 32]).unwrap().address()
    }

    fn a_grant(owner: Address, grantee: Address) -> SandboxGrant {
        SandboxGrant {
            owner: format!("{owner:#x}"),
            grantee: format!("{grantee:#x}"),
            actions: vec!["start".into(), "stop".into()],
            valid_until: 0,
            created_at: 1,
        }
    }

    fn make_state(sandbox: Arc<ConfigurableSandbox>, grantee: Option<String>) -> AppState {
        AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: test_config(),
            crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
            chain: Arc::new(MockChain::new()),
            sandbox,
            deployments: Arc::new(InMemoryDeploymentRepo::new()),
            credentials: attestor_shared::credentials_repo::in_memory(),
            notify: None,
            idempotency: Arc::new(InMemoryIdempotencyStore::new()),
            jobs: Arc::new(InMemoryJobQueue::new()),
            events: Arc::new(InMemoryEventBus::new()),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            ways: attestor_shared::mocks::deposit_only(),
            sandbox_grantee: grantee,
            storage: Arc::new(attestor_shared::agent_storage::NoStorage),
            commits: attestor_shared::commits::InMemoryCommitStore::new(),
            first_data: attestor_shared::first_data::InMemoryFirstData::new(),
        }
    }

    fn owner_of(priv_bytes: &[u8; 32]) -> Address {
        attestor_shared::mocks::signed_envelope(priv_bytes, "grant").wallet_address
    }

    fn envelope(action: &str, resource_id: &str, provider: Option<String>) -> SandboxEnvelope {
        attestor_shared::mocks::signed_envelope_with_provider(
            &OWNER_PRIV,
            action,
            resource_id,
            provider,
        )
    }

    fn query(owner: Address) -> OwnerParams {
        OwnerParams {
            owner: format!("{owner:#x}"),
            way: None,
        }
    }

    #[tokio::test]
    async fn lookup_without_app_identity_is_503() {
        let state = make_state(Arc::new(ConfigurableSandbox::new()), None);
        let err = lookup(
            State(state),
            Query(query(owner_of(&OWNER_PRIV))),
        )
        .await
        .err()
        .expect("no app identity");
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("no app identity"), "{}", err.message);
    }

    #[tokio::test]
    async fn lookup_returns_the_grantee_and_the_grant() {
        let owner = owner_of(&OWNER_PRIV);
        let grantee = admin_address();
        let sandbox = Arc::new(ConfigurableSandbox::new());
        sandbox
            .grants
            .lock()
            .unwrap()
            .insert((owner, grantee), a_grant(owner, grantee));
        let state = make_state(sandbox, Some(format!("{grantee:#x}")));
        let body = lookup(State(state), Query(query(owner))).await.unwrap().0;
        assert_eq!(body["grantee"], serde_json::json!(format!("{grantee:#x}")));
        assert_eq!(body["grant"]["actions"], serde_json::json!(["start", "stop"]));
        assert_eq!(body["grant"]["grantee"], serde_json::json!(format!("{grantee:#x}")));
    }

    #[tokio::test]
    async fn lookup_without_a_grant_answers_null() {
        let owner = owner_of(&OWNER_PRIV);
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let body = lookup(State(state), Query(query(owner))).await.unwrap().0;
        assert_eq!(body["grant"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn a_valid_owner_envelope_is_relayed_unchanged() {
        let grantee = admin_address();
        let double = Arc::new(ConfigurableSandbox::new());
        *double.relay_grant_response.lock().unwrap() = (201, "{\"ok\":true}".to_string());
        let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
        let body = bound_body();
        let message = bound_message(
            "POST:/api/grants",
            &format!("{grantee:#x}"),
            &attestor_shared::sandbox::sha256_hex(body.as_bytes()),
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let (status, out) = grant(
            State(state),
            Json(GrantRequest {
                sandbox_envelope: env.clone(),
                body: Some(body.clone()),
            }),
        )
        .await
        .expect("the owner's grant is relayed");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(out["ok"], serde_json::json!(true));
        let relayed = double.relayed_grants.lock().unwrap();
        assert_eq!(relayed.len(), 1);
        assert_eq!(relayed[0].0.signed_message_b64, env.signed_message_b64);
        assert_eq!(relayed[0].0.wallet_signature, env.wallet_signature);
        assert_eq!(relayed[0].0.wallet_address, env.wallet_address);
        assert_eq!(relayed[0].1.as_deref(), Some(body.as_str()));
        assert!(!relayed[0].2);
        let calls = double.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.method == "relay_grant"));
    }

    #[tokio::test]
    async fn an_array_envelope_is_refused_as_malformed_record() {
        for method in ["POST", "DELETE"] {
            let grantee = admin_address();
            let state =
                make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
            let env = raw_envelope(
                &OWNER_PRIV,
                r#"["POST:/api/grants",null,null,2000000000,"n1",null,null,0]"#,
            );
            let out =
                relay_json(state, method, Some(request_json(env, None))).await;
            assert_eq!(out["error"]["code"], "malformed_record", "{method}: {out}");
        }
    }

    #[tokio::test]
    async fn a_grant_for_another_resource_is_400() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let other = owner_of(&OWNER_PRIV);
        let env = envelope("grant", &format!("{other:#x}"), Some(format!("{PROVIDER:#x}")));
        let err = grant(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("resource_id must be the grantee");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_grant_with_an_unexpected_action_is_400() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope("start", &format!("{grantee:#x}"), Some(format!("{PROVIDER:#x}")));
        let err = grant(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("action must be grant");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_grant_without_a_provider_binding_is_400() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope("grant", &format!("{grantee:#x}"), None);
        let err = grant(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("the provider must be bound");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_grant_for_another_provider_is_400() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope(
            "grant",
            &format!("{grantee:#x}"),
            Some(format!("{:#x}", Address::repeat_byte(0x44))),
        );
        let err = grant(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("the discovered provider must be named");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_grant_with_a_bad_signature_is_401() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let body = bound_body();
        let message = bound_message(
            "POST:/api/grants",
            &format!("{grantee:#x}"),
            &attestor_shared::sandbox::sha256_hex(body.as_bytes()),
            &format!("{PROVIDER:#x}"),
        );
        let mut env = raw_envelope(&OWNER_PRIV, &message);
        let mut sig = env.wallet_signature.to_vec();
        sig[0] ^= 0x01;
        env.wallet_signature = alloy::primitives::Bytes::from(sig);
        let err = grant(
            State(state),
            Json(GrantRequest {
                sandbox_envelope: env,
                body: Some(body),
            }),
        )
        .await
        .err()
        .expect("the envelope must be signed by its wallet");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_revoke_is_relayed_as_a_delete() {
        let grantee = admin_address();
        let sandbox = Arc::new(ConfigurableSandbox::new());
        *sandbox.relay_grant_response.lock().unwrap() = (200, "{\"gone\":true}".to_string());
        let state = make_state(sandbox, Some(format!("{grantee:#x}")));
        let message = bound_message(
            &format!("DELETE:/api/grants/{grantee:#x}"),
            &format!("{grantee:#x}"),
            &attestor_shared::sandbox::sha256_hex(b""),
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let (status, body) = revoke(
            State(state.clone()),
            Json(GrantRequest {
                sandbox_envelope: env,
                body: None,
            }),
        )
        .await
        .expect("the revoke is relayed");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["gone"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn a_revoke_with_an_unexpected_action_is_400() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope("grant", &format!("{grantee:#x}"), Some(format!("{PROVIDER:#x}")));
        let err = revoke(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("action must be revoke-grant");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_revoke_for_another_resource_is_400() {
        let grantee = admin_address();
        let other = owner_of(&OWNER_PRIV);
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope("revoke-grant", &format!("{other:#x}"), Some(format!("{PROVIDER:#x}")));
        let err = revoke(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("resource_id must be the grantee");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_revoke_without_a_provider_binding_is_400() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope("revoke-grant", &format!("{grantee:#x}"), None);
        let err = revoke(State(state), Json(GrantRequest { sandbox_envelope: env, body: None }))
            .await
            .err()
            .expect("the provider must be bound");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_revoke_with_a_bad_signature_is_401() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let message = bound_message(
            &format!("DELETE:/api/grants/{grantee:#x}"),
            &format!("{grantee:#x}"),
            &attestor_shared::sandbox::sha256_hex(b""),
            &format!("{PROVIDER:#x}"),
        );
        let mut env = raw_envelope(&OWNER_PRIV, &message);
        let mut sig = env.wallet_signature.to_vec();
        sig[0] ^= 0x01;
        env.wallet_signature = alloy::primitives::Bytes::from(sig);
        let err = revoke(
            State(state),
            Json(GrantRequest {
                sandbox_envelope: env,
                body: None,
            }),
        )
        .await
        .err()
        .expect("the revoke must be signed by its wallet");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    fn raw_envelope(priv_bytes: &[u8; 32], message: &str) -> SandboxEnvelope {
        use alloy::signers::{local::PrivateKeySigner, SignerSync as _};
        let signer = PrivateKeySigner::from_bytes(&alloy::primitives::B256::from(*priv_bytes)).unwrap();
        let digest = attestor_shared::sandbox::eip191_digest(message.as_bytes());
        let sig: Vec<u8> = signer
            .sign_hash_sync(&alloy::primitives::B256::from(digest))
            .unwrap()
            .into();
        SandboxEnvelope {
            wallet_address: signer.address(),
            signed_message_b64: base64::engine::general_purpose::STANDARD
                .encode(message.as_bytes())
                .parse()
                .unwrap(),
            wallet_signature: alloy::primitives::Bytes::from(sig),
        }
    }

    fn bound_body() -> String {
        "{\"actions\":[\"start\",\"stop\"],\"valid_until\":0}".to_string()
    }

    fn bound_message(action: &str, resource_id: &str, body_sha256: &str, provider: &str) -> String {
        format!(
            "{{\"action\":\"{action}\",\"body_sha256\":\"{body_sha256}\",\"expires_at\":1893450180,\"nonce\":\"000102030405060708090a0b0c0d0e0f\",\"payload\":{{}},\"provider\":\"{provider}\",\"resource_id\":\"{resource_id}\"}}"
        )
    }

    fn grant_body() -> Vec<u8> {
        br#"{\"actions\":[\"start\",\"stop\"],\"valid_until\":0}"#.to_vec()
    }

    async fn relay(
        state: AppState,
        method: &str,
        body: Option<Vec<u8>>,
    ) -> axum::http::StatusCode {
        use tower::util::ServiceExt as _;
        let request = axum::http::Request::builder()
            .method(method)
            .uri("/sandbox-grant")
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(body.unwrap_or_default()))
            .unwrap();
        let response = crate::routes::router(state.clone())
            .oneshot(request)
            .await
            .unwrap();
        response.status()
    }

    async fn relay_json(
        state: AppState,
        method: &str,
        body: Option<Vec<u8>>,
    ) -> serde_json::Value {
        use tower::util::ServiceExt as _;
        let request = axum::http::Request::builder()
            .method(method)
            .uri("/sandbox-grant")
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(body.unwrap_or_default()))
            .unwrap();
        let response = crate::routes::router(state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    fn request_json(sandbox_envelope: SandboxEnvelope, body: Option<&[u8]>) -> Vec<u8> {
        let mut envelope = serde_json::to_value(&sandbox_envelope).unwrap();
        let mut obj = serde_json::Map::new();
        obj.insert("sandbox_envelope".into(), envelope.take());
        if let Some(body) = body {
            obj.insert("body".into(), serde_json::Value::String(String::from_utf8(body.to_vec()).unwrap()));
        }
        serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap()
    }

    #[tokio::test]
    async fn a_request_bound_grant_is_relayed_byte_for_byte() {
        let grantee = admin_address();
        let double = Arc::new(ConfigurableSandbox::new());
        *double.relay_grant_response.lock().unwrap() = (201, "{\"granted\":true}".to_string());
        let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
        let body = grant_body();
        let message = bound_message(
            "POST:/api/grants",
            &format!("{grantee:#x}"),
            &format!("0x{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body))),
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let status = relay(state, "POST", Some(request_json(env.clone(), Some(&body)))).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(double.relayed_grants.lock().unwrap().len(), 1);
        assert_eq!(
            double.relayed_grants.lock().unwrap()[0].0.signed_message_b64,
            env.signed_message_b64
        );
    }

    #[tokio::test]
    async fn the_signed_body_hash_is_accepted_with_or_without_the_0x_prefix() {
        for hash in [
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&grant_body())),
            format!(
                "0X{}",
                hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(&grant_body()))
            ),
        ] {
            let grantee = admin_address();
            let double = Arc::new(ConfigurableSandbox::new());
            *double.relay_grant_response.lock().unwrap() = (201, "{\"granted\":true}".to_string());
            let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
            let message = bound_message(
                "POST:/api/grants",
                &format!("{grantee:#x}"),
                &hash,
                &format!("{PROVIDER:#x}"),
            );
            let env = raw_envelope(&OWNER_PRIV, &message);
            let status =
                relay(state, "POST", Some(request_json(env, Some(&grant_body())))).await;
            assert_eq!(status, StatusCode::CREATED, "{hash}");
            assert_eq!(double.relayed_grants.lock().unwrap().len(), 1, "{hash}");
        }
        let grantee = admin_address();
        let double = Arc::new(ConfigurableSandbox::new());
        let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
        let short = "0x1234";
        let message = bound_message(
            "POST:/api/grants",
            &format!("{grantee:#x}"),
            short,
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let status = relay(state, "POST", Some(request_json(env, Some(&grant_body())))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(double.relayed_grants.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_grant_body_that_does_not_match_its_hash_is_refused_before_the_provider() {
        let grantee = admin_address();
        let double = Arc::new(ConfigurableSandbox::new());
        *double.relay_grant_response.lock().unwrap() = (201, "{}".to_string());
        let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
        let body = grant_body();
        let message = bound_message(
            "POST:/api/grants",
            &format!("{grantee:#x}"),
            &format!("0x{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"other bytes"))),
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let status = relay(state, "POST", Some(request_json(env, Some(&body)))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            double.relayed_grants.lock().unwrap().is_empty(),
            "the provider is not called when the body does not match the signed hash"
        );
    }

    #[tokio::test]
    async fn a_request_bound_revoke_is_relayed_with_the_envelope_s_own_resource_string() {
        let grantee = admin_address();
        let double = Arc::new(ConfigurableSandbox::new());
        *double.relay_grant_response.lock().unwrap() = (200, "{\"revoked\":true}".to_string());
        let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
        let message = bound_message(
            &format!("DELETE:/api/grants/{grantee:#x}"),
            &format!("{grantee:#x}"),
            &format!("0x{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""))),
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let status = relay(state, "DELETE", Some(request_json(env, None))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(double.relayed_grants.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_delete_whose_action_names_another_grantee_is_refused() {
        let grantee = admin_address();
        let other = owner_of(&OWNER_PRIV);
        let double = Arc::new(ConfigurableSandbox::new());
        let state = make_state(double.clone(), Some(format!("{grantee:#x}")));
        let message = bound_message(
            &format!("DELETE:/api/grants/{other:#x}"),
            &format!("{grantee:#x}"),
            &format!("0x{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""))),
            &format!("{PROVIDER:#x}"),
        );
        let env = raw_envelope(&OWNER_PRIV, &message);
        let status = relay(state, "DELETE", Some(request_json(env, None))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(double.relayed_grants.lock().unwrap().is_empty());
    }

    fn grant_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../testdata/sandbox-grant-vectors.json"))
            .expect("the SDK grant vectors")
    }

    #[tokio::test]
    async fn the_sdk_s_grant_message_relays_byte_for_byte() {
        let v = grant_vectors();
        let case = v["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|c| c["name"] == "grant-create")
            .expect("the grant-create case");
        let double = Arc::new(ConfigurableSandbox::new());
        *double.relay_grant_response.lock().unwrap() = (201, "{}".to_string());
        let mut belonging_config = test_config();
        belonging_config.sandbox_provider_addr = Some(
            case["provider"]
                .as_str()
                .expect("the case's provider")
                .parse()
                .expect("the case's provider parses"),
        );
        let state = AppState {
            cfg: belonging_config,
            sandbox_grantee: Some(case["resourceId"].as_str().expect("the grantee").to_string()),
            storage: Arc::new(attestor_shared::agent_storage::NoStorage),
            commits: attestor_shared::commits::InMemoryCommitStore::new(),
            first_data: attestor_shared::first_data::InMemoryFirstData::new(),
            ..make_state(double.clone(), None)
        };
        let envelope = SandboxEnvelope {
            wallet_address: case["address"].as_str().expect("the signer").parse().unwrap(),
            signed_message_b64: case["messageB64"].as_str().expect("the signed message").to_string(),
            wallet_signature: alloy::primitives::Bytes::from(
                hex::decode(case["signature"].as_str().expect("the signature").trim_start_matches("0x")).unwrap(),
            ),
        };
        assert_eq!(
            case["expiresAt"].as_i64(),
            Some(case["nowSec"].as_i64().expect("nowSec") + 180),
            "the SDK signs an envelope fresh for three minutes"
        );
        let body = case["body"].as_str().expect("the body").to_string();
        let (status, _) = grant(
            State(state),
            Json(GrantRequest {
                sandbox_envelope: envelope,
                body: Some(body.clone()),
            }),
        )
        .await
        .expect("the SDK's message relays");
        assert_eq!(status, StatusCode::CREATED);
        let relayed = double.relayed_grants.lock().unwrap();
        assert_eq!(relayed[0].1.as_deref(), Some(body.as_str()));
    }

    #[tokio::test]
    async fn a_legacy_grant_action_is_refused_with_request_binding_required() {
        let grantee = admin_address();
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some(format!("{grantee:#x}")));
        let env = envelope("grant", &format!("{grantee:#x}"), Some(format!("{PROVIDER:#x}")));
        let err = grant(
            State(state),
            Json(GrantRequest { sandbox_envelope: env, body: None }),
        )
        .await
        .err()
        .expect("legacy actions are refused");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "request_binding_required");
    }

    #[tokio::test]
    async fn a_bad_owner_in_the_query_is_400() {
        let state = make_state(Arc::new(ConfigurableSandbox::new()), Some("0x77".to_string()));
        let err = lookup(
            State(state),
            Query(OwnerParams {
                owner: "not-an-address".into(),
                way: None,
            }),
        )
        .await
        .err()
        .expect("owner must be an address");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn sandbox_grant_parses_the_provider_shape() {
        let value: SandboxGrant = serde_json::from_str(
            r#"{"owner":"0x1111111111111111111111111111111111111111","grantee":"0x2222222222222222222222222222222222222222","actions":["start","stop"],"valid_until":0,"created_at":17}"#,
        )
        .unwrap();
        assert_eq!(value.actions, vec!["start".to_string(), "stop".to_string()]);
        assert_eq!(value.valid_until, 0);
        assert_eq!(value.created_at, 17);
        assert_eq!(
            value.owner,
            format!("{:#x}", Address::from_str("0x1111111111111111111111111111111111111111").unwrap())
        );
    }
}
