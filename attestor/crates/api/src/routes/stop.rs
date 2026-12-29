//! POST /stop — owner-initiated stop of a running sandbox.
//! Enqueues a SandboxStop job; worker relays the owner-signed envelope to
//! 0g-sandbox at `POST /api/sandbox/:id/stop`. A stop signed for a sandbox
//! other than the deployment's is refused with 409.

use super::lifecycle_auth::authorize_runtime_lifecycle;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::auth::operator::LifecyclePermission;
use attestor_shared::sandbox::{
    envelope_names_sandbox, CanonicalSignedMessage, NOT_CURRENT_SANDBOX,
};
use attestor_shared::{JobPayload, LifecycleRequest};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use base64::Engine as _;
use serde_json::json;

pub async fn handle(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LifecycleRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    tracing::info!(seal_id = ?req.seal_id, owner = %req.owner, "stop request");

    let d = state
        .deployments
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;

    // Sanity-check the envelope is the right kind first (cheap, → 400), so
    // a misclick (signing "create" and POSTing it here) fails fast.
    let msg_bytes = base64::engine::general_purpose::STANDARD
        .decode(req.sandbox_envelope.signed_message_b64.as_bytes())
        .map_err(|e| ApiError::bad_request(format!("envelope base64: {e}")))?;
    let canonical: CanonicalSignedMessage =
        attestor_shared::sandbox::parse_signed_object(&msg_bytes)
            .map_err(|e| ApiError::malformed_record(format!("envelope JSON: {e}")))?;
    if canonical.action != "stop" {
        return Err(ApiError::bad_request(format!(
            "envelope action must be 'stop' for /stop, got {:?}",
            canonical.action
        )));
    }
    // The provider stops the sandbox the owner signed for (`resource_id`),
    // while the worker records the deployment's sandbox as stopped and
    // disables its status binding. A stop signed for another sandbox would
    // mark a running agent stopped, so it is refused and the owner signs
    // again for the current sandbox.
    if !envelope_names_sandbox(&req.sandbox_envelope, d.sandbox_id.as_deref()) {
        return Err(ApiError::conflict(NOT_CURRENT_SANDBOX));
    }

    let principal = authorize_runtime_lifecycle(
        &state,
        &d,
        &req.sandbox_envelope,
        LifecyclePermission::Stop,
        &headers,
    )
    .await?;
    let placement = state
        .ways
        .check_start_stop(
            d.sandbox_id.as_deref().unwrap_or_default(),
            &req.sandbox_envelope,
            &canonical,
            false,
        )
        .await
        .map_err(super::ways::refused)?;
    state
        .ways
        .stop_is_spent(&req.sandbox_envelope, &canonical)
        .await
        .map_err(super::ways::refused)?;
    if placement.is_none()
        && principal.actor != principal.owner
        && super::lifecycle_auth::presented_delegation(&headers)?.is_some()
    {
        super::lifecycle_auth::check_sandbox_grant(&state, &principal, "stop").await?;
    }
    state
        .jobs
        .submit(JobPayload::SandboxStop {
            seal_id: req.seal_id,
            sandbox_envelope: req.sandbox_envelope,
            delegation: if principal.actor != principal.owner {
                super::lifecycle_auth::presented_delegation(&headers)?
                    .map(|p| (p.record.owner, p.record.id))
            } else {
                None
            },
        })
        .await?;

    Ok((StatusCode::ACCEPTED, Json(json!({"accepted": true}))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, B256};
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain,
    };
    use attestor_shared::{derive_phase, Config, Deployment, JobPayload, SealId, StageStatus};
    use axum::http::HeaderMap;
    use chrono::Utc;
    use std::sync::Arc;

    fn test_config() -> Config {
        Config {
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
            sandbox_provider_addr: None,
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
            agent_serve_path: "/hello".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    pub(crate) const OWNER_PRIV: [u8; 32] = [0x11; 32];
    pub(crate) const ATTACKER_PRIV: [u8; 32] = [0x99; 32];

    /// A lifecycle request whose envelope is validly signed by `priv_bytes`
    /// and names the deployment's sandbox.
    pub(crate) fn signed_req(
        seal_id: SealId,
        priv_bytes: &[u8; 32],
        action: &str,
    ) -> attestor_shared::LifecycleRequest {
        signed_req_for(seal_id, priv_bytes, action, "sb-old")
    }

    pub(crate) fn timed_req(
        seal_id: SealId,
        priv_bytes: &[u8; 32],
        action: &str,
    ) -> attestor_shared::LifecycleRequest {
        let env = attestor_shared::mocks::signed_envelope_full(
            priv_bytes,
            action,
            "sb-old",
            serde_json::Value::Object(Default::default()),
            Utc::now().timestamp() + 120,
            "stop-holder-nonce",
        );
        attestor_shared::LifecycleRequest {
            seal_id,
            owner: env.wallet_address,
            sandbox_envelope: env,
            framework: None,
        }
    }

    pub(crate) fn signed_req_for(
        seal_id: SealId,
        priv_bytes: &[u8; 32],
        action: &str,
        resource_id: &str,
    ) -> attestor_shared::LifecycleRequest {
        let env = attestor_shared::mocks::signed_envelope_for(priv_bytes, action, resource_id);
        attestor_shared::LifecycleRequest {
            seal_id,
            owner: env.wallet_address,
            sandbox_envelope: env,
            framework: None,
        }
    }

    pub(crate) struct Setup {
        pub(crate) state: AppState,
        pub(crate) jobs: Arc<InMemoryJobQueue>,
        pub(crate) seal_id: SealId,
    }

    pub(crate) fn make_setup() -> Setup {
        let crypto = Arc::new(RealCrypto::new_for_test([0u8; 32]));
        let chain = Arc::new(MockChain::new());
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        let idempotency = Arc::new(InMemoryIdempotencyStore::new());
        let jobs = Arc::new(InMemoryJobQueue::new());
        let events = Arc::new(InMemoryEventBus::new());

        // owner address = address of OWNER_PRIV. agent_id is None here, so
        // the gate falls back to this deployment owner.
        let owner = attestor_shared::mocks::signed_envelope(&OWNER_PRIV, "stop").wallet_address;
        let seal_id = B256::repeat_byte(0xaa);
        let now = Utc::now();
        let d = Deployment {
            seal_id,
            agent_seal_addr: Address::from([0x22; 20]),
            owner,
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: derive_phase(
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: Some("sb-old".into()),
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        };
        deployments.seed(d);

        let state = AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: test_config(),
            crypto,
            chain,
            sandbox: Arc::new(attestor_shared::mocks::MockSandbox),
            deployments,
            credentials: attestor_shared::credentials_repo::in_memory(),
            notify: None,
            idempotency,
            jobs: jobs.clone(),
            events,
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            ways: attestor_shared::mocks::deposit_only(),
            sandbox_grantee: None,
            storage: Arc::new(attestor_shared::agent_storage::NoStorage),
            commits: attestor_shared::commits::InMemoryCommitStore::new(),
            first_data: attestor_shared::first_data::InMemoryFirstData::new(),
        };
        Setup {
            state,
            jobs,
            seal_id,
        }
    }

    #[tokio::test]
    async fn owner_signed_stop_enqueues_sandbox_stop() {
        let s = make_setup();
        let req = signed_req(s.seal_id, &OWNER_PRIV, "stop");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("handler should accept");
        assert_eq!(status, StatusCode::ACCEPTED);
        let submitted = s.jobs.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 1, "exactly one job enqueued");
        match &submitted[0] {
            JobPayload::SandboxStop { seal_id, .. } => assert_eq!(*seal_id, s.seal_id),
            other => panic!("expected SandboxStop, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_owner_signature_is_401() {
        // The envelope is validly signed, but not by the deployment owner.
        // Before this gate existed, /stop trusted the unsigned `req.owner`
        // field — anyone knowing a seal_id could stop someone else's agent.
        let s = make_setup();
        let req = signed_req(s.seal_id, &ATTACKER_PRIV, "stop");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_stop_signed_for_another_sandbox_is_refused_with_409() {
        // A stop for a sandbox id kept from before a reset would mark the
        // running agent stopped while the provider stopped the other one.
        for signed_for in ["sb-stale", ""] {
            let s = make_setup();
            let req = signed_req_for(s.seal_id, &OWNER_PRIV, "stop", signed_for);
            let err = handle(
                axum::extract::State(s.state.clone()),
                HeaderMap::new(),
                Json(req),
            )
            .await
            .expect_err("the envelope names another sandbox");
            assert_eq!(err.status, StatusCode::CONFLICT, "{signed_for:?}");
            assert!(
                err.message.contains("not this agent's current sandbox"),
                "{}",
                err.message
            );
            assert!(s.jobs.submitted.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn wrong_action_is_rejected_with_400() {
        let s = make_setup();
        let req = signed_req(s.seal_id, &OWNER_PRIV, "create");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_array_envelope_is_refused_as_malformed_record() {
        let s = make_setup();
        let raw = r#"["stop",null,null,2000000000,"n1",null,null,"sb-old"]"#;
        let env = attestor_shared::mocks::signed_envelope_raw_bytes(&OWNER_PRIV, raw.as_bytes());
        let req = attestor_shared::LifecycleRequest {
            seal_id: s.seal_id,
            owner: env.wallet_address,
            sandbox_envelope: env,
            framework: None,
        };
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("a signed canonical is a JSON object, never an array");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod stop_delegation_tests {
    use super::tests::*;
    use super::*;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::delegation::{DelegationWire, SESSION_PRESET};
    use axum::http::HeaderMap;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use chrono::Utc;
    use std::str::FromStr;
    use std::sync::Arc;

    const HOLDER_PRIV: [u8; 32] = [0x55; 32];
    const OTHER_HOLDER_PRIV: [u8; 32] = [0x66; 32];

    pub(super) fn key(priv_bytes: &[u8; 32]) -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::from(*priv_bytes)).unwrap()
    }

    pub(super) fn record(
        owner: Address,
        holder: Address,
        kind: &str,
        agents: Vec<String>,
        permissions: Vec<String>,
    ) -> DelegationWire {
        let now = Utc::now().timestamp();
        DelegationWire {
            owner,
            holder,
            kind: kind.into(),
            agents,
            permissions,
            expires_at: now + 86_400,
            issued_at: now,
            id: B256::repeat_byte(0xd1),
        }
    }

    pub(super) fn delegation_headers(record: &DelegationWire, owner: &PrivateKeySigner) -> HeaderMap {
        let digest = record.signing_hash(1, Address::ZERO).unwrap();
        let sig: Vec<u8> = owner.sign_hash_sync(&digest).unwrap().into();
        let raw = serde_json::to_vec(record).unwrap();
        let mut h = HeaderMap::new();
        h.insert("X-Delegation-Record", B64.encode(&raw).parse().unwrap());
        h.insert(
            "X-Delegation-Signature",
            format!("0x{}", hex::encode(sig)).parse().unwrap(),
        );
        h
    }

    pub(super) fn preset() -> Vec<String> {
        SESSION_PRESET
            .iter()
            .map(|p| p.as_str().to_string())
            .collect()
    }

    pub(super) fn admin_hex() -> String {
        format!(
            "{:#x}",
            attestor_shared::sandbox::AdminSigner::from_priv([0x77; 32])
                .unwrap()
                .address()
        )
    }

    #[tokio::test]
    async fn an_owner_stop_ignores_every_record_header_rule() {
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(
            owner.address(),
            holder.address(),
            "session",
            vec![],
            preset(),
        );
        let mut malformed = delegation_headers(&rec, &owner);
        malformed.insert(
            "X-Delegation-Record",
            "not-base64!!!".parse().unwrap(),
        );
        let mut unsigned = delegation_headers(&rec, &owner);
        unsigned.remove("X-Delegation-Signature");
        let long_nonce = "n".repeat(200);
        for (headers, nonce) in [
            (malformed, "stop-owner-nonce"),
            (unsigned, "stop-owner-nonce"),
            (delegation_headers(&rec, &owner), &long_nonce),
        ] {
            let s = make_setup();
            let req = attestor_shared::LifecycleRequest {
                seal_id: s.seal_id,
                owner: owner.address(),
                sandbox_envelope: attestor_shared::mocks::signed_envelope_full(
                    &OWNER_PRIV,
                    "stop",
                    "sb-old",
                    serde_json::Value::Object(Default::default()),
                    Utc::now().timestamp() + 120,
                    &nonce,
                ),
                framework: None,
            };
            let (status, _) = handle(
                axum::extract::State(s.state.clone()),
                headers,
                Json(req),
            )
            .await
            .expect("the owner's own envelope ignores the record headers");
            assert_eq!(status, StatusCode::ACCEPTED, "{nonce}");
            assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
        }
    }

    pub(super) fn granted_stop_setup() -> Setup {
        let base = make_setup();
        let double = Arc::new(attestor_shared::mocks::ConfigurableSandbox::new());
        let grantee = attestor_shared::sandbox::AdminSigner::from_priv([0x77; 32])
            .unwrap()
            .address();
        let owner = key(&OWNER_PRIV).address();
        double
            .grants
            .lock()
            .unwrap()
            .insert(
                (owner, grantee),
                attestor_shared::sandbox::SandboxGrant {
                    owner: format!("{owner:#x}"),
                    grantee: format!("{grantee:#x}"),
                    actions: vec!["start".into(), "stop".into()],
                    valid_until: 0,
                    created_at: 1,
                },
            );
        let mut state = base.state.clone();
        state.sandbox = double;
        state.sandbox_grantee = Some(admin_hex());
        Setup {
            state,
            jobs: base.jobs.clone(),
            seal_id: base.seal_id,
        }
    }

    #[tokio::test]
    async fn a_session_record_holder_stops_the_owner_s_agent() {
        let s = granted_stop_setup();
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(
            owner.address(),
            holder.address(),
            "session",
            vec![],
            preset(),
        );
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_req(s.seal_id, &HOLDER_PRIV, "stop");
        req.owner = owner.address();
        let (status, _) = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .expect("the holder stops under the owner's record");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
        let seen = s
            .state
            .delegations
            .get(rec.owner, B256::repeat_byte(0xd1))
            .await
            .unwrap()
            .expect("the accepted record is remembered");
        assert_eq!(seen.holder, holder.address());
        assert_eq!(seen.kind, "session");
        assert_eq!(seen.first_seen, seen.last_seen);
    }

    #[tokio::test]
    async fn an_operator_record_holder_stops_the_owner_s_agent() {
        let s = granted_stop_setup();
        let owner = key(&OWNER_PRIV);
        let holder = key(&OTHER_HOLDER_PRIV);
        let rec = record(
            owner.address(),
            holder.address(),
            "operator",
            vec![format!("{:#x}", s.seal_id)],
            vec!["stop".into()],
        );
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_req(s.seal_id, &OTHER_HOLDER_PRIV, "stop");
        req.owner = owner.address();
        let (status, _) = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .expect("an operator record with stop stops the agent");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_revoked_session_record_is_refused() {
        let s = make_setup();
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(
            owner.address(),
            holder.address(),
            "session",
            vec![],
            preset(),
        );
        let headers = delegation_headers(&rec, &owner);
        s.state
            .delegations
            .revoke(rec.id, rec.owner, Utc::now())
            .await
            .unwrap();
        let mut req = timed_req(s.seal_id, &HOLDER_PRIV, "stop");
        req.owner = owner.address();
        let err = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .err()
            .expect("a revoked record authorizes nothing");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_session_record_of_another_owner_is_refused() {
        let s = make_setup();
        let signer = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let other_owner = PrivateKeySigner::random();
        let rec = record(
            other_owner.address(),
            holder.address(),
            "session",
            vec![],
            preset(),
        );
        let headers = delegation_headers(&rec, &other_owner);
        let mut req = timed_req(s.seal_id, &HOLDER_PRIV, "stop");
        req.owner = signer.address();
        let err = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .err()
            .expect("the record's owner must be the agent's owner");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_signed_but_stale_expiry_record_is_refused() {
        let s = make_setup();
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let mut rec = record(
            owner.address(),
            holder.address(),
            "session",
            vec![],
            preset(),
        );
        rec.expires_at = Utc::now().timestamp() - 1;
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_req(s.seal_id, &HOLDER_PRIV, "stop");
        req.owner = owner.address();
        let err = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .err()
            .expect("an expired record authorizes nothing");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_record_stop_whose_envelope_is_an_array_is_refused() {
        let s = granted_stop_setup();
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(
            owner.address(),
            holder.address(),
            "session",
            vec![],
            preset(),
        );
        let headers = delegation_headers(&rec, &owner);
        let raw = format!(
            r#"["stop",null,null,{},"array-stop-nonce",null,null,"sb-old"]"#,
            Utc::now().timestamp() + 200
        );
        let env = attestor_shared::mocks::signed_envelope_raw_bytes(&HOLDER_PRIV, raw.as_bytes());
        let req = attestor_shared::LifecycleRequest {
            seal_id: s.seal_id,
            owner: owner.address(),
            sandbox_envelope: env,
            framework: None,
        };
        let err = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .err()
            .expect("a signed canonical is a JSON object, never an array");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod stop_grant_tests {
    use super::stop_delegation_tests::{admin_hex, delegation_headers, key, preset, record};
    use super::tests::*;
    use super::*;
    use alloy::primitives::{Address, B256, U256};
    use alloy::signers::SignerSync as _;
    use attestor_shared::{derive_phase, Deployment, StageStatus};
    use attestor_shared::mocks::ConfigurableSandbox;
    use axum::http::HeaderMap;
    use chrono::Utc;
    use std::sync::Arc;

    const HOLDER_PRIV: [u8; 32] = [0x55; 32];
    const OPERATOR_KEY: [u8; 32] = [0x22; 32];

    #[tokio::test]
    async fn a_record_stop_without_the_grant_is_409_and_queues_nothing() {
        let base = make_setup();
        let double = Arc::new(ConfigurableSandbox::new());
        let mut state = base.state.clone();
        state.sandbox = double.clone();
        state.sandbox_grantee = Some(admin_hex());
        let s = Setup {
            state,
            jobs: base.jobs.clone(),
            seal_id: base.seal_id,
        };
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address(), "session", vec![], preset());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_req(s.seal_id, &HOLDER_PRIV, "stop");
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("no grant, no stop");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "sandbox_grant_missing", "{}", err.message);
        assert!(
            err.message.starts_with("sandbox_grant_missing: "),
            "{}",
            err.message
        );
        assert!(err.message.contains("stop"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
        let calls = double.calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c.method == "grant_lookup"),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn a_record_stop_with_the_grant_queues_the_job() {
        let s = super::stop_delegation_tests::granted_stop_setup();
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address(), "session", vec![], preset());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_req(s.seal_id, &HOLDER_PRIV, "stop");
        req.owner = owner.address();
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .expect("the grant carries the stop action");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_owner_stop_without_a_grant_queues_the_job_without_a_lookup() {
        let base = make_setup();
        let double = Arc::new(ConfigurableSandbox::new());
        double
            .grant_lookup_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut state = base.state.clone();
        state.sandbox = double.clone();
        state.sandbox_grantee = None;
        let s = Setup {
            state,
            jobs: base.jobs.clone(),
            seal_id: base.seal_id,
        };
        let req = signed_req(s.seal_id, &OWNER_PRIV, "stop");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("the owner stops with no grant in place");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
        assert!(
            double.calls.lock().unwrap().is_empty(),
            "the owner path makes no provider call"
        );
    }

    #[tokio::test]
    async fn an_operator_stop_does_no_grant_lookup() {
        let deployments = Arc::new(attestor_shared::mocks::InMemoryDeploymentRepo::new());
        let chain = Arc::new(attestor_shared::mocks::MockChain::new());
        let jobs = Arc::new(attestor_shared::mocks::InMemoryJobQueue::new());
        let seal_id = B256::repeat_byte(0xaa);
        let owner = key(&OWNER_PRIV).address();
        let operator = key(&OPERATOR_KEY).address();
        let now = Utc::now();
        let mut d = Deployment {
            seal_id,
            agent_seal_addr: Address::from([0x22; 20]),
            owner,
            agent_id: Some(U256::from(1u64)),
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: derive_phase(
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: Some("sb-old".into()),
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        };
        d.owner = owner;
        deployments.seed(d);
        chain.set_owner_of(owner);

        let double = Arc::new(ConfigurableSandbox::new());
        let mut state = crate::state::state_for_tests();
        state.chain = chain.clone();
        state.deployments = deployments.clone();
        state.jobs = jobs.clone();
        state.sandbox = double.clone();
        state.sandbox_grantee = Some(admin_hex());
        state.cfg.sandbox_provider_addr = Some(Address::repeat_byte(0x33));

        super::super::operator::test_support::appoint_v1(&state, seal_id, &key(&OWNER_PRIV), 0, operator, false).await;
        deployments
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&seal_id)
            .unwrap()
            .sandbox_id = Some("sb-old".into());
        deployments.boot_authorizations.lock().unwrap().insert(
            seal_id,
            attestor_shared::auth::status::BootAuthorization {
                generation: 1,
                ticket_hash: [0x55; 32],
                ticket_issued_at: Some(Utc::now().timestamp()),
                enabled: false,
                started_at: 0,
                owner: Some(owner),
                sandbox_id: Some("sb-old".into()),
                container_pubkey: None,
                operator: Some(operator),
                operator_version: Some(1),
            },
        );

        let canonical = serde_json::json!({
            "action": "stop",
            "expires_at": Utc::now().timestamp() + 180,
            "nonce": "stop-grant-test-nonce",
            "payload": {},
            "provider": Address::repeat_byte(0x33),
            "resource_id": "sb-old",
            "agentic_id": {
                "chain_id": state.cfg.chain_id,
                "contract": state.cfg.agentic_id_addr,
                "seal_id": seal_id,
                "operator_version": 1,
            },
        });
        let bytes = serde_json::to_vec(&canonical).unwrap();
        let digest = attestor_shared::sandbox::eip191_digest(&bytes);
        let sig: Vec<u8> = key(&OPERATOR_KEY)
            .sign_hash_sync(&B256::from(digest))
            .unwrap()
            .into();
        let envelope = attestor_shared::SandboxEnvelope {
            wallet_address: operator,
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            wallet_signature: alloy::primitives::Bytes::from(sig),
        };
        let req = attestor_shared::LifecycleRequest {
            seal_id,
            owner,
            sandbox_envelope: envelope,
            framework: None,
        };
        let (status, _) = handle(
            axum::extract::State(state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("an operator stops under its grant, not the sandbox grant");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(jobs.submitted.lock().unwrap().len(), 1);
        let calls = double.calls.lock().unwrap();
        assert!(
            calls.iter().all(|c| c.method != "grant_lookup"),
            "{calls:?}"
        );
    }
}

#[cfg(test)]
mod nothing_done {
    use super::tests::*;
    use super::*;

    #[tokio::test]
    async fn an_owners_stop_that_ran_out_is_not_taken_on() {
        let s = make_setup();
        let env = attestor_shared::mocks::signed_envelope_full(
            &OWNER_PRIV,
            "stop",
            "sb-old",
            serde_json::Value::Object(Default::default()),
            chrono::Utc::now().timestamp() - 86_400,
            "yesterday",
        );
        let answer = handle(
            State(s.state.clone()),
            axum::http::HeaderMap::new(),
            Json(attestor_shared::LifecycleRequest {
                seal_id: s.seal_id,
                owner: env.wallet_address,
                sandbox_envelope: env,
                framework: None,
            }),
        )
        .await;
        let error = answer.expect_err("it ran out yesterday");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.message, "the signed request has expired; sign again");
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_second_copy_of_a_waiting_stop_is_queued_once() {
        let s = make_setup();
        let request = || timed_req(s.seal_id, &OWNER_PRIV, "stop");
        let env = request().sandbox_envelope;
        for _ in 0..2 {
            let mut copy = request();
            copy.sandbox_envelope = env.clone();
            let (status, _) = handle(
                State(s.state.clone()),
                axum::http::HeaderMap::new(),
                Json(copy),
            )
            .await
            .unwrap();
            assert_eq!(status, StatusCode::ACCEPTED);
        }
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_stop_signed_anew_still_voids_a_start_in_between() {
        use attestor_shared::traits::JobQueue as _;
        let s = make_setup();
        let queue = attestor_shared::mocks::InMemoryJobQueue::new();
        let stop = |nonce: &str| attestor_shared::JobPayload::SandboxStop {
            seal_id: s.seal_id,
            sandbox_envelope: attestor_shared::mocks::signed_envelope_full(
                &OWNER_PRIV,
                "stop",
                "sb-old",
                serde_json::Value::Object(Default::default()),
                chrono::Utc::now().timestamp() + 120,
                nonce,
            ),
            delegation: None,
        };
        let start = attestor_shared::JobPayload::SandboxStart {
            seal_id: s.seal_id,
            sandbox_envelope: attestor_shared::mocks::signed_envelope_full(
                &OWNER_PRIV,
                "start",
                "sb-old",
                serde_json::Value::Object(Default::default()),
                chrono::Utc::now().timestamp() + 120,
                "start-between",
            ),
            delegation: None,
        };
        queue.submit(stop("first-stop")).await.unwrap();
        queue.submit(start).await.unwrap();
        queue.submit(stop("second-stop")).await.unwrap();
        let submitted = queue.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 2, "{submitted:?}");
        assert!(
            submitted
                .iter()
                .all(|job| matches!(job, attestor_shared::JobPayload::SandboxStop { .. })),
            "the start between the two stops was voided, not dropped silently: {submitted:?}"
        );
    }
}

#[cfg(test)]
mod nothing_done_valid {
    use super::tests::*;
    use super::*;

    #[tokio::test]
    async fn a_stop_that_is_still_valid_is_taken_on_as_today() {
        let s = make_setup();
        let (status, _) = handle(
            State(s.state.clone()),
            axum::http::HeaderMap::new(),
            Json(timed_req(s.seal_id, &OWNER_PRIV, "stop")),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let submitted = s.jobs.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 1);
        assert!(matches!(submitted[0], JobPayload::SandboxStop { .. }));
    }
}
