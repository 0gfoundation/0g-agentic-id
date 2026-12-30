//! POST /start — owner-initiated bring-back-online for an `inactive`
//! agent. Two paths, dispatched by the envelope's `action` field:
//!
//!   - `action="start"`  — sandbox was attested before (binding in DB);
//!     resume via Daytona `/api/sandbox/:id/start`. No fresh envelope
//!     needed for the freshness window since pubkey-binding skips it.
//!     The user signs a `start` envelope to satisfy Daytona's wallet auth.
//!
//!   - `action="create"` — sandbox never finished attestation (or was
//!     destroyed). Spin a fresh sandbox via `POST /api/sandbox` and
//!     repoint the deployment at the new sandbox_id. AgentCard `url`
//!     gets re-uploaded to OSS (same key, same on-chain `tokenURI`).
//!
//! Frontend decides which to sign from the deployment's phase and stages;
//! we just dispatch, except that a `start` of a sandbox that does not hold
//! the agent's current boot ticket (one created before AgentDNA 0.4, or one
//! a reset whose create failed left on the row) is refused with 409: that
//! container cannot provision, so only a `create` brings the agent back. A
//! `start` signed for a sandbox other than the deployment's is also 409.

use super::lifecycle_auth::{
    authorize_runtime_lifecycle, check_sandbox_grant, validate_operator_create,
};
use super::ways::{check_start_allowed, refused};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::auth::operator::LifecyclePermission;
use attestor_shared::sandbox::{
    check_owner_env, envelope_names_sandbox, CanonicalSignedMessage, NOT_CURRENT_SANDBOX,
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
    tracing::info!(seal_id = ?req.seal_id, owner = %req.owner, "start request");

    let d = state
        .deployments
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;

    // Peek at the signed envelope's action so we can dispatch start vs
    // recreate. Validate the action first (cheap, → 400) before the auth
    // check, so a misclick fails as a bad request rather than unauthorized.
    let msg_bytes = base64::engine::general_purpose::STANDARD
        .decode(req.sandbox_envelope.signed_message_b64.as_bytes())
        .map_err(|e| ApiError::bad_request(format!("envelope base64: {e}")))?;
    let canonical: CanonicalSignedMessage =
        attestor_shared::sandbox::parse_signed_object(&msg_bytes)
            .map_err(|e| ApiError::malformed_record(format!("envelope JSON: {e}")))?;
    let action = canonical.action.as_str();
    if action != "start" && action != "create" {
        return Err(ApiError::bad_request(format!(
            "envelope action must be 'start' or 'create', got {action:?}"
        )));
    }
    // A first provision creates a container: only the inference key may
    // ride the owner's env, refused here rather than at the sandbox create.
    if action == "create" {
        check_owner_env(&canonical.payload)
            .map_err(|e| ApiError::bad_request(format!("sandbox envelope: {e}")))?;
    }

    // The provider acts on resource_id while lifecycle state follows this
    // deployment. Preserve the existing conflict response for stale routing
    // before runtime authorization also checks the resource binding.
    if action == "start" && !envelope_names_sandbox(&req.sandbox_envelope, d.sandbox_id.as_deref())
    {
        return Err(ApiError::conflict(NOT_CURRENT_SANDBOX));
    }

    // An operator signs and pays with its own sandbox wallet. Its authority
    // comes from the live NFT owner's versioned grant, not req.owner.
    let permission = if action == "start" {
        LifecyclePermission::Resume
    } else {
        attestor_shared::auth::operator::create_permission(&d)
    };
    let laps = attestor_shared::laps::Laps::begin();
    let principal =
        authorize_runtime_lifecycle(&state, &d, &req.sandbox_envelope, permission, &headers)
            .await?;
    laps.lap("authority");
    let delegated = principal.actor != principal.owner
        && super::lifecycle_auth::presented_delegation(&headers)?.is_some();
    let mut placement = None;
    if action == "start" {
        let payer = if delegated {
            principal.owner
        } else {
            principal.actor
        };
        placement = state
            .ways
            .check_start_stop_for(
                payer,
                d.sandbox_id.as_deref().unwrap_or_default(),
                &req.sandbox_envelope,
                &canonical,
                true,
            )
            .await
            .map_err(refused)?;
        if placement.is_none() && delegated {
            check_sandbox_grant(&state, &principal, "start").await?;
        }
    }
    if action == "create" {
        validate_operator_create(
            &state,
            &d,
            &principal,
            req.framework.as_deref(),
            &canonical.payload,
        )?;
        let way = state
            .ways
            .check_create(&req.sandbox_envelope, &canonical)
            .await
            .map_err(refused)?;
        let (payer, storage) = tokio::join!(
            super::preflight::check_payer_ready(&state, principal.actor, way),
            state.storage.ready(req.seal_id, principal.owner)
        );
        payer?;
        storage.map_err(super::storage::refused)?;
    }

    // First-provision (action="create") may carry a framework, same contract
    // as /reset: validate against the supported list and persist so a legacy
    // mint-only row stops asking on later resets (review #154 N1). A resume
    // (action="start") never changes harness — ignore the field there.
    if action == "create" {
        if let Some(fw) = &req.framework {
            let supported = state.cfg.framework_names();
            if !supported.iter().any(|n| n == fw) {
                return Err(ApiError::bad_request(format!(
                    "unsupported framework {fw:?}; supported: {}",
                    supported.join(", ")
                )));
            }
            state
                .deployments
                .set_framework(req.seal_id, fw.clone())
                .await?;
        }
    }

    // Only the sandbox created under the agent's current boot ticket can be
    // resumed (`BootAuthorization::holds_current_ticket`). One created before
    // AgenticID 1.3 has no boot authorization, one created under AgenticID 1.3
    // holds a ticket without an issue time, and one a reset left on the row
    // when its create failed holds the ticket that reset superseded; none of
    // them can provision against this attestor, so resuming it would bill a
    // container that goes offline at the provision timeout. Only a new
    // container (reset) brings the agent back.
    if action == "start"
        && !state
            .deployments
            .boot_authorization(req.seal_id)
            .await?
            .is_some_and(|a| a.holds_current_ticket(d.sandbox_id.as_deref()))
    {
        return Err(ApiError::conflict(
            attestor_shared::auth::status::NOT_RESUMABLE,
        ));
    }
    if action == "start" {
        let (payer, storage) = tokio::join!(
            async {
                match &placement {
                    Some(placement) => {
                        check_start_allowed(&state, placement, delegated).await
                    }
                    None => Ok(()),
                }
            },
            state
                .storage
                .ready_to_resume(req.seal_id, principal.owner)
        );
        payer?;
        storage.map_err(super::storage::refused)?;
    }
    laps.lap("checks");
    let delegation = if delegated {
        super::lifecycle_auth::presented_delegation(&headers)?
            .map(|p| (p.record.owner, p.record.id))
    } else {
        None
    };
    let payload = if action == "start" {
        JobPayload::SandboxStart {
            seal_id: req.seal_id,
            sandbox_envelope: req.sandbox_envelope,
            delegation,
        }
    } else {
        JobPayload::SandboxRecreate {
            seal_id: req.seal_id,
            sandbox_envelope: req.sandbox_envelope,
        }
    };
    state.jobs.submit(payload).await?;
    if action == "create" {
        super::files::begin_to_read(&state, req.seal_id, principal.owner);
    }
    laps.lap("job");
    tracing::info!(seal_id = ?req.seal_id, ms = %laps, "start accepted");

    Ok((StatusCode::ACCEPTED, Json(json!({"accepted": true}))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, Bytes, B256};
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain,
    };
    use attestor_shared::{
        derive_phase, Config, Deployment, DeploymentRepo, JobPayload, SandboxEnvelope, SealId,
        StageStatus,
    };
    use axum::http::HeaderMap;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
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
            agent_serve_path: "/result".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    pub(crate) const OWNER_PRIV: [u8; 32] = [0x11; 32];
    const ATTACKER_PRIV: [u8; 32] = [0x99; 32];

    /// A lifecycle request whose envelope is validly signed by `priv_bytes`.
    /// A `start` names the deployment's sandbox; a `create` names none.
    pub(crate) fn signed_req(
        seal_id: SealId,
        priv_bytes: &[u8; 32],
        action: &str,
    ) -> attestor_shared::LifecycleRequest {
        let resource_id = if action == "create" { "" } else { "sb-old" };
        signed_req_for(seal_id, priv_bytes, action, resource_id)
    }

    fn signed_req_for(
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
        pub(crate) deployments: Arc<InMemoryDeploymentRepo>,
        pub(crate) jobs: Arc<InMemoryJobQueue>,
        pub(crate) owner: Address,
        pub(crate) seal_id: SealId,
        pub(crate) chain: Arc<MockChain>,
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
        let owner = attestor_shared::mocks::signed_envelope(&OWNER_PRIV, "create").wallet_address;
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
            chain: chain.clone(),
            sandbox: Arc::new(attestor_shared::mocks::MockSandbox),
            deployments: deployments.clone(),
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
            deployments,
            jobs,
            owner,
            seal_id,
            chain: chain.clone(),
        }
    }

    fn envelope_with_action(action: &str) -> SandboxEnvelope {
        // The handler does NOT verify the signature itself — that's the
        // worker/sandbox boundary's job. So we hand-roll a canonical JSON
        // with the desired `action` and base64 it, no signing required.
        let canonical = serde_json::json!({
            "action": action,
            "expires_at": 9_999_999_999_i64,
            "nonce": "00000000000000000000000000000000",
            "payload": {},
            "resource_id": "sb-old",
        });
        let bytes = serde_json::to_vec(&canonical).unwrap();
        SandboxEnvelope {
            wallet_address: Address::ZERO,
            signed_message_b64: B64.encode(&bytes),
            wallet_signature: Bytes::new(),
        }
    }

    fn lifecycle_req(
        seal_id: SealId,
        owner: Address,
        action: &str,
    ) -> attestor_shared::LifecycleRequest {
        attestor_shared::LifecycleRequest {
            seal_id,
            owner,
            sandbox_envelope: envelope_with_action(action),
            framework: None,
        }
    }

    #[tokio::test]
    async fn action_start_enqueues_sandbox_start() {
        let s = make_setup();
        seed_boot_authorization(&s, Some(Utc::now().timestamp()));
        let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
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
            JobPayload::SandboxStart { seal_id, .. } => assert_eq!(*seal_id, s.seal_id),
            other => panic!("expected SandboxStart, got {other:?}"),
        }
    }

    pub(crate) fn seed_boot_authorization(s: &Setup, ticket_issued_at: Option<i64>) {
        s.deployments.boot_authorizations.lock().unwrap().insert(
            s.seal_id,
            attestor_shared::auth::status::BootAuthorization {
                generation: 3,
                ticket_hash: [0x55; 32],
                ticket_issued_at,
                enabled: false,
                started_at: 0,
                owner: Some(s.owner),
                sandbox_id: Some("sb-old".into()),
                container_pubkey: None,
                operator: None,
                operator_version: None,
            },
        );
    }

    #[tokio::test]
    async fn resuming_a_sandbox_created_before_v3_is_refused_with_409() {
        let s = make_setup();
        seed_boot_authorization(&s, None);
        let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect_err("a pre-v3 sandbox cannot provision");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert!(err.message.contains("reset the agent"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());

        // A new container is the way back: create is still accepted.
        let req = signed_req(s.seal_id, &OWNER_PRIV, "create");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("create replaces the old sandbox");
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn an_array_envelope_is_refused_as_malformed_record() {
        let s = make_setup();
        let raw = r#"["start",null,null,2000000000,"n1",null,null,"sb-old"]"#;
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

    #[tokio::test]
    async fn a_first_provision_env_key_other_than_the_inference_key_is_400() {
        let s = make_setup();
        let env = attestor_shared::mocks::signed_envelope_with_payload(
            &OWNER_PRIV,
            "create",
            "",
            serde_json::json!({ "env": { "API_KEY": "sk", "SSL_CERT_FILE": "/proc/self/environ" } }),
        );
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
        .expect_err("refused before any job");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("SSL_CERT_FILE"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn resuming_a_sandbox_with_no_boot_authorization_is_refused_with_409() {
        // Created before AgenticID 1.3: no boot ticket was ever issued for it.
        let s = make_setup();
        let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect_err("a sandbox with no boot ticket cannot provision");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert!(err.message.contains("reset the agent"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn resuming_a_sandbox_that_does_not_hold_the_current_ticket_is_refused_with_409() {
        // A reset whose create failed: the new ticket names no sandbox, and
        // the row still names the previous one. Or the ticket names another
        // sandbox than the row. Neither container can provision.
        for authorized in [None, Some("sb-other")] {
            let s = make_setup();
            seed_boot_authorization(&s, Some(Utc::now().timestamp()));
            s.deployments
                .boot_authorizations
                .lock()
                .unwrap()
                .get_mut(&s.seal_id)
                .unwrap()
                .sandbox_id = authorized.map(str::to_owned);
            let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
            let err = handle(
                axum::extract::State(s.state.clone()),
                HeaderMap::new(),
                Json(req),
            )
            .await
            .expect_err("the row's sandbox holds a superseded ticket");
            assert_eq!(err.status, StatusCode::CONFLICT, "{authorized:?}");
            assert!(err.message.contains("reset the agent"), "{}", err.message);
            assert!(s.jobs.submitted.lock().unwrap().is_empty());
        }
    }


    #[tokio::test]
    async fn an_owner_start_reads_the_live_owner_once() {
        let s = make_setup();
        s.chain.set_owner_of(s.owner);
        let now = Utc::now();
        s.deployments.seed(Deployment {
            agent_id: Some(alloy::primitives::U256::from(42u64)),
            ..s.deployments
                .get(s.seal_id)
                .await
                .unwrap()
                .unwrap()
        });
        let _ = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(signed_req(s.seal_id, &OWNER_PRIV, "start")),
        )
        .await;
        assert_eq!(
            s.chain.owner_of_calls(),
            1,
            "the owner-signed start reads the live owner exactly once"
        );
        let _ = now;
    }

    #[tokio::test]
    async fn a_start_signed_for_another_sandbox_is_refused_with_409() {
        // The row's sandbox holds the current ticket, but the owner signed
        // for another one (a sandbox id kept from before a reset). The
        // provider would start that one while the worker tracked this one.
        for signed_for in ["sb-stale", ""] {
            let s = make_setup();
            seed_boot_authorization(&s, Some(Utc::now().timestamp()));
            let req = signed_req_for(s.seal_id, &OWNER_PRIV, "start", signed_for);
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
    async fn resuming_a_v3_sandbox_is_accepted() {
        let s = make_setup();
        seed_boot_authorization(&s, Some(Utc::now().timestamp()));
        let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("a v3 sandbox resumes");
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn action_create_enqueues_sandbox_recreate() {
        let s = make_setup();
        let req = signed_req(s.seal_id, &OWNER_PRIV, "create");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("handler should accept");
        assert_eq!(status, StatusCode::ACCEPTED);
        let submitted = s.jobs.submitted.lock().unwrap();
        match &submitted[0] {
            JobPayload::SandboxRecreate { seal_id, .. } => assert_eq!(*seal_id, s.seal_id),
            other => panic!("expected SandboxRecreate, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_create_for_a_failed_deploy_is_queued_and_the_job_finishes_the_deploy_first() {
        let s = make_setup();
        s.deployments
            .set_mint_stage(
                s.seal_id,
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "it failed".into(),
                },
            )
            .await
            .unwrap();
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(signed_req(s.seal_id, &OWNER_PRIV, "create")),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(matches!(
            s.jobs.submitted.lock().unwrap().as_slice(),
            [JobPayload::SandboxRecreate { .. }]
        ));
    }

    #[tokio::test]
    async fn action_stop_is_rejected_with_400() {
        // /start is for bringing back online; signing a "stop" envelope
        // and POSTing to /start would be a frontend bug. Make sure we
        // reject — wrong-action shouldn't silently submit nothing or
        // worse, fall through to a default branch.
        let s = make_setup();
        let req = lifecycle_req(s.seal_id, s.owner, "stop");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(
            s.jobs.submitted.lock().unwrap().is_empty(),
            "no job should be enqueued on rejection"
        );
    }

    #[tokio::test]
    async fn action_garbage_is_rejected_with_400() {
        let s = make_setup();
        let req = lifecycle_req(s.seal_id, s.owner, "supercreate");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("supercreate"), "msg: {}", err.message);
    }

    #[tokio::test]
    async fn malformed_base64_envelope_is_rejected() {
        let s = make_setup();
        let mut req = lifecycle_req(s.seal_id, s.owner, "start");
        req.sandbox_envelope.signed_message_b64 = "!!!not!!!base64!!!".into();
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("base64"), "msg: {}", err.message);
    }

    #[tokio::test]
    async fn malformed_canonical_json_is_rejected() {
        let s = make_setup();
        let mut req = lifecycle_req(s.seal_id, s.owner, "start");
        // base64 of valid bytes that aren't a JSON object the canonical
        // schema can parse.
        req.sandbox_envelope.signed_message_b64 = B64.encode(b"this is not json");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("JSON"), "msg: {}", err.message);
    }

    #[tokio::test]
    async fn unknown_seal_id_is_404() {
        let s = make_setup();
        let req = lifecycle_req(B256::repeat_byte(0xff), s.owner, "start");
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn owner_mismatch_is_401() {
        // A user knowing someone else's seal_id signing a `create`
        // envelope and POSTing it must NOT be able to spin a fresh
        // sandbox under that deployment. The attacker signs a valid
        // envelope, but is not the deployment owner — the gate rejects it.
        let s = make_setup();
        let req = signed_req(s.seal_id, &ATTACKER_PRIV, "create");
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
        // sanity: deployment row untouched
        let d = s.deployments.get(s.seal_id).await.unwrap().expect("seeded");
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
    }
}

#[cfg(test)]
mod start_grant_tests {
    use super::tests::*;
    use super::*;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::delegation::{DelegationWire, SESSION_PRESET};
    use attestor_shared::mocks::ConfigurableSandbox;
    use attestor_shared::sandbox::{AdminSigner, SandboxGrant};
    use axum::http::HeaderMap;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use chrono::Utc;
    use std::sync::Arc;

    const HOLDER_PRIV: [u8; 32] = [0x55; 32];

    fn key(priv_bytes: &[u8; 32]) -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&alloy::primitives::B256::from(*priv_bytes)).unwrap()
    }

    fn record(owner: alloy::primitives::Address, holder: alloy::primitives::Address) -> DelegationWire {
        let now = Utc::now().timestamp();
        DelegationWire {
            owner,
            holder,
            kind: "session".into(),
            agents: vec![],
            permissions: SESSION_PRESET.iter().map(|p| p.to_string()).collect(),
            expires_at: now + 86_400,
            issued_at: now,
            id: alloy::primitives::B256::repeat_byte(0xd1),
        }
    }

    fn delegation_headers(record: &DelegationWire, owner: &PrivateKeySigner) -> HeaderMap {
        let digest = record.signing_hash(1, alloy::primitives::Address::ZERO).unwrap();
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

    fn admin_hex() -> String {
        format!("{:#x}", AdminSigner::from_priv([0x77; 32]).unwrap().address())
    }

    fn swap_sandbox(
        mut s: Setup,
        sandbox: Arc<ConfigurableSandbox>,
        grantee: Option<String>,
    ) -> Setup {
        let state = {
            let mut state = s.state.clone();
            state.sandbox = sandbox;
            state.sandbox_grantee = grantee;
            state
        };
        s.state = state;
        s
    }

    fn grant_for(owner: alloy::primitives::Address, grantee: alloy::primitives::Address) -> SandboxGrant {
        SandboxGrant {
            owner: format!("{owner:#x}"),
            grantee: format!("{grantee:#x}"),
            actions: vec!["start".into(), "stop".into()],
            valid_until: 0,
            created_at: 1,
        }
    }

    #[tokio::test]
    async fn a_previous_owner_s_expired_record_is_named_owner_not_live_owner() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let s = swap_sandbox(base, Arc::new(ConfigurableSandbox::new()), None);
        let previous = key(&[0x31; 32]);
        let holder = key(&HOLDER_PRIV);
        let expired = DelegationWire {
            expires_at: Utc::now().timestamp() - 10,
            ..record(previous.address(), holder.address())
        };
        let headers = delegation_headers(&expired, &previous);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            "order-nonce",
        );
        req.owner = previous.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("a previous owner's expired record is refused");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(
            err.message.contains("owner_not_live_owner"),
            "the first failing rule in the documented order names the refusal: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn an_owner_start_with_stray_record_headers_answers_as_v0_6_2() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let double = Arc::new(ConfigurableSandbox::new());
        let s = swap_sandbox(base, double.clone(), Some(admin_hex()));
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .expect("the owner's own envelope ignores the record headers");
        assert_eq!(status, StatusCode::ACCEPTED);
        let calls = double.calls.lock().unwrap();
        assert!(
            calls.iter().all(|c| c.method != "grant_lookup"),
            "an owner start checks no grant even with record headers present"
        );
    }

    #[tokio::test]
    async fn a_session_record_start_without_the_grant_is_409_and_queues_nothing() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let s = swap_sandbox(base, Arc::new(ConfigurableSandbox::new()), Some(admin_hex()));
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            "grant-test-nonce",
        );
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("no grant, no start");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "sandbox_grant_missing", "{}", err.message);
        assert!(
            err.message.starts_with("sandbox_grant_missing: "),
            "{}",
            err.message
        );
        assert!(err.message.contains(&admin_hex()), "{}", err.message);
        assert!(err.message.contains("start"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    fn timed_record_req(
        seal_id: attestor_shared::SealId,
        action: &str,
        expires_at: i64,
        nonce: &str,
    ) -> attestor_shared::LifecycleRequest {
        let env = attestor_shared::mocks::signed_envelope_full(
            &HOLDER_PRIV,
            action,
            "sb-old",
            serde_json::Value::Object(Default::default()),
            expires_at,
            nonce,
        );
        attestor_shared::LifecycleRequest {
            seal_id,
            owner: env.wallet_address,
            sandbox_envelope: env,
            framework: None,
        }
    }

    async fn granted_record_setup() -> Setup {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let double = Arc::new(ConfigurableSandbox::new());
        let grantee = AdminSigner::from_priv([0x77; 32]).unwrap().address();
        double
            .grants
            .lock()
            .unwrap()
            .insert((s_owner(&base), grantee), grant_for(s_owner(&base), grantee));
        swap_sandbox(base, double, Some(admin_hex()))
    }

    #[tokio::test]
    async fn an_overlong_record_started_envelope_nonce_refuses_before_any_write() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        for length in [200usize, 4096] {
            let long_nonce = "n".repeat(length);
            let mut req = timed_record_req(
                s.seal_id,
                "start",
                Utc::now().timestamp() + 120,
                &long_nonce,
            );
            req.owner = owner.address();
            let err = handle(
                axum::extract::State(s.state.clone()),
                headers.clone(),
                Json(req),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("a {length}-character nonce is refused"));
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{length}");
            assert!(
                s.state
                    .delegations
                    .remember_envelope_nonce(&long_nonce)
                    .await
                    .unwrap(),
                "{length}: the refused envelope leaves no nonce row"
            );
            assert!(
                s.state
                    .delegations
                    .get(rec.owner, rec.id)
                    .await
                    .unwrap()
                    .is_none(),
                "{length}: the refused record is not stored"
            );
        }
    }

    #[tokio::test]
    async fn a_record_signed_start_with_a_129_character_nonce_is_refused() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let long_nonce = "n".repeat(129);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            &long_nonce,
        );
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("an envelope nonce longer than 128 characters is refused");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_record_signed_start_outside_the_five_minute_window_is_refused() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 600,
            "nonce-1",
        );
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("a record-signed envelope is refused beyond five minutes");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_record_signed_start_without_a_nonce_is_refused() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(s.seal_id, "start", Utc::now().timestamp() + 100, "");
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("a record-signed envelope carries a nonce like the v1 operator path");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_replayed_record_signed_start_envelope_is_refused() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 100,
            "nonce-replay",
        );
        req.owner = owner.address();
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            headers.clone(),
            Json(req.clone()),
        )
        .await
        .expect("the first submission is accepted");
        assert_eq!(status, StatusCode::ACCEPTED);
        let err = handle(axum::extract::State(s.state.clone()), headers, Json(req))
            .await
            .err()
            .expect("the same envelope cannot be replayed");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    async fn fill_row_cap(state: &crate::state::AppState, owner: alloy::primitives::Address, rows: u32) {
        let now = Utc::now().timestamp();
        for n in 0..rows {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            attestor_shared::auth::delegation_store::DelegationRepo::record_seen(
                state.delegations.as_ref(),
                &DelegationWire {
                    owner,
                    holder: alloy::primitives::Address::repeat_byte(2),
                    kind: "session".into(),
                    agents: vec![],
                    permissions: SESSION_PRESET.iter().map(|p| p.to_string()).collect(),
                    expires_at: now + 86_400,
                    issued_at: now,
                    id: alloy::primitives::B256::from(id),
                },
                &[1u8; 65],
                Utc::now(),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn at_the_row_cap_an_unstored_record_start_is_429_and_queues_nothing() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        fill_row_cap(&s.state, owner.address(), 500).await;
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            "cap-unstored-nonce",
        );
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("a record that cannot be stored must not authorize a start");
        assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.code, "too_many_records");
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
        assert!(
            s.state
                .delegations
                .remember_envelope_nonce("cap-unstored-nonce")
                .await
                .unwrap(),
            "a 429 start leaves no nonce row"
        );
    }

    #[tokio::test]
    async fn at_the_row_cap_a_stored_record_start_is_202() {
        let s = granted_record_setup().await;
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        fill_row_cap(&s.state, owner.address(), 499).await;
        let rec = record(owner.address(), holder.address());
        attestor_shared::auth::delegation_store::DelegationRepo::record_seen(
            s.state.delegations.as_ref(),
            &rec,
            &[1u8; 65],
            Utc::now(),
        )
        .await
        .unwrap();
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            "cap-stored-nonce",
        );
        req.owner = owner.address();
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .expect("a record already stored honors its authority at the cap");
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    fn owner_start_req(s: &Setup, nonce: &str) -> attestor_shared::LifecycleRequest {
        let env = attestor_shared::mocks::signed_envelope_full(
            &OWNER_PRIV,
            "start",
            "sb-old",
            serde_json::Value::Object(Default::default()),
            Utc::now().timestamp() + 120,
            nonce,
        );
        attestor_shared::LifecycleRequest {
            seal_id: s.seal_id,
            owner: env.wallet_address,
            sandbox_envelope: env,
            framework: None,
        }
    }

    #[tokio::test]
    async fn an_owner_start_ignores_every_record_header_rule() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let s = swap_sandbox(
            base,
            Arc::new(ConfigurableSandbox::new()),
            Some(admin_hex()),
        );
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let mut malformed = delegation_headers(&rec, &owner);
        let mut unsigned = malformed.clone();
        unsigned.remove("X-Delegation-Signature");
        malformed.insert(
            "X-Delegation-Record",
            "not-base64!!!".parse().unwrap(),
        );
        for (headers, nonce) in [
            (malformed, "grant-test-nonce"),
            (unsigned, "grant-test-nonce"),
        ] {
            let (status, _) = handle(
                axum::extract::State(s.state.clone()),
                headers,
                Json(owner_start_req(&s, nonce)),
            )
            .await
            .expect("the owner's own envelope ignores the record headers");
            assert_eq!(status, StatusCode::ACCEPTED);
        }
        let headers = delegation_headers(&rec, &owner);
        let long_nonce = "n".repeat(200);
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(owner_start_req(&s, &long_nonce)),
        )
        .await
        .expect("the owner's own envelope ignores the record envelope nonce rule");
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn a_session_record_start_with_the_grant_is_202() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let double = Arc::new(ConfigurableSandbox::new());
        let grantee = AdminSigner::from_priv([0x77; 32]).unwrap().address();
        double
            .grants
            .lock()
            .unwrap()
            .insert((s_owner(&base), grantee), grant_for(s_owner(&base), grantee));
        let s = swap_sandbox(base, double, Some(admin_hex()));
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            "grant-test-nonce",
        );
        req.owner = owner.address();
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .expect("the grant covers the start");
        assert_eq!(status, StatusCode::ACCEPTED);
        let submitted = s.jobs.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 1);
        match &submitted[0] {
            JobPayload::SandboxStart { delegation, .. } => assert_eq!(
                *delegation,
                Some((rec.owner, rec.id)),
                "the queued start job re-checks the record that authorized it by owner and id"
            ),
            other => panic!("expected SandboxStart, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_grant_check_outage_is_503() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let double = Arc::new(ConfigurableSandbox::new());
        double.grant_lookup_fails.store(true, std::sync::atomic::Ordering::SeqCst);
        let s = swap_sandbox(base, double, Some(admin_hex()));
        let owner = key(&OWNER_PRIV);
        let holder = key(&HOLDER_PRIV);
        let rec = record(owner.address(), holder.address());
        let headers = delegation_headers(&rec, &owner);
        let mut req = timed_record_req(
            s.seal_id,
            "start",
            Utc::now().timestamp() + 120,
            "grant-test-nonce",
        );
        req.owner = owner.address();
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("the check must fail closed");
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("sandbox grant check unavailable"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    struct EpochlessCreds {
        inner: std::sync::Arc<dyn attestor_shared::credentials_repo::CredentialRepo>,
    }

    #[async_trait::async_trait]
    impl attestor_shared::credentials_repo::CredentialRepo for EpochlessCreds {
        async fn get(
            &self,
            seal_id: attestor_shared::SealId,
        ) -> anyhow::Result<Option<attestor_shared::credentials_repo::StoredCredentials>> {
            self.inner.get(seal_id).await
        }
        async fn put(
            &self,
            seal_id: attestor_shared::SealId,
            owner: alloy::primitives::Address,
            owner_epoch: i64,
            base_version: i64,
            document: serde_json::Value,
            writebacks: serde_json::Value,
        ) -> anyhow::Result<Option<i64>> {
            self.inner
                .put(seal_id, owner, owner_epoch, base_version, document, writebacks)
                .await
        }
        async fn put_writeback(
            &self,
            seal_id: attestor_shared::SealId,
            name: &str,
            set_version: i64,
            writeback: serde_json::Value,
        ) -> anyhow::Result<bool> {
            self.inner
                .put_writeback(seal_id, name, set_version, writeback)
                .await
        }
        async fn pending_counts(
            &self,
            seals: &[attestor_shared::SealId],
        ) -> anyhow::Result<Vec<attestor_shared::credentials_repo::PendingCount>> {
            self.inner.pending_counts(seals).await
        }
        async fn set_pending(
            &self,
            seal_id: attestor_shared::SealId,
            pending: i32,
        ) -> anyhow::Result<()> {
            self.inner.set_pending(seal_id, pending).await
        }
        async fn claim_notification(
            &self,
            seal_id: attestor_shared::SealId,
            cooldown_secs: i64,
        ) -> anyhow::Result<Option<i32>> {
            self.inner.claim_notification(seal_id, cooldown_secs).await
        }
        async fn notify_address(
            &self,
            owner: alloy::primitives::Address,
        ) -> anyhow::Result<Option<String>> {
            self.inner.notify_address(owner).await
        }
        async fn set_notify_address(
            &self,
            owner: alloy::primitives::Address,
            email: Option<&str>,
        ) -> anyhow::Result<()> {
            self.inner.set_notify_address(owner, email).await
        }
        async fn all_sets(
            &self,
        ) -> anyhow::Result<Vec<(
            attestor_shared::SealId,
            attestor_shared::credentials_repo::StoredCredentials,
        )>> {
            self.inner.all_sets().await
        }
        async fn claim_reminder(
            &self,
            seal_id: attestor_shared::SealId,
            name: &str,
            version: i64,
            expires_at: i64,
        ) -> anyhow::Result<bool> {
            self.inner
                .claim_reminder(seal_id, name, version, expires_at)
                .await
        }
        async fn claim_release_notice(
            &self,
            owner: alloy::primitives::Address,
            version: &str,
            kind: &str,
        ) -> anyhow::Result<bool> {
            self.inner.claim_release_notice(owner, version, kind).await
        }
        async fn unclaim_release_notice(
            &self,
            owner: alloy::primitives::Address,
            version: &str,
            kind: &str,
        ) -> anyhow::Result<()> {
            self.inner.unclaim_release_notice(owner, version, kind).await
        }
        async fn clear(&self, seal_id: attestor_shared::SealId) -> anyhow::Result<()> {
            self.inner.clear(seal_id).await
        }
        async fn epoch(&self, seal_id: attestor_shared::SealId) -> anyhow::Result<i64> {
            self.inner.epoch(seal_id).await
        }
        async fn set_epoch(
            &self,
            seal_id: attestor_shared::SealId,
            epoch: i64,
        ) -> anyhow::Result<()> {
            self.inner.set_epoch(seal_id, epoch).await
        }
        async fn advance_ownership_epoch(
            &self,
            seal_id: attestor_shared::SealId,
            epoch: i64,
            epoch_time: i64,
        ) -> anyhow::Result<bool> {
            self.inner
                .advance_ownership_epoch(seal_id, epoch, epoch_time)
                .await
        }
        async fn epoch_time(
            &self,
            _seal_id: attestor_shared::SealId,
        ) -> anyhow::Result<Option<i64>> {
            anyhow::bail!("epoch_time must not be read without a presented record")
        }
        async fn pending_epoch_times(&self) -> anyhow::Result<Vec<(attestor_shared::SealId, i64)>> {
            Ok(Vec::new())
        }
        async fn set_epoch_time(
            &self,
            seal_id: attestor_shared::SealId,
            epoch: i64,
            epoch_time: i64,
        ) -> anyhow::Result<()> {
            self.inner.set_epoch_time(seal_id, epoch, epoch_time).await
        }
        async fn current_boot_id(
            &self,
            seal_id: attestor_shared::SealId,
        ) -> anyhow::Result<Option<alloy::primitives::B256>> {
            self.inner.current_boot_id(seal_id).await
        }
    }

    #[tokio::test]
    async fn a_v1_owner_start_reads_no_owner_since() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let s = swap_sandbox(base, Arc::new(ConfigurableSandbox::new()), Some(admin_hex()));
        let mut state = s.state.clone();
        state.credentials = std::sync::Arc::new(EpochlessCreds {
            inner: s.state.credentials.clone(),
        });
        let (status, _) = handle(
            axum::extract::State(state.clone()),
            HeaderMap::new(),
            Json(signed_req(s.seal_id, &OWNER_PRIV, "start")),
        )
        .await
        .expect("a v1 owner start gains no new database read");
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn an_owner_start_does_no_grant_lookup() {
        let base = make_setup();
        seed_boot_authorization(&base, Some(Utc::now().timestamp()));
        let double = Arc::new(ConfigurableSandbox::new());
        let s = swap_sandbox(base, double.clone(), Some(admin_hex()));
        let req = signed_req(s.seal_id, &OWNER_PRIV, "start");
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("the owner needs no grant");
        assert_eq!(status, StatusCode::ACCEPTED);
        let calls = double.calls.lock().unwrap();
        assert!(
            calls.iter().all(|c| c.method != "grant_lookup"),
            "{calls:?}"
        );
    }

    fn s_owner(s: &Setup) -> alloy::primitives::Address {
        s.owner
    }
}

#[cfg(test)]
mod nothing_done {
    use super::tests::*;
    use super::*;

    #[tokio::test]
    async fn an_owners_start_that_ran_out_is_not_taken_on() {
        let s = make_setup();
        let env = attestor_shared::mocks::signed_envelope_full(
            &OWNER_PRIV,
            "start",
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
    async fn a_start_that_is_still_valid_is_taken_on_as_today() {
        let s = make_setup();
        seed_boot_authorization(&s, Some(chrono::Utc::now().timestamp()));
        let env = attestor_shared::mocks::signed_envelope_full(
            &OWNER_PRIV,
            "start",
            "sb-old",
            serde_json::Value::Object(Default::default()),
            chrono::Utc::now().timestamp() + 120,
            "start-holder-nonce",
        );
        let (status, _) = handle(
            State(s.state.clone()),
            axum::http::HeaderMap::new(),
            Json(attestor_shared::LifecycleRequest {
                seal_id: s.seal_id,
                owner: env.wallet_address,
                sandbox_envelope: env,
                framework: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let submitted = s.jobs.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 1);
        assert!(matches!(submitted[0], JobPayload::SandboxStart { .. }));
    }
}
