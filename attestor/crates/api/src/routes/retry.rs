//! POST /retry — owner-triggered soft retry of a stalled deploy.
//!
//! "Soft" here means: re-run any track or phase that's currently in
//! `Failed` state, where retry is naturally idempotent (storage upload
//! using the persisted ciphertext; mint receipt re-fetch; OSS re-upload;
//! `setAgentURI` re-write; DB cache update). Nothing here costs the
//! user a wallet popup — that's [Bring back online]'s job (`/start`).
//!
//! Mint resubmit guards against double-mint by first calling
//! `getAgentIdBySealId(seal_id)` view; if a non-zero id comes back, the
//! prior tx actually landed and we just record it.
//!
//! Authorisation: the request must carry a create envelope signed by the

use super::lifecycle_auth::authorize_lifecycle;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::sandbox::{check_owner_env, CanonicalSignedMessage};
use attestor_shared::sandbox_ways::Way;
use attestor_shared::{JobPayload, RetryRequest, StageStatus};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use base64::Engine as _;
use serde_json::json;

pub async fn handle(
    State(state): State<AppState>,
    _headers: axum::http::HeaderMap,
    Json(req): Json<RetryRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    tracing::info!(seal_id = ?req.seal_id, owner = %req.owner, "retry request");

    let d = state
        .deployments
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;
    // The worker may escalate ResumeDeploy → SandboxRecreate (a fresh
    // container) with this envelope, so it must be signed by the current
    let Some(env) = &req.sandbox_envelope else {
        return Err(ApiError::unauthorized(
            "retry needs a create envelope signed by the agent's owner",
        ));
    };
    let msg_bytes = base64::engine::general_purpose::STANDARD
        .decode(env.signed_message_b64.as_bytes())
        .map_err(|e| ApiError::bad_request(format!("envelope base64: {e}")))?;
    let canonical: CanonicalSignedMessage = attestor_shared::sandbox::parse_signed_object(&msg_bytes)
        .map_err(|e| ApiError::malformed_record(format!("envelope JSON: {e}")))?;
    let owner = authorize_lifecycle(&state, &d, env).await?;
    check_owner_env(&canonical.payload)
        .map_err(|e| ApiError::bad_request(format!("sandbox envelope: {e}")))?;
    let way = state
        .ways
        .check_create(env, &canonical)
        .await
        .map_err(super::ways::refused)?;
    // A retry that makes a sandbox is like a create: the payer is asked on
    // the account way only, the owner's card on every way.
    if d.needs_fresh_sandbox() && !d.is_an_unfinished_clone() {
        let (payer, storage) = tokio::join!(
            async {
                if way == Way::Account {
                    super::preflight::check_payer_ready(&state, env.wallet_address, way).await
                } else {
                    Ok(())
                }
            },
            state.storage.ready(req.seal_id, owner)
        );
        payer?;
        storage.map_err(super::storage::refused)?;
    }

    // Carry the resume context (ciphertext/root/sealed_key) in the job. It's
    // derived from a random dataKey and can't be recomputed, so any track that
    // still needs it must be handed the snapshot.
    //
    // The MINT track can rebuild from chain once minted (dataHash + sealed_key
    // are on chain), but the STORAGE track cannot: the AES-GCM ciphertext is
    // NOT on chain. So a post-mint retry whose storage never confirmed still
    // needs the ciphertext — otherwise nothing is kept for the storage, and the
    // agent's iData is permanently absent (bootstrap then fails to decrypt). Carry the snapshot whenever storage hasn't confirmed;
    // it is only blanked after phase 2, so an unfinished deploy still holds it.
    let storage_done = matches!(d.storage_stage, StageStatus::Confirmed { .. });
    let artifacts = if d.agent_id.is_none() || !storage_done {
        d.i_data.clone()
    } else {
        Vec::new()
    };

    state
        .jobs
        .submit(JobPayload::ResumeDeploy {
            seal_id: req.seal_id,
            artifacts,
            sandbox_envelope: req.sandbox_envelope,
        })
        .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"accepted": true}))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, B256};
    use alloy::primitives::{Bytes, U256};
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain,
    };
    use attestor_shared::{
        derive_phase, Config, Deployment, DeploymentRepo, IDataArtifact, JobPayload, SealId,
        StageStatus, StorageRoot,
    };
    use axum::http::HeaderMap;
    use chrono::Utc;
    use std::sync::Arc;

    fn test_artifact() -> IDataArtifact {
        IDataArtifact {
            role: "framework".into(),
            description: "{}".into(),
            storage_root: StorageRoot {
                root_hash: B256::repeat_byte(0x33),
                indexer: "indexer".into(),
                size: 32,
            },
            sealed_key: Bytes::from_static(b"sealed"),
            data_hash: B256::repeat_byte(0x33),
            ciphertext: Bytes::from_static(b"ct"),
        }
    }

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

    const OWNER_PRIV: [u8; 32] = [0x33; 32];
    const ATTACKER_PRIV: [u8; 32] = [0x99; 32];

    struct Setup {
        state: AppState,
        deployments: Arc<InMemoryDeploymentRepo>,
        jobs: Arc<InMemoryJobQueue>,
        owner: Address,
        seal_id: SealId,
    }

    fn make_setup() -> Setup {
        let crypto = Arc::new(RealCrypto::new_for_test([0u8; 32]));
        let chain = Arc::new(MockChain::new());
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        let idempotency = Arc::new(InMemoryIdempotencyStore::new());
        let jobs = Arc::new(InMemoryJobQueue::new());
        let events = Arc::new(InMemoryEventBus::new());

        // owner address = address of OWNER_PRIV (so an OWNER_PRIV-signed
        // create envelope authorizes the escalation path). agent_id is None
        // here, so the gate falls back to this deployment owner.
        let owner = attestor_shared::mocks::signed_envelope(&OWNER_PRIV, "create").wallet_address;
        // Once minted, the gate reads the live owner: the same wallet.
        chain.set_owner_of(owner);
        let seal_id = B256::repeat_byte(0xbb);
        let now = Utc::now();
        let d = Deployment {
            seal_id,
            agent_seal_addr: Address::from([0x44; 20]),
            owner,
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: derive_phase(
                &StageStatus::Failed {
                    at: now,
                    reason: "x".into(),
                },
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::Failed {
                at: now,
                reason: "x".into(),
            },
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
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
        }
    }

    /// A retry carrying the owner's signed create envelope.
    fn owner_retry(s: &Setup) -> RetryRequest {
        RetryRequest {
            seal_id: s.seal_id,
            owner: s.owner,
            sandbox_envelope: Some(attestor_shared::mocks::signed_envelope(
                &OWNER_PRIV,
                "create",
            )),
        }
    }

    #[tokio::test]
    async fn an_array_envelope_is_refused_as_malformed_record() {
        let s = make_setup();
        let raw = r#"["create",null,null,2000000000,"n1",null,null,"sb-old"]"#;
        let env = attestor_shared::mocks::signed_envelope_raw_bytes(&OWNER_PRIV, raw.as_bytes());
        let req = RetryRequest {
            seal_id: s.seal_id,
            owner: s.owner,
            sandbox_envelope: Some(env),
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
    async fn happy_path_enqueues_resume_deploy() {
        let s = make_setup();
        let req = owner_retry(&s);
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("must accept");
        assert_eq!(status, StatusCode::ACCEPTED);
        let submitted = s.jobs.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 1);
        match &submitted[0] {
            JobPayload::ResumeDeploy { seal_id, .. } => assert_eq!(*seal_id, s.seal_id),
            other => panic!("expected ResumeDeploy, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn retry_carries_i_data_as_artifacts_when_unminted() {
        // Pre-mint: the resume context can't be recomputed (random dataKey),
        // so /retry must carry the deployment's current i_data in the job.
        let s = make_setup(); // agent_id: None
        {
            let mut g = s.deployments.by_seal.lock().unwrap();
            g.get_mut(&s.seal_id).unwrap().i_data = vec![test_artifact()];
        }
        let req = owner_retry(&s);
        handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("must accept");
        let submitted = s.jobs.submitted.lock().unwrap();
        match &submitted[0] {
            JobPayload::ResumeDeploy { artifacts, .. } => {
                assert_eq!(artifacts.len(), 1, "pre-mint retry must carry the snapshot");
            }
            other => panic!("expected ResumeDeploy, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn retry_carries_ciphertext_when_minted_but_storage_failed() {
        // Regression: mint + storage run concurrently, so "minted but storage
        // Failed" is reachable. The ciphertext is NOT on chain, so a post-mint
        // storage retry must still carry it — otherwise the storage track
        // uploads nothing yet confirms, and the agent's iData is lost forever.
        // (make_setup defaults storage_stage = Failed.)
        let s = make_setup();
        {
            let mut g = s.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&s.seal_id).unwrap();
            d.i_data = vec![test_artifact()];
            d.agent_id = Some(U256::from(9u64)); // minted, but storage still Failed
        }
        let req = owner_retry(&s);
        handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("must accept");
        let submitted = s.jobs.submitted.lock().unwrap();
        match &submitted[0] {
            JobPayload::ResumeDeploy { artifacts, .. } => {
                assert_eq!(
                    artifacts.len(),
                    1,
                    "post-mint storage retry must carry the ciphertext"
                );
            }
            other => panic!("expected ResumeDeploy, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn retry_sends_empty_artifacts_when_storage_confirmed() {
        // Once storage has confirmed, nothing needs the snapshot: the mint
        // track reads dataHash/sealed_key from chain and the container reads
        // iData from chain — so /retry carries none.
        let s = make_setup();
        {
            let mut g = s.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&s.seal_id).unwrap();
            d.i_data = vec![test_artifact()];
            d.agent_id = Some(U256::from(9u64)); // minted
            d.storage_stage = StageStatus::Confirmed { at: Utc::now() };
        }
        let req = owner_retry(&s);
        handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("must accept");
        let submitted = s.jobs.submitted.lock().unwrap();
        match &submitted[0] {
            JobPayload::ResumeDeploy { artifacts, .. } => {
                assert!(
                    artifacts.is_empty(),
                    "storage-confirmed retry carries nothing"
                );
            }
            other => panic!("expected ResumeDeploy, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_envelope_requires_current_owner() {
        // When a create envelope is attached, the worker may escalate to a
        // fresh sandbox, so the envelope must be signed by the current owner.
        // An attacker's valid envelope (with a forged `owner` field) is
        // refused; the owner's is accepted.
        let s = make_setup();

        let attacker_env = attestor_shared::mocks::signed_envelope(&ATTACKER_PRIV, "create");
        let bad = RetryRequest {
            seal_id: s.seal_id,
            owner: attacker_env.wallet_address,
            sandbox_envelope: Some(attacker_env),
        };
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(bad),
        )
        .await
        .err()
        .expect("attacker envelope must be rejected");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());

        let owner_env = attestor_shared::mocks::signed_envelope(&OWNER_PRIV, "create");
        let good = RetryRequest {
            seal_id: s.seal_id,
            owner: owner_env.wallet_address,
            sandbox_envelope: Some(owner_env),
        };
        let (status, _) = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(good),
        )
        .await
        .expect("owner envelope must be accepted");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_envelope_env_key_other_than_the_inference_key_is_400() {
        let s = make_setup();
        let env = attestor_shared::mocks::signed_envelope_with_payload(
            &OWNER_PRIV,
            "create",
            "",
            serde_json::json!({ "env": { "API_KEY": "sk", "GODEBUG": "x509sha1=1" } }),
        );
        let req = RetryRequest {
            seal_id: s.seal_id,
            owner: env.wallet_address,
            sandbox_envelope: Some(env),
        };
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("refused before any job");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("GODEBUG"), "{}", err.message);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_seal_id_is_404() {
        let s = make_setup();
        let req = RetryRequest {
            seal_id: B256::repeat_byte(0xfe),
            owner: s.owner,
            sandbox_envelope: None,
        };
        let err = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .err()
        .expect("must reject");
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unsigned_retry_is_401_and_no_job_enqueued() {
        // Every retry spends attestor gas or work, so it needs the owner's
        // signature. An unsigned body naming the real owner — or anyone
        // else — is refused before any job is queued.
        let s = make_setup();
        for owner in [s.owner, Address::from([0xee; 20])] {
            let req = RetryRequest {
                seal_id: s.seal_id,
                owner,
                sandbox_envelope: None,
            };
            let err = handle(
                axum::extract::State(s.state.clone()),
                HeaderMap::new(),
                Json(req),
            )
            .await
            .err()
            .expect("unsigned retry must be refused");
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert!(
                err.message.contains("signed by the agent's owner"),
                "{}",
                err.message
            );
        }
        assert!(
            s.jobs.submitted.lock().unwrap().is_empty(),
            "an unsigned retry must not enqueue a job"
        );
    }


    #[tokio::test]
    async fn an_owner_retry_with_stray_record_headers_is_ignored_like_every_other_route() {
        let s = make_setup();
        let req = RetryRequest {
            seal_id: s.seal_id,
            owner: s.owner,
            sandbox_envelope: None,
        };
        let mut headers = HeaderMap::new();
        headers.insert("X-Delegation-Record", "e30=".parse().unwrap());
        let err = handle(
            axum::extract::State(s.state.clone()),
            headers,
            Json(req),
        )
        .await
        .err()
        .expect("the request still refuses for its own reasons");
        assert!(
            err.message.contains("signed by the agent's owner"),
            "the record header is ignored, as on every other route: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn deployment_state_unchanged_by_retry_request() {
        // /retry only enqueues — never mutates the deployment row inline.
        // Make sure we didn't accidentally introduce a stage reset that
        // would race with whatever the worker is doing.
        let s = make_setup();
        let before = s.deployments.get(s.seal_id).await.unwrap().unwrap();
        let req = owner_retry(&s);
        let _ = handle(
            axum::extract::State(s.state.clone()),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect("must accept");
        let after = s.deployments.get(s.seal_id).await.unwrap().unwrap();
        assert!(matches!(after.storage_stage, StageStatus::Failed { .. }));
        assert!(
            matches!(before.storage_stage, StageStatus::Failed { .. }),
            "fixture sanity"
        );
        // Counter-based assertion: the handler doesn't touch the repo at all.
        assert_eq!(
            s.deployments
                .set_storage_stage_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            s.deployments
                .set_mint_stage_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }
}
