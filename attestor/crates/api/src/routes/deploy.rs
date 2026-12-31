//! POST /deploy — accept a deploy request, reserve sealId, enqueue worker job.

use crate::error::{signed_canonical_or, ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Address;
use attestor_shared::{
    auth::deploy::verify_deploy_signature,
    derive_phase,
    sandbox::{check_owner_env, verify_envelope, CanonicalSignedMessage},
    CryptoModule, DeployRequest, DeployResponse, Deployment, DeploymentPhase, JobPayload,
    SandboxEnvelope, StageStatus, WsEvent,
};
use axum::extract::State;
use axum::Json;
use chrono::Utc;

pub async fn handle(
    State(state): State<AppState>,
    Json(req): Json<DeployRequest>,
) -> ApiResult<Json<DeployResponse>> {
    if req.idempotency_key.is_empty() {
        return Err(ApiError::bad_request("idempotency_key is required"));
    }
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("name is required"));
    }
    if req.description.trim().is_empty() {
        return Err(ApiError::bad_request("description is required"));
    }
    // WYSIWYS: `i_data` IS the minted content — the attestor synthesizes
    // nothing and reads only the framework the agent runs on for its
    // deployment row (whether the content boots is sealed's contract — see
    // i_data_validate). Everything else in i_data is opaque owner content.
    attestor_shared::i_data_validate::few_enough(&req.i_data).map_err(ApiError::bad_request)?;
    let framework = attestor_shared::i_data_validate::deploy_framework(
        &req.i_data,
        &state.cfg.framework_names(),
    )
    .map_err(ApiError::bad_request)?;

    // Owner authorization: verify EIP-191 signature over the canonical
    // deploy payload AND that every outer field matches what was signed.
    // Rejects both "forged signer" and "tampered-after-sign" attacks.
    verify_deploy_signature(&req, state.crypto.as_ref())
        .map_err(|e| signed_canonical_or(e, "owner_signature", ApiError::bad_request))?;

    // Sent again, it is answered with what the first one made, whatever has
    // changed since: its envelope is used by now, and the first one's sandbox
    // may have spent the balance.
    if let Some(existing) = state.idempotency.get(&req.idempotency_key).await? {
        return already_deployed(&state, &req.idempotency_key, existing).await;
    }

    // Preflight what the owner needs to pay for the sandbox HERE, with request
    // context — otherwise the failure surfaces minutes later as an async
    // worker 402 nobody can attribute. A mint without a sandbox needs nothing:
    // whoever brings the agent online later is asked then.
    let laps = attestor_shared::laps::Laps::begin();
    if let Some(env) = &req.sandbox_envelope {
        let way = super::ways::way_named(&state, env).await?;
        laps.lap("way");
        super::preflight::check_payer_ready(&state, req.owner, way).await?;
        laps.lap("payer");
    }

    tracing::info!(owner = %req.owner, key = %req.idempotency_key, n_idata = req.i_data.len(), framework = %framework, "deploy request");

    // ── Sandbox envelope: validate at edge so bogus requests don't burn a
    //    worker slot. Sandbox itself re-verifies; this is defense-in-depth.
    //    Optional: absent = mint-only deploy (no container provisioned; the
    //    agent lands Offline and is brought online later via /start).
    if let Some(env) = &req.sandbox_envelope {
        let signed = check_sandbox_envelope(
            env,
            req.owner,
            state.crypto.as_ref(),
            Utc::now().timestamp(),
        )?;
        state
            .ways
            .check_create(env, &signed)
            .await
            .map_err(super::ways::refused)?;
        laps.lap("envelope");
    }

    // generate sealId + agentSeal
    let seal_id = state.crypto.generate_seal_id();
    let seal_kp = state.crypto.derive_agent_seal(seal_id).await?;
    laps.lap("seal-key");
    tracing::info!(?seal_id, agent_seal = %seal_kp.address, "generated seal");

    // reserve idempotency key
    if let Some(existing) = state
        .idempotency
        .try_reserve(&req.idempotency_key, seal_id)
        .await?
    {
        return already_deployed(&state, &req.idempotency_key, existing).await;
    }

    // insert deployment row (all stages NotStarted). `agent_card` starts
    // as an empty JSON object; the worker fills it after mint with the
    // fully-derived ERC-721+ERC-8004 shape before PUT'ing to OSS.
    let now = Utc::now();
    let deployment = Deployment {
        seal_id,
        agent_seal_addr: seal_kp.address,
        owner: req.owner,
        agent_id: None,
        agent_uri: String::new(),
        agent_card: serde_json::Value::Object(Default::default()),
        i_data: Vec::new(),
        clone_params: None,
        framework: Some(framework.clone()),
        phase: derive_phase(
            &StageStatus::NotStarted,
            &StageStatus::NotStarted,
            &StageStatus::NotStarted,
        ),
        storage_stage: StageStatus::NotStarted,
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
    state.deployments.insert(&deployment).await?;

    // The payload (iData plaintexts, envelope contents) sits in the job row
    // only until a worker claims it; the database is on the tapp FDE volume.
    state
        .jobs
        .submit(JobPayload::Deploy {
            seal_id,
            owner: req.owner,
            i_data: req.i_data,
            name: req.name.clone(),
            description: req.description.clone(),
            image: req.image.clone(),
            sandbox_envelope: req.sandbox_envelope.clone(),
            // Waiting for a set only matters to a container about to boot.
            await_credentials: req.await_credentials && req.sandbox_envelope.is_some(),
            await_storage_card: req.await_storage_card
                && req.sandbox_envelope.is_some()
                && state.cfg.storage_accounts.is_some(),
        })
        .await?;
    laps.lap("rows");
    tracing::info!(?seal_id, ms = %laps, "DeployJob enqueued");

    // publish accepted event (+ phase pending)
    state
        .events
        .publish(WsEvent::DeployAccepted { seal_id })
        .await?;
    state
        .events
        .publish(WsEvent::PhaseChanged {
            seal_id,
            phase: DeploymentPhase::Deploying,
        })
        .await?;

    Ok(Json(DeployResponse {
        seal_id,
        agent_seal_addr: seal_kp.address,
        subscribe_url: subscribe_url(&state, seal_id),
    }))
}

/// The answer to a deploy whose key is taken: the agent the first one made.
async fn already_deployed(
    state: &AppState,
    key: &str,
    existing: attestor_shared::SealId,
) -> ApiResult<Json<DeployResponse>> {
    tracing::info!(%key, "idempotency hit");
    let d = state
        .deployments
        .get(existing)
        .await?
        .ok_or_else(|| ApiError::internal("idempotency points to missing deployment"))?;
    Ok(Json(DeployResponse {
        seal_id: d.seal_id,
        agent_seal_addr: d.agent_seal_addr,
        subscribe_url: subscribe_url(state, d.seal_id),
    }))
}

/// The edge checks on a deploy's sandbox envelope: signed by the deploy
/// owner, a `create` for no existing resource, not expired, and an `env`
/// that carries only the inference key (`check_owner_env`).
fn check_sandbox_envelope(
    env: &SandboxEnvelope,
    owner: Address,
    crypto: &dyn CryptoModule,
    now_secs: i64,
) -> ApiResult<CanonicalSignedMessage> {
    if env.wallet_address != owner {
        return Err(ApiError::bad_request(
            "sandbox envelope signer must match deploy owner",
        ));
    }
    let canonical = verify_envelope(env, crypto)
        .map_err(|e| signed_canonical_or(e, "sandbox envelope", ApiError::bad_request))?;
    if canonical.action != "create" {
        return Err(ApiError::bad_request(format!(
            "sandbox envelope action must be 'create', got {}",
            canonical.action
        )));
    }
    if !canonical.resource_id.is_empty() {
        return Err(ApiError::bad_request(
            "sandbox envelope resource_id must be empty for create",
        ));
    }
    if canonical.expires_at <= now_secs {
        return Err(ApiError::bad_request(format!(
            "sandbox envelope already expired (expires_at={}, now={})",
            canonical.expires_at, now_secs
        )));
    }
    // Only the inference key may ride the owner's env: refused here, not
    // when the job reaches the sandbox create.
    check_owner_env(&canonical.payload)
        .map_err(|e| ApiError::bad_request(format!("sandbox envelope: {e}")))?;
    Ok(canonical)
}

fn subscribe_url(state: &AppState, seal_id: attestor_shared::SealId) -> String {
    format!(
        "ws://{host}/ws/subscribe?seal_id=0x{hex}",
        host = state.cfg.bind,
        hex = hex::encode(seal_id.as_slice())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{signed_envelope_raw_bytes, signed_envelope_with_payload};
    use axum::http::StatusCode;

    const OWNER_PRIV: [u8; 32] = [0x11; 32];

    #[test]
    fn a_deploy_envelope_carries_only_the_inference_key() {
        let crypto = RealCrypto::new_for_test([0u8; 32]);
        let ok = signed_envelope_with_payload(
            &OWNER_PRIV,
            "create",
            "",
            serde_json::json!({ "snapshot": "img", "env": { "API_KEY": "sk" } }),
        );
        check_sandbox_envelope(&ok, ok.wallet_address, &crypto, 0).expect("the key alone passes");
        for key in ["HTTPS_PROXY", "SSL_CERT_FILE", "BASH_ENV", "ATTESTOR_URL"] {
            let env = signed_envelope_with_payload(
                &OWNER_PRIV,
                "create",
                "",
                serde_json::json!({ "snapshot": "img", "env": { "API_KEY": "sk", key: "v" } }),
            );
            let err = check_sandbox_envelope(&env, env.wallet_address, &crypto, 0)
                .expect_err("refused at the edge");
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
            assert!(
                err.message
                    .contains("may carry only API_KEY and SEAL_SECRET_ENV")
                    && err.message.contains(key),
                "{key}: {}",
                err.message
            );
        }
    }

    #[test]
    fn an_array_sandbox_envelope_canonical_is_refused_as_malformed_record() {
        let crypto = RealCrypto::new_for_test([0u8; 32]);
        let raw = br#"["create"]"#;
        let env = signed_envelope_raw_bytes(&OWNER_PRIV, raw.as_slice());
        let err = check_sandbox_envelope(&env, env.wallet_address, &crypto, 0)
            .expect_err("a signed canonical is a JSON object, never an array");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }

    #[tokio::test]
    async fn a_deploy_with_too_many_entries_is_refused_at_the_edge() {
        let entry = attestor_shared::IDataInput {
            role: "persona".into(),
            plaintext: serde_json::json!({}),
            extra: Default::default(),
        };
        let env = attestor_shared::mocks::signed_envelope_raw_bytes(&OWNER_PRIV, b"{}");
        for (entries, says) in [(8, false), (9, true)] {
            let req = attestor_shared::DeployRequest {
                idempotency_key: "idem-many".into(),
                owner: env.wallet_address,
                owner_signature: env.wallet_signature.clone(),
                owner_signed_message_b64: env.signed_message_b64.clone(),
                name: "n".into(),
                description: "d".into(),
                image: None,
                i_data: vec![entry.clone(); entries],
                sandbox_envelope: None,
                await_credentials: false,
                await_storage_card: false,
            };
            let state = crate::state::state_for_tests();
            let err = handle(axum::extract::State(state), axum::Json(req))
                .await
                .expect_err("the signature is of something else");
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
            assert_eq!(err.message.contains("8 at the most"), says, "{}", err.message);
        }
    }

    #[tokio::test]
    async fn an_array_owner_canonical_on_deploy_is_refused_as_malformed_record() {
        let state = crate::state::state_for_tests();
        let raw = br#"["AgenticID.Deploy.v1"]"#;
        let env = attestor_shared::mocks::signed_envelope_raw_bytes(&OWNER_PRIV, raw.as_slice());
        let req = attestor_shared::DeployRequest {
            idempotency_key: "idem-array".into(),
            owner: env.wallet_address,
            owner_signature: env.wallet_signature.clone(),
            owner_signed_message_b64: env.signed_message_b64.clone(),
            name: "n".into(),
            description: "d".into(),
            image: None,
            i_data: vec![],
            sandbox_envelope: None,
            await_credentials: false,
            await_storage_card: false,
        };
        let err = handle(
            axum::extract::State(state),
            axum::Json(req),
        )
        .await
        .expect_err("a signed canonical is a JSON object, never an array");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "malformed_record", "{}", err.message);
    }
}
