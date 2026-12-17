//! Owner-appointed operator. The owner signs each grant mutation, naming the
//! operator wallet and the permissions it holds; the operator funds its own
//! sandbox. NFT authority and grant changes are never delegated.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::{Address, Bytes};
use attestor_shared::auth::operator::{
    active_grant, checkpoint_acceptance_digest, verify_operator_directive, MalformedDirective,
    OperatorCheckpoint, OperatorGrant, Permission, RuntimeAuthorizationError, SignedOperatorGrant,
};
use attestor_shared::traits::{OperatorCheckpointSuperseded, OperatorContinuity};
use attestor_shared::{Deployment, SealId};
use axum::extract::{Query, State};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct ReadParams {
    pub seal_id: SealId,
    /// Fetch a fresh signing anchor only when preparing a grant mutation.
    #[serde(default)]
    pub checkpoint: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteRequest {
    pub seal_id: SealId,
    pub signed_message_b64: String,
    pub signature: Bytes,
}

/// Public routing/authorization metadata, plus the owner-signed grant itself
/// so a client can verify the owner's signature instead of trusting this
/// summary. No credentials, settings, workload data or container proof
/// material are returned.
#[derive(Debug, Serialize)]
pub struct OperatorSummary {
    pub seal_id: SealId,
    pub owner: Address,
    pub operator: Option<Address>,
    pub version: i64,
    pub expires_at: i64,
    pub permissions: Vec<Permission>,
    pub allow_recreate: bool,
    pub grant: Option<SignedOperatorGrant>,
    pub checkpoint: Option<OperatorCheckpoint>,
}

async fn load(state: &AppState, seal_id: SealId) -> ApiResult<(Deployment, Address)> {
    let deployment = state
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;
    let owner = attestor_shared::auth::operator::live_owner(state.chain.as_ref(), &deployment)
        .await
        .map_err(|e| ApiError::unavailable(format!("owner_of: {e}")))?;
    Ok((deployment, owner))
}

pub async fn handle_get(
    State(state): State<AppState>,
    Query(query): Query<ReadParams>,
) -> ApiResult<Json<OperatorSummary>> {
    let (deployment, owner) = load(&state, query.seal_id).await?;
    let checkpoint = if query.checkpoint && deployment.agent_id.is_some() {
        Some(
            state
                .chain
                .operator_checkpoint()
                .await
                .map_err(|error| checkpoint_unavailable(error))?,
        )
    } else {
        None
    };
    let grant = state.deployments.operator_grant(query.seal_id).await?;
    let mut summary = OperatorSummary {
        seal_id: query.seal_id,
        owner,
        operator: None,
        version: grant.as_ref().map_or(0, |grant| grant.version),
        expires_at: 0,
        permissions: Vec::new(),
        allow_recreate: false,
        grant: None,
        checkpoint,
    };
    if deployment.agent_id.is_none() || grant.is_none() {
        return Ok(Json(summary));
    }
    match active_grant(
        state.chain.as_ref(),
        state.crypto.as_ref(),
        state.deployments.as_ref(),
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        &deployment,
        owner,
    )
    .await
    {
        Ok(active) => {
            summary.expires_at = active.directive.expires_at;
            summary.operator = Some(active.operator);
            summary.allow_recreate = active.permits(Permission::Recreate);
            summary.permissions = active.permissions.into_iter().collect();
            summary.grant = Some(active.grant.signed());
        }
        Err(RuntimeAuthorizationError::Denied(_)) => {}
        Err(RuntimeAuthorizationError::ChainUnavailable(error)) => {
            return Err(checkpoint_unavailable(error))
        }
        Err(RuntimeAuthorizationError::StoreUnavailable(error)) => {
            return Err(ApiError::internal(format!("operator grant: {error}")))
        }
    }
    Ok(Json(summary))
}

fn checkpoint_unavailable(error: anyhow::Error) -> ApiError {
    let mut error = ApiError::unavailable(format!("operator checkpoint: {error}"));
    error.code = "operator_checkpoint_unavailable";
    error
}

fn checkpoint_superseded(minimum_block: Option<u64>) -> ApiError {
    let mut error = ApiError::conflict(
        "operator checkpoint no longer establishes uninterrupted ownership; fetch a new checkpoint and sign again",
    );
    error.code = "operator_checkpoint_superseded";
    if let Some(minimum_block) = minimum_block {
        error = error.with_details(serde_json::json!({"minimum_block":minimum_block}));
    }
    error
}

fn operator_write_error(error: anyhow::Error) -> ApiError {
    match error.downcast::<OperatorCheckpointSuperseded>() {
        Ok(superseded) => checkpoint_superseded(Some(superseded.minimum_block)),
        Err(error) => error.into(),
    }
}

pub async fn handle_set(
    State(state): State<AppState>,
    Json(request): Json<WriteRequest>,
) -> ApiResult<Json<OperatorSummary>> {
    let (deployment, owner) = load(&state, request.seal_id).await?;
    let agent = deployment.agent_id.ok_or_else(|| {
        ApiError::bad_request("an operator can be appointed only after the agent is minted")
    })?;
    let directive = verify_operator_directive(
        &request.signed_message_b64,
        request.signature.as_ref(),
        owner,
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
        request.seal_id,
        state.crypto.as_ref(),
    )
    .map_err(|e| match e.downcast_ref::<MalformedDirective>() {
        Some(malformed) => ApiError::bad_request(malformed.to_string()),
        None => ApiError::unauthorized(format!("operator authorization: {e}")),
    })?;
    let now = Utc::now().timestamp();
    if now.abs_diff(directive.issued_at) > 300 {
        return Err(ApiError::unauthorized(
            "operator directive must be issued within 5 minutes",
        ));
    }
    if directive.base_version < 0 || directive.base_version == i64::MAX {
        return Err(ApiError::bad_request(
            "base_version must be a nonnegative incrementable version",
        ));
    }
    if directive.operator == Some(Address::ZERO) {
        return Err(ApiError::bad_request(
            "operator must be a nonzero wallet address or null",
        ));
    }
    if directive.operator == Some(deployment.agent_seal_addr) {
        return Err(ApiError::bad_request(
            "the operator cannot be the agent's own seal address",
        ));
    }
    if directive.operator == Some(owner) {
        return Err(ApiError::bad_request(
            "the operator cannot be the agent's owner",
        ));
    }
    if directive.expires_at < 0 || (directive.expires_at != 0 && directive.expires_at <= now) {
        return Err(ApiError::bad_request(
            "expires_at must be 0 or a future Unix timestamp",
        ));
    }
    if directive.operator.is_none()
        && (directive.allow_recreate == Some(true) || directive.expires_at != 0)
    {
        return Err(ApiError::bad_request(
            "revocation requires allow_recreate=false and expires_at=0",
        ));
    }
    let permissions = directive
        .effective_permissions()
        .map_err(|e| ApiError::bad_request(format!("operator permissions: {e}")))?;
    if directive.operator.is_none() && directive.checkpoint.is_some() {
        return Err(ApiError::bad_request("revocation requires checkpoint=null"));
    }
    if directive.operator.is_some() {
        let Some(checkpoint) = directive.checkpoint.as_ref() else {
            return Err(ApiError::bad_request(
                "operator directive must include a chain checkpoint",
            ));
        };
        match state
            .chain
            .verify_operator_continuity(agent, checkpoint, owner)
            .await
            .map_err(checkpoint_unavailable)?
        {
            OperatorContinuity::Continuous { .. } => {}
            OperatorContinuity::RefreshRequired { .. } => return Err(checkpoint_superseded(None)),
        }
    }
    // Continuity verification can take long enough for ownership to change. This
    // fresh read supplements the repository's indexed-transfer height fence.
    let current_owner =
        attestor_shared::auth::operator::live_owner(state.chain.as_ref(), &deployment)
            .await
            .map_err(|error| ApiError::unavailable(format!("owner_of: {error}")))?;
    if current_owner != owner {
        return Err(ApiError::conflict(
            "agent owner changed during authorization; fetch a new operator checkpoint and sign again",
        ));
    }
    let mut grant = OperatorGrant {
        version: directive.base_version + 1,
        owner,
        signed_message_b64: request.signed_message_b64,
        signature: request.signature,
        checkpoint_acceptance: None,
    };
    if directive.operator.is_some() {
        grant.checkpoint_acceptance = Some(checkpoint_acceptance_digest(&grant)?);
    }
    let signed = grant.signed();
    let Some(update) = state
        .deployments
        .compare_and_swap_operator(request.seal_id, directive.base_version, grant)
        .await
        .map_err(operator_write_error)?
    else {
        let current = state.deployments.operator_grant(request.seal_id).await?;
        return Err(
            ApiError::conflict("operator authorization version changed").with_details(
                serde_json::json!({"version": current.map_or(0, |grant| grant.version)}),
            ),
        );
    };
    // The repository commits the grant, revokes the old boot authorization
    // and queues durable old-sandbox cleanup atomically. A newly appointed
    // operator must provision with its own sandbox wallet and balance.
    tracing::info!(
        seal_id = ?request.seal_id,
        %owner,
        operator = ?directive.operator,
        version = update.version,
        retired_sandbox = ?update.retired_sandbox_id,
        "operator authorization updated"
    );
    Ok(Json(OperatorSummary {
        seal_id: request.seal_id,
        owner,
        operator: directive.operator,
        version: update.version,
        expires_at: directive.expires_at,
        allow_recreate: permissions.contains(&Permission::Recreate),
        permissions: permissions.into_iter().collect(),
        grant: directive.operator.map(|_| signed),
        checkpoint: directive.checkpoint,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::B256;
    use alloy::signers::{local::PrivateKeySigner, SignerSync};
    use attestor_shared::auth::operator::RuntimeAuthorizationError;
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain,
    };
    use attestor_shared::traits::OperatorContinuityRejection;
    use attestor_shared::{
        derive_phase, AgentId, ChainClient, CloneFromParams, Config, DeployRequest, DeploymentRepo,
        IDataInput, ImageHash, IntelligentData, JobPayload, LifecycleRequest, MintParams,
        ReceiptSummary, SandboxEnvelope, StageStatus,
    };
    use axum::http::HeaderMap;
    use axum::http::StatusCode;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use serde_json::{json, Value};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    /// Distinct owner/operator balances catch accidentally charging or gating
    /// compute against the NFT owner while preserving real owner lookups.
    struct PayerChain {
        inner: Arc<MockChain>,
        funded: Address,
        balance_queries: Mutex<Vec<Address>>,
        acknowledgement_queries: Mutex<Vec<Address>>,
        owner_rpc_fails: AtomicBool,
        owner_after_checkpoint: Mutex<Option<Address>>,
    }

    #[async_trait::async_trait]
    impl ChainClient for PayerChain {
        async fn register_with_seal(&self, p: MintParams) -> anyhow::Result<B256> {
            self.inner.register_with_seal(p).await
        }
        async fn wait_receipt(&self, hash: B256) -> anyhow::Result<ReceiptSummary> {
            self.inner.wait_receipt(hash).await
        }
        async fn get_agent_id_by_seal_id(&self, seal: SealId) -> anyhow::Result<Option<AgentId>> {
            self.inner.get_agent_id_by_seal_id(seal).await
        }
        async fn owner_of(&self, id: AgentId) -> anyhow::Result<Address> {
            anyhow::ensure!(
                !self.owner_rpc_fails.load(Ordering::SeqCst),
                "owner RPC unavailable"
            );
            self.inner.owner_of(id).await
        }
        async fn operator_checkpoint(&self) -> anyhow::Result<OperatorCheckpoint> {
            self.inner.operator_checkpoint().await
        }
        async fn owner_at_checkpoint(
            &self,
            id: AgentId,
            checkpoint: &OperatorCheckpoint,
        ) -> anyhow::Result<Option<Address>> {
            self.inner.owner_at_checkpoint(id, checkpoint).await
        }
        async fn verify_operator_continuity(
            &self,
            id: AgentId,
            checkpoint: &OperatorCheckpoint,
            expected_owner: Address,
        ) -> anyhow::Result<OperatorContinuity> {
            let continuity = self
                .inner
                .verify_operator_continuity(id, checkpoint, expected_owner)
                .await?;
            if let Some(next_owner) = self.owner_after_checkpoint.lock().unwrap().take() {
                self.inner.set_owner_of(next_owner);
            }
            Ok(continuity)
        }
        async fn is_checkpoint_canonical(
            &self,
            checkpoint: &OperatorCheckpoint,
        ) -> anyhow::Result<bool> {
            self.inner.is_checkpoint_canonical(checkpoint).await
        }
        async fn is_valid_framework_hash(&self, hash: ImageHash) -> anyhow::Result<bool> {
            self.inner.is_valid_framework_hash(hash).await
        }
        async fn is_trusted_attestor(&self, address: Address) -> anyhow::Result<bool> {
            self.inner.is_trusted_attestor(address).await
        }
        async fn identity_registry_of(&self, registry: Address) -> anyhow::Result<Address> {
            self.inner.identity_registry_of(registry).await
        }

        async fn is_acknowledged(
            &self,
            _: Address,
            user: Address,
            _: &str,
        ) -> anyhow::Result<bool> {
            self.acknowledgement_queries.lock().unwrap().push(user);
            Ok(true)
        }
        async fn sandbox_balance(
            &self,
            _: Address,
            user: Address,
            _: Address,
        ) -> anyhow::Result<alloy::primitives::U256> {
            self.balance_queries.lock().unwrap().push(user);
            Ok(if user == self.funded {
                alloy::primitives::U256::MAX
            } else {
                alloy::primitives::U256::ZERO
            })
        }
        async fn token_uri(&self, id: AgentId) -> anyhow::Result<String> {
            self.inner.token_uri(id).await
        }
        async fn intelligent_datas_of(&self, id: AgentId) -> anyhow::Result<Vec<IntelligentData>> {
            self.inner.intelligent_datas_of(id).await
        }
        async fn sealed_keys_of(&self, id: AgentId) -> anyhow::Result<Vec<Bytes>> {
            self.inner.sealed_keys_of(id).await
        }
        async fn clone_authorizer_of(&self, id: AgentId) -> anyhow::Result<Address> {
            self.inner.clone_authorizer_of(id).await
        }
        async fn can_clone(
            &self,
            authorizer: Address,
            source: AgentId,
            target: Address,
            caller: Address,
            data: Bytes,
        ) -> anyhow::Result<bool> {
            self.inner
                .can_clone(authorizer, source, target, caller, data)
                .await
        }
        async fn clone_from(&self, p: CloneFromParams) -> anyhow::Result<B256> {
            ChainClient::clone_from(self.inner.as_ref(), p).await
        }
        async fn set_agent_uri(&self, id: AgentId, uri: String) -> anyhow::Result<B256> {
            self.inner.set_agent_uri(id, uri).await
        }
    }

    fn enable_payer_checks(s: &mut Setup, funded: Address) -> Arc<PayerChain> {
        let chain = Arc::new(PayerChain {
            inner: s.chain.clone(),
            funded,
            balance_queries: Mutex::new(Vec::new()),
            acknowledgement_queries: Mutex::new(Vec::new()),
            owner_rpc_fails: AtomicBool::new(false),
            owner_after_checkpoint: Mutex::new(None),
        });
        s.state.cfg.tapp_registry_addr = Address::repeat_byte(1);
        s.state.cfg.app_id = Some("attestor".into());
        s.state.cfg.kms_app_id = Some("kms".into());
        s.state.cfg.sandbox_app_id = Some("sandbox".into());
        s.state.cfg.sandbox_serving_addr = Some(Address::repeat_byte(2));
        s.state.cfg.sandbox_provider_addr = Some(Address::repeat_byte(3));
        s.state.chain = chain.clone();
        chain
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
            reputation_registry_addr: None,
            verified_feedback_addr: None,
            feedback_batcher_addr: None,
            clone_gate_addr: None,
            standard_clone_authorizer_addr: None,
            tee_data_verifier_addr: None,
            console_enabled: true,
            console_origins: vec![],
            secret_env_enabled: false,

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

    const OWNER_KEY: [u8; 32] = [0x11; 32]; // privacy-check: allow
    const OPERATOR_KEY: [u8; 32] = [0x22; 32]; // privacy-check: allow

    fn signer(key: &[u8; 32]) -> PrivateKeySigner {
        format!("0x{}", hex::encode(key)).parse().unwrap()
    }

    struct Setup {
        state: AppState,
        deployments: Arc<InMemoryDeploymentRepo>,
        chain: Arc<MockChain>,
        jobs: Arc<InMemoryJobQueue>,
        seal_id: SealId,
        owner: Address,
        operator: Address,
    }

    fn setup() -> Setup {
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        let chain = Arc::new(MockChain::new());
        let jobs = Arc::new(InMemoryJobQueue::new());
        let seal_id = B256::repeat_byte(0xab);
        let owner = signer(&OWNER_KEY).address();
        let operator = signer(&OPERATOR_KEY).address();
        let now = Utc::now();
        let d = Deployment {
            seal_id,
            agent_seal_addr: Address::from([0x22; 20]),
            owner,
            agent_id: Some(alloy::primitives::U256::from(1u64)),
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: Some("openclaw".into()),
            clone_params: None,
            phase: derive_phase(
                &StageStatus::Confirmed { at: now },
                &StageStatus::Confirmed { at: now },
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::Confirmed { at: now },
            mint_stage: StageStatus::Confirmed { at: now },
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            last_provision_error: None,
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
        chain.set_owner_of(owner);
        let state = AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: test_config(),
            crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
            chain: chain.clone(),
            sandbox: Arc::new(attestor_shared::mocks::MockSandbox),
            deployments: deployments.clone(),
            credentials: attestor_shared::credentials_repo::in_memory(),
            notify: None,
            idempotency: Arc::new(InMemoryIdempotencyStore::new()),
            jobs: jobs.clone(),
            events: Arc::new(InMemoryEventBus::new()),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            sandbox_grantee: None,
        };
        Setup {
            state,
            deployments,
            chain,
            jobs,
            seal_id,
            owner,
            operator,
        }
    }

    fn signed_value(key: &[u8; 32], value: &Value) -> (String, Bytes) {
        let data = serde_json::to_vec(value).unwrap();
        let digest = B256::from(attestor_shared::sandbox::eip191_digest(&data));
        let signature: Vec<u8> = signer(key).sign_hash_sync(&digest).unwrap().into();
        (B64.encode(data), signature.into())
    }

    fn directive(s: &Setup, base: i64, operator: Option<Address>, recreate: bool) -> Value {
        json!({
            "domain": "AgenticID.Operator.v1",
            "chain_id": s.state.cfg.chain_id,
            "contract": s.state.cfg.agentic_id_addr,
            "seal_id": s.seal_id,
            "owner": s.owner,
            "base_version": base,
            "operator": operator,
            "allow_recreate": recreate,
            "expires_at": 0,
            "issued_at": Utc::now().timestamp(),
            "checkpoint": operator.map(|_| OperatorCheckpoint {number:1,hash:B256::repeat_byte(1)}),
        })
    }

    fn request(s: &Setup, key: &[u8; 32], value: &Value) -> WriteRequest {
        let (signed_message_b64, signature) = signed_value(key, value);
        WriteRequest {
            seal_id: s.seal_id,
            signed_message_b64,
            signature,
        }
    }

    async fn appoint(s: &Setup, base: i64, recreate: bool) -> OperatorSummary {
        handle_set(
            State(s.state.clone()),
            Json(request(
                s,
                &OWNER_KEY,
                &directive(s, base, Some(s.operator), recreate),
            )),
        )
        .await
        .unwrap()
        .0
    }

    fn lifecycle(s: &Setup, action: &str, version: i64) -> LifecycleRequest {
        let canonical = json!({
            "action": action,
            "expires_at": Utc::now().timestamp() + 180,
            "nonce": "test-operator-lifecycle-nonce",
            "payload": if action == "create" { json!({"snapshot":"0g-test-sealed", "sealed":true}) } else { json!({}) },
            "provider": Address::repeat_byte(0x33),
            "resource_id": if action == "create" { "" } else { "sb-operator" },
            "agentic_id": {
                "chain_id": s.state.cfg.chain_id,
                "contract": s.state.cfg.agentic_id_addr,
                "seal_id": s.seal_id,
                "operator_version": version,
            },
        });
        let (signed_message_b64, wallet_signature) = signed_value(&OPERATOR_KEY, &canonical);
        LifecycleRequest {
            seal_id: s.seal_id,
            owner: s.owner,
            sandbox_envelope: SandboxEnvelope {
                wallet_address: s.operator,
                signed_message_b64,
                wallet_signature,
            },
            framework: None,
        }
    }

    #[tokio::test]
    async fn owner_appoints_and_revokes_single_operator_with_versioned_writes() {
        let s = setup();
        let summary = appoint(&s, 0, false).await;
        assert_eq!(summary.owner, s.owner);
        assert_eq!(summary.operator, Some(s.operator));
        assert_eq!(summary.version, 1);
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.operator, Some(s.operator));
        let encoded = serde_json::to_value(summary).unwrap();
        assert!(encoded.get("signature").is_none());
        assert!(encoded.get("signed_message_b64").is_none());

        let revoke = request(&s, &OWNER_KEY, &directive(&s, 1, None, false));
        let revoked = handle_set(State(s.state.clone()), Json(revoke))
            .await
            .unwrap()
            .0;
        assert_eq!(revoked.version, 2);
        assert_eq!(revoked.operator, None);
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.operator, None);
        assert_eq!(summary.version, 2);
    }

    #[tokio::test]
    async fn premint_operator_query_returns_owner_but_cannot_appoint_an_operator() {
        let s = setup();
        let mut deployment = s.deployments.get(s.seal_id).await.unwrap().unwrap();
        deployment.agent_id = None;
        s.deployments.insert(&deployment).await.unwrap();
        s.chain.set_owner_of(Address::ZERO);
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.owner, s.owner);
        assert_eq!(summary.operator, None);
        assert_eq!(summary.checkpoint, None);
        assert_eq!(summary.version, 0);
        let error = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 0, Some(s.operator), false),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn new_operator_writes_require_uninterrupted_checkpoint_ownership() {
        let s = setup();
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: true,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            summary.checkpoint,
            Some(s.chain.operator_checkpoint().await.unwrap())
        );
        for checkpoint in [Value::Null, json!({"number":1,"hash":B256::repeat_byte(2)})] {
            let mut value = directive(&s, 0, Some(s.operator), false);
            value["checkpoint"] = checkpoint;
            let error = handle_set(
                State(s.state.clone()),
                Json(request(&s, &OWNER_KEY, &value)),
            )
            .await
            .unwrap_err();
            assert!(error.status.is_client_error());
            assert!(s
                .deployments
                .operator_grant(s.seal_id)
                .await
                .unwrap()
                .is_none());
        }
        s.chain
            .set_operator_continuity_rejection(Some(OperatorContinuityRejection::TransferObserved));
        let error = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 0, Some(s.operator), false),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(error.code, "operator_checkpoint_superseded");
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_grant_whose_checkpoint_is_no_longer_canonical_is_not_published() {
        let s = setup();
        appoint(&s, 0, false).await;
        s.chain.set_operator_checkpoint(OperatorCheckpoint {
            number: 1,
            hash: B256::repeat_byte(2),
        });
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.operator, None);
        assert!(summary.grant.is_none() && summary.permissions.is_empty());
        assert_eq!(summary.checkpoint, None);
        assert_eq!(summary.version, 1);
        let error = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    // LEGACY(framework-migration): the agent is recorded on openclaw (setup);
    // an operator's create runs it on 0g-harness, which is no change of
    // framework, and records 0g-harness. Asking for the retired framework
    // is one.
    #[tokio::test]
    async fn operator_create_of_a_retired_framework_agent_runs_0g_harness() {
        let s = setup();
        appoint(&s, 0, false).await;
        let mut retired = lifecycle(&s, "create", 1);
        retired.framework = Some("openclaw".into());
        let error =
            super::super::start::handle(State(s.state.clone()), HeaderMap::new(), Json(retired))
                .await
                .unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        let mut request = lifecycle(&s, "create", 1);
        request.framework = Some("0g-harness".into());
        let (status, _) =
            super::super::start::handle(State(s.state.clone()), HeaderMap::new(), Json(request))
                .await
                .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let row = s.deployments.get(s.seal_id).await.unwrap().unwrap();
        assert_eq!(row.framework.as_deref(), Some("0g-harness"));
    }

    #[tokio::test]
    async fn historical_state_pruning_does_not_disable_an_accepted_grant() {
        let s = setup();
        appoint(&s, 0, false).await;
        s.chain.set_checkpoint_owner_failure(true);
        s.chain.set_operator_checkpoint_failure(true);
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.operator, Some(s.operator));
        let (status, _) = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let error = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: true,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code, "operator_checkpoint_unavailable");
        let revoked = handle_set(
            State(s.state.clone()),
            Json(request(&s, &OWNER_KEY, &directive(&s, 1, None, false))),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(revoked.operator, None);
        assert_eq!(revoked.version, 2);
        assert_eq!(s.jobs.submitted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn new_grant_admission_does_not_require_historical_owner_state() {
        let s = setup();
        s.chain.set_checkpoint_owner_failure(true);
        let summary = appoint(&s, 0, false).await;
        assert_eq!(summary.operator, Some(s.operator));
        let grant = s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            grant.checkpoint_acceptance,
            Some(checkpoint_acceptance_digest(&grant).unwrap())
        );
    }

    #[tokio::test]
    async fn revocation_accepts_null_or_missing_checkpoint_without_checkpoint_dependencies() {
        for include_checkpoint in [false, true] {
            let s = setup();
            appoint(&s, 0, false).await;
            s.deployments
                .observe_operator_transfer(alloy::primitives::U256::from(1), 2)
                .await
                .unwrap();
            s.chain.set_operator_checkpoint_failure(true);
            s.chain.set_checkpoint_owner_failure(true);
            s.chain.set_checkpoint_canonical_failure(true);
            s.chain.set_operator_continuity_failure(true);
            let mut value = directive(&s, 1, None, false);
            if !include_checkpoint {
                value.as_object_mut().unwrap().remove("checkpoint");
            }
            let summary = handle_set(
                State(s.state.clone()),
                Json(request(&s, &OWNER_KEY, &value)),
            )
            .await
            .unwrap()
            .0;
            assert_eq!(summary.operator, None);
            assert_eq!(summary.version, 2);
            assert_eq!(summary.checkpoint, None);
            let grant = s
                .deployments
                .operator_grant(s.seal_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(grant.checkpoint_acceptance, None);
            let parsed = attestor_shared::auth::operator::verify_operator_grant_metadata(
                &grant,
                s.owner,
                s.state.cfg.chain_id,
                s.state.cfg.agentic_id_addr,
                s.seal_id,
                s.state.crypto.as_ref(),
            )
            .unwrap();
            assert_eq!(parsed.operator, None);
            assert_eq!(parsed.checkpoint, None);
        }
    }

    #[tokio::test]
    async fn revocation_rejects_non_null_checkpoint_without_changing_grant_or_boot() {
        for base_version in [0, 1] {
            let s = setup();
            let generation = if base_version == 0 {
                s.deployments
                    .prepare_status_boot(s.seal_id, Some([9; 32]), s.owner)
                    .await
                    .unwrap()
                    .unwrap()
            } else {
                appoint(&s, 0, false).await;
                s.deployments
                    .prepare_operator_boot(s.seal_id, Some([9; 32]), s.owner, s.operator, 1)
                    .await
                    .unwrap()
                    .unwrap()
            };
            assert!(s
                .deployments
                .bind_runtime_sandbox(
                    s.seal_id,
                    "sb-existing".into(),
                    generation,
                    Some(vec![2; 33]),
                )
                .await
                .unwrap());
            let accepted =
                serde_json::to_value(s.deployments.operator_grant(s.seal_id).await.unwrap())
                    .unwrap();
            let boot = s.deployments.boot_authorization(s.seal_id).await.unwrap();
            for number in [1, 1u64 << 62] {
                let mut value = directive(&s, base_version, None, false);
                value["checkpoint"] = json!({"number":number,"hash":B256::repeat_byte(1)});
                let error = handle_set(
                    State(s.state.clone()),
                    Json(request(&s, &OWNER_KEY, &value)),
                )
                .await
                .unwrap_err();
                assert_eq!(error.status, StatusCode::BAD_REQUEST);
                assert!(error.message.contains("checkpoint=null"));
                assert_eq!(
                    serde_json::to_value(s.deployments.operator_grant(s.seal_id).await.unwrap())
                        .unwrap(),
                    accepted
                );
                assert_eq!(
                    s.deployments.boot_authorization(s.seal_id).await.unwrap(),
                    boot
                );
                assert_eq!(
                    s.deployments
                        .get(s.seal_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .sandbox_id
                        .as_deref(),
                    Some("sb-existing")
                );
            }
            let mut value = directive(&s, base_version, None, false);
            value["checkpoint"] = Value::Null;
            let summary = handle_set(
                State(s.state.clone()),
                Json(request(&s, &OWNER_KEY, &value)),
            )
            .await
            .unwrap()
            .0;
            assert_eq!(summary.version, base_version + 1);
            assert_eq!(summary.operator, None);
            assert_eq!(summary.checkpoint, None);
            assert!(
                !s.deployments
                    .boot_authorization(s.seal_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .enabled
            );
            assert!(s
                .deployments
                .get(s.seal_id)
                .await
                .unwrap()
                .unwrap()
                .sandbox_id
                .is_none());
        }
    }

    #[tokio::test]
    async fn checkpoint_floor_conflict_has_a_distinct_http_error() {
        let s = setup();
        s.deployments
            .observe_operator_transfer(alloy::primitives::U256::from(1), 2)
            .await
            .unwrap();
        let error = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 0, Some(s.operator), false),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(error.code, "operator_checkpoint_superseded");
        assert_eq!(error.details.unwrap()["minimum_block"], 2);
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn metadata_without_a_grant_does_not_require_checkpoint_services() {
        let s = setup();
        s.chain.set_operator_checkpoint_failure(true);
        s.chain.set_checkpoint_owner_failure(true);
        s.chain.set_checkpoint_canonical_failure(true);
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.owner, s.owner);
        assert_eq!(summary.operator, None);
        assert_eq!(summary.checkpoint, None);
        assert_eq!(summary.version, 0);
    }

    #[tokio::test]
    async fn unavailable_checkpoint_headers_block_execution_and_the_summary() {
        let s = setup();
        appoint(&s, 0, false).await;
        s.chain.set_checkpoint_canonical_failure(true);
        let error = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        let error = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn missing_or_mismatched_admission_cache_requires_a_fresh_owner_grant() {
        let s = setup();
        appoint(&s, 0, false).await;
        let accepted = s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            accepted.checkpoint_acceptance,
            Some(checkpoint_acceptance_digest(&accepted).unwrap())
        );
        let mut changed_proof = accepted.clone();
        let (proof, signature) =
            signed_value(&OWNER_KEY, &directive(&s, 0, Some(s.operator), true));
        changed_proof.signed_message_b64 = proof;
        changed_proof.signature = signature;
        let mut missing = accepted.clone();
        missing.checkpoint_acceptance = None;
        for grant in [missing, changed_proof] {
            s.deployments
                .operator_grants
                .lock()
                .unwrap()
                .insert(s.seal_id, grant);
            let summary = handle_get(
                State(s.state.clone()),
                Query(ReadParams {
                    seal_id: s.seal_id,
                    checkpoint: false,
                }),
            )
            .await
            .unwrap()
            .0;
            assert_eq!(summary.operator, None);
            assert_eq!(summary.version, 1);
            let error = super::super::start::handle(
                State(s.state.clone()),
                HeaderMap::new(),
                Json(lifecycle(&s, "create", 1)),
            )
            .await
            .unwrap_err();
            assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        }
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
        let renewed = appoint(&s, 1, false).await;
        assert_eq!(renewed.operator, Some(s.operator));
        assert_eq!(renewed.version, 2);
    }

    #[tokio::test]
    async fn failed_continuity_admission_never_creates_an_accepted_grant() {
        let s = setup();
        s.chain.set_operator_continuity_failure(true);
        let error = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 0, Some(s.operator), false),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
        s.chain.set_operator_continuity_failure(false);
        s.chain
            .set_operator_continuity_rejection(Some(OperatorContinuityRejection::TransferObserved));
        let error = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 0, Some(s.operator), false),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(error.code, "operator_checkpoint_superseded");
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn ownership_change_during_continuity_verification_prevents_grant_commit() {
        let mut s = setup();
        let owner = s.owner;
        let chain = enable_payer_checks(&mut s, owner);
        let buyer = Address::repeat_byte(0x99);
        *chain.owner_after_checkpoint.lock().unwrap() = Some(buyer);
        let error = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 0, Some(s.operator), false),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert!(error.message.contains("owner changed"));
        assert_eq!(
            s.chain
                .owner_of(alloy::primitives::U256::from(1))
                .await
                .unwrap(),
            buyer
        );
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
        assert!(s
            .deployments
            .boot_authorization(s.seal_id)
            .await
            .unwrap()
            .is_none());
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unchanged_canonical_checkpoint_allows_a_queued_principal_to_be_revalidated() {
        use attestor_shared::auth::operator::{
            authorize_runtime, revalidate_runtime_principal, LifecyclePermission,
        };
        let s = setup();
        appoint(&s, 0, false).await;
        let deployment = s.deployments.get(s.seal_id).await.unwrap().unwrap();
        let request = lifecycle(&s, "create", 1);
        let principal = authorize_runtime(
            s.chain.as_ref(),
            s.state.crypto.as_ref(),
            s.deployments.as_ref(),
            s.state.delegations.as_ref(),
            s.state.cfg.chain_id,
            s.state.cfg.agentic_id_addr,
            &deployment,
            &request.sandbox_envelope,
            LifecyclePermission::Provision,
            0,
            None,
        )
        .await
        .unwrap();
        revalidate_runtime_principal(
            s.chain.as_ref(),
            s.state.crypto.as_ref(),
            s.deployments.as_ref(),
            s.state.cfg.chain_id,
            s.state.cfg.agentic_id_addr,
            &deployment,
            &principal,
        )
        .await
        .unwrap();
        s.chain.set_checkpoint_owner(None);
        s.chain.set_checkpoint_owner_failure(true);
        revalidate_runtime_principal(
            s.chain.as_ref(),
            s.state.crypto.as_ref(),
            s.deployments.as_ref(),
            s.state.cfg.chain_id,
            s.state.cfg.agentic_id_addr,
            &deployment,
            &principal,
        )
        .await
        .unwrap();
        s.chain.set_operator_checkpoint(OperatorCheckpoint {
            number: 1,
            hash: B256::repeat_byte(2),
        });
        let error = revalidate_runtime_principal(
            s.chain.as_ref(),
            s.state.crypto.as_ref(),
            s.deployments.as_ref(),
            s.state.cfg.chain_id,
            s.state.cfg.agentic_id_addr,
            &deployment,
            &principal,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, RuntimeAuthorizationError::Denied(_)));
    }

    #[tokio::test]
    async fn runtime_owner_rpc_failure_is_a_service_failure_not_bad_authorization() {
        let mut s = setup();
        appoint(&s, 0, false).await;
        let operator = s.operator;
        let chain = enable_payer_checks(&mut s, operator);
        chain.owner_rpc_fails.store(true, Ordering::SeqCst);
        let error = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        let error = handle_set(
            State(s.state.clone()),
            Json(request(&s, &OWNER_KEY, &directive(&s, 1, None, false))),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        let error = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_empty_mapping_with_provision_history_requires_recreate_permission() {
        use attestor_shared::auth::operator::{create_permission, LifecyclePermission};
        let s = setup();
        appoint(&s, 0, false).await;
        let mut deployment = s.deployments.get(s.seal_id).await.unwrap().unwrap();
        assert_eq!(
            create_permission(&deployment),
            LifecyclePermission::Provision
        );
        deployment.provisioned_at = Some(Utc::now());
        assert_eq!(
            create_permission(&deployment),
            LifecyclePermission::Recreate
        );
        s.deployments.insert(&deployment).await.unwrap();
        let error = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[test]
    fn shared_operator_snapshot_policy_covers_framework_images_and_default_fallback() {
        use attestor_shared::auth::operator::validate_operator_snapshot;
        let mut cfg = test_config();
        let payload = json!({"snapshot": cfg.sandbox_snapshot, "sealed":true});
        validate_operator_snapshot(&cfg, Some("0g-harness"), &payload).unwrap();
        assert!(validate_operator_snapshot(&cfg, None, &payload).is_err());
        assert!(validate_operator_snapshot(&cfg, Some("unknown"), &payload).is_err());
        cfg.frameworks[0].image = Some("framework-image".into());
        assert!(validate_operator_snapshot(&cfg, Some("0g-harness"), &payload).is_err());
        let valid = json!({"snapshot":"framework-image", "sealed":true});
        validate_operator_snapshot(&cfg, Some("0g-harness"), &valid).unwrap();
        // LEGACY(framework-migration): an agent recorded on a retired
        // framework is created on 0g-harness's image.
        for retired in attestor_shared::retired_frameworks::RETIRED {
            validate_operator_snapshot(&cfg, Some(retired), &valid).unwrap();
            assert!(validate_operator_snapshot(&cfg, Some(retired), &payload).is_err());
        }
        let mut overridden = valid;
        overridden["image"] = json!("another-image");
        assert!(validate_operator_snapshot(&cfg, Some("0g-harness"), &overridden).is_err());
    }

    #[tokio::test]
    async fn captured_owner_write_cannot_reinstate_a_revoked_operator() {
        let s = setup();
        let old = directive(&s, 0, Some(s.operator), false);
        appoint(&s, 0, false).await;
        handle_set(
            State(s.state.clone()),
            Json(request(&s, &OWNER_KEY, &directive(&s, 1, None, false))),
        )
        .await
        .unwrap();
        let error = handle_set(State(s.state.clone()), Json(request(&s, &OWNER_KEY, &old)))
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(error.code, "conflict");
        assert_eq!(error.details.unwrap()["version"], 2);
    }

    #[tokio::test]
    async fn operator_cannot_appoint_itself_or_change_its_grant() {
        let s = setup();
        let own_grant = directive(&s, 0, Some(s.operator), true);
        let error = handle_set(
            State(s.state.clone()),
            Json(request(&s, &OPERATOR_KEY, &own_grant)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn the_agents_own_seal_address_cannot_be_its_operator() {
        let s = setup();
        let seal_addr = s
            .deployments
            .get(s.seal_id)
            .await
            .unwrap()
            .unwrap()
            .agent_seal_addr;
        let value = super::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner,
            0,
            Some(seal_addr),
            &["start"],
        )
        .await;
        let error = super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &value)
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST, "{}", error.message);
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());

        let (signed_message_b64, signature) = signed_value(&OWNER_KEY, &value);
        let mut grant = OperatorGrant {
            version: 1,
            owner: s.owner,
            signed_message_b64,
            signature,
            checkpoint_acceptance: None,
        };
        grant.checkpoint_acceptance = Some(checkpoint_acceptance_digest(&grant).unwrap());
        s.deployments
            .compare_and_swap_operator(s.seal_id, 0, grant)
            .await
            .unwrap()
            .unwrap();
        let summary = summary(&s).await;
        assert_eq!(
            summary.operator, None,
            "a stored grant naming the seal is never honoured"
        );
        assert!(attestor_shared::auth::operator::active_grant(
            s.state.chain.as_ref(),
            s.state.crypto.as_ref(),
            s.state.deployments.as_ref(),
            s.state.cfg.chain_id,
            s.state.cfg.agentic_id_addr,
            &s.deployments.get(s.seal_id).await.unwrap().unwrap(),
            s.owner,
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn the_owner_cannot_be_its_own_operator() {
        let s = setup();
        let value = super::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner,
            0,
            Some(s.owner),
            &["start"],
        )
        .await;
        let error = super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &value)
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST, "{}", error.message);
        assert!(s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn directives_shaped_unlike_sealed_reads_them_are_400() {
        let s = setup();
        let base = super::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner,
            0,
            Some(s.operator),
            &["start"],
        )
        .await;
        let no_prefix = |v: &Value| json!(v.as_str().unwrap().trim_start_matches("0x"));
        for (field, value) in [
            ("permissions", json!([1])),
            ("permissions", json!([{"name": "start"}])),
            ("operator", no_prefix(&base["operator"])),
            ("contract", no_prefix(&base["contract"])),
            ("seal_id", no_prefix(&base["seal_id"])),
            ("owner", json!(s.owner.to_vec())),
        ] {
            let mut bad = base.clone();
            bad[field] = value;
            let error = super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &bad)
                .await
                .unwrap_err();
            assert_eq!(
                error.status,
                StatusCode::BAD_REQUEST,
                "{field}: {}",
                error.message
            );
            assert!(s
                .deployments
                .operator_grant(s.seal_id)
                .await
                .unwrap()
                .is_none());
        }
        super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &base)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn directives_are_bound_to_environment_and_fresh_owner_intent() {
        for (key, value) in [
            ("chain_id", json!(999)),
            ("contract", json!(Address::repeat_byte(0xff))),
            ("issued_at", json!(Utc::now().timestamp() - 301)),
            ("expires_at", json!(Utc::now().timestamp() - 1)),
            ("operator", json!(Address::ZERO)),
        ] {
            let s = setup();
            let mut value_to_sign = directive(&s, 0, Some(s.operator), false);
            value_to_sign[key] = value;
            let result = handle_set(
                State(s.state.clone()),
                Json(request(&s, &OWNER_KEY, &value_to_sign)),
            )
            .await;
            assert!(result.is_err(), "invalid {key} accepted");
            assert!(s
                .deployments
                .operator_grant(s.seal_id)
                .await
                .unwrap()
                .is_none());
        }
    }

    #[tokio::test]
    async fn transfer_hides_old_grant_and_rejects_seller_mutations() {
        let s = setup();
        appoint(&s, 0, false).await;
        let buyer = Address::repeat_byte(0x99);
        s.chain.set_owner_of(buyer);
        let summary = handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(summary.owner, buyer);
        assert_eq!(summary.operator, None);
        assert_eq!(summary.version, 1);
        let result = handle_set(
            State(s.state.clone()),
            Json(request(
                &s,
                &OWNER_KEY,
                &directive(&s, 1, Some(s.operator), true),
            )),
        )
        .await;
        assert_eq!(result.unwrap_err().status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn operator_can_provision_with_its_own_sandbox_envelope_without_owning_nft() {
        let s = setup();
        appoint(&s, 0, false).await;
        let request = lifecycle(&s, "create", 1);
        let (status, _) =
            super::super::start::handle(State(s.state.clone()), HeaderMap::new(), Json(request))
                .await
                .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            s.deployments.get(s.seal_id).await.unwrap().unwrap().owner,
            s.owner
        );
        let jobs = s.jobs.submitted.lock().unwrap();
        match &jobs[0] {
            JobPayload::SandboxRecreate {
                sandbox_envelope, ..
            } => assert_eq!(sandbox_envelope.wallet_address, s.operator),
            other => panic!("unexpected job: {other:?}"),
        }
    }

    #[tokio::test]
    async fn operator_reset_requires_explicit_recreate_permission() {
        let s = setup();
        appoint(&s, 0, false).await;
        let request = lifecycle(&s, "create", 1);
        let error =
            super::super::reset::handle(State(s.state.clone()), HeaderMap::new(), Json(request))
                .await
                .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());

        appoint(&s, 1, true).await;
        let (status, _) = super::super::reset::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 2)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn operator_cannot_change_owner_framework_during_provisioning() {
        let s = setup();
        appoint(&s, 0, true).await;
        let mut request = lifecycle(&s, "create", 1);
        request.framework = Some("hermes".into());
        let error =
            super::super::start::handle(State(s.state.clone()), HeaderMap::new(), Json(request))
                .await
                .unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn operator_provision_rejects_missing_or_unsupported_framework_before_queueing() {
        for framework in [None, Some("unsupported".to_string())] {
            let s = setup();
            appoint(&s, 0, false).await;
            let mut deployment = s.deployments.get(s.seal_id).await.unwrap().unwrap();
            deployment.framework = framework;
            s.deployments.insert(&deployment).await.unwrap();
            let error = super::super::start::handle(
                State(s.state.clone()),
                HeaderMap::new(),
                Json(lifecycle(&s, "create", 1)),
            )
            .await
            .unwrap_err();
            assert_eq!(error.status, StatusCode::FORBIDDEN);
            assert!(s.jobs.submitted.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn operator_cannot_override_runtime_entrypoint_user_ports_or_process_environment() {
        for (field, value) in [
            ("entrypoint", json!(["/bin/sh"])),
            ("user", json!("root")),
            ("publicPorts", json!([8080, 22222])),
            ("env", json!({"NODE_OPTIONS":"--require=/tmp/inject.js"})),
            ("env", json!({"LD_PRELOAD":"/tmp/inject.so"})),
        ] {
            let s = setup();
            appoint(&s, 0, false).await;
            let mut request = lifecycle(&s, "create", 1);
            let bytes = B64
                .decode(&request.sandbox_envelope.signed_message_b64)
                .unwrap();
            let mut message: Value = serde_json::from_slice(&bytes).unwrap();
            message["payload"][field] = value;
            let (signed_message_b64, wallet_signature) = signed_value(&OPERATOR_KEY, &message);
            request.sandbox_envelope.signed_message_b64 = signed_message_b64;
            request.sandbox_envelope.wallet_signature = wallet_signature;
            let error = super::super::start::handle(
                State(s.state.clone()),
                HeaderMap::new(),
                Json(request),
            )
            .await
            .unwrap_err();
            assert!(
                error.status.is_client_error(),
                "runtime override {field} accepted"
            );
            assert!(s.jobs.submitted.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn provisioning_checks_the_operator_balance_and_acknowledgement() {
        let mut s = setup();
        appoint(&s, 0, false).await;
        let operator = s.operator;
        let chain = enable_payer_checks(&mut s, operator);
        let (status, _) = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(*chain.balance_queries.lock().unwrap(), vec![s.operator]);
        assert!(chain
            .acknowledgement_queries
            .lock()
            .unwrap()
            .iter()
            .all(|user| *user == s.operator));

        let mut s = setup();
        appoint(&s, 0, false).await;
        let owner = s.owner;
        let chain = enable_payer_checks(&mut s, owner);
        let error = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(error.code, "insufficient_sandbox_balance");
        assert_eq!(*chain.balance_queries.lock().unwrap(), vec![s.operator]);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mint_only_deploy_does_not_require_owner_compute_balance() {
        let mut s = setup();
        let operator = s.operator;
        let chain = enable_payer_checks(&mut s, operator);
        let i_data = vec![IDataInput {
            role: "framework".into(),
            plaintext: json!({"name":"0g-harness", "schema_version":1}),
            extra: Default::default(),
        }];
        let canonical = json!({
            "domain":"AgenticID.Deploy.v1",
            "idempotency_key":"mint-without-owner-compute-balance",
            "owner":s.owner,
            "name":"Operator-funded agent",
            "description":"The NFT owner does not fund sandbox compute",
            "image":null,
            "i_data":i_data,
        });
        let (owner_signed_message_b64, owner_signature) = signed_value(&OWNER_KEY, &canonical);
        let request = DeployRequest {
            idempotency_key: "mint-without-owner-compute-balance".into(),
            owner: s.owner,
            owner_signature,
            owner_signed_message_b64,
            name: "Operator-funded agent".into(),
            description: "The NFT owner does not fund sandbox compute".into(),
            image: None,
            i_data,
            sandbox_envelope: None,
            await_credentials: false,
        };
        let response = super::super::deploy::handle(State(s.state.clone()), Json(request))
            .await
            .unwrap()
            .0;
        assert_eq!(
            s.deployments
                .get(response.seal_id)
                .await
                .unwrap()
                .unwrap()
                .owner,
            s.owner
        );
        assert!(chain.balance_queries.lock().unwrap().is_empty());
        assert_eq!(
            *chain.acknowledgement_queries.lock().unwrap(),
            vec![s.owner; 3]
        );
    }

    fn owner_signer() -> PrivateKeySigner {
        signer(&OWNER_KEY)
    }

    async fn appoint_with(s: &Setup, base: i64, permissions: &[&str]) -> OperatorSummary {
        super::test_support::appoint_v2(
            &s.state,
            s.seal_id,
            &owner_signer(),
            base,
            s.operator,
            permissions,
        )
        .await
    }

    async fn summary(s: &Setup) -> OperatorSummary {
        handle_get(
            State(s.state.clone()),
            Query(ReadParams {
                seal_id: s.seal_id,
                checkpoint: false,
            }),
        )
        .await
        .unwrap()
        .0
    }

    fn auth_headers(key: &[u8; 32], message: &str) -> axum::http::HeaderMap {
        let digest = B256::from(attestor_shared::sandbox::eip191_digest(message.as_bytes()));
        let signature: Vec<u8> = signer(key).sign_hash_sync(&digest).unwrap().into();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("X-Auth-Message", message.parse().unwrap());
        headers.insert(
            "X-Auth-Signature",
            format!("0x{}", hex::encode(signature)).parse().unwrap(),
        );
        headers
    }

    async fn read_settings(s: &Setup, key: &[u8; 32]) -> crate::error::ApiResult<i64> {
        let message = attestor_shared::auth::settings::owner_read_message(
            s.seal_id,
            Utc::now().timestamp(),
            0,
        );
        let params =
            serde_json::from_value(json!({"seal_id": format!("{:#x}", s.seal_id)})).unwrap();
        super::super::settings::handle_get(
            State(s.state.clone()),
            Query(params),
            auth_headers(key, &message),
        )
        .await
        .map(|(_, body)| body.0["version"].as_i64().unwrap())
    }

    async fn write_settings(s: &Setup, key: &[u8; 32], base: i64) -> crate::error::ApiResult<i64> {
        let raw = r#"{"model":"operator-pick"}"#;
        let message = attestor_shared::auth::settings::owner_message(
            s.seal_id,
            Utc::now().timestamp(),
            base,
            &attestor_shared::auth::settings::settings_digest_hex(raw.as_bytes()),
        );
        let body: attestor_shared::SettingsWriteRequest = serde_json::from_value(
            json!({"seal_id": s.seal_id, "settings": serde_json::from_str::<Value>(raw).unwrap()}),
        )
        .unwrap();
        super::super::settings::handle(
            State(s.state.clone()),
            auth_headers(key, &message),
            Json(body),
        )
        .await
        .map(|(_, body)| body.0["version"].as_i64().unwrap())
    }

    #[tokio::test]
    async fn v2_grant_lists_permissions_and_publishes_the_owner_signed_grant() {
        let s = setup();
        let appointed = appoint_with(&s, 0, &["session", "stop", "start"]).await;
        assert_eq!(
            appointed.permissions,
            vec![Permission::Start, Permission::Stop, Permission::Session]
        );
        assert!(!appointed.allow_recreate);
        let stored = s
            .deployments
            .operator_grant(s.seal_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(appointed.grant, Some(stored.signed()));

        let read = summary(&s).await;
        assert_eq!(read.operator, Some(s.operator));
        assert_eq!(read.permissions, appointed.permissions);
        let grant = read.grant.clone().expect("the current grant is published");
        assert_eq!(grant, stored.signed());
        let bytes = B64.decode(&grant.signed_message_b64).unwrap();
        let recovered = s
            .state
            .crypto
            .recover_signer(
                &attestor_shared::sandbox::eip191_digest(&bytes),
                &grant.signature,
            )
            .unwrap();
        assert_eq!(recovered, s.owner);
        let signed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(signed["operator"], json!(s.operator));
        assert_eq!(signed["permissions"], json!(["session", "stop", "start"]));
        let encoded = serde_json::to_value(&read).unwrap();
        assert_eq!(encoded["permissions"], json!(["start", "stop", "session"]));
        assert_eq!(encoded["grant"]["version"], 1);
        assert!(encoded["grant"]["signature"]
            .as_str()
            .unwrap()
            .starts_with("0x"));
        assert!(encoded["grant"].get("checkpoint_acceptance").is_none());

        let revoke =
            super::test_support::v2_directive(&s.state, s.seal_id, s.owner, 1, None, &[]).await;
        let revoked =
            super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &revoke)
                .await
                .unwrap();
        assert_eq!(revoked.operator, None);
        assert!(revoked.permissions.is_empty() && revoked.grant.is_none());
        let read = summary(&s).await;
        assert!(read.operator.is_none() && read.permissions.is_empty() && read.grant.is_none());
        assert_eq!(serde_json::to_value(&read).unwrap()["grant"], Value::Null);
    }

    #[tokio::test]
    async fn invalid_permission_lists_are_400_and_store_nothing() {
        let s = setup();
        let base = super::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner,
            0,
            Some(s.operator),
            &["start"],
        )
        .await;
        let mut cases: Vec<(&str, Value)> = Vec::new();
        for (name, list) in [
            ("unknown name", json!(["start", "transfer"])),
            ("duplicate", json!(["start", "stop", "start"])),
            ("empty list for an operator", json!([])),
            ("wildcard", json!(["all"])),
            ("star", json!(["*"])),
            ("operator change", json!(["operator"])),
        ] {
            let mut value = base.clone();
            value["permissions"] = list;
            cases.push((name, value));
        }
        let mut v2_with_allow_recreate = base.clone();
        v2_with_allow_recreate["allow_recreate"] = json!(true);
        cases.push(("v2 with allow_recreate", v2_with_allow_recreate));
        let mut v2_without_list = base.clone();
        v2_without_list
            .as_object_mut()
            .unwrap()
            .remove("permissions");
        cases.push(("v2 without permissions", v2_without_list));
        let mut v1_with_list = directive(&s, 0, Some(s.operator), false);
        v1_with_list["permissions"] = json!(["start"]);
        cases.push(("v1 with permissions", v1_with_list));
        let mut revocation_with_list =
            super::test_support::v2_directive(&s.state, s.seal_id, s.owner, 0, None, &["start"])
                .await;
        revocation_with_list["checkpoint"] = Value::Null;
        cases.push(("revocation with permissions", revocation_with_list));

        for (name, value) in cases {
            let error =
                super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &value)
                    .await
                    .unwrap_err();
            assert_eq!(
                error.status,
                StatusCode::BAD_REQUEST,
                "{name}: {}",
                error.message
            );
            assert!(
                s.deployments
                    .operator_grant(s.seal_id)
                    .await
                    .unwrap()
                    .is_none(),
                "{name}"
            );
        }
        super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &base)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn v1_grants_read_as_start_stop_and_optional_recreate() {
        let s = setup();
        let appointed = appoint(&s, 0, false).await;
        assert_eq!(
            appointed.permissions,
            vec![Permission::Start, Permission::Stop]
        );
        assert!(!appointed.allow_recreate);
        let read = summary(&s).await;
        assert_eq!(read.permissions, vec![Permission::Start, Permission::Stop]);
        assert!(read.grant.is_some());
        assert_eq!(
            read_settings(&s, &OPERATOR_KEY).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        appoint(&s, 1, true).await;
        let read = summary(&s).await;
        assert_eq!(
            read.permissions,
            vec![Permission::Start, Permission::Stop, Permission::Recreate]
        );
        assert!(read.allow_recreate);
    }

    #[tokio::test]
    async fn operator_lifecycle_needs_each_listed_permission() {
        let s = setup();
        appoint_with(&s, 0, &["stop", "settings"]).await;
        let error = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(
            error.message.contains("not authorized to create"),
            "{}",
            error.message
        );

        appoint_with(&s, 1, &["recreate"]).await;
        let (status, _) = super::super::start::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 2)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);

        appoint_with(&s, 2, &["start", "stop"]).await;
        let error = super::super::reset::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 3)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        appoint_with(&s, 3, &["recreate"]).await;
        let (status, _) = super::super::reset::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "create", 4)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);

        appoint_with(&s, 4, &["start"]).await;
        let generation = s
            .deployments
            .prepare_operator_boot(s.seal_id, Some([9; 32]), s.owner, s.operator, 5)
            .await
            .unwrap()
            .unwrap();
        assert!(s
            .deployments
            .bind_runtime_sandbox(
                s.seal_id,
                "sb-operator".into(),
                generation,
                Some(vec![2; 33])
            )
            .await
            .unwrap());
        let error = super::super::stop::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "stop", 5)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(
            error.message.contains("not authorized to stop"),
            "{}",
            error.message
        );
    }

    #[tokio::test]
    async fn operator_stop_with_stop_permission_is_accepted() {
        let s = setup();
        appoint_with(&s, 0, &["stop"]).await;
        let generation = s
            .deployments
            .prepare_operator_boot(s.seal_id, Some([9; 32]), s.owner, s.operator, 1)
            .await
            .unwrap()
            .unwrap();
        assert!(s
            .deployments
            .bind_runtime_sandbox(
                s.seal_id,
                "sb-operator".into(),
                generation,
                Some(vec![2; 33])
            )
            .await
            .unwrap());
        let (status, _) = super::super::stop::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(lifecycle(&s, "stop", 1)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    fn retry_request(s: &Setup, version: i64) -> attestor_shared::RetryRequest {
        attestor_shared::RetryRequest {
            seal_id: s.seal_id,
            owner: s.owner,
            sandbox_envelope: Some(lifecycle(s, "create", version).sandbox_envelope),
        }
    }

    #[tokio::test]
    async fn operator_retry_needs_retry_and_the_create_permission_when_it_creates() {
        let s = setup();
        appoint_with(&s, 0, &["start", "stop"]).await;
        let error = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 1)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(
            error.message.contains("not authorized to retry"),
            "{}",
            error.message
        );

        appoint_with(&s, 1, &["retry"]).await;
        let error = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 2)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(s.jobs.submitted.lock().unwrap().is_empty());

        appoint_with(&s, 2, &["retry", "start"]).await;
        let error = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 2)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        let (status, _) = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 3)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        match &s.jobs.submitted.lock().unwrap()[0] {
            JobPayload::ResumeDeploy {
                sandbox_envelope: Some(envelope),
                ..
            } => assert_eq!(envelope.wallet_address, s.operator),
            other => panic!("unexpected job: {other:?}"),
        }

        let set_container = |sandbox: &str, stage: StageStatus| {
            let mut d = s
                .deployments
                .by_seal
                .lock()
                .unwrap()
                .get(&s.seal_id)
                .unwrap()
                .clone();
            d.sandbox_id = Some(sandbox.into());
            d.container_stage = stage;
            s.deployments.seed(d);
        };
        appoint_with(&s, 3, &["retry"]).await;
        set_container("sb-serving", StageStatus::Confirmed { at: Utc::now() });
        let (status, _) = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 4)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let failed = || StageStatus::Failed {
            at: Utc::now(),
            reason: "x".into(),
        };
        appoint_with(&s, 4, &["retry", "start"]).await;
        set_container("sb-failed", failed());
        let error = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 5)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(
            error.message.contains("not authorized to recreate"),
            "{}",
            error.message
        );
        appoint_with(&s, 5, &["retry", "recreate"]).await;
        set_container("sb-failed", failed());
        let (status, _) = super::super::retry::handle(
            State(s.state.clone()),
            HeaderMap::new(),
            Json(retry_request(&s, 6)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn a_queued_operator_retry_is_checked_again_when_it_runs() {
        use attestor_shared::auth::operator::revalidate_retry;
        let s = setup();
        let recheck = |envelope: SandboxEnvelope| {
            let s = &s;
            async move {
                let d = s.deployments.get(s.seal_id).await.unwrap().unwrap();
                revalidate_retry(
                    s.state.chain.as_ref(),
                    s.state.crypto.as_ref(),
                    s.state.deployments.as_ref(),
                    s.state.cfg.chain_id,
                    s.state.cfg.agentic_id_addr,
                    &d,
                    &envelope,
                )
                .await
            }
        };
        appoint_with(&s, 0, &["retry", "start"]).await;
        let queued = retry_request(&s, 1).sandbox_envelope.unwrap();
        let principal = recheck(queued.clone()).await.unwrap();
        assert_eq!(
            (principal.actor, principal.operator_version),
            (s.operator, Some(1))
        );

        appoint_with(&s, 1, &["retry", "start"]).await;
        assert!(
            recheck(queued.clone()).await.is_err(),
            "bound to a replaced grant"
        );
        let queued = retry_request(&s, 2).sandbox_envelope.unwrap();
        appoint_with(&s, 2, &["start"]).await;
        assert!(
            recheck(retry_request(&s, 3).sandbox_envelope.unwrap())
                .await
                .is_err(),
            "retry withdrawn"
        );
        assert!(recheck(queued).await.is_err());
        appoint_with(&s, 3, &["retry", "start"]).await;
        let queued = retry_request(&s, 4).sandbox_envelope.unwrap();
        s.chain.set_owner_of(Address::repeat_byte(0x99));
        assert!(recheck(queued).await.is_err(), "the agent changed hands");
        s.chain.set_owner_of(s.owner);
        let owner_retry = SandboxEnvelope {
            wallet_address: s.owner,
            signed_message_b64: String::new(),
            wallet_signature: Bytes::new(),
        };
        assert_eq!(recheck(owner_retry).await.unwrap().operator_version, None);
    }

    #[tokio::test]
    async fn operator_settings_access_needs_settings_and_owner_access_is_unchanged() {
        let s = setup();
        appoint_with(&s, 0, &["start", "stop"]).await;
        for result in [
            read_settings(&s, &OPERATOR_KEY).await,
            write_settings(&s, &OPERATOR_KEY, 0).await,
        ] {
            assert_eq!(result.unwrap_err().status, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(read_settings(&s, &OWNER_KEY).await.unwrap(), 0);

        appoint_with(&s, 1, &["settings"]).await;
        assert_eq!(read_settings(&s, &OPERATOR_KEY).await.unwrap(), 0);
        assert_eq!(write_settings(&s, &OPERATOR_KEY, 0).await.unwrap(), 1);
        assert_eq!(read_settings(&s, &OWNER_KEY).await.unwrap(), 1);
        assert_eq!(write_settings(&s, &OWNER_KEY, 1).await.unwrap(), 2);
        assert_eq!(
            read_settings(&s, &[0x77; 32]).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        let revoke =
            super::test_support::v2_directive(&s.state, s.seal_id, s.owner, 2, None, &[]).await;
        super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &revoke)
            .await
            .unwrap();
        assert_eq!(
            read_settings(&s, &OPERATOR_KEY).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn an_expired_grant_grants_nothing() {
        let s = setup();
        let mut value = super::test_support::v2_directive(
            &s.state,
            s.seal_id,
            s.owner,
            0,
            Some(s.operator),
            &["settings", "status"],
        )
        .await;
        value["expires_at"] = json!(Utc::now().timestamp() - 1);
        let error = super::test_support::put_signed(&s.state, s.seal_id, &owner_signer(), &value)
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        let (signed_message_b64, signature) = signed_value(&OWNER_KEY, &value);
        let mut grant = OperatorGrant {
            version: 1,
            owner: s.owner,
            signed_message_b64,
            signature,
            checkpoint_acceptance: None,
        };
        grant.checkpoint_acceptance = Some(checkpoint_acceptance_digest(&grant).unwrap());
        s.deployments
            .operator_grants
            .lock()
            .unwrap()
            .insert(s.seal_id, grant);
        let read = summary(&s).await;
        assert!(read.operator.is_none() && read.grant.is_none() && read.permissions.is_empty());
        assert_eq!(
            read_settings(&s, &OPERATOR_KEY).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        assert!(list_operated(&s, &OPERATOR_KEY).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_transfer_ends_the_operators_access_at_once() {
        let s = setup();
        appoint_with(&s, 0, &["settings"]).await;
        read_settings(&s, &OPERATOR_KEY).await.unwrap();
        let buyer = Address::repeat_byte(0x99);
        s.chain.set_owner_of(buyer);
        assert_eq!(
            read_settings(&s, &OPERATOR_KEY).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        assert!(summary(&s).await.grant.is_none());
        s.chain.set_owner_of(s.owner);
        read_settings(&s, &OPERATOR_KEY).await.unwrap();
        s.deployments
            .invalidate_operator_for_transfer(alloy::primitives::U256::from(1), s.owner)
            .await
            .unwrap();
        assert_eq!(
            read_settings(&s, &OPERATOR_KEY).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        assert!(summary(&s).await.grant.is_none());
    }

    async fn list_operated(s: &Setup, key: &[u8; 32]) -> crate::error::ApiResult<Vec<Value>> {
        let address = signer(key).address();
        let message = format!("0GDeployments:{address:#x}:{}", Utc::now().timestamp());
        let params =
            serde_json::from_value(json!({"operator": format!("{:#x}", s.operator)})).unwrap();
        super::super::deployments::handle(
            State(s.state.clone()),
            Query(params),
            auth_headers(key, &message),
        )
        .await
        .map(|body| body.0.as_array().unwrap().clone())
    }

    #[tokio::test]
    async fn operator_listing_shows_the_agents_whose_grant_lists_status() {
        let s = setup();
        assert!(list_operated(&s, &OPERATOR_KEY).await.unwrap().is_empty());
        appoint_with(&s, 0, &["start", "stop"]).await;
        assert!(list_operated(&s, &OPERATOR_KEY).await.unwrap().is_empty());
        appoint_with(&s, 1, &["status"]).await;
        let rows = list_operated(&s, &OPERATOR_KEY).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["seal_id"], json!(s.seal_id));
        assert_eq!(rows[0]["owner"], json!(s.owner));
        assert!(rows[0].get("container_stage").is_some());
        assert!(rows[0].get("settings").is_none());
        assert_eq!(
            list_operated(&s, &OWNER_KEY).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        let params = serde_json::from_value(
            json!({"operator": format!("{:#x}", s.operator), "owner": format!("{:#x}", s.owner)}),
        )
        .unwrap();
        let error = super::super::deployments::handle(
            State(s.state.clone()),
            Query(params),
            axum::http::HeaderMap::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        s.chain.set_checkpoint_canonical_failure(true);
        assert_eq!(
            list_operated(&s, &OPERATOR_KEY).await.unwrap_err().status,
            StatusCode::SERVICE_UNAVAILABLE,
            "no row could be checked"
        );
        s.chain.set_checkpoint_canonical_failure(false);
        s.chain.set_owner_of(Address::repeat_byte(0x99));
        assert!(list_operated(&s, &OPERATOR_KEY).await.unwrap().is_empty());
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use alloy::primitives::B256;
    use alloy::signers::{local::PrivateKeySigner, SignerSync};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use serde_json::{json, Value};

    pub(crate) async fn put_signed(
        state: &AppState,
        seal_id: SealId,
        signer: &PrivateKeySigner,
        value: &Value,
    ) -> ApiResult<OperatorSummary> {
        let data = serde_json::to_vec(value).unwrap();
        let digest = B256::from(attestor_shared::sandbox::eip191_digest(&data));
        let signature: Vec<u8> = signer.sign_hash_sync(&digest).unwrap().into();
        handle_set(
            State(state.clone()),
            Json(WriteRequest {
                seal_id,
                signed_message_b64: B64.encode(data),
                signature: signature.into(),
            }),
        )
        .await
        .map(|json| json.0)
    }

    pub(crate) async fn v2_directive(
        state: &AppState,
        seal_id: SealId,
        owner: Address,
        base_version: i64,
        operator: Option<Address>,
        permissions: &[&str],
    ) -> Value {
        let checkpoint = match operator {
            Some(_) => Some(state.chain.operator_checkpoint().await.unwrap()),
            None => None,
        };
        json!({
            "domain": "AgenticID.Operator.v2",
            "chain_id": state.cfg.chain_id,
            "contract": state.cfg.agentic_id_addr,
            "seal_id": seal_id,
            "owner": owner,
            "base_version": base_version,
            "operator": operator,
            "permissions": permissions,
            "expires_at": 0,
            "issued_at": Utc::now().timestamp(),
            "checkpoint": checkpoint,
        })
    }

    pub(crate) async fn appoint_v2(
        state: &AppState,
        seal_id: SealId,
        owner: &PrivateKeySigner,
        base_version: i64,
        operator: Address,
        permissions: &[&str],
    ) -> OperatorSummary {
        let value = v2_directive(
            state,
            seal_id,
            owner.address(),
            base_version,
            Some(operator),
            permissions,
        )
        .await;
        put_signed(state, seal_id, owner, &value).await.unwrap()
    }
}
