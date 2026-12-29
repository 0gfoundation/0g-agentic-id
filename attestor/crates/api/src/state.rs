//! Shared app state injected into axum handlers.
//!
//! api needs crypto + chain (for provision validation) + the repos /
//! bus, plus a SandboxClient for the authenticated app issuer scope and
//! permanent-workload cleanup. Discovery failures remain retryable.

use attestor_shared::{
    auth::delegation_store::DelegationRepo, sandbox_ways::SandboxWays, ChainClient, Config,
    CryptoModule, DeploymentRepo, EventBus, IdempotencyStore, JobQueue, SandboxClient,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Config,
    pub providers: Arc<dyn attestor_shared::provider_registry::ProviderRegistryRepo>,

    pub crypto: Arc<dyn CryptoModule>,
    pub chain: Arc<dyn ChainClient>,
    pub sandbox: Arc<dyn SandboxClient>,
    /// How each sandbox is paid, and whether an envelope fits it.
    pub ways: Arc<SandboxWays>,

    pub deployments: Arc<dyn DeploymentRepo>,
    pub credentials: Arc<dyn attestor_shared::credentials_repo::CredentialRepo>,
    /// How owners hear about pending credential requests; None when no
    /// channel is configured.
    pub notify: Option<Arc<attestor_shared::notify::OwnerNotify>>,
    pub idempotency: Arc<dyn IdempotencyStore>,
    pub jobs: Arc<dyn JobQueue>,
    pub events: Arc<dyn EventBus>,
    pub delegations: Arc<dyn DelegationRepo>,
    pub sandbox_grantee: Option<String>,
    /// Agents whose storage a 0G account pays.
    pub storage: Arc<dyn attestor_shared::agent_storage::AgentStorage>,
    pub commits: Arc<dyn attestor_shared::commits::CommitStore>,
    pub first_data: Arc<dyn attestor_shared::first_data::FirstData>,
}

#[cfg(test)]
pub(crate) fn state_for_tests() -> AppState {
    use attestor_shared::auth::delegation_store;
    use attestor_shared::mocks::{
        InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
        MockChain, MockSandbox,
    };
    use attestor_shared::Config;
    use std::sync::Arc;
    let cfg = Config {
        chain_rpc: "http://localhost:0".into(),
        chain_id: 1,
        agentic_id_addr: alloy::primitives::Address::ZERO,
        canonical_addr: alloy::primitives::Address::ZERO,
        tapp_registry_addr: alloy::primitives::Address::ZERO,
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
        frameworks: vec![attestor_shared::Framework {
            name: "0g-harness".into(),
            image: None,
        }],
        sandbox_snapshot: "0g-test-sealed".into(),
        sandbox_public_ports: vec![],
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
    };
    AppState {
        providers: Arc::new(attestor_shared::provider_registry::MemoryProviderRegistry::default()),
        cfg,
        crypto: Arc::new(attestor_shared::crypto::RealCrypto::new_for_test([0u8; 32])),
        chain: Arc::new(MockChain::new()),
        sandbox: Arc::new(MockSandbox),
        deployments: Arc::new(InMemoryDeploymentRepo::new()),
        credentials: attestor_shared::credentials_repo::in_memory(),
        notify: None,
        idempotency: Arc::new(InMemoryIdempotencyStore::new()),
        jobs: Arc::new(InMemoryJobQueue::new()),
        events: Arc::new(InMemoryEventBus::new()),
        delegations: delegation_store::in_memory(),
        ways: attestor_shared::mocks::deposit_only(),
        sandbox_grantee: None,
        storage: Arc::new(attestor_shared::agent_storage::NoStorage),
        commits: attestor_shared::commits::InMemoryCommitStore::new(),
        first_data: attestor_shared::first_data::InMemoryFirstData::new(),
    }
}
