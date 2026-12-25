//! One envelope buys one call, over every process and every restart: two
//! routers, each with its own `Stores::over` of the same database, one
//! broker behind both. Requires an isolated Postgres.

use attestor_shared::broker_mocks::{
    account_way, BrokerCall, MockBroker, MockProviders, BROKER_APP, BROKER_SIGNER,
};
use attestor_shared::config::SandboxBroker;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{signed_request, MockSandbox};
use attestor_shared::placements::Stores;
use attestor_shared::sandbox::SandboxError;
use attestor_shared::sandbox_ways::build_router;
use attestor_shared::{Config, SandboxClient, SealId};
use alloy::primitives::{Address, B256};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

const OWNER: [u8; 32] = [7; 32];

fn router_cfg() -> Config {
    Config {
        chain_rpc: "http://rpc.test".into(),
        chain_id: 1,
        agentic_id_addr: "0x00000000000000000000000000000000000000a9"
            .parse()
            .unwrap(),
        canonical_addr: Address::ZERO,
        tapp_registry_addr: Address::ZERO,
        storage_indexer: "http://indexer.test".into(),
        sandbox_endpoint: "http://localhost:0".into(),
        mock_sandbox: true,
        attestor_public_url: "https://attestor.test".into(),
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
        sandbox_broker: Some(SandboxBroker {
            app_id: BROKER_APP.into(),
            url: "https://broker.test".into(),
            image_hashes: Default::default(),
        }),
        storage_accounts: None,
        pq_keys_enabled: false,
        pq_data_keys_enabled: false,
        reputation_registry_addr: None,
        verified_feedback_addr: None,
        feedback_batcher_addr: None,
        clone_gate_addr: None,
        standard_clone_authorizer_addr: None,
        tee_data_verifier_addr: None,
        console_enabled: false,
        console_origins: vec![],
        secret_env_enabled: false,
        cli_latest: String::new(),
        cli_notes: String::new(),
        releases_file: String::new(),
        sandbox_snapshot: "s".into(),
        sandbox_public_ports: vec![],
        frameworks: vec![],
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

fn message(action: &str, resource_id: &str, nonce: &str) -> serde_json::Value {
    json!({
        "action": action,
        "expires_at": chrono::Utc::now().timestamp() + 180,
        "nonce": nonce,
        "payload": {"snapshot": "s", "max_hourly_micros": 20000},
        "provider": format!("{BROKER_SIGNER:#x}"),
        "resource_id": resource_id,
    })
}

async fn router(pool: PgPool, broker: Arc<MockBroker>) -> Arc<dyn SandboxClient> {
    let stores = Stores::over(pool);
    build_router(
        &router_cfg(),
        Arc::new(MockSandbox),
        Arc::new(RealCrypto::new_for_test([0; 32])),
        None,
        Some(account_way(broker, MockProviders::new())),
        stores.placements.clone(),
        stores.spent.clone(),
        stores.notes.clone(),
    )
}

fn creates_at(broker: &MockBroker) -> usize {
    broker
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| matches!(c, BrokerCall::Create { .. }))
        .count()
}

fn used_already(error: &anyhow::Error) -> bool {
    let sandbox = error.downcast_ref::<SandboxError>().unwrap_or_else(|| {
        panic!("the second call is a SandboxError, not {error}")
    });
    assert!(sandbox.status.is_none(), "{sandbox:?}");
    sandbox.message.contains("used already")
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn one_envelope_buys_one_call_across_routers_and_restarts() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    let broker = MockBroker::new();
    let one = router(pool.clone(), broker.clone()).await;
    let two = router(pool.clone(), broker.clone()).await;

    let seal = SealId::from(B256::repeat_byte(0x21));
    let create = signed_request(&OWNER, message("create", "", "nonce-create-one"));
    let placed = one.create(seal, &create, None).await.unwrap();
    assert_eq!(placed.id, "placed-1");
    assert_eq!(creates_at(&broker), 1);
    let again = two.create(seal, &create, None).await.unwrap_err();
    assert!(used_already(&again), "{again}");
    assert_eq!(creates_at(&broker), 1);

    let start = signed_request(
        &OWNER,
        message("start", "placed-1", "nonce-start-one"),
    );
    one.start(seal, &start).await.unwrap();
    let restart = two.start(seal, &start).await.unwrap_err();
    assert!(used_already(&restart), "{restart}");
    assert_eq!(
        broker
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| matches!(c, BrokerCall::Start(_)))
            .count(),
        1
    );

    let seal_two = SealId::from(B256::repeat_byte(0x22));
    let at_once = signed_request(&OWNER, message("create", "", "nonce-at-once"));
    let (a, b) = tokio::join!(
        one.create(seal_two, &at_once, None),
        two.create(seal_two, &at_once, None),
    );
    assert_eq!(creates_at(&broker), 2, "exactly one more create, not two");
    assert!(a.is_err() ^ b.is_err(), "one of the two is refused: {a:?} {b:?}");
    if let Some(error) = a.as_ref().err().or_else(|| b.as_ref().err()) {
        assert!(used_already(error), "{error}");
    }
}
