use crate::jobs::tests::test_config;
use attestor_shared::broker_mocks::{
    account_way, BrokerCall, MockBroker, MockProviders, BROKER_APP, BROKER_SIGNER,
};
use attestor_shared::config::SandboxBroker;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    signed_request, ConfigurableChain, ConfigurableSandbox, ConfigurableStorage,
    InMemoryDeploymentRepo, InMemoryEventBus,
};
use attestor_shared::placements::PlacementsMirror;
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use attestor_shared::SandboxEnvelope;
use attestor_shared::SealId;
use std::sync::Arc;

const PRICE_UNNAMED: &str =
    "the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again";

fn create_envelope(payload: serde_json::Value) -> SandboxEnvelope {
    signed_request(
        &[0x11; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "n-price",
            "payload": payload,
            "provider": format!("{BROKER_SIGNER:#x}"),
            "resource_id": "",
        }),
    )
}

struct World {
    ctx: crate::jobs::Ctx,
    broker: Arc<MockBroker>,
}

fn world() -> World {
    let broker = MockBroker::new();
    let placements = PlacementsMirror::new();
    let mut cfg = test_config();
    cfg.sandbox_broker = Some(SandboxBroker {
        app_id: BROKER_APP.into(),
        url: "https://broker.test".into(),
        image_hashes: Default::default(),
    });
    let ways = Arc::new(
        SandboxWays::new(
            Arc::new(ConfigurableSandbox::new()),
            Some((
                BROKER_APP.into(),
                account_way(broker.clone(), MockProviders::new()),
            )),
            placements.clone(),
            InMemorySpentEnvelopes::new(),
        )
        .with_crypto(Arc::new(RealCrypto::new_for_test([0; 32]))),
    );
    let ctx = crate::jobs::Ctx {
        cfg,
        crypto: Arc::new(RealCrypto::new_for_test([0; 32])),
        chain: Arc::new(ConfigurableChain::new()),
        storage: Arc::new(ConfigurableStorage::new()),
        first_data: attestor_shared::first_data::InMemoryFirstData::new(),
        sandbox: ways.clone(),
        deployments: Arc::new(InMemoryDeploymentRepo::new()),
        events: Arc::new(InMemoryEventBus::new()),
        oss: attestor_shared::oss::OssClient::for_test(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        runtime_creates: attestor_shared::runtime_creates::in_memory(),
        delegations: attestor_shared::auth::delegation_store::in_memory(),
        placements: placements.clone(),
        ways,
        notes: attestor_shared::placements::InMemoryCreateNotes::new(),
        placement_queries: placements,
    };
    World { ctx, broker }
}

#[tokio::test]
async fn a_create_the_worker_sends_without_a_price_is_refused_before_it_is_sent() {
    let w = world();
    for bad in [
        serde_json::json!({"snapshot": "0g-test-sealed"}),
        serde_json::json!({"snapshot": "0g-test-sealed", "max_hourly_micros": 0}),
        serde_json::json!({"snapshot": "0g-test-sealed", "max_hourly_micros": -1}),
        serde_json::json!({"snapshot": "0g-test-sealed", "max_hourly_micros": 1.5}),
        serde_json::json!({"snapshot": "0g-test-sealed", "max_hourly_micros": "100"}),
        serde_json::json!({"snapshot": "0g-test-sealed", "max_hourly_micros": 9007199254740992u64}),
    ] {
        let envelope = create_envelope(bad.clone());
        let error = w
            .ctx
            .sandbox
            .create(SealId::repeat_byte(2), &envelope, Some("ticket"))
            .await
            .unwrap_err();
        let refused = error
            .downcast_ref::<attestor_shared::sandbox::SandboxError>()
            .expect("a SandboxError that was not sent");
        assert_eq!(refused.status, None, "{bad}: {refused:?}");
        assert_eq!(refused.message, PRICE_UNNAMED, "{bad}");
        assert!(w.broker.calls().is_empty(), "{bad}: nothing was sent");
        let (transient, reason) =
            crate::jobs::create_failure_reason(&error, "reset the agent to start it", "sandbox create");
        assert!(!transient, "{bad}: the owner signs again, no retry");
        assert!(reason.contains(PRICE_UNNAMED), "{bad}: {reason}");
        assert!(!reason.contains("does not answer"), "{bad}: {reason}");
    }
}

#[tokio::test]
async fn a_create_the_worker_sends_with_a_price_keeps_the_prices_in_the_placement() {
    let w = world();
    *w.broker.hourly_micros.lock().unwrap() = Some(10800);
    *w.broker.stopped_hourly_micros.lock().unwrap() = Some(200);
    let envelope = create_envelope(serde_json::json!({
        "snapshot": "0g-test-sealed",
        "max_hourly_micros": 20000
    }));
    let made = w
        .ctx
        .sandbox
        .create(SealId::repeat_byte(2), &envelope, Some("ticket"))
        .await
        .unwrap();
    match w.broker.calls().first() {
        Some(BrokerCall::Create { body, .. }) => {
            assert_eq!(body["max_hourly_micros"], serde_json::json!(20000));
        }
        other => panic!("no create was sent: {other:?}"),
    }
    let placement = w.ctx.placements.get(&made.id).await.unwrap().unwrap();
    assert_eq!(placement.hourly_micros, Some(10800));
    assert_eq!(placement.stopped_hourly_micros, Some(200));
}
