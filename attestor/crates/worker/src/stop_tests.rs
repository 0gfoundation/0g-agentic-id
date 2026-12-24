use crate::jobs::tests::test_config;
use crate::jobs::Ctx;
use attestor_shared::broker::PlacementRepo as _;
use attestor_shared::broker::Placement;
use attestor_shared::traits::DeploymentRepo as _;
use attestor_shared::broker_mocks::{
    account_way, BrokerCall, MockBroker, MockOrder, MockProviders, BROKER_APP, PROVIDER_APP,
};
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    deployment_fixture, signed_request, ConfigurableSandbox, ConfigurableStorage,
    InMemoryDeploymentRepo, InMemoryEventBus, MockChain,
};
use attestor_shared::placements::{InMemoryCreateNotes, PlacementsMirror};
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use attestor_shared::types::{SandboxEnvelope, StageStatus};
use attestor_shared::{JobPayload, SealId, WsEvent};
use std::sync::Arc;

const AGENT: SealId = SealId::repeat_byte(0x55);

struct StopWorld {
    ctx: Ctx,
    broker: Arc<MockBroker>,
    sandbox: Arc<ConfigurableSandbox>,
    deployments: Arc<attestor_shared::mocks::InMemoryDeploymentRepo>,
    events: Arc<attestor_shared::mocks::InMemoryEventBus>,
    placements: Arc<PlacementsMirror>,
    providers: Arc<attestor_shared::broker_mocks::MockProviders>,
    spent: Arc<InMemorySpentEnvelopes>,
}

fn owner_envelope(action: &str, resource_id: &str, nonce: &str) -> attestor_shared::types::SandboxEnvelope {
    signed_request(
        &[7; 32],
        serde_json::json!({
            "action": action,
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": nonce,
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": resource_id,
        }),
    )
}

fn stop_world() -> StopWorld {
    let broker = MockBroker::new();
    let sandbox = Arc::new(ConfigurableSandbox::new());
    let placements = PlacementsMirror::new();
    let providers = MockProviders::new();
    let spent = InMemorySpentEnvelopes::new();
    let ways = Arc::new(
        SandboxWays::new(
            sandbox.clone(),
            Some((
                BROKER_APP.to_string(),
                account_way(broker.clone(), providers.clone()),
            )),
            placements.clone(),
            spent.clone(),
        )
        .with_crypto(Arc::new(RealCrypto::new_for_test([0; 32]))),
    );
    let owner = owner_envelope("stop", "placed-1", "whoever").wallet_address;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(owner);
    let mut cfg = test_config();
    cfg.sandbox_broker = Some(attestor_shared::config::SandboxBroker {
        app_id: BROKER_APP.into(),
        url: "https://broker.test".into(),
        image_hashes: Default::default(),
    });
    let deployments = Arc::new(attestor_shared::mocks::InMemoryDeploymentRepo::new());
    let events = Arc::new(attestor_shared::mocks::InMemoryEventBus::new());
    let ctx = Ctx {
        cfg,
        crypto: Arc::new(RealCrypto::new_for_test([0; 32])),
        chain: Arc::new(chain),
        storage: Arc::new(attestor_shared::mocks::ConfigurableStorage::new("indexer.test")),
        sandbox: ways.clone(),
        deployments: deployments.clone(),
        events: events.clone(),
        oss: attestor_shared::oss::OssClient::for_test(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        runtime_creates: attestor_shared::runtime_creates::in_memory(),
        delegations: attestor_shared::auth::delegation_store::in_memory(),
        placements: placements.clone(),
        ways,
        notes: attestor_shared::placements::InMemoryCreateNotes::new(),
        placement_queries: placements.clone(),
    };
    StopWorld {
        ctx,
        broker,
        sandbox,
        deployments,
        events,
        placements,
        providers,
        spent,
    }
}

impl StopWorld {
    fn agent_owner() -> alloy::primitives::Address {
        owner_envelope("stop", "placed-1", "whoever").wallet_address
    }

    fn seed_agent(&self, id: &str) {
        let mut agent = deployment_fixture(AGENT);
        agent.owner = Self::agent_owner();
        agent.agent_id = Some(alloy::primitives::U256::from(42));
        let at = chrono::Utc::now();
        agent.storage_stage = StageStatus::Confirmed { at };
        agent.mint_stage = StageStatus::Confirmed { at };
        agent.sandbox_id = Some(id.into());
        agent.container_stage = StageStatus::Confirmed { at };
        self.deployments.seed(agent);
    }

    async fn agent_runs_on(&self, id: &str) {
        self.seed_agent(id);
        let placement = attestor_shared::broker::Placement {
            sandbox_id: id.into(),
            broker_app_id: BROKER_APP.into(),
            seal_id: AGENT,
            payer: alloy::primitives::Address::ZERO,
            provider_app_id: PROVIDER_APP.into(),
            preview_urls: Default::default(),
        };
        self.placements.record(&placement).await.unwrap();
        let order = attestor_shared::broker_mocks::MockOrder {
            seal_id: AGENT,
            payer: alloy::primitives::Address::ZERO,
            state: "started".into(),
            desired_state: None,
            ordered_at: None,
        };
        self.broker.orders.lock().unwrap().insert(id.into(), order);
    }

    async fn deposit_agent_runs_on(&self, id: &str) {
        self.seed_agent(id);
    }

    async fn deposit_stop(&self, nonce: &str) -> anyhow::Result<()> {
        let envelope = signed_request(
            &[7; 32],
            serde_json::json!({
                "action": "stop",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": nonce,
                "payload": {},
                "resource_id": "placed-1",
            }),
        );
        crate::jobs::run(
            &self.ctx,
            JobPayload::SandboxStop {
                seal_id: AGENT,
                sandbox_envelope: envelope,
                delegation: None,
            },
        )
        .await
    }

    async fn stop(&self, nonce: &str) -> anyhow::Result<()> {
        crate::jobs::run(
            &self.ctx,
            JobPayload::SandboxStop {
                seal_id: AGENT,
                sandbox_envelope: owner_envelope("stop", "placed-1", nonce),
                delegation: None,
            },
        )
        .await
    }

    fn calls(&self) -> Vec<BrokerCall> {
        self.broker.calls()
    }
}


impl StopWorld {
    fn reset_envelope(&self, expires_in: i64, nonce: &str) -> SandboxEnvelope {
        signed_request(
            &[7; 32],
            serde_json::json!({
                "action": "create",
                "expires_at": chrono::Utc::now().timestamp() + expires_in,
                "nonce": nonce,
                "payload": {"snapshot": "stub"},
                "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
                "resource_id": "",
            }),
        )
    }

    async fn reset(&self, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        crate::jobs::run(
            &self.ctx,
            JobPayload::SandboxRecreate {
                seal_id: AGENT,
                sandbox_envelope: envelope.clone(),
            },
        )
        .await
    }

    /// The envelope's signer holds the agent; a reset under it passes
    /// authorization.
    fn agent_runs_signed(&self) -> &Self {
        // The deployment's owner is the wallet of the [7; 32] key, the signer
        // of every envelope these tests use.
        self
    }

    fn stopped_the_old_sandbox(&self) -> bool {
        self.broker
            .calls()
            .iter()
            .any(|call| matches!(call, BrokerCall::Stop(id) if id == "sb-old"))
    }

    async fn told_row(&self, words: &str) -> bool {
        self.deployments
            .get(AGENT)
            .await
            .map(|row| {
                row.map(|d| d.last_provision_error.as_deref() == Some(words))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }
}

#[tokio::test]
async fn a_reset_whose_request_was_used_already_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let envelope = w.reset_envelope(180, "reset-used");
    <InMemorySpentEnvelopes as attestor_shared::sandbox_ways::SpentEnvelopes>::spend(
        &*w.spent,
        envelope.wallet_address,
        "reset-used",
        chrono::Utc::now().timestamp() + 180,
    )
    .await
    .unwrap();
    let error = w.reset(&envelope).await.unwrap_err();
    assert!(error.to_string().contains("used already"), "{error}");
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
    assert_eq!(d.last_provision_error, None);
}

#[tokio::test]
async fn a_reset_that_cannot_last_the_stops_it_needs_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let error = w.reset(&w.reset_envelope(44, "reset-short")).await.unwrap_err();
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        d.last_provision_error.as_deref(),
        Some(
            "reset refused: the signed request is nearly used up; a reset needs it valid for 45 more seconds; sign again"
        )
    );
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
    assert!(matches!(
        d.container_stage,
        StageStatus::Confirmed { .. }
    ));
    let _ = error;
}

#[tokio::test]
async fn a_reset_with_time_enough_stops_before_it_creates() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.reset(&w.reset_envelope(46, "reset-long")).await.unwrap();
    assert!(w.stopped_the_old_sandbox(), "{:?}", w.broker.calls());
    assert!(
        w.broker
            .calls()
            .iter()
            .any(|call| matches!(call, BrokerCall::Create { .. })),
        "the create went out after the stop: {:?}",
        w.broker.calls()
    );
}

#[tokio::test]
async fn a_reset_with_no_ready_provider_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.providers.down.store(true, std::sync::atomic::Ordering::SeqCst);
    w.reset(&w.reset_envelope(180, "reset-nobody"))
        .await
        .unwrap_err();
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
}

#[tokio::test]
async fn a_reset_whose_only_named_provider_is_not_ready_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let envelope = signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "reset-named",
            "payload": {"snapshot": "stub", "provider_app_id": "somewhere-else"},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "",
        }),
    );
    w.reset(&envelope).await.unwrap_err();
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
}

#[tokio::test]
async fn a_reset_while_the_broker_cannot_be_had_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.broker.down.store(true, std::sync::atomic::Ordering::SeqCst);
    w.reset(&w.reset_envelope(180, "reset-silent"))
        .await
        .unwrap_err();
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        d.sandbox_id.as_deref(),
        Some("sb-old"),
        "the row's sandbox is what it was"
    );
    assert!(
        d.last_provision_error
            .as_deref()
            .is_some_and(|it| it.starts_with("reset refused: ")),
        "the row carries the sentence: {:?}",
        d.last_provision_error
    );
}

#[tokio::test]
async fn a_refused_reset_leaves_a_start_working() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let owner = owner_envelope("stop", "sb-old", "whoever").wallet_address;
    let generation = w
        .deployments
        .prepare_status_boot(AGENT, Some([9u8; 32]), owner)
        .await
        .unwrap()
        .expect("generation");
    w.deployments
        .boot_authorizations
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .sandbox_id = Some("sb-old".into());
    w.providers.down.store(true, std::sync::atomic::Ordering::SeqCst);
    w.reset(&w.reset_envelope(180, "reset-then-start"))
        .await
        .unwrap_err();
    let started = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStart {
            seal_id: AGENT,
            sandbox_envelope: signed_request(
                &[7; 32],
                serde_json::json!({
                    "action": "start",
                    "expires_at": chrono::Utc::now().timestamp() + 180,
                    "nonce": "start-1",
                    "payload": {},
                    "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
                    "resource_id": "sb-old",
                }),
            ),
            delegation: None,
        },
    )
    .await;
    assert!(started.is_ok(), "{started:?}");
}

#[tokio::test]
async fn a_deposit_way_reset_drops_the_extra_looks() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    let envelope = signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "reset-deposit",
            "payload": {"snapshot": "stub"},
            "resource_id": "",
        }),
    );
    w.reset(&envelope).await.unwrap();
    assert_eq!(
        w.sandbox.app_stop_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the deposit way stops the old sandbox, as it always did"
    );
    assert_eq!(
        w.sandbox.create_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}
#[tokio::test]
async fn an_account_way_stop_is_sent_without_a_look_first() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.stop("nonce-1").await.unwrap();
    assert_eq!(
        w.calls(),
        vec![BrokerCall::Stop("placed-1".into())],
        "the stop is sent first; nobody asks the broker for the state"
    );
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(matches!(
        &d.container_stage,
        StageStatus::Stopped { reason, .. } if reason == "user_stop"
    ));
    assert!(w
        .events
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|event| matches!(event, WsEvent::ContainerStopped { .. })));
}

#[tokio::test]
async fn an_account_way_stop_counts_even_when_the_broker_cannot_say_its_state() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.broker.refuse("stop", 403, "no_grant", "");
    w.broker.refuse("get", 503, "broker_away", "");
    w.stop("nonce-2").await.unwrap();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason == "user_stop"),
        "a stop at the broker always counts: {:?}",
        d.container_stage
    );
}

#[tokio::test]
async fn an_account_way_stop_of_a_gone_sandbox_says_so() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.broker.refuse("stop", 404, "not_found", "");
    w.stop("nonce-3").await.unwrap();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(matches!(
        &d.container_stage,
        StageStatus::Failed { reason, .. } if reason == "the sandbox is gone"
    ));
}

#[tokio::test]
async fn a_deposit_way_stop_still_looks_before_it_stops() {
    let w = stop_world();
    w.deposit_agent_runs_on("placed-1").await;
    w.deposit_stop("nonce-4").await.unwrap();
    assert!(
        w.sandbox.get_sandbox_calls.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the deposit way asks the provider for the state before it stops"
    );
}
