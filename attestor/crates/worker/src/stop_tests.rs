use crate::jobs::tests::test_config;
use crate::jobs::Ctx;
use attestor_shared::broker::PlacementRepo as _;
use attestor_shared::traits::DeploymentRepo as _;
use attestor_shared::broker_mocks::{
    account_way, offer, BrokerCall, MockBroker, MockProviders, BROKER_APP, PROVIDER_APP,
};
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{deployment_fixture, signed_request, ConfigurableSandbox};
use attestor_shared::placements::PlacementsMirror;
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use attestor_shared::types::{SandboxEnvelope, StageStatus};
use attestor_shared::{JobPayload, SealId, WsEvent};
use std::sync::Arc;

mod last_word;
mod told;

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
    *providers.offers.lock().unwrap() = offer("stub", 15000);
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
        storage: Arc::new(attestor_shared::mocks::ConfigurableStorage::new()),
        first_data: attestor_shared::first_data::InMemoryFirstData::new(),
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
        let payer = Self::agent_owner();
        let placement = attestor_shared::broker::Placement {
            sandbox_id: id.into(),
            broker_app_id: BROKER_APP.into(),
            seal_id: AGENT,
            payer,
            provider_app_id: PROVIDER_APP.into(),
            preview_urls: Default::default(),
            hourly_micros: None,
            stopped_hourly_micros: None,
        };
        self.placements.record(&placement).await.unwrap();
        let order = attestor_shared::broker_mocks::MockOrder {
            seal_id: AGENT,
            payer,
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
                "payload": {"snapshot": "stub", "max_hourly_micros": 20000},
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

    fn stopped_the_old_sandbox(&self) -> bool {
        self.broker
            .calls()
            .iter()
            .any(|call| matches!(call, BrokerCall::Stop(id) if id == "sb-old"))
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
async fn a_reset_that_nobody_would_take_at_the_signed_price_stops_nothing() {
    const DEARER: &str =
        "the price has risen above the highest you signed for; look at it again and sign";
    const NOBODY: &str =
        "no sandbox provider offers what this agent needs at the moment; try again later";
    for (offers, refused) in [
        (offer("stub", 20000), None),
        (offer("stub", 20001), Some(DEARER)),
        (offer("another-image", 15000), Some(NOBODY)),
        (vec![], Some(NOBODY)),
    ] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        *w.providers.offers.lock().unwrap() = offers;
        let done = w.reset(&w.reset_envelope(180, "reset-price")).await;
        assert_eq!(done.is_err(), refused.is_some(), "{refused:?}: {done:?}");
        assert_eq!(w.stopped_the_old_sandbox(), refused.is_none(), "{refused:?}");
        let d = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_error,
            refused.map(|words| format!("reset refused: {words}"))
        );
        assert_eq!(d.sandbox_id.as_deref() == Some("sb-old"), refused.is_some());
    }
}

#[tokio::test]
async fn a_reset_with_no_ready_provider_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.providers
        .no_reports
        .lock()
        .unwrap()
        .insert(PROVIDER_APP.into());
    w.reset(&w.reset_envelope(180, "reset-nobody"))
        .await
        .unwrap_err();
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
    assert_eq!(
        d.last_provision_error.as_deref(),
        Some("reset refused: no sandbox provider offers what this agent needs at the moment; try again later")
    );
    assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));
}

#[tokio::test]
async fn a_reset_while_nobody_knows_the_providers_stops_nothing() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.providers.down.store(true, std::sync::atomic::Ordering::SeqCst);
    w.reset(&w.reset_envelope(180, "reset-unknown"))
        .await
        .unwrap_err();
    assert!(!w.stopped_the_old_sandbox());
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
    assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));
    assert_eq!(
        d.last_provision_error.as_deref(),
        Some("reset refused: the sandbox broker is not available right now; try again")
    );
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
            "payload": {"snapshot": "stub", "provider_app_id": "somewhere-else", "max_hourly_micros": 20000},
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
    assert_eq!(
        d.last_provision_error.as_deref(),
        Some("reset refused: the sandbox broker is not available right now; try again")
    );
}

#[tokio::test]
async fn while_nobody_can_verify_the_broker_a_stop_ends_the_agent_and_nothing_is_ordered() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.broker.unverified.store(true, std::sync::atomic::Ordering::SeqCst);
    w.reset(&w.reset_envelope(180, "reset-unverified"))
        .await
        .unwrap_err();
    assert_eq!(w.calls(), [], "the agent runs on");
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("placed-1"));
    assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));

    w.stop("stop-unverified").await.unwrap();
    assert_eq!(w.calls(), [BrokerCall::Stop("placed-1".into())]);
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason == "user_stop"),
        "{:?} {:?}",
        d.container_stage,
        d.last_provision_error
    );
}

#[tokio::test]
async fn a_refused_reset_leaves_a_start_working() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let owner = owner_envelope("stop", "sb-old", "whoever").wallet_address;
    w.deployments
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
    // A deposit envelope that would be too short for the account way's look:
    // the deposit way asks nothing of it.
    let envelope = signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + 44,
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
    assert!(
        w.broker.calls().is_empty(),
        "a deposit reset asks the broker nothing: {:?}",
        w.broker.calls()
    );
}

impl StopWorld {
    /// The old sandbox holds the agent's boot ticket, as a 0.4 create left
    /// it.
    async fn boot_holds(&self, id: &str) -> i64 {
        let owner = owner_envelope("stop", id, "whoever").wallet_address;
        let generation = self
            .deployments
            .prepare_status_boot(AGENT, Some([9u8; 32]), owner)
            .await
            .unwrap()
            .expect("generation");
        self.deployments
            .boot_authorizations
            .lock()
            .unwrap()
            .get_mut(&AGENT)
            .unwrap()
            .sandbox_id = Some(id.into());
        generation
    }

    fn boot(&self) -> Option<attestor_shared::auth::status::BootAuthorization> {
        self.deployments
            .boot_authorizations
            .lock()
            .unwrap()
            .get(&AGENT)
            .cloned()
    }

    async fn start_the_old_sandbox(&self, nonce: &str) -> anyhow::Result<()> {
        crate::jobs::run(
            &self.ctx,
            JobPayload::SandboxStart {
                seal_id: AGENT,
                sandbox_envelope: owner_envelope("start", "sb-old", nonce),
                delegation: None,
            },
        )
        .await
    }
}

fn given_back_reason(d: &attestor_shared::types::Deployment) -> Option<&str> {
    d.last_provision_error.as_deref()
}

#[tokio::test]
async fn a_reset_nobody_took_gives_the_old_sandbox_back() {
    for (status, code) in [
        (400u16, "bad_request"),
        (409, "no_provider"),
        (403, "verdict"),
        (503, "create_failed"),
        (503, "account_unavailable"),
        (503, "registry_unavailable"),
    ] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        w.broker.refuse("create", status, code, "whatever");
        let error = w.reset(&w.reset_envelope(180, "give-back")).await;
        assert!(error.is_err(), "{} {code}: the job fails", status);
        let d = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert!(
            matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason.starts_with("reset refused: ")),
            "{} {code}: the old sandbox is given back: {:?}",
            status,
            d.container_stage
        );
        let reason = given_back_reason(&d).unwrap_or_default();
        assert!(reason.starts_with("reset refused: "), "{} {code}: {reason}", status);
        let boot = w.boot().unwrap();
        assert!(
            boot.holds_current_ticket(Some("sb-old")),
            "{} {code}: the ticket counts for the old sandbox again",
            status
        );
        assert!(!boot.enabled);
        w.start_the_old_sandbox("start-after").await.unwrap();
        let d = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "{} {code}: the start brings the old sandbox back: {:?}",
            status,
            d.container_stage
        );
        assert!(w.boot().unwrap().enabled, "{} {code}", status);
    }
}

#[tokio::test]
async fn a_reset_whose_outcome_is_unknown_fails_as_it_does_today() {
    for (status, code) in [
        (504u16, "create_unanswered"),
        (502, "provider_unreachable"),
        (503, ""),
    ] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        w.broker.refuse("create", status, code, "");
        let outcome = w.reset(&w.reset_envelope(180, "unknown-outcome")).await;
        let d = w.deployments.get(AGENT).await.unwrap().unwrap();
        let _ = outcome;
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "{status}: nothing may be given back: {:?}",
            d.container_stage
        );
        assert!(
            !w.boot().unwrap().holds_current_ticket(Some("sb-old")),
            "{status}: a start must not be able to resume the old sandbox"
        );
        let started = w.start_the_old_sandbox("start-refused").await;
        assert!(started.is_err(), "{status}");
    }
    // No answer at all.
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.broker
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(|call| {
            if matches!(call, BrokerCall::Create { .. }) {
                anyhow::bail!("sandbox broker create: no answer")
            }
            Ok(())
        }));
    w.reset(&w.reset_envelope(180, "no-answer"))
        .await
        .unwrap_err();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(matches!(d.container_stage, StageStatus::Failed { .. }));
}

/// Between the look before a reset and its create lie the stops, some
/// seconds. What goes wrong then before the request leaves has made no
/// sandbox either.
#[tokio::test]
async fn a_reset_that_could_not_be_sent_gives_the_old_sandbox_back() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let providers = w.providers.clone();
    w.broker
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if matches!(call, BrokerCall::Stop(_)) {
                providers
                    .down
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }));
    w.reset(&w.reset_envelope(180, "never-left"))
        .await
        .unwrap_err();
    assert!(w.stopped_the_old_sandbox());
    assert!(
        !w.calls()
            .iter()
            .any(|call| matches!(call, BrokerCall::Create { .. })),
        "nothing was asked for: {:?}",
        w.calls()
    );
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(&d.container_stage, StageStatus::Stopped { reason, .. }
            if reason == "reset refused: the sandbox broker is not available right now; try again"),
        "{:?}",
        d.container_stage
    );
    w.providers
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    w.start_the_old_sandbox("start-after").await.unwrap();
}

#[tokio::test]
async fn a_reset_of_a_sold_agent_gives_nothing_back() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let generation = w.boot_holds("sb-old").await;
    w.deployments
        .boot_authorizations
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = Some(alloy::primitives::Address::repeat_byte(0x77));
    w.broker.refuse("create", 400, "bad_request", "");
    let _ = generation;
    w.reset(&w.reset_envelope(180, "sold")).await.unwrap_err();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(d.container_stage, StageStatus::Failed { .. }),
        "the row belongs to somebody else now: {:?}",
        d.container_stage
    );
}

#[tokio::test]
async fn a_reset_under_a_later_reset_gives_nothing_back() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    {
        let auths = w.deployments.clone();
        w.broker
            .meanwhile
            .lock()
            .unwrap()
            .replace(Box::new(move |call| {
                if matches!(call, BrokerCall::Create { .. }) {
                    let mut auths = auths.boot_authorizations.lock().unwrap();
                    let boot = auths.get_mut(&AGENT).unwrap();
                    boot.generation += 1;
                }
                Ok(())
            }));
    }
    w.broker.refuse("create", 400, "bad_request", "");
    let _ = w.reset(&w.reset_envelope(180, "second-reset")).await;
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        !matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason.starts_with("reset refused: ")),
        "a newer boot owns the row, nothing is given back: {:?}",
        d.container_stage
    );
    assert!(
        !w.boot().unwrap().holds_current_ticket(Some("sb-old")),
        "the old ticket must not count again: the row belongs to a newer reset"
    );
}

#[tokio::test]
async fn a_reset_whose_old_sandbox_is_gone_or_broken_fails_as_it_does_today() {
    for left_behind in [None, Some("build_failed")] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let broker = w.broker.clone();
        w.broker
            .meanwhile
            .lock()
            .unwrap()
            .replace(Box::new(move |call| {
                if matches!(call, BrokerCall::Create { .. }) {
                    let mut orders = broker.orders.lock().unwrap();
                    match left_behind {
                        None => drop(orders.remove("sb-old")),
                        Some(state) => orders.get_mut("sb-old").unwrap().state = state.into(),
                    }
                }
                Ok(())
            }));
        w.broker.refuse("create", 400, "bad_request", "");
        w.reset(&w.reset_envelope(180, "old-gone"))
            .await
            .unwrap_err();
        let d = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "{left_behind:?}: there is nothing to give back: {:?}",
            d.container_stage
        );
    }
}

/// Nothing took its place, and a start can still bring it back.
#[tokio::test]
async fn a_reset_that_nobody_takes_gives_a_crashed_sandbox_back() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let broker = w.broker.clone();
    w.broker
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if matches!(call, BrokerCall::Create { .. }) {
                broker.orders.lock().unwrap().get_mut("sb-old").unwrap().state = "error".into();
            }
            Ok(())
        }));
    w.broker.refuse("create", 400, "bad_request", "");
    let _ = w.reset(&w.reset_envelope(180, "old-crashed")).await;
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason.starts_with("reset refused: ")),
        "{:?}",
        d.container_stage
    );
    assert!(w.boot().unwrap().holds_current_ticket(Some("sb-old")));
}

/// After a create nobody answered, the old sandbox's ticket is void for
/// good. A second reset that nobody takes must not pass a sandbox off as
/// ready to start whose ticket the boot does not hold.
#[tokio::test]
async fn a_second_reset_gives_nothing_back_after_an_unknown_first_one() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.broker.refuse("create", 504, "create_unanswered", "");
    let _ = w.reset(&w.reset_envelope(180, "first")).await;
    w.broker.refuse("create", 400, "bad_request", "");
    w.reset(&w.reset_envelope(180, "second")).await.unwrap_err();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(d.container_stage, StageStatus::Failed { .. }),
        "{:?}",
        d.container_stage
    );
    assert!(!w.boot().unwrap().holds_current_ticket(Some("sb-old")));
}

/// Whoever of owner and operators had started the old sandbox, it comes back
/// as theirs, but only as long as the agent has the same owner.
#[tokio::test]
async fn a_boot_goes_back_as_it_was_and_only_for_the_same_owner() {
    use alloy::primitives::Address;
    let owner = StopWorld::agent_owner();
    let operator = Some((Address::repeat_byte(0x66), 3));
    for (booted_by, owner_now, given) in [
        (None, owner, true),
        (operator, owner, true),
        (None, Address::repeat_byte(0x67), false),
        (operator, Address::repeat_byte(0x67), false),
    ] {
        let case = format!("booted by {booted_by:?}, owner now {owner_now}");
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let mut old = w.boot().unwrap();
        old.operator = booted_by.map(|(who, _)| who);
        old.operator_version = booted_by.map(|(_, version)| version);
        let failed = w
            .deployments
            .prepare_status_boot(AGENT, Some([8u8; 32]), owner)
            .await
            .unwrap()
            .expect("generation");
        let said = crate::jobs::give_back_the_boot(
            &w.ctx,
            AGENT,
            failed,
            Some(&old),
            Some("sb-old"),
            owner_now,
            "nobody took it",
        )
        .await
        .unwrap();
        assert_eq!(said.is_some(), given, "{case}");
        let boot = w.boot().unwrap();
        assert_eq!(boot.holds_current_ticket(Some("sb-old")), given, "{case}");
        assert_eq!(
            boot.operator.zip(boot.operator_version) == booted_by,
            given || booted_by.is_none(),
            "{case}"
        );
    }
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
async fn an_account_way_stop_the_broker_took_on_counts_without_a_look_at_the_state() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.broker.refuse("get", 503, "broker_away", "");
    w.stop("nonce-2").await.unwrap();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason == "user_stop"),
        "{:?}",
        d.container_stage
    );
}

#[tokio::test]
async fn an_account_way_stop_nobody_took_on_is_not_told_as_done() {
    for (status, code) in [(403, "payer_moved"), (503, "account_unavailable")] {
        let w = stop_world();
        w.agent_runs_on("placed-1").await;
        w.broker.refuse("stop", status, code, "");
        w.broker.refuse("get", 503, "broker_away", "");

        assert!(w.stop("nonce-5").await.is_err(), "{code}");

        let d = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert!(
            matches!(&d.container_stage, StageStatus::Confirmed { .. }),
            "{code}: it may run on and cost money, and the row says {:?}",
            d.container_stage
        );
        let words = d.last_provision_error.unwrap_or_default();
        assert!(words.starts_with("stop refused: "), "{code}: {words:?}");
    }
}

#[tokio::test]
async fn an_account_way_stop_of_a_gone_sandbox_says_so() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.broker.orders.lock().unwrap().clear();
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
