use super::*;
use crate::jobs::tests::test_config;
use async_trait::async_trait;
use attestor_shared::broker::{Placement, PlacementRepo as _};
use attestor_shared::broker_mocks::{
    account_way, BrokerCall, MockBroker, MockOrder, MockProviders, BROKER_APP, PROVIDER_APP,
};
use attestor_shared::config::SandboxBroker;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    deployment_fixture, ConfigurableChain, ConfigurableSandbox, ConfigurableStorage,
    InMemoryDeploymentRepo, InMemoryEventBus,
};
use attestor_shared::placements::{
    CreateNotes as _, InMemoryCreateNotes, PlacementsMirror, PlacementsQuery,
};
use attestor_shared::runtime_creates::{PendingRuntimeCreate, RuntimeCreateRepo};
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use attestor_shared::types::StageStatus;
use attestor_shared::SealId;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

const ALICE: Address = Address::repeat_byte(0x11);
const BOB: Address = Address::repeat_byte(0x22);
const AGENT: SealId = SealId::repeat_byte(0x33);
const OTHER_AGENT: SealId = SealId::repeat_byte(0x44);

struct World {
    ctx: Ctx,
    broker: Arc<MockBroker>,
    notes: Arc<InMemoryCreateNotes>,
    placements: Arc<PlacementsMirror>,
    deployments: Arc<InMemoryDeploymentRepo>,
    /// The clock of the notes' store.
    clock: Arc<AtomicI64>,
    passes: Passes,
}

fn world() -> World {
    let broker = MockBroker::new();
    let deployments = Arc::new(InMemoryDeploymentRepo::new());
    let placements = PlacementsMirror::new();
    let clock = Arc::new(AtomicI64::new(1_000_000_000));
    let notes = InMemoryCreateNotes::with_now({
        let clock = clock.clone();
        move || clock.load(Ordering::SeqCst)
    });
    let mut cfg = test_config();
    cfg.sandbox_broker = Some(SandboxBroker {
        app_id: BROKER_APP.into(),
        url: "https://broker.test".into(),
        image_hashes: Default::default(),
    });
    let ways = Arc::new(SandboxWays::new(
        Arc::new(ConfigurableSandbox::new()),
        Some((
            BROKER_APP.into(),
            account_way(broker.clone(), MockProviders::new()),
        )),
        placements.clone(),
        InMemorySpentEnvelopes::new(),
    ));
    let ctx = Ctx {
        cfg,
        crypto: Arc::new(RealCrypto::new_for_test([0; 32])),
        chain: Arc::new(ConfigurableChain::new()),
        storage: Arc::new(ConfigurableStorage::new("indexer.test")),
        sandbox: ways.clone(),
        deployments: deployments.clone(),
        events: Arc::new(InMemoryEventBus::new()),
        oss: attestor_shared::oss::OssClient::for_test(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        runtime_creates: attestor_shared::runtime_creates::in_memory(),
        delegations: attestor_shared::auth::delegation_store::in_memory(),
        placements: placements.clone(),
        ways,
        notes: notes.clone(),
        placement_queries: placements.clone(),
    };
    World {
        ctx,
        broker,
        notes,
        placements,
        deployments,
        clock,
        passes: Passes::default(),
    }
}

impl World {
    async fn noted(&self, seal: SealId, payer: Address) {
        self.notes.note(BROKER_APP, seal, payer).await.unwrap();
    }

    /// The broker has a running order nobody here has written down.
    fn ordered(&self, id: &str, seal: SealId, payer: Address) {
        let order = MockOrder {
            seal_id: seal,
            payer,
            state: "started".into(),
            desired_state: None,
        };
        self.broker.orders.lock().unwrap().insert(id.into(), order);
    }

    async fn placed(&self, id: &str, seal: SealId, payer: Address) {
        self.ordered(id, seal, payer);
        let placement = Placement {
            sandbox_id: id.into(),
            broker_app_id: BROKER_APP.into(),
            seal_id: seal,
            payer,
            provider_app_id: PROVIDER_APP.into(),
            preview_urls: Default::default(),
        };
        self.placements.record(&placement).await.unwrap();
    }

    fn agent_uses(&self, seal: SealId, id: &str, stage: StageStatus) {
        let mut agent = deployment_fixture(seal);
        agent.sandbox_id = Some(id.into());
        agent.container_stage = stage;
        self.deployments.seed(agent);
    }

    fn agent_runs(&self, seal: SealId, id: &str) {
        let at = chrono::Utc::now();
        self.agent_uses(seal, id, StageStatus::Confirmed { at });
    }

    fn after(&self, secs: i64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    async fn pass(&mut self) {
        let way = self.ctx.ways.account().unwrap();
        self.passes.pass(&self.ctx, way, BROKER_APP).await;
    }

    fn deleted(&self) -> Vec<String> {
        let calls = self.broker.calls().into_iter();
        calls
            .filter_map(|call| match call {
                BrokerCall::Delete(id) => Some(id),
                _ => None,
            })
            .collect()
    }

    /// Whose sandboxes the broker was asked for since the last call of this.
    fn looked_at(&self) -> Vec<Address> {
        let calls = std::mem::take(&mut *self.broker.calls.lock().unwrap());
        calls
            .into_iter()
            .filter_map(|call| match call {
                BrokerCall::OrderedFor(payer) => Some(payer),
                _ => None,
            })
            .collect()
    }

    async fn notes_left(&self, payer: Address) -> usize {
        self.notes.notes_of(payer).await.unwrap().len()
    }

    /// What the broker does with a call before it answers it.
    fn meanwhile(&self, act: impl Fn(&BrokerCall) -> anyhow::Result<()> + Send + 'static) {
        *self.broker.meanwhile.lock().unwrap() = Some(Box::new(act));
    }
}

fn result(seal: SealId, id: &str) -> PendingRuntimeCreate {
    PendingRuntimeCreate {
        seal_id: seal,
        generation: 1,
        sandbox_id: id.into(),
        container_pubkey: None,
        owner: ALICE,
        actor: ALICE,
        operator_version: None,
        old_sandbox_id: None,
    }
}

#[tokio::test]
async fn the_sandbox_of_a_lost_answer_is_deleted_ten_minutes_later() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.ordered("lost", AGENT, ALICE);
    w.after(599);
    w.pass().await;
    assert!(w.deleted().is_empty(), "its answer may still come");
    assert_eq!(w.notes_left(ALICE).await, 1);
    w.after(1);
    w.pass().await;
    assert_eq!(w.deleted(), ["lost"]);
    assert_eq!(w.notes_left(ALICE).await, 0);
    w.looked_at();
    w.pass().await;
    assert!(w.looked_at().is_empty(), "nothing is left to look for");
}

#[tokio::test]
async fn a_sandbox_the_worker_never_gave_its_agent_is_deleted() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.placed("never-bound", AGENT, ALICE).await;
    w.deployments.seed(deployment_fixture(AGENT));
    w.after(600);
    w.pass().await;
    assert_eq!(w.deleted(), ["never-bound"]);
    assert_eq!(w.notes_left(ALICE).await, 0);
}

#[tokio::test]
async fn a_sandbox_its_agent_left_behind_is_found_without_a_note() {
    let mut w = world();
    w.placed("old", AGENT, ALICE).await;
    w.placed("new", AGENT, ALICE).await;
    w.placed("of-a-burned-agent", OTHER_AGENT, ALICE).await;
    w.agent_runs(AGENT, "new");
    w.pass().await;
    assert_eq!(w.deleted(), ["of-a-burned-agent", "old"]);
}

#[tokio::test]
async fn the_sandbox_an_agent_names_is_left_alone() {
    let at = chrono::Utc::now();
    let reason = "x".to_string();
    for stage in [
        StageStatus::Confirmed { at },
        StageStatus::NotStarted,
        StageStatus::Stopped {
            at,
            reason: reason.clone(),
        },
        StageStatus::Failed { at, reason },
    ] {
        let mut w = world();
        w.noted(AGENT, ALICE).await;
        w.placed("in-use", AGENT, ALICE).await;
        w.agent_uses(AGENT, "in-use", stage.clone());
        w.after(600);
        w.pass().await;
        assert!(w.deleted().is_empty(), "{stage:?}");
        assert_eq!(w.notes_left(ALICE).await, 0, "its create is settled");
    }
}

#[tokio::test]
async fn a_create_under_way_protects_every_sandbox_of_its_agent() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.noted(OTHER_AGENT, ALICE).await;
    w.ordered("first", AGENT, ALICE);
    w.ordered("of-the-other", OTHER_AGENT, ALICE);
    w.after(300);
    w.noted(AGENT, ALICE).await;
    w.ordered("second", AGENT, ALICE);
    w.after(300);
    w.pass().await;
    assert_eq!(w.deleted(), ["of-the-other"]);
    assert_eq!(w.notes_left(ALICE).await, 2, "both notes of this agent");
    w.after(300);
    w.pass().await;
    assert_eq!(w.deleted(), ["of-the-other", "first", "second"]);
    assert_eq!(w.notes_left(ALICE).await, 0);
}

#[tokio::test]
async fn a_create_noted_while_the_list_was_on_its_way_protects_its_sandbox() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.after(600);
    w.ordered("just-ordered", AGENT, ALICE);
    let notes = w.notes.clone();
    w.meanwhile(move |call| {
        if matches!(call, BrokerCall::OrderedFor(_)) {
            futures::executor::block_on(notes.note(BROKER_APP, AGENT, ALICE))?;
        }
        Ok(())
    });
    w.pass().await;
    assert!(w.deleted().is_empty());
    assert_eq!(w.notes_left(ALICE).await, 2);
}

/// Binds the sandbox it held to its agent right before it says what it holds.
struct BindsMeanwhile(Arc<InMemoryDeploymentRepo>);

#[async_trait]
impl RuntimeCreateRepo for BindsMeanwhile {
    async fn record(&self, _: &PendingRuntimeCreate) -> anyhow::Result<()> {
        unreachable!()
    }
    async fn pending(&self) -> anyhow::Result<Vec<PendingRuntimeCreate>> {
        let mut agent = deployment_fixture(AGENT);
        agent.sandbox_id = Some("just-bound".into());
        self.0.seed(agent);
        Ok(Vec::new())
    }
    async fn has_pending(&self, _: SealId, _: i64) -> anyhow::Result<bool> {
        unreachable!()
    }
    async fn mark_attempt(&self, _: &PendingRuntimeCreate) -> anyhow::Result<()> {
        unreachable!()
    }
    async fn complete_key(&self, _: SealId, _: i64, _: &str) -> anyhow::Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn a_sandbox_bound_while_the_rest_was_read_is_left_alone() {
    let mut w = world();
    w.ctx.runtime_creates = Arc::new(BindsMeanwhile(w.deployments.clone()));
    w.noted(AGENT, ALICE).await;
    w.placed("just-bound", AGENT, ALICE).await;
    w.after(600);
    w.pass().await;
    assert!(w.deleted().is_empty());
}

#[tokio::test]
async fn a_sandbox_that_waits_to_be_bound_is_left_alone() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.placed("not-bound-yet", AGENT, ALICE).await;
    let waiting = result(AGENT, "not-bound-yet");
    w.ctx.runtime_creates.record(&waiting).await.unwrap();
    w.after(600);
    w.pass().await;
    assert!(w.deleted().is_empty());
}

#[tokio::test]
async fn a_sandbox_whose_provider_is_silent_waits_for_it() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.noted(OTHER_AGENT, ALICE).await;
    w.ordered("whose", AGENT, ALICE);
    w.broker.unlabelled.lock().unwrap().insert("whose".into());
    w.after(600);
    w.pass().await;
    assert!(w.deleted().is_empty(), "nobody knows whose it is");
    assert_eq!(w.notes_left(ALICE).await, 2, "it may be either one's");
    w.broker.unlabelled.lock().unwrap().clear();
    w.pass().await;
    assert_eq!(w.deleted(), ["whose"]);
    assert_eq!(w.notes_left(ALICE).await, 0);
}

#[tokio::test]
async fn a_placement_says_whose_a_sandbox_is_when_its_provider_is_silent() {
    let mut w = world();
    w.placed("left-behind", AGENT, ALICE).await;
    w.broker
        .unlabelled
        .lock()
        .unwrap()
        .insert("left-behind".into());
    w.agent_runs(AGENT, "another");
    w.pass().await;
    assert_eq!(w.deleted(), ["left-behind"]);
}

#[tokio::test]
async fn a_sandbox_this_database_never_heard_of_is_left_alone() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.agent_runs(OTHER_AGENT, "before-the-backup");
    w.ordered("since-the-backup", OTHER_AGENT, ALICE);
    w.after(600);
    w.pass().await;
    assert!(w.deleted().is_empty());
    assert_eq!(w.notes_left(ALICE).await, 0);
}

#[tokio::test]
async fn a_delete_that_fails_keeps_its_notes_and_holds_up_nothing() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.noted(OTHER_AGENT, ALICE).await;
    w.ordered("a-stuck", AGENT, ALICE);
    w.ordered("b-lost", OTHER_AGENT, ALICE);
    w.after(600);
    w.meanwhile(|call| {
        anyhow::ensure!(*call != BrokerCall::Delete("a-stuck".into()), "no answer");
        Ok(())
    });
    w.pass().await;
    assert_eq!(w.deleted(), ["a-stuck", "b-lost"]);
    let left = w.notes.notes_of(ALICE).await.unwrap();
    assert_eq!(left.iter().map(|n| n.seal_id).collect::<Vec<_>>(), [AGENT]);
    w.meanwhile(|_| Ok(()));
    w.pass().await;
    assert_eq!(w.deleted(), ["a-stuck", "b-lost", "a-stuck"]);
    assert_eq!(w.notes_left(ALICE).await, 0);
}

#[tokio::test]
async fn what_cannot_be_read_deletes_nothing() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.placed("lost", AGENT, ALICE).await;
    w.after(600);
    w.broker.refuse("ordered_for", 503, "", "");
    w.pass().await;
    assert_eq!((w.deleted().len(), w.notes_left(ALICE).await), (0, 1));
    w.broker.accept("ordered_for");
    w.deployments.fail_get.store(true, Ordering::SeqCst);
    w.pass().await;
    assert_eq!((w.deleted().len(), w.notes_left(ALICE).await), (0, 1));
    w.deployments.fail_get.store(false, Ordering::SeqCst);
    w.pass().await;
    assert_eq!((w.deleted().len(), w.notes_left(ALICE).await), (1, 0));
}

#[tokio::test]
async fn a_payer_nobody_can_look_at_holds_up_nobody() {
    let mut w = world();
    for (id, seal, payer) in [("a", AGENT, ALICE), ("b", OTHER_AGENT, BOB)] {
        w.noted(seal, payer).await;
        w.ordered(id, seal, payer);
    }
    w.after(600);
    w.meanwhile(|call| {
        anyhow::ensure!(*call != BrokerCall::OrderedFor(ALICE), "no answer");
        Ok(())
    });
    w.pass().await;
    assert_eq!(w.deleted(), ["b"]);
}

#[tokio::test]
async fn notes_of_another_broker_stay_and_bring_nobody_into_a_pass() {
    let mut w = world();
    let old = w.notes.note("last-years-broker", AGENT, ALICE).await;
    w.after(600);
    w.pass().await;
    assert!(w.looked_at().is_empty(), "this broker knows nothing of it");
    w.noted(AGENT, ALICE).await;
    w.ordered("lost", AGENT, ALICE);
    w.after(300);
    w.notes
        .note("last-years-broker", AGENT, ALICE)
        .await
        .unwrap();
    w.after(300);
    w.pass().await;
    assert_eq!(w.deleted(), ["lost"]);
    let left = w.notes.notes_of(ALICE).await.unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
    assert_eq!(left[0].id, old.unwrap());
}

#[tokio::test(start_paused = true)]
async fn everybody_who_ever_paid_is_looked_at_first_and_once_a_day() {
    let mut w = world();
    for (id, seal, payer) in [("a", AGENT, ALICE), ("b", OTHER_AGENT, BOB)] {
        w.placed(id, seal, payer).await;
        w.agent_runs(seal, id);
    }
    w.pass().await;
    assert_eq!(w.looked_at(), [ALICE, BOB]);
    tokio::time::advance(BETWEEN_ROUNDS - Duration::from_secs(1)).await;
    w.pass().await;
    assert!(w.looked_at().is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    w.pass().await;
    assert_eq!(w.looked_at(), [ALICE, BOB]);
}

/// Cannot name the payers until it is told to.
struct Unreadable(Arc<PlacementsMirror>, AtomicBool);

#[async_trait]
impl PlacementsQuery for Unreadable {
    async fn payers_of_broker(&self, broker_app_id: &str) -> anyhow::Result<Vec<Address>> {
        anyhow::ensure!(self.1.load(Ordering::SeqCst), "database unavailable");
        self.0.payers_of_broker(broker_app_id).await
    }
    async fn count_of_other_brokers(&self, _: &str) -> anyhow::Result<usize> {
        unreachable!()
    }
}

#[tokio::test]
async fn whom_a_round_did_not_reach_the_next_pass_looks_at() {
    let mut w = world();
    for (id, seal, payer) in [("a", AGENT, ALICE), ("b", OTHER_AGENT, BOB)] {
        w.placed(id, seal, payer).await;
        w.agent_runs(seal, id);
    }
    let payers = Arc::new(Unreadable(w.placements.clone(), AtomicBool::new(false)));
    w.ctx.placement_queries = payers.clone();
    w.pass().await;
    assert!(w.looked_at().is_empty());
    payers.1.store(true, Ordering::SeqCst);
    w.meanwhile(|call| {
        anyhow::ensure!(*call != BrokerCall::OrderedFor(ALICE), "no answer");
        Ok(())
    });
    w.pass().await;
    assert_eq!(w.looked_at(), [ALICE, BOB]);
    w.meanwhile(|_| Ok(()));
    w.pass().await;
    assert_eq!(w.looked_at(), [ALICE]);
    w.pass().await;
    assert!(w.looked_at().is_empty());
}

#[tokio::test]
async fn a_round_that_could_not_delete_a_sandbox_is_not_over() {
    let mut w = world();
    w.placed("left-behind", AGENT, ALICE).await;
    w.broker.refuse("delete", 503, "", "");
    w.pass().await;
    w.broker.accept("delete");
    w.pass().await;
    assert_eq!(w.deleted(), ["left-behind", "left-behind"]);
    w.looked_at();
    w.pass().await;
    assert!(w.looked_at().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_worker_looks_every_minute() {
    let w = world();
    let task = tokio::spawn(run(w.ctx.clone()));
    tokio::time::sleep(Duration::from_secs(1)).await;
    w.noted(AGENT, ALICE).await;
    w.ordered("lost", AGENT, ALICE);
    w.after(600);
    tokio::time::sleep(BETWEEN_PASSES - Duration::from_secs(2)).await;
    assert!(w.deleted().is_empty());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(w.deleted(), ["lost"]);
    assert!(!task.is_finished());
    task.abort();
}

#[tokio::test]
async fn without_a_broker_there_is_nothing_to_look_for() {
    let mut w = world();
    w.ctx.ways = Arc::new(SandboxWays::new(
        Arc::new(ConfigurableSandbox::new()),
        None,
        w.placements.clone(),
        InMemorySpentEnvelopes::new(),
    ));
    w.ctx.cfg.sandbox_broker = None;
    run(w.ctx.clone()).await;
    assert!(w.broker.calls().is_empty());
}
