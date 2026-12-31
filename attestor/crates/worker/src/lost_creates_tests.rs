use super::*;
use crate::jobs::tests::test_config;
use async_trait::async_trait;
use attestor_shared::broker::{Placement, PlacementRepo as _};
use attestor_shared::broker_mocks::{
    account_way, offer, BrokerCall, MockBroker, MockOrder, MockProviders, BROKER_APP, BROKER_SIGNER,
    PROVIDER_APP,
};
use attestor_shared::config::SandboxBroker;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    deployment_fixture, signed_request, ConfigurableChain, ConfigurableSandbox,
    ConfigurableStorage, InMemoryDeploymentRepo, InMemoryEventBus, MockChain,
};
use attestor_shared::placements::{
    CreateNotes as _, InMemoryCreateNotes, PlacementsMirror, PlacementsQuery,
};
use attestor_shared::runtime_creates::{PendingRuntimeCreate, RuntimeCreateRepo};
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use attestor_shared::traits::DeploymentRepo as _;
use attestor_shared::types::{SandboxEnvelope, StageStatus};
use attestor_shared::{JobPayload, SealId, WsEvent};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

const ALICE: Address = Address::repeat_byte(0x11);
const BOB: Address = Address::repeat_byte(0x22);
const AGENT: SealId = SealId::repeat_byte(0x33);
const OTHER_AGENT: SealId = SealId::repeat_byte(0x44);
/// The owner of the agents these tests make up.
const NOBODY: Address = Address::ZERO;

struct World {
    ctx: Ctx,
    broker: Arc<MockBroker>,
    notes: Arc<InMemoryCreateNotes>,
    placements: Arc<PlacementsMirror>,
    deployments: Arc<InMemoryDeploymentRepo>,
    events: Arc<InMemoryEventBus>,
    /// The clock of the notes' store.
    clock: Arc<AtomicI64>,
    passes: Passes,
}

fn world() -> World {
    let broker = MockBroker::new();
    let deployments = Arc::new(InMemoryDeploymentRepo::new());
    let events = Arc::new(InMemoryEventBus::new());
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
        storage: Arc::new(ConfigurableStorage::new()),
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
        notes: notes.clone(),
        placement_queries: placements.clone(),
    };
    World {
        ctx,
        broker,
        notes,
        placements,
        deployments,
        events,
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
            ordered_at: Some(self.clock.load(Ordering::SeqCst)),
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
            hourly_micros: None,
            stopped_hourly_micros: None,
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
    w.after(300);
    w.ordered("just-ordered", AGENT, ALICE);
    w.after(300);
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

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(line);
        Ok(line.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn a_sandbox_nobody_can_name_is_in_the_log_once_a_day() {
    let lines = Lines::default();
    let writer = lines.clone();
    // As long as there is one subscriber, tracing asks only the thread that
    // meets a log line first, and that may be another test's.
    let _second = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .finish(),
    );
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let said = || {
        let log = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        log.matches("nobody-says-whose").count()
    };
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.agent_runs(AGENT, "another");
    let mut agent = deployment_fixture(AGENT);
    agent.owner = ALICE;
    w.deployments.seed(agent);
    w.ordered("nobody-says-whose", AGENT, ALICE);
    let hidden = "nobody-says-whose".to_string();
    w.broker.unlabelled.lock().unwrap().insert(hidden);
    w.after(600);
    for (hours, times) in [(0, 1), (1, 1), (22, 1), (1, 2), (1, 2)] {
        tokio::time::advance(Duration::from_secs(hours * 3600)).await;
        w.pass().await;
        assert_eq!(said(), times);
        assert_eq!(w.looked_at(), [ALICE], "its note is still open");
    }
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

/// The database is a backup from right after the note was written, and the
/// agent was reset onto another sandbox after the backup.
#[tokio::test]
async fn only_an_order_from_the_time_of_the_note_is_its_lost_answer() {
    for (ordered_at, deletes) in [
        (Some(-121), false),
        (Some(-120), true),
        (Some(0), true),
        (Some(300), true),
        (Some(301), false),
        (Some(3600), false),
        (None, false),
    ] {
        let mut w = world();
        let noted_at = w.clock.load(Ordering::SeqCst);
        w.noted(AGENT, ALICE).await;
        w.placed("before-the-backup", AGENT, ALICE).await;
        w.agent_runs(AGENT, "before-the-backup");
        w.broker.orders.lock().unwrap().remove("before-the-backup");
        w.ordered("reset-onto", AGENT, ALICE);
        w.broker
            .orders
            .lock()
            .unwrap()
            .get_mut("reset-onto")
            .unwrap()
            .ordered_at = ordered_at.map(|after| noted_at + after);
        w.after(6 * 3600);
        w.pass().await;
        assert_eq!(!w.deleted().is_empty(), deletes, "{ordered_at:?}");
        assert_eq!(w.notes_left(ALICE).await, 0, "{ordered_at:?}");
    }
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
async fn everybody_who_paid_or_owns_an_agent_is_looked_at_first_and_once_a_day() {
    let mut w = world();
    for (id, seal, payer) in [("a", AGENT, ALICE), ("b", OTHER_AGENT, BOB)] {
        w.placed(id, seal, payer).await;
        w.agent_runs(seal, id);
    }
    let carol = Address::repeat_byte(0x55);
    let mut unpaid = deployment_fixture(SealId::repeat_byte(0x66));
    unpaid.owner = carol;
    w.deployments.seed(unpaid);
    w.pass().await;
    assert_eq!(w.looked_at(), [NOBODY, ALICE, BOB, carol]);
    tokio::time::advance(Duration::from_secs(24 * 3600 - 1)).await;
    w.pass().await;
    assert!(w.looked_at().is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    w.pass().await;
    assert_eq!(w.looked_at(), [NOBODY, ALICE, BOB, carol]);
}

#[tokio::test(start_paused = true)]
async fn a_long_round_does_not_hold_up_the_next_pass() {
    let mut w = world();
    let owners: Vec<Address> = (0x61..=0x65).map(Address::repeat_byte).collect();
    for (seal, owner) in (0x71..).zip(&owners) {
        let mut agent = deployment_fixture(SealId::repeat_byte(seal));
        agent.owner = *owner;
        w.deployments.seed(agent);
    }
    let slow = Duration::from_secs(25);
    w.broker.takes.lock().unwrap().insert("ordered_for", slow);
    w.pass().await;
    assert_eq!(w.looked_at(), owners[..3]);
    w.noted(AGENT, ALICE).await;
    w.after(600);
    w.pass().await;
    assert_eq!(w.looked_at(), [ALICE, owners[3], owners[4]]);
    w.pass().await;
    assert!(w.looked_at().is_empty());
}

#[tokio::test]
async fn what_was_bought_at_another_broker_is_counted() {
    let mut w = world();
    w.noted(AGENT, ALICE).await;
    w.placed("here", AGENT, ALICE).await;
    w.agent_runs(AGENT, "here");
    let counts = |e: Elsewhere| (e.agents, e.creates);
    assert_eq!(counts(elsewhere(&w.ctx).await.unwrap()), (0, 0));
    w.ctx.cfg.sandbox_broker.as_mut().unwrap().app_id = "next-broker".into();
    assert_eq!(counts(elsewhere(&w.ctx).await.unwrap()), (1, 1));
    w.ctx.cfg.sandbox_broker = None;
    assert_eq!(counts(elsewhere(&w.ctx).await.unwrap()), (1, 1));
    w.agent_runs(AGENT, "in-the-deposit-way");
    assert_eq!(counts(elsewhere(&w.ctx).await.unwrap()), (0, 1));
}

/// Cannot name the payers until it is told to.
struct Unreadable(Arc<PlacementsMirror>, AtomicBool);

#[async_trait]
impl PlacementsQuery for Unreadable {
    async fn payers_of_broker(&self, broker_app_id: &str) -> anyhow::Result<Vec<Address>> {
        anyhow::ensure!(self.1.load(Ordering::SeqCst), "database unavailable");
        self.0.payers_of_broker(broker_app_id).await
    }
    async fn at_other_brokers(&self, _: &str) -> anyhow::Result<Vec<String>> {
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
    assert_eq!(w.looked_at(), [NOBODY, ALICE, BOB]);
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
    tokio::time::sleep(Duration::from_secs(58)).await;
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

// ── Resets of a sandbox that runs ─────────────────────────────────────

/// The world with a router that checks what was signed, and an agent of
/// whoever signs with [`signed_create`].
fn signing_world(sandbox: Option<&str>) -> World {
    let mut w = world();
    let providers = MockProviders::new();
    *providers.offers.lock().unwrap() = offer("0g-test-sealed", 15000);
    let ways = SandboxWays::new(
        Arc::new(ConfigurableSandbox::new()),
        Some((
            BROKER_APP.into(),
            account_way(w.broker.clone(), providers),
        )),
        w.placements.clone(),
        InMemorySpentEnvelopes::new(),
    )
    .with_crypto(Arc::new(RealCrypto::new_for_test([0; 32])))
    .with_notes(w.notes.clone());
    w.ctx.ways = Arc::new(ways);
    w.ctx.sandbox = w.ctx.ways.clone();
    let owner = signed_create("whoever", 180).wallet_address;
    let chain = MockChain::new();
    chain.set_owner_of(owner);
    w.ctx.chain = Arc::new(chain);
    let at = chrono::Utc::now();
    let mut agent = deployment_fixture(AGENT);
    agent.owner = owner;
    agent.agent_id = Some(alloy::primitives::U256::from(42));
    agent.agent_uri = "https://card.test".into();
    agent.storage_stage = StageStatus::Confirmed { at };
    agent.mint_stage = StageStatus::Confirmed { at };
    if let Some(id) = sandbox {
        agent.sandbox_id = Some(id.into());
        agent.container_stage = StageStatus::Confirmed { at };
    }
    w.deployments.seed(agent);
    w
}

fn signed_create(nonce: &str, expires_in: i64) -> SandboxEnvelope {
    signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + expires_in,
            "nonce": nonce,
            "payload": {"snapshot": "0g-test-sealed", "max_hourly_micros": 40000},
            "provider": format!("{BROKER_SIGNER:#x}"),
            "resource_id": "",
        }),
    )
}

impl World {
    async fn reset(&self, sandbox_envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        let job = JobPayload::SandboxRecreate {
            seal_id: AGENT,
            sandbox_envelope: sandbox_envelope.clone(),
        };
        crate::jobs::run(&self.ctx, job).await
    }

    /// The agent's sandbox, whether it was confirmed, and whether the
    /// attestor would let it start again.
    async fn agent(&self) -> (Option<String>, bool, bool) {
        let agent = self.deployments.get(AGENT).await.unwrap().unwrap();
        let boot = self.deployments.boot_authorization(AGENT).await.unwrap();
        let resumable = boot.is_some_and(|b| b.holds_current_ticket(agent.sandbox_id.as_deref()));
        let confirmed = matches!(agent.container_stage, StageStatus::Confirmed { .. });
        (agent.sandbox_id, confirmed, resumable)
    }

    fn warned_of(&self, why: &str) -> bool {
        let events = self.events.events.lock().unwrap();
        events.iter().any(|event| {
            matches!(event, WsEvent::ContainerWarning { seal_id: AGENT, reason } if reason.contains(why))
        })
    }

    fn stopped(&self) -> bool {
        let calls = self.broker.calls();
        calls.iter().any(|call| matches!(call, BrokerCall::Stop(_)))
    }
}

#[tokio::test]
async fn one_signed_reset_that_arrives_twice_leaves_its_agent_running() {
    let w = signing_world(None);
    let once = signed_create("once", 180);
    w.reset(&once).await.unwrap();
    let at = chrono::Utc::now();
    let online = StageStatus::Confirmed { at };
    w.deployments
        .set_container_stage(AGENT, online)
        .await
        .unwrap();
    let running = (Some("placed-1".to_string()), true, true);
    assert_eq!(w.agent().await, running);

    let error = w.reset(&once).await.unwrap_err();
    assert!(error.to_string().contains("used already"), "{error}");
    assert!(!w.stopped(), "{:?}", w.broker.calls());
    assert_eq!(w.agent().await, running);
    assert!(
        !w.warned_of("used already"),
        "the first copy tells; the second one is only logged"
    );

    w.reset(&signed_create("another", 180)).await.unwrap();
    assert!(w.stopped());
    assert_eq!(w.agent().await.0.as_deref(), Some("placed-2"));
}

#[tokio::test]
async fn a_reset_that_ran_out_in_the_queue_stops_nothing() {
    let w = signing_world(Some("in-use"));
    let owner = signed_create("whoever", 180).wallet_address;
    w.placed("in-use", AGENT, owner).await;
    let error = w.reset(&signed_create("late", 0)).await.unwrap_err();
    assert!(error.to_string().contains("expired"), "{error}");
    assert!(!w.stopped(), "{:?}", w.broker.calls());
    let (sandbox, confirmed, _) = w.agent().await;
    assert_eq!((sandbox.as_deref(), confirmed), (Some("in-use"), true));
    assert!(w.warned_of("expired"));
}

#[tokio::test]
async fn a_first_start_that_ran_out_in_the_queue_has_failed() {
    let w = signing_world(None);
    w.reset(&signed_create("late", 0)).await.unwrap_err();
    let agent = w.deployments.get(AGENT).await.unwrap().unwrap();
    // §6 draft 5: a reset that runs out before its turn changes no stage,
    // mints no ticket; the row only says why.
    assert!(
        matches!(agent.container_stage, StageStatus::NotStarted),
        "{:?}",
        agent.container_stage
    );
    assert_eq!(agent.sandbox_id, None);
    let refused = agent
        .last_provision_error
        .as_deref()
        .unwrap_or_default()
        .to_lowercase();
    assert!(refused.contains("reset refused"), "{refused}");
    assert!(refused.contains("expired"), "{refused}");
}
