//! The pass of §5: finds the orders nobody here knows and deletes them at
//! the broker, so a create whose answer was lost does not bill its payer
//! for ever. One payer after the other within the pass's budget, the payer
//! looked at longest ago first; what is left waits for the next pass.

use crate::jobs::Ctx;
use async_trait::async_trait;
use attestor_shared::broker::Ordered;
use attestor_shared::placements::CreateNote;

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// A note this old may be looked at: the answer of its create, or the
/// worker, is long gone.
pub const NOTE_AGE_SECS: i64 = 600;

/// The pass's budget: the payers it reaches in this long are looked at, the
/// rest wait for the next pass.
pub const PASS_BUDGET_SECS: i64 = 20;

/// The pass's budget as a duration, for the minute loop's timeout.
pub const PASS_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(PASS_BUDGET_SECS as u64);

/// How often every payer of a placement of the configured broker is looked
/// at, whatever became of its notes: whatever else lost track of a sandbox
/// is found there.
pub const DAILY_ROUND_SECS: i64 = 24 * 3600;

/// Which payer a pass looks at next: the one it tried longest ago, so a
/// payer that keeps failing cannot keep the others waiting. The clock is
/// seconds since the epoch, injected so a test can move it.
pub struct Recency {
    now: Box<dyn Fn() -> i64 + Send + Sync>,
    budget: i64,
    tried_at: Mutex<HashMap<alloy::primitives::Address, i64>>,
    last_daily: Mutex<Option<i64>>,
}

impl Recency {
    pub fn new() -> Self {
        Self::with_now(|| chrono::Utc::now().timestamp())
    }

    pub fn with_now(now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        Self {
            now: Box::new(now),
            budget: PASS_BUDGET_SECS,
            tried_at: Mutex::new(HashMap::new()),
            last_daily: Mutex::new(None),
        }
    }

    /// The pass's budget, so a test can shorten it.
    pub fn within(mut self, budget_secs: i64) -> Self {
        self.budget = budget_secs;
        self
    }

    fn mark_tried(&self, payer: alloy::primitives::Address, at: i64) {
        self.tried_at.lock().unwrap().insert(payer, at);
    }

    fn tried(&self, payer: &alloy::primitives::Address) -> Option<i64> {
        self.tried_at.lock().unwrap().get(payer).copied()
    }

    fn daily_due(&self) -> bool {
        let now = (self.now)();
        let mut last = self.last_daily.lock().unwrap();
        if last.map(|at| now - at >= DAILY_ROUND_SECS).unwrap_or(true) {
            *last = Some(now);
            return true;
        }
        false
    }
}

impl Default for Recency {
    fn default() -> Self {
        Self::new()
    }
}

/// The payers a pass looks at: those with a note old enough, and, once a
/// day, every payer of a placement of the configured broker. The payer
/// tried longest ago comes first.
pub async fn payers_of_pass(ctx: &Ctx, recency: &Recency) -> Vec<alloy::primitives::Address> {
    let mut payers = ctx
        .notes
        .payers_with_old_notes(NOTE_AGE_SECS)
        .await
        .unwrap_or_default();
    if recency.daily_due() {
        if let Some(broker) = ctx.cfg.sandbox_broker.as_ref() {
            if let Ok(placement_payers) =
                ctx.placement_queries.payers_of_broker(&broker.app_id).await
            {
                payers.extend(placement_payers);
            }
        }
    }
    payers.sort();
    payers.dedup();
    let now = (recency.now)();
    payers.sort_by_key(|payer| recency.tried(payer).unwrap_or(now));
    payers
}

/// One pass: the payers of [`payers_of_pass`], within its budget. A payer
/// whose list cannot be had changes nothing, like a payer the budget no
/// longer reaches.
pub async fn one_pass(ctx: &Ctx, recency: &Recency, now: i64) -> usize {
    let payers = payers_of_pass(ctx, recency).await;
    let started = (recency.now)();
    let deadline = started + recency.budget;
    let mut reached = 0;
    for payer in payers {
        if (recency.now)() >= deadline {
            break;
        }
        if let Err(error) = one_payer(ctx, payer, now).await {
            tracing::warn!(
                %error,
                payer = format!("{payer:#x}"),
                "the pass of lost creates could not settle one payer; nothing changed for it"
            );
        }
        recency.mark_tried(payer, (recency.now)());
        reached += 1;
    }
    reached
}

/// §5, for one payer: its notes older than ten minutes, the orders this
/// attestor placed for it, and — the deployments last — everything that
/// could still name an order. What nothing names is deleted at the broker;
/// the taken notes of a seal go when every delete of that seal succeeded
/// and none of its orders was left alone because of a younger note. A list
/// that cannot be had changes nothing: the whole payer is skipped.
async fn one_payer(ctx: &Ctx, payer: alloy::primitives::Address, now: i64) -> anyhow::Result<()> {
    let Some(way) = ctx.ways.account() else {
        return Ok(());
    };
    let all_notes = ctx.notes.notes_of(payer).await?;
    let taken: Vec<CreateNote> = all_notes
        .iter()
        .filter(|note| note.sent_at + NOTE_AGE_SECS <= now)
        .cloned()
        .collect();
    let orders = way.broker.ordered_for(payer).await?;
    if taken.is_empty() && orders.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = orders
        .iter()
        .map(|order| order.sandbox_id.clone())
        .collect();
    let placements = ctx.placements.get_many(&ids).await?;
    let pending = ctx.runtime_creates.pending().await?;

    let mut blocked: HashSet<attestor_shared::SealId> = HashSet::new();
    let mut unknown_left = false;
    for order in &orders {
        let seal = placements
            .get(&order.sandbox_id)
            .map(|placement| placement.seal_id)
            .or(order.seal_id);
        let Some(seal) = seal else {
            let young = all_notes
                .iter()
                .any(|note| note.sent_at + NOTE_AGE_SECS > now);
            if young || !delete_with_reread(ctx, &order.sandbox_id).await? {
                unknown_left = true;
            }
            continue;
        };
        let names_it = match ctx.deployments.get(seal).await {
            Ok(Some(deployment)) => deployment.sandbox_id.as_deref() == Some(&order.sandbox_id),
            Ok(None) => false,
            Err(error) => return Err(error),
        };
        if names_it
            || pending
                .iter()
                .any(|record| record.sandbox_id == order.sandbox_id)
        {
            continue;
        }
        let younger = all_notes
            .iter()
            .any(|note| note.seal_id == seal && note.sent_at + NOTE_AGE_SECS > now);
        if younger || !delete_with_reread(ctx, &order.sandbox_id).await? {
            blocked.insert(seal);
        }
    }

    if unknown_left {
        return Ok(());
    }
    let settled: Vec<i64> = taken
        .iter()
        .filter(|note| !blocked.contains(&note.seal_id))
        .map(|note| note.id)
        .collect();
    if !settled.is_empty() {
        ctx.notes.settle(&settled).await?;
    }
    Ok(())
}

/// The deployment is the last thing read, and read again before the delete:
/// a deployment that names the order between two reads keeps it. False
/// when the order stayed.
async fn delete_with_reread(ctx: &Ctx, sandbox_id: &str) -> anyhow::Result<bool> {
    let Some(way) = ctx.ways.account() else {
        return Ok(false);
    };
    let seal = ctx
        .placements
        .get(sandbox_id)
        .await?
        .map(|placement| placement.seal_id);
    if let Some(seal) = seal {
        if let Ok(Some(deployment)) = ctx.deployments.get(seal).await {
            if deployment.sandbox_id.as_deref() == Some(sandbox_id) {
                return Ok(false);
            }
        }
    }
    let _ = Ordered {
        sandbox_id: sandbox_id.to_string(),
        seal_id: None,
    };
    way.broker.delete(sandbox_id).await.map(|_| true)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::tests::test_config;
    use attestor_shared::broker::{Placement, PlacementRepo as _};
    use attestor_shared::broker_mocks::{
        account_way, MockBroker, MockOrder, MockProviders, BROKER_APP, PROVIDER_APP,
    };
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::mocks::{
        ConfigurableChain, ConfigurableSandbox, InMemoryDeploymentRepo, InMemoryEventBus,
    };
    use attestor_shared::placements::{CreateNotes as _, InMemoryCreateNotes, PlacementsMirror};
    use attestor_shared::runtime_creates::{PendingRuntimeCreate, RuntimeCreateRepo as _};
    use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
    use attestor_shared::types::{Deployment, StageStatus};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;

    const PAYER: alloy::primitives::Address = alloy::primitives::Address::repeat_byte(0x11);
    const OTHER_PAYER: alloy::primitives::Address = alloy::primitives::Address::repeat_byte(0x22);
    const SEAL: [u8; 32] = [0x33; 32];
    const SEAL2: [u8; 32] = [0x44; 32];

    fn seal() -> attestor_shared::SealId {
        attestor_shared::SealId::from(SEAL)
    }

    struct World {
        ctx: Ctx,
        broker: Arc<MockBroker>,
        notes: Arc<InMemoryCreateNotes>,
        placements: Arc<PlacementsMirror>,
        deployments: Arc<InMemoryDeploymentRepo>,
        at: Arc<AtomicI64>,
    }

    fn world() -> World {
        let broker = MockBroker::new();
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        let placements = PlacementsMirror::new();
        let at = Arc::new(AtomicI64::new(1_000_000_000));
        let notes = InMemoryCreateNotes::with_now({
            let at = at.clone();
            move || at.load(Ordering::SeqCst)
        });
        let mut cfg = test_config();
        cfg.sandbox_broker = Some(attestor_shared::config::SandboxBroker {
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
            storage: Arc::new(attestor_shared::mocks::ConfigurableStorage::new(
                "indexer.test",
            )),
            sandbox: ways.clone(),
            deployments: deployments.clone(),
            events: Arc::new(InMemoryEventBus::new()),
            oss: attestor_shared::oss::OssClient::for_test(),
            credentials: attestor_shared::credentials_repo::in_memory(),
            runtime_creates: attestor_shared::runtime_creates::in_memory(),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            placements: placements.clone(),
            ways: ways.clone(),
            notes: notes.clone(),
            placement_queries: placements.clone(),
        };
        World {
            ctx,
            broker,
            notes,
            placements,
            deployments,
            at,
        }
    }

    fn note_of(w: &World, payer: alloy::primitives::Address, seal: [u8; 32]) -> i64 {
        futures::executor::block_on(async {
            w.notes
                .note(BROKER_APP, attestor_shared::SealId::from(seal), payer)
                .await
                .unwrap()
        })
    }

    fn order_of(w: &World, id: &str, seal: Option<[u8; 32]>, payer: alloy::primitives::Address) {
        w.broker.orders.lock().unwrap().insert(
            id.into(),
            MockOrder {
                seal_id: seal.map(attestor_shared::SealId::from).unwrap_or_default(),
                payer,
                state: "started".into(),
                desired_state: None,
            },
        );
    }

    fn placement_of(w: &World, id: &str, seal: [u8; 32], payer: alloy::primitives::Address) {
        futures::executor::block_on(async {
            w.placements
                .record(&Placement {
                    sandbox_id: id.into(),
                    broker_app_id: BROKER_APP.into(),
                    seal_id: attestor_shared::SealId::from(seal),
                    payer,
                    provider_app_id: PROVIDER_APP.into(),
                    preview_urls: Default::default(),
                })
                .await
                .unwrap()
        })
    }

    fn deployment_of(w: &World, seal: [u8; 32], sandbox: &str) {
        let mut d = attestor_shared::mocks::deployment_fixture(attestor_shared::SealId::from(seal));
        d.sandbox_id = Some(sandbox.to_string());
        d.container_stage = StageStatus::Confirmed {
            at: chrono::Utc::now(),
        };
        w.deployments.seed(d);
    }

    fn runtime_of(w: &World, seal: [u8; 32], sandbox: &str) {
        futures::executor::block_on(async {
            w.ctx
                .runtime_creates
                .record(&PendingRuntimeCreate {
                    seal_id: attestor_shared::SealId::from(seal),
                    generation: 1,
                    sandbox_id: sandbox.into(),
                    container_pubkey: None,
                    owner: alloy::primitives::Address::ZERO,
                    actor: alloy::primitives::Address::ZERO,
                    operator_version: None,
                    old_sandbox_id: None,
                })
                .await
                .unwrap()
        })
    }

    async fn settle_notes_of(w: &World, payer: alloy::primitives::Address) -> usize {
        w.notes.notes_of(payer).await.unwrap().len()
    }

    fn age_notes(w: &World, now: i64) {
        w.at.store(now, Ordering::SeqCst);
    }

    fn deleted(w: &World) -> Vec<String> {
        w.broker
            .calls()
            .iter()
            .filter_map(|call| match call {
                attestor_shared::broker_mocks::BrokerCall::Delete(id) => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    async fn pass(w: &World, recency: &Recency) {
        let now = w.at.load(Ordering::SeqCst);
        one_pass(&w.ctx, recency, now).await;
    }

    #[tokio::test]
    async fn an_order_nobody_names_is_deleted_and_its_note_settled() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "lost-1", Some(SEAL), PAYER);
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), vec!["lost-1".to_string()]);
        assert_eq!(
            settle_notes_of(&w, PAYER).await,
            0,
            "the note went with the delete"
        );
    }

    #[tokio::test]
    async fn a_young_note_of_the_same_seal_keeps_the_order_and_the_notes() {
        let w = world();
        w.at.store(1_000_000_000 - 700, Ordering::SeqCst);
        note_of(&w, PAYER, SEAL);
        w.at.store(1_000_000_000, Ordering::SeqCst);
        note_of(&w, PAYER, SEAL);
        order_of(&w, "under-way", Some(SEAL), PAYER);
        order_of(&w, "older", Some(SEAL), PAYER);
        w.at.store(1_000_000_000 + 300, Ordering::SeqCst);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(
            deleted(&w),
            Vec::<String>::new(),
            "a create of the same seal is under way"
        );
        assert_eq!(
            settle_notes_of(&w, PAYER).await,
            2,
            "neither note goes before"
        );
    }

    #[tokio::test]
    async fn an_order_the_deployment_names_is_left_alone() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "current", Some(SEAL), PAYER);
        deployment_of(&w, SEAL, "current");
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), Vec::<String>::new());
        assert_eq!(settle_notes_of(&w, PAYER).await, 0, "the create is settled");
    }

    #[tokio::test]
    async fn an_order_the_runtime_create_results_hold_is_left_alone() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "half-bound", Some(SEAL), PAYER);
        runtime_of(&w, SEAL, "half-bound");
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), Vec::<String>::new());
        assert_eq!(settle_notes_of(&w, PAYER).await, 0);
    }

    #[tokio::test]
    async fn an_order_of_an_agent_that_was_reset_is_deleted() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "old", Some(SEAL), PAYER);
        deployment_of(&w, SEAL, "new");
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), vec!["old".to_string()]);
        assert_eq!(settle_notes_of(&w, PAYER).await, 0);
    }

    #[tokio::test]
    async fn an_order_of_an_agent_that_was_burned_is_deleted() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "gone", Some(SEAL), PAYER);
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), vec!["gone".to_string()]);
        assert_eq!(settle_notes_of(&w, PAYER).await, 0);
    }

    #[tokio::test]
    async fn an_order_whose_delete_fails_keeps_the_notes() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "stuck", Some(SEAL), PAYER);
        w.broker.refuse("delete", 503, "", "");
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(
            settle_notes_of(&w, PAYER).await,
            1,
            "the note waits for the delete"
        );
    }

    #[tokio::test]
    async fn an_order_whose_list_cannot_be_had_changes_nothing() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "lost-1", Some(SEAL), PAYER);
        w.broker.down.store(true, Ordering::SeqCst);
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), Vec::<String>::new());
        assert_eq!(settle_notes_of(&w, PAYER).await, 1);
    }

    #[tokio::test]
    async fn an_order_without_a_label_and_without_a_placement_left_alone_or_deleted() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "no-label", None, PAYER);
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(
            deleted(&w),
            vec!["no-label".to_string()],
            "nothing names it, so it goes"
        );
        assert_eq!(
            settle_notes_of(&w, PAYER).await,
            0,
            "the note of a known seal goes; the unknown order had nothing to do with it"
        );
    }

    struct RacingBroker {
        inner: Arc<MockBroker>,
        deployments: Arc<InMemoryDeploymentRepo>,
        raced: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl attestor_shared::broker::BrokerApi for RacingBroker {
        async fn identity(&self) -> anyhow::Result<attestor_shared::broker::BrokerIdentity> {
            self.inner.identity().await
        }
        async fn create(
            &self,
            seal_id: attestor_shared::SealId,
            payer: alloy::primitives::Address,
            body: &serde_json::Value,
        ) -> anyhow::Result<attestor_shared::broker::Placed> {
            self.inner.create(seal_id, payer, body).await
        }
        async fn start(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.start(sandbox_id).await
        }
        async fn stop(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.stop(sandbox_id).await
        }
        async fn delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.delete(sandbox_id).await
        }
        async fn get(
            &self,
            sandbox_id: &str,
        ) -> anyhow::Result<Option<attestor_shared::types::SandboxInfo>> {
            self.inner.get(sandbox_id).await
        }
        async fn ordered_for(
            &self,
            payer: alloy::primitives::Address,
        ) -> anyhow::Result<Vec<attestor_shared::broker::Ordered>> {
            let orders = self.inner.ordered_for(payer).await?;
            let now = self.raced.swap(true, Ordering::SeqCst);
            if !now {
                let mut d =
                    attestor_shared::mocks::deployment_fixture(attestor_shared::SealId::from(SEAL));
                d.sandbox_id = Some("mid-race".into());
                d.container_stage = StageStatus::Confirmed {
                    at: chrono::Utc::now(),
                };
                self.deployments.seed(d);
            }
            Ok(orders)
        }
        async fn payer_account(
            &self,
            payer: alloy::primitives::Address,
        ) -> anyhow::Result<attestor_shared::broker::PayerAccount> {
            self.inner.payer_account(payer).await
        }
        async fn grant(
            &self,
            owner: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            self.inner.grant(owner).await
        }
        async fn relay_grant(
            &self,
            envelope: &attestor_shared::types::SandboxEnvelope,
            body: Option<&str>,
            revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            self.inner.relay_grant(envelope, body, revoke).await
        }
        async fn offers(&self) -> anyhow::Result<Vec<attestor_shared::broker::Offer>> {
            self.inner.offers().await
        }
    }

    #[tokio::test]
    async fn a_deployment_bound_between_two_reads_keeps_its_order() {
        let mut w = world();
        let thief = RacingBroker {
            inner: w.broker.clone(),
            deployments: w.deployments.clone(),
            raced: std::sync::atomic::AtomicBool::new(false),
        };
        w.ctx.ways = Arc::new(SandboxWays::new(
            Arc::new(ConfigurableSandbox::new()),
            Some((
                BROKER_APP.into(),
                attestor_shared::broker::AccountWay {
                    broker: Arc::new(thief),
                    providers: attestor_shared::broker_mocks::MockProviders::new(),
                },
            )),
            w.placements.clone(),
            InMemorySpentEnvelopes::new(),
        ));
        note_of(&w, PAYER, SEAL);
        order_of(&w, "mid-race", Some(SEAL), PAYER);
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(
            deleted(&w),
            Vec::<String>::new(),
            "the deployment named it between the two reads"
        );
    }

    #[tokio::test]
    async fn two_payers_of_one_seal_settle_what_they_can() {
        let w = world();
        placement_of(&w, "first", SEAL, PAYER);
        note_of(&w, PAYER, SEAL);
        note_of(&w, OTHER_PAYER, SEAL2);
        order_of(&w, "first", Some(SEAL), PAYER);
        order_of(&w, "second", Some(SEAL2), OTHER_PAYER);
        deployment_of(&w, SEAL, "first");
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(
            deleted(&w),
            vec!["second".to_string()],
            "only the unnamed order goes"
        );
        assert_eq!(
            settle_notes_of(&w, PAYER).await,
            0,
            "the seal's delete did not fail"
        );
        assert_eq!(settle_notes_of(&w, OTHER_PAYER).await, 0);
    }

    #[tokio::test]
    async fn the_daily_round_finds_what_the_notes_lost() {
        let w = world();
        placement_of(&w, "behind", SEAL, PAYER);
        order_of(&w, "behind", Some(SEAL), PAYER);
        deployment_of(&w, SEAL, "recreated");
        w.at.store(1_000_000_000 + 601, Ordering::SeqCst);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(
            deleted(&w),
            vec!["behind".to_string()],
            "a placement's payer is looked at even without a note"
        );
    }

    #[tokio::test]
    async fn an_agent_whose_sandbox_is_stopped_is_left_alone() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "current", Some(SEAL), PAYER);
        let mut d = attestor_shared::mocks::deployment_fixture(attestor_shared::SealId::from(SEAL));
        d.sandbox_id = Some("current".into());
        d.container_stage = StageStatus::Stopped {
            at: chrono::Utc::now(),
            reason: "user_stop".into(),
        };
        w.deployments.seed(d);
        age_notes(&w, 1_000_000_000 + 601);
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_payer_cut_off_by_the_budget_waits_for_the_next_pass() {
        let w = world();
        note_of(&w, PAYER, SEAL);
        order_of(&w, "lost-1", Some(SEAL), PAYER);
        age_notes(&w, 1_000_000_000 + 601);
        let seconds = Arc::new(AtomicI64::new(0));
        let recency = Recency::with_now({
            let seconds = seconds.clone();
            move || seconds.load(Ordering::SeqCst)
        })
        .within(0);
        pass(&w, &recency).await;
        assert_eq!(
            deleted(&w),
            Vec::<String>::new(),
            "the payer cut off by the limit counts as failed and changes nothing"
        );
        let recency = Recency::new();
        pass(&w, &recency).await;
        assert_eq!(deleted(&w), vec!["lost-1".to_string()]);
    }
}
