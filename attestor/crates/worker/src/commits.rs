use attestor_shared::chain::UpdateRefused;
use attestor_shared::clock;
use attestor_shared::commits::{
    did_not_get_on_chain, version_of, CommitStore, OpenCommit, Outcome, CHANGED_MEANWHILE,
    MOST_FILES_HELD, REVERTS,
};
use attestor_shared::{
    ChainClient, DeploymentRepo, EventBus, SealId, Stuck, TransactionOutcome, Update,
};
use chrono::{DateTime, Duration as Age, Utc};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const AT_ONCE: usize = 8;
const IDLE: Duration = Duration::from_secs(1);
const STORE_AWAY: Duration = Duration::from_secs(5);
const KEEP_EVERY: Duration = Duration::from_secs(15);
const LONGEST_PAUSE: Duration = Duration::from_secs(120);
const FIRST_PAUSE: Duration = Duration::from_secs(5);
const LOOKS_AT_A_TRANSACTION: u32 = 10;
const PENDING_PAUSE: Duration = Duration::from_secs(10);
const LAGGING_READS: u32 = 3;
const REFUSALS: u32 = 3;
const FORGOTTEN_BY_THE_NODE_SECS: i64 = 120;
const GIVE_UP_TRYING_SECS: i64 = 30 * 60;
const GIVE_UP_FOR_A_GONE_CONTAINER_SECS: i64 = 6 * 60 * 60;
const TEND_EVERY: Duration = Duration::from_secs(30);
const LATE_AFTER_SECS: i64 = 5 * 60;
const FEW_LEFT: u64 = 100;
const PAYS_FOR_OTHERS: u64 = 5;

pub async fn run(
    chain: Arc<dyn ChainClient>,
    commits: Arc<dyn CommitStore>,
    deployments: Arc<dyn DeploymentRepo>,
    events: Arc<dyn EventBus>,
    worker: String,
) {
    let mut under_way = JoinSet::new();
    under_way.spawn(watch(chain.clone(), commits.clone()));
    let slots = Arc::new(Semaphore::new(AT_ONCE));
    loop {
        while under_way.try_join_next().is_some() {}
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        match commits.claim(&worker, clock::now()).await {
            Ok(Some(open)) => {
                let (chain, commits) = (chain.clone(), commits.clone());
                let (deployments, events) = (deployments.clone(), events.clone());
                let seal_id = open.commit.seal_id;
                under_way.spawn(async move {
                    let lost = carry_out(chain.as_ref(), commits.as_ref(), open).await;
                    drop(slot);
                    if let Some(words) = lost {
                        let (rows, events) = (deployments.as_ref(), events.as_ref());
                        crate::sweep::publish_warning(rows, events, seal_id, words, clock::now())
                            .await;
                    }
                });
            }
            Ok(None) => {
                drop(slot);
                tokio::time::sleep(IDLE).await;
            }
            Err(error) => {
                tracing::warn!(%error, "commits: the next one could not be read");
                drop(slot);
                tokio::time::sleep(STORE_AWAY).await;
            }
        }
    }
}

enum Ended {
    Lost,
    Settled(Outcome),
    Mined(Outcome),
    Again {
        after: Duration,
        why: String,
        trouble: Trouble,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trouble {
    MayLand,
    NoRoom,
    Outside,
    TooDear,
}

pub(crate) async fn carry_out(
    chain: &dyn ChainClient,
    commits: &dyn CommitStore,
    open: OpenCommit,
) -> Option<String> {
    let (seal_id, number, claim) = (open.commit.seal_id, open.number, open.claim.clone());
    let (tried_at, taken_at) = (open.tried_at, open.taken_at);
    let (present, disk_is_there) = (open.of_present_boot, open.disk_is_there);
    let work = drive(chain, commits, open);
    tokio::pin!(work);
    let mut beat = tokio::time::interval(KEEP_EVERY);
    beat.tick().await;
    let ended = loop {
        tokio::select! {
            ended = &mut work => break ended,
            _ = beat.tick() => match commits.keep(seal_id, number, &claim, clock::now()).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(?seal_id, number, "commit: another worker has it now");
                    return None;
                }
                Err(error) => tracing::warn!(?seal_id, number, %error, "commit: could not say that it is still being worked on"),
            }
        }
    };
    let (outcome, paid_for) = match ended {
        Ended::Lost => return None,
        Ended::Settled(outcome) => (Some(outcome), false),
        Ended::Mined(outcome) => (Some(outcome), true),
        Ended::Again { after, why, trouble } => {
            let now = clock::now();
            if given_up(trouble, tried_at, taken_at, present, now) {
                (Some(Outcome::Failed(why)), false)
            } else {
                tracing::warn!(?seal_id, number, %why, "commit: again in {} s", after.as_secs());
                let again_at = now + Age::from_std(after).unwrap_or(Age::zero());
                write_down(seal_id, number, || commits.put_back(seal_id, number, &claim, again_at)).await;
                (None, false)
            }
        }
    };
    let outcome = outcome?;
    match &outcome {
        Outcome::Done { tx_hash, block } => tracing::info!(?seal_id, number, ?tx_hash, block, "commit: done"),
        Outcome::Stale if present => tracing::info!(?seal_id, number, "commit: the chain moved on, not sent"),
        Outcome::Stale => tracing::error!(?seal_id, number, "commit: the chain moved on, not sent, and its container is gone"),
        Outcome::Failed(reason) => tracing::error!(?seal_id, number, present, %reason, "commit: given up"),
    }
    let ours = write_down(seal_id, number, || {
        commits.settle(seal_id, number, &claim, &outcome, paid_for, clock::now())
    })
    .await;
    if !ours || present || commits.is_open(seal_id).await.unwrap_or(false) {
        return None;
    }
    match &outcome {
        Outcome::Done { .. } => None,
        Outcome::Stale => Some(CHANGED_MEANWHILE.to_string()),
        Outcome::Failed(reason) => Some(did_not_get_on_chain(reason, disk_is_there)),
    }
}

fn given_up(
    trouble: Trouble,
    tried_at: DateTime<Utc>,
    taken_at: DateTime<Utc>,
    of_present_boot: bool,
    now: DateTime<Utc>,
) -> bool {
    let is_old = (now - taken_at).num_seconds() > GIVE_UP_FOR_A_GONE_CONTAINER_SECS;
    (now - tried_at).num_seconds() > GIVE_UP_TRYING_SECS
        && match trouble {
            Trouble::MayLand => false,
            Trouble::NoRoom => !of_present_boot && is_old,
            Trouble::Outside => of_present_boot || is_old,
            Trouble::TooDear => true,
        }
}

async fn write_down<F, Fut>(seal_id: SealId, number: i64, write: F) -> bool
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<bool>>,
{
    let mut pause = IDLE;
    loop {
        match write().await {
            Ok(true) => return true,
            Ok(false) => {
                tracing::warn!(?seal_id, number, "commit: another worker has it now");
                return false;
            }
            Err(error) => {
                tracing::warn!(?seal_id, number, %error, "commit: what became of it could not be written down");
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
        }
    }
}

fn pause_after(tries: i32) -> Duration {
    (FIRST_PAUSE * 2u32.saturating_pow(tries.clamp(1, 8) as u32 - 1)).min(LONGEST_PAUSE)
}

async fn drive(chain: &dyn ChainClient, commits: &dyn CommitStore, open: OpenCommit) -> Ended {
    let commit = open.commit;
    let (seal_id, number, claim) = (commit.seal_id, open.number, open.claim.as_str());
    let version = commit.version();
    let again = |why: String, trouble: Trouble| Ended::Again {
        after: pause_after(open.tries),
        why,
        trouble,
    };
    let mut update = Update {
        agent_id: commit.agent_id,
        entries: commit.entries,
        sealed_keys: commit.sealed_keys,
        base: commit.base,
        owner: open.owner,
        not_before: open.not_before,
    };
    let mut sent = open.tx_hash.zip(open.sent_at);
    let (mut elsewhere, mut refusals, mut looks, mut reverts) = (0, 0, 0, open.reverts);
    loop {
        if sent.is_none() {
            match chain.update_out(&update).await {
                Ok(None) => {}
                Ok(Some(out)) => {
                    let now = clock::now();
                    if !write_down(seal_id, number, || commits.sent(seal_id, number, claim, out, now)).await {
                        return Ended::Lost;
                    }
                    sent = Some((out.tx_hash, now));
                }
                Err(error) => {
                    return again(
                        format!("the wallet's own calls could not be looked up: {error:#}"),
                        Trouble::MayLand,
                    )
                }
            }
        }
        if let Some((tx_hash, at)) = sent {
            match chain.transaction_outcome(tx_hash).await {
                Ok(TransactionOutcome::Mined(receipt)) if receipt.block_number < open.not_before => {
                    tracing::warn!(?seal_id, number, ?tx_hash, "commit: that was the transaction of an older one with the same content");
                    sent = None;
                }
                Ok(TransactionOutcome::Mined(receipt)) if receipt.success => {
                    return Ended::Mined(Outcome::Done {
                        tx_hash: Some(receipt.tx_hash),
                        block: receipt.block_number,
                    })
                }
                Ok(TransactionOutcome::Mined(receipt)) => {
                    let why = format!("its transaction {:#x} reverted", receipt.tx_hash);
                    if reverts + 1 >= REVERTS {
                        return Ended::Mined(Outcome::Failed(why));
                    }
                    let now = clock::now();
                    if !write_down(seal_id, number, || commits.reverted(seal_id, number, claim, now)).await {
                        return Ended::Lost;
                    }
                    return again(why, Trouble::Outside);
                }
                Ok(TransactionOutcome::Unknown)
                    if (clock::now() - at).num_seconds() > FORGOTTEN_BY_THE_NODE_SECS =>
                {
                    tracing::warn!(?seal_id, ?tx_hash, "commit: the chain dropped its transaction");
                    reverts += 1;
                    if reverts >= REVERTS {
                        return Ended::Settled(Outcome::Failed("no node takes its transaction".into()));
                    }
                    let now = clock::now();
                    if !write_down(seal_id, number, || commits.reverted(seal_id, number, claim, now)).await {
                        return Ended::Lost;
                    }
                    sent = None;
                }
                Ok(_) => {
                    looks += 1;
                    if looks > LOOKS_AT_A_TRANSACTION {
                        return Ended::Again {
                            after: PENDING_PAUSE,
                            why: format!("its transaction {tx_hash:#x} is not mined yet"),
                            trouble: Trouble::MayLand,
                        };
                    }
                    tokio::time::sleep(IDLE).await;
                }
                Err(error) => {
                    return again(
                        format!("its transaction could not be looked up: {error:#}"),
                        Trouble::MayLand,
                    )
                }
            }
            continue;
        }
        let (live, block) = match chain.entries_since(commit.agent_id, open.not_before).await {
            Ok((live, block)) => (version_of(&live), block),
            Err(error) => {
                return again(
                    format!("the agent's entries could not be read: {error:#}"),
                    Trouble::MayLand,
                )
            }
        };
        if live == version {
            return Ended::Settled(Outcome::Done { tx_hash: None, block });
        }
        if !open.bases.contains(&live) {
            elsewhere += 1;
            if elsewhere >= LAGGING_READS {
                return Ended::Settled(Outcome::Stale);
            }
            tokio::time::sleep(IDLE).await;
            continue;
        }
        let refused = match chain.owner_at(commit.agent_id, block).await {
            Ok(owner) => (owner != open.owner).then_some(UpdateRefused::Sold),
            Err(error) => {
                return again(
                    format!("the agent's owner could not be read: {error:#}"),
                    Trouble::Outside,
                )
            }
        };
        update.base = live;
        let answer = match refused {
            Some(refused) => Err(refused.into()),
            None => chain.update_i_data(update.clone()).await,
        };
        match answer {
            Ok(update) => {
                let now = clock::now();
                if !write_down(seal_id, number, || commits.sent(seal_id, number, claim, update, now)).await {
                    return Ended::Lost;
                }
                sent = Some((update.tx_hash, now));
            }
            Err(error) => match error.downcast_ref::<UpdateRefused>() {
                Some(UpdateRefused::Moved) => {
                    elsewhere += 1;
                    if elsewhere >= LAGGING_READS {
                        return Ended::Settled(Outcome::Stale);
                    }
                    tokio::time::sleep(IDLE).await;
                }
                Some(UpdateRefused::Paused) => {
                    return again(
                        "AgenticID is paused; saves go on when it is not".into(),
                        Trouble::Outside,
                    )
                }
                Some(UpdateRefused::NoRoom(full)) => {
                    return again(full.to_string(), Trouble::NoRoom)
                }
                Some(UpdateRefused::NotAllowed) => {
                    return again(
                        "AgenticID takes no saves from this attestor at the moment".into(),
                        Trouble::Outside,
                    )
                }
                Some(refused) => {
                    refusals += 1;
                    if refusals >= REFUSALS {
                        return Ended::Settled(Outcome::Failed(refused.to_string()));
                    }
                    tokio::time::sleep(IDLE).await;
                }
                None if format!("{error:#}").contains("insufficient funds") => {
                    let left = chain.updates_left().await.ok().flatten().unwrap_or(0);
                    tracing::error!(?seal_id, left, "commit: the attestor's wallet cannot pay it");
                    return if left < PAYS_FOR_OTHERS {
                        let why = "the attestor cannot pay transactions at the moment";
                        again(why.into(), Trouble::Outside)
                    } else {
                        let why = "it costs more than the attestor can pay for one save";
                        again(why.into(), Trouble::TooDear)
                    };
                }
                None if matches!(chain.update_out(&update).await, Ok(None)) => {
                    return again(
                        format!("its transaction could not be sent: {error:#}"),
                        Trouble::Outside,
                    )
                }
                None => {
                    tracing::warn!(?seal_id, number, "commit: its transaction may be out all the same: {error:#}");
                    tokio::time::sleep(IDLE).await;
                }
            },
        }
    }
}

async fn watch(chain: Arc<dyn ChainClient>, commits: Arc<dyn CommitStore>) {
    let mut every = tokio::time::interval(TEND_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut round, mut stuck) = (0u64, None);
    loop {
        every.tick().await;
        stuck = tend(chain.as_ref(), stuck).await;
        if round % 2 == 0 {
            for line in alarms(commits.as_ref(), clock::now()).await {
                tracing::error!("{line}");
            }
        }
        if round % 20 == 0 {
            let a_day = commits.waiting(clock::now()).await.map_or(i64::MAX, |w| w.saves_a_day);
            if let Some(empty) = nearly_empty(chain.as_ref(), a_day).await {
                tracing::error!("{empty}");
            }
        }
        if round % 120 == 0 {
            for line in crowded_accounts(commits.as_ref()).await {
                tracing::error!("{line}");
            }
            match commits.forget_undone(clock::now()).await {
                Ok(0) => {}
                Ok(forgotten) => tracing::info!(forgotten, "commits: old ones that never happened are gone"),
                Err(error) => tracing::warn!(%error, "commits: old ones could not be removed"),
            }
        }
        round += 1;
    }
}

async fn tend(chain: &dyn ChainClient, stuck: Option<Stuck>) -> Option<Stuck> {
    match chain.tend_wallet(stuck).await {
        Ok(tended) => {
            if tended.hangs {
                tracing::error!(pending = tended.pending, "transactions of the attestor's wallet hang, and their price cannot be raised");
            }
            tended.stuck
        }
        Err(error) => {
            tracing::warn!(%error, "the transactions of the attestor's wallet could not be looked after");
            stuck
        }
    }
}

pub(crate) async fn alarms(commits: &dyn CommitStore, now: DateTime<Utc>) -> Vec<String> {
    let Ok(waiting) = commits.waiting(now).await else {
        return vec!["the saves of agents cannot be read from the database".into()];
    };
    let mut lines = vec![];
    if let Some(seconds) = waiting.since.map(|t| (now - t).num_seconds()).filter(|s| *s > LATE_AFTER_SECS) {
        lines.push(format!(
            "saves of agents are waiting: {} of them, the oldest for {} minutes; look at the attestor's wallet and its pending transactions",
            waiting.commits,
            seconds / 60
        ));
    }
    if waiting.saves_today * 2 >= waiting.saves_a_day {
        lines.push(format!(
            "agents have made {} saves in 24 hours, the attestor pays for {}; above that only containers that stop may save",
            waiting.saves_today, waiting.saves_a_day
        ));
    }
    lines
}

async fn crowded_accounts(commits: &dyn CommitStore) -> Vec<String> {
    let Ok(crowded) = commits.crowded(MOST_FILES_HELD / 2).await else {
        return vec!["the files of the storage accounts could not be counted".into()];
    };
    let told = |(account, files): (String, u64)| {
        format!("the storage account {account} has {files} files on record; its agent can save no more once there are {MOST_FILES_HELD}")
    };
    crowded.into_iter().map(told).collect()
}

async fn nearly_empty(chain: &dyn ChainClient, saves_a_day: i64) -> Option<String> {
    if !chain.attestor_may_update().await.ok()? {
        return None;
    }
    let left = chain.updates_left().await.ok()??;
    let few = u64::try_from(saves_a_day).map_or(FEW_LEFT, |a_day| a_day.min(FEW_LEFT));
    (left < few).then(|| {
        format!("the attestor's wallet pays for {left} more saves; without money no agent can save")
    })
}

#[cfg(test)]
mod on_a_chain;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, Address, B256, U256};
    use attestor_shared::commits::{AgentCommit, InMemoryCommitStore, KnownBoot, Submitted, GAS_OF_A_SAVE};
    use attestor_shared::mocks::{
        deployment_fixture, InMemoryDeploymentRepo, InMemoryEventBus, MockChain, UpdateFate,
    };
    use attestor_shared::{IntelligentData, SentUpdate, Tended, WsEvent};
    use serde_json::json;
    use std::sync::atomic::Ordering;

    const SEAL: B256 = B256::repeat_byte(0xaa);
    const OWNER: Address = Address::repeat_byte(0x0e);
    const BOOT: [u8; 32] = [1; 32];

    fn entry(name: &str) -> IntelligentData {
        IntelligentData {
            description: json!({"role": name}).to_string(),
            data_hash: keccak256(name.as_bytes()),
        }
    }

    fn payload(seal: B256, from: &str, to: &str) -> String {
        let to = entry(to);
        json!({
            "v": 1, "seal_id": seal, "agent_id": "42", "base": version_of(&[entry(from)]),
            "entries": [{"description": to.description, "hash": to.data_hash}],
            "sealed_keys": ["0xaabb"], "files": [],
        })
        .to_string()
    }

    fn commit_of(seal: B256, from: &str, to: &str) -> AgentCommit {
        AgentCommit::parse(&payload(seal, from, to)).unwrap()
    }

    fn commit(from: &str, to: &str) -> AgentCommit {
        commit_of(SEAL, from, to)
    }

    struct World {
        chain: Arc<MockChain>,
        store: Arc<InMemoryCommitStore>,
        rows: Arc<InMemoryDeploymentRepo>,
        events: Arc<InMemoryEventBus>,
    }

    fn world(on_chain: &str) -> World {
        let chain = Arc::new(MockChain::new());
        chain.seed_idata(vec![entry(on_chain)], vec![]);
        chain.set_owner_of(OWNER);
        let rows = Arc::new(InMemoryDeploymentRepo::default());
        rows.by_seal.lock().unwrap().insert(SEAL, deployment_fixture(SEAL));
        World {
            chain,
            store: InMemoryCommitStore::new(),
            rows,
            events: Arc::new(InMemoryEventBus::new()),
        }
    }

    impl World {
        async fn hand_in(&self, c: &AgentCommit, at: DateTime<Utc>) -> i64 {
            match self.store.submit(c, BOOT, OWNER, at).await.unwrap() {
                Submitted::Open(number) => number,
                other => panic!("{other:?}"),
            }
        }

        async fn take(&self, c: &AgentCommit, at: DateTime<Utc>) -> OpenCommit {
            self.hand_in(c, at).await;
            self.store.claim("w", at).await.unwrap().unwrap()
        }

        async fn work_on(&self, open: OpenCommit) -> Option<Outcome> {
            let (seal, number) = (open.commit.seal_id, open.number);
            carry_out(self.chain.as_ref(), self.store.as_ref(), open).await;
            self.store.outcome(seal, number).await.unwrap()
        }

        async fn through(&self, c: &AgentCommit, at: DateTime<Utc>) -> Option<Outcome> {
            let open = self.take(c, at).await;
            self.work_on(open).await
        }

        async fn next_try(&self) -> (Duration, OpenCommit) {
            let now = clock::now() + Age::milliseconds(100);
            for seconds in 0..3600 {
                let at = now + Age::seconds(seconds);
                if let Some(open) = self.store.claim("w", at).await.unwrap() {
                    return (Duration::from_secs(seconds as u64), open);
                }
            }
            panic!("nothing to do for an hour");
        }

        fn run(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
            run(
                self.chain.clone(),
                self.store.clone(),
                self.rows.clone(),
                self.events.clone(),
                "w".into(),
            )
        }

        fn sent(&self) -> usize {
            self.chain.updates.sent.lock().unwrap().len()
        }

        fn fails(&self, error: &str) {
            self.chain.updates.errors.lock().unwrap().push(anyhow::anyhow!(error.to_string()));
        }

        fn reads(&self, reads: Vec<anyhow::Result<Vec<IntelligentData>>>) {
            self.chain.updates.reads.lock().unwrap().extend(reads);
        }

        fn started_long_ago(&self, open: &mut OpenCommit, seconds: i64) {
            open.tried_at = clock::now() - Age::seconds(seconds);
            open.taken_at = clock::now() - Age::seconds(seconds);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn it_is_sent_once_as_it_was_handed_in() {
        let w = world("a");
        w.chain.updates.head.store(30, Ordering::SeqCst);
        let c = commit("a", "b");
        let outcome = w.through(&c, clock::now()).await;
        assert!(
            matches!(outcome, Some(Outcome::Done { tx_hash: Some(_), block: 31 })),
            "{outcome:?}"
        );
        {
            let sent = w.chain.updates.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, U256::from(42));
            assert_eq!(sent[0].1, c.entries);
            assert_eq!(sent[0].2, c.sealed_keys);
        }
        assert_eq!(*w.chain.updates.asked.lock().unwrap(), [(c.base, OWNER, 0)]);
        let next = commit("b", "c");
        w.through(&next, clock::now()).await;
        assert_eq!(
            w.chain.updates.asked.lock().unwrap()[1],
            (next.base, OWNER, 31),
            "not from a node that has not seen the one before"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_on_chain_already_costs_no_transaction() {
        for (on_chain, from) in [("b", "a"), ("b", "b")] {
            let w = world(on_chain);
            w.chain.updates.head.store(8, Ordering::SeqCst);
            assert_eq!(
                w.through(&commit(from, "b"), clock::now()).await,
                Some(Outcome::Done { tx_hash: None, block: 8 })
            );
            assert_eq!(w.sent(), 0);
            assert_eq!(w.store.waiting(clock::now()).await.unwrap().saves_today, 0, "nobody pays for it");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_from_another_version_is_not_sent() {
        let w = world("somebody else's");
        assert_eq!(
            w.through(&commit("a", "b"), clock::now()).await,
            Some(Outcome::Stale)
        );
        assert_eq!(w.sent(), 0);
        let w = world("a");
        w.chain.updates.errors.lock().unwrap().extend((0..LAGGING_READS).map(|_| UpdateRefused::Moved.into()));
        assert_eq!(
            w.through(&commit("a", "b"), clock::now()).await,
            Some(Outcome::Stale),
            "it moved on while the wallet was waited for"
        );
        assert_eq!(w.sent(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_shows_another_state_for_a_moment_is_asked_again() {
        let w = world("a");
        w.reads(vec![Ok(vec![entry("before a")]), Ok(vec![entry("before a")])]);
        w.chain.updates.errors.lock().unwrap().push(UpdateRefused::Moved.into());
        w.reads(vec![]);
        let open = w.take(&commit("a", "b"), clock::now()).await;
        assert_eq!(w.work_on(open).await, Some(Outcome::Stale), "three times is the chain itself");

        let w = world("a");
        w.reads(vec![Ok(vec![entry("before a")])]);
        w.chain.updates.errors.lock().unwrap().push(UpdateRefused::Moved.into());
        let outcome = w.through(&commit("a", "b"), clock::now()).await;
        assert!(matches!(outcome, Some(Outcome::Done { .. })), "{outcome:?}");
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_has_not_seen_the_last_save_is_not_believed() {
        let w = world("a");
        let open = w.take(&commit("a", "b"), clock::now()).await;
        w.store
            .settle(SEAL, 1, &open.claim, &Outcome::Done { tx_hash: None, block: 50 }, false, clock::now())
            .await
            .unwrap();
        w.chain.seed_idata(vec![entry("c")], vec![]);
        w.chain.updates.head.store(49, Ordering::SeqCst);
        assert_eq!(w.through(&commit("b", "c"), clock::now()).await, None, "it shows a state of long ago");
        w.chain.seed_idata(vec![entry("b")], vec![]);
        w.chain.updates.head.store(50, Ordering::SeqCst);
        let (_, open) = w.next_try().await;
        let outcome = w.work_on(open).await;
        assert!(matches!(outcome, Some(Outcome::Done { tx_hash: Some(_), .. })), "{outcome:?}");
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_save_of_an_agent_says_from_which_block_a_node_is_believed() {
        let w = world("before a");
        w.chain.updates.head.store(49, Ordering::SeqCst);
        let to = entry("b");
        let c = AgentCommit::parse(
            &json!({
                "v": 1, "seal_id": SEAL, "agent_id": "42", "base": version_of(&[entry("a")]), "block": 50,
                "entries": [{"description": to.description, "hash": to.data_hash}],
                "sealed_keys": ["0xaabb"], "files": [],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(w.through(&c, clock::now()).await, None, "not stale: the node has not seen it");
        w.chain.seed_idata(vec![entry("a")], vec![]);
        w.chain.updates.head.store(50, Ordering::SeqCst);
        let (_, open) = w.next_try().await;
        assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })));
        assert_eq!(*w.chain.updates.asked.lock().unwrap(), [(c.base, OWNER, 50)]);
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_contract_refuses_three_times_is_given_up() {
        let refusals: [fn() -> UpdateRefused; 3] = [
            || UpdateRefused::Reverts("ERC721NonexistentToken".into()),
            || UpdateRefused::TooMuchGas(12_000_001),
            || UpdateRefused::Sold,
        ];
        for refused in refusals {
            for (times, given_up) in [(REFUSALS, true), (REFUSALS - 1, false)] {
                let w = world("a");
                w.chain
                    .updates
                    .errors
                    .lock()
                    .unwrap()
                    .extend((0..times).map(|_| refused().into()));
                let outcome = w.through(&commit("a", "b"), clock::now()).await;
                if given_up {
                    assert_eq!(outcome, Some(Outcome::Failed(refused().to_string())));
                } else {
                    assert!(matches!(outcome, Some(Outcome::Done { .. })), "a node may be behind: {outcome:?}");
                }
                assert_eq!(w.sent(), usize::from(!given_up));
            }
        }
        for reverts in [REVERTS, REVERTS - 1] {
            let w = world("a");
            let (c, t) = (commit("a", "b"), clock::now());
            w.chain.updates.next.lock().unwrap().extend((0..reverts).map(|_| UpdateFate::Reverted));
            w.hand_in(&c, t).await;
            let mut outcome = None;
            for _ in 0..REVERTS {
                assert_eq!(outcome, None, "one that reverted is tried again");
                let (_, open) = w.next_try().await;
                outcome = w.work_on(open).await;
            }
            let gave_up = matches!(&outcome, Some(Outcome::Failed(why)) if why.contains("reverted"));
            assert_eq!(gave_up, reverts == REVERTS, "{outcome:?}");
            assert_eq!(w.sent(), REVERTS as usize);
            assert_eq!(w.store.waiting(t).await.unwrap().saves_today, i64::from(REVERTS), "each is paid");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_save_waits_while_the_contract_is_paused() {
        let w = world("a");
        w.hand_in(&commit("a", "b"), clock::now()).await;
        let for_a_while: [fn() -> UpdateRefused; 2] = [|| UpdateRefused::Paused, || UpdateRefused::NotAllowed];
        for round in 0..6 {
            w.chain.updates.errors.lock().unwrap().push(for_a_while[round % 2]().into());
            let (_, open) = w.next_try().await;
            assert_eq!(w.work_on(open).await, None);
        }
        let (_, open) = w.next_try().await;
        assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn a_last_save_goes_on_from_whatever_became_of_the_one_before() {
        for landed in [true, false] {
            let w = world("a");
            w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
            let first = w.take(&commit("a", "b"), clock::now()).await;
            assert_eq!(w.work_on(first).await, None);
            let tx = *w.chain.updates.fates.lock().unwrap().keys().next().unwrap();
            let mut last: serde_json::Value = serde_json::from_str(&payload(SEAL, "a", "c")).unwrap();
            last["last"] = json!(true);
            w.hand_in(&AgentCommit::parse(&last.to_string()).unwrap(), clock::now()).await;
            let (_, mut open) = w.next_try().await;
            assert_eq!(open.number, 1, "the first one ends first");
            open.reverts = REVERTS - 1;
            w.chain.mine(tx, landed);
            if landed {
                w.chain.seed_idata(vec![entry("b")], vec![]);
            }
            w.work_on(open).await.unwrap();
            let (_, open) = w.next_try().await;
            assert_eq!(open.number, 2);
            assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })), "{landed}");
            let on = if landed { "b" } else { "a" };
            assert_eq!(w.chain.updates.asked.lock().unwrap()[1].0, version_of(&[entry(on)]));
            assert_eq!(w.sent(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_owner_reads_that_a_save_of_a_gone_container_was_lost() {
        let anew = "its sandbox still has it and saves it at the next start; a reset loses it";
        let gone = "it goes on from the save before";
        for (present, disk_is_there, more_to_come, told) in [
            (false, true, false, true),
            (false, false, false, true),
            (true, true, false, false),
            (false, false, true, false),
        ] {
            let w = world("somebody else's");
            let mut open = w.take(&commit("a", "b"), clock::now()).await;
            (open.of_present_boot, open.disk_is_there) = (present, disk_is_there);
            if more_to_come {
                let mut last: serde_json::Value = serde_json::from_str(&payload(SEAL, "a", "c")).unwrap();
                last["last"] = json!(true);
                w.hand_in(&AgentCommit::parse(&last.to_string()).unwrap(), clock::now()).await;
            }
            let said = carry_out(w.chain.as_ref(), w.store.as_ref(), open).await;
            assert_eq!(said.as_deref(), told.then_some(CHANGED_MEANWHILE));
        }
        for (disk_is_there, rest) in [(true, anew), (false, gone)] {
            let w = world("a");
            let mut open = w.take(&commit("a", "b"), clock::now()).await;
            (open.of_present_boot, open.disk_is_there, open.reverts) = (false, disk_is_there, REVERTS - 1);
            w.chain.updates.next.lock().unwrap().push(UpdateFate::Reverted);
            let said = carry_out(w.chain.as_ref(), w.store.as_ref(), open).await.unwrap();
            assert!(said.starts_with("what the agent saved last did not get on chain (its transaction 0x"), "{said}");
            assert!(said.ends_with(&format!(" reverted): {rest}")), "{said}");
        }
        let w = world("a");
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        (open.of_present_boot, open.disk_is_there) = (false, false);
        w.started_long_ago(&mut open, GIVE_UP_FOR_A_GONE_CONTAINER_SECS + 5);
        w.fails("http://10.0.0.1 refused");
        let said = carry_out(w.chain.as_ref(), w.store.as_ref(), open).await.unwrap();
        assert!(said.ends_with(gone) && !said.contains("10.0.0.1"), "{said}");
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        open.of_present_boot = false;
        assert_eq!(carry_out(w.chain.as_ref(), w.store.as_ref(), open).await, None, "it is on chain");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_save_is_written_on_the_agents_row() {
        let w = world("somebody else's");
        w.store.know(SEAL, KnownBoot { closed: Some((BOOT, clock::now())), ..KnownBoot::default() });
        let mut last: serde_json::Value = serde_json::from_str(&payload(SEAL, "a", "b")).unwrap();
        last["last"] = json!(true);
        w.hand_in(&AgentCommit::parse(&last.to_string()).unwrap(), clock::now()).await;
        let running = tokio::spawn(w.run());
        tokio::time::sleep(Duration::from_secs(10)).await;
        running.abort();
        let status = w.rows.by_seal.lock().unwrap()[&SEAL].container_status.clone().unwrap();
        assert!(status.reason.unwrap().starts_with("what the agent saved last did not get on chain"));
        let events = w.events.events.lock().unwrap();
        assert!(matches!(&events[..], [WsEvent::ContainerWarning { seal_id, .. }] if *seal_id == SEAL), "{events:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_sold_agents_save_ends_even_while_nothing_can_be_paid() {
        let w = world("a");
        w.chain.set_owner_of(Address::repeat_byte(0xbb));
        w.fails("insufficient funds for gas");
        let outcome = w.through(&commit("a", "b"), clock::now()).await;
        assert_eq!(outcome, Some(Outcome::Failed(UpdateRefused::Sold.to_string())), "its buyer waits for it");
        let w = world("a");
        w.chain.set_owner_of_failure(true);
        assert_eq!(w.through(&commit("a", "b"), clock::now()).await, None);
        w.chain.set_owner_of_failure(false);
        let (_, open) = w.next_try().await;
        assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn what_fails_outside_does_not_count_against_it() {
        let w = world("a");
        let c = commit("a", "b");
        w.hand_in(&c, clock::now() - Age::hours(5)).await;
        let mut pauses = vec![];
        for error in [
            "timeout",
            "update timed out while waiting for signer nonce lock",
            "insufficient funds for gas * price + value",
            "http://10.0.0.1 refused",
            "error returned from database",
            "timeout",
            "timeout",
        ] {
            w.fails(error);
            let (pause, open) = w.next_try().await;
            pauses.push(pause.as_secs());
            assert_eq!(w.work_on(open).await, None, "{error}");
            assert!(w.store.is_open(SEAL).await.unwrap());
        }
        assert_eq!(pauses, [0, 5, 10, 20, 40, 80, 120]);
        w.reads(vec![Err(anyhow::anyhow!("no answer"))]);
        let (pause, open) = w.next_try().await;
        assert_eq!((pause.as_secs(), w.work_on(open).await), (120, None));
        let (_, open) = w.next_try().await;
        let outcome = w.work_on(open).await;
        assert!(matches!(outcome, Some(Outcome::Done { .. })), "{outcome:?}");
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn it_is_given_up_when_its_container_can_make_it_anew() {
        for (present, seconds, over) in [
            (true, GIVE_UP_TRYING_SECS - 5, false),
            (true, GIVE_UP_TRYING_SECS + 5, true),
            (false, GIVE_UP_TRYING_SECS + 5, false),
            (false, GIVE_UP_FOR_A_GONE_CONTAINER_SECS - 5, false),
            (false, GIVE_UP_FOR_A_GONE_CONTAINER_SECS + 5, true),
        ] {
            let w = world("a");
            let mut open = w.take(&commit("a", "b"), clock::now()).await;
            open.of_present_boot = present;
            w.started_long_ago(&mut open, seconds);
            w.fails("http://10.0.0.1 refused");
            let outcome = w.work_on(open).await;
            match outcome {
                Some(Outcome::Failed(why)) if over => assert!(why.contains("could not be sent"), "{why}"),
                None if !over => {}
                other => panic!("{present} {seconds}: {other:?}"),
            }
        }
        let w = world("a");
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        w.started_long_ago(&mut open, 2 * GIVE_UP_FOR_A_GONE_CONTAINER_SECS);
        let outcome = w.work_on(open).await;
        assert!(
            matches!(outcome, Some(Outcome::Done { .. })),
            "after a long outage it is tried all the same: {outcome:?}"
        );
    }

    #[test]
    fn how_long_it_is_tried() {
        use Trouble::*;
        let now = clock::now();
        let ago = |seconds| now - Age::seconds(seconds);
        let (long, very_long) = (GIVE_UP_TRYING_SECS + 1, GIVE_UP_FOR_A_GONE_CONTAINER_SECS + 1);
        for (trouble, present, tried, taken, over) in [
            (MayLand, true, very_long, very_long, false),
            (MayLand, false, very_long, very_long, false),
            (NoRoom, true, very_long, very_long, false),
            (NoRoom, false, long, long, false),
            (NoRoom, false, long, very_long, true),
            (Outside, true, long, long, true),
            (Outside, false, long, long, false),
            (Outside, false, long, very_long, true),
            (Outside, false, 60, very_long, false),
            (TooDear, false, long, long, true),
            (TooDear, false, 60, very_long, false),
        ] {
            let ends = given_up(trouble, ago(tried), ago(taken), present, now);
            assert_eq!(ends, over, "{trouble:?}, present {present}, {tried} s of {taken} s");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_only_a_full_wallet_could_pay_does_not_hold_up_a_reset_for_hours() {
        for (left, over) in [(None, false), (Some(PAYS_FOR_OTHERS - 1), false), (Some(PAYS_FOR_OTHERS), true)] {
            let w = world("a");
            *w.chain.updates.left.lock().unwrap() = left;
            let mut open = w.take(&commit("a", "b"), clock::now()).await;
            open.of_present_boot = false;
            w.started_long_ago(&mut open, GIVE_UP_TRYING_SECS + 5);
            w.fails("insufficient funds for gas * price + value");
            assert_eq!(w.work_on(open).await.is_some(), over, "the wallet pays {left:?} other saves");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_runs_from_the_first_try_not_from_the_queue() {
        for (present, hours) in [(true, 3), (false, 7)] {
            let w = world("a");
            w.hand_in(&commit("a", "b"), clock::now() - Age::hours(hours)).await;
            w.fails("timeout");
            let mut open = w.store.claim("w", clock::now()).await.unwrap().unwrap();
            open.of_present_boot = present;
            assert_eq!(w.work_on(open).await, None, "the worker was away for hours");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_out_already_is_followed_unless_it_is_an_older_one_with_the_same_content() {
        for (not_before, is_ours) in [(9, true), (10, false)] {
            let w = world("a");
            w.chain.updates.head.store(30, Ordering::SeqCst);
            let mut open = w.take(&commit("a", "b"), clock::now()).await;
            open.not_before = not_before;
            let out = SentUpdate { tx_hash: B256::repeat_byte(7), gas: GAS_OF_A_SAVE };
            w.chain.updates.out.lock().unwrap().push_back(Some(out));
            w.chain.mined_in(out.tx_hash, 9);
            let Some(Outcome::Done { tx_hash, block }) = w.work_on(open).await else {
                panic!("not done: {not_before}");
            };
            assert_eq!((tx_hash == Some(out.tx_hash), block), (is_ours, if is_ours { 9 } else { 31 }));
            assert_eq!(w.sent(), usize::from(!is_ours));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_is_cut_off_after_half_an_hour_of_trying_is_followed() {
        let w = world("a");
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        w.started_long_ago(&mut open, GIVE_UP_TRYING_SECS + 5);
        w.fails("update timed out; broadcast status is unknown");
        let out = SentUpdate { tx_hash: B256::repeat_byte(7), gas: GAS_OF_A_SAVE };
        w.chain.mined_in(out.tx_hash, 9);
        w.chain.updates.out.lock().unwrap().extend([None, Some(out), Some(out)]);
        let done = Outcome::Done { tx_hash: Some(out.tx_hash), block: 9 };
        assert_eq!(w.work_on(open).await, Some(done));
        assert_eq!(w.sent(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_under_way_is_followed_not_sent_again() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        w.started_long_ago(&mut open, 9 * GIVE_UP_FOR_A_GONE_CONTAINER_SECS);
        let from = tokio::time::Instant::now();
        assert_eq!(w.work_on(open).await, None, "it may land, so it is not given up");
        assert!(from.elapsed() <= Duration::from_secs(30), "others wait for its place");
        for _ in 0..5 {
            let (pause, open) = w.next_try().await;
            assert_eq!(pause, PENDING_PAUSE);
            assert_eq!(w.work_on(open).await, None);
        }
        assert_eq!(w.sent(), 1);
        let tx = *w.chain.updates.fates.lock().unwrap().keys().next().unwrap();
        w.chain.mine(tx, true);
        let (_, open) = w.next_try().await;
        assert!(matches!(
            w.work_on(open).await,
            Some(Outcome::Done { tx_hash: Some(done), .. }) if done == tx
        ));
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn one_the_node_forgot_is_sent_again_unless_it_landed() {
        for (on_chain, sent) in [("a", 1), ("b", 0)] {
            let w = world(on_chain);
            let mut open = w.take(&commit("a", "b"), clock::now()).await;
            open.tx_hash = Some(B256::repeat_byte(9));
            open.sent_at = Some(clock::now() - Age::seconds(FORGOTTEN_BY_THE_NODE_SECS + 5));
            assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })));
            assert_eq!(w.sent(), sent, "{on_chain}");
        }
        let w = world("a");
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        open.tx_hash = Some(B256::repeat_byte(9));
        open.sent_at = Some(clock::now() - Age::seconds(FORGOTTEN_BY_THE_NODE_SECS - 30));
        assert_eq!(w.work_on(open).await, None, "a node may not know it for a while");
        assert_eq!(w.sent(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn who_lost_a_commit_stops_working_on_it() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let mut open = w.take(&commit("a", "b"), clock::now()).await;
        let theirs = std::mem::replace(&mut open.claim, "w/somebody".into());
        let from = tokio::time::Instant::now();
        assert_eq!(w.work_on(open.clone()).await, None);
        assert_eq!(from.elapsed(), Duration::ZERO, "it does not follow a transaction that is not its own");
        let clumsy = Clumsy { store: w.store.clone(), broken: 8.into(), kept: 0.into() };
        carry_out(w.chain.as_ref(), &clumsy, open).await;
        assert_eq!(from.elapsed(), KEEP_EVERY * 3, "as soon as the database can say so");
        assert!(w.store.keep(SEAL, 1, &theirs, clock::now()).await.unwrap());
    }

    struct Clumsy {
        store: Arc<InMemoryCommitStore>,
        broken: std::sync::atomic::AtomicI32,
        kept: std::sync::atomic::AtomicU32,
    }

    impl Clumsy {
        fn works(&self) -> anyhow::Result<()> {
            let left = self.broken.fetch_sub(1, Ordering::SeqCst);
            anyhow::ensure!(left <= 0, "the database is away");
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl CommitStore for Clumsy {
        async fn boot(&self, _: B256, _: [u8; 32]) -> anyhow::Result<attestor_shared::commits::BootSeen> {
            unimplemented!()
        }
        async fn standing(&self, _: B256, _: [u8; 32], _: bool, _: DateTime<Utc>) -> anyhow::Result<attestor_shared::commits::Standing> {
            unimplemented!()
        }
        async fn submit(&self, _: &AgentCommit, _: [u8; 32], _: Address, _: DateTime<Utc>) -> anyhow::Result<Submitted> {
            unimplemented!()
        }
        async fn outcome(&self, _: B256, _: i64) -> anyhow::Result<Option<Outcome>> {
            unimplemented!()
        }
        async fn claim(&self, _: &str, _: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>> {
            unimplemented!()
        }
        async fn keep(&self, seal: B256, n: i64, claim: &str, now: DateTime<Utc>) -> anyhow::Result<bool> {
            self.kept.fetch_add(1, Ordering::SeqCst);
            self.works()?;
            self.store.keep(seal, n, claim, now).await
        }
        async fn sent(&self, seal: B256, n: i64, claim: &str, update: SentUpdate, now: DateTime<Utc>) -> anyhow::Result<bool> {
            self.works()?;
            self.store.sent(seal, n, claim, update, now).await
        }
        async fn reverted(&self, seal: B256, n: i64, claim: &str, now: DateTime<Utc>) -> anyhow::Result<bool> {
            self.works()?;
            self.store.reverted(seal, n, claim, now).await
        }
        async fn has_open(&self, _: &AgentCommit) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn files_held(&self, _: &str) -> anyhow::Result<u64> {
            unimplemented!()
        }
        async fn put_back(&self, seal: B256, n: i64, claim: &str, at: DateTime<Utc>) -> anyhow::Result<bool> {
            self.works()?;
            self.store.put_back(seal, n, claim, at).await
        }
        async fn settle(&self, seal: B256, n: i64, claim: &str, outcome: &Outcome, paid_for: bool, now: DateTime<Utc>) -> anyhow::Result<bool> {
            self.works()?;
            self.store.settle(seal, n, claim, outcome, paid_for, now).await
        }
        async fn is_open(&self, _: B256) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn files_on_their_way(&self, _: B256) -> anyhow::Result<Vec<attestor_shared::agent_storage::AgentFile>> {
            unimplemented!()
        }
        async fn with_files_to_go(&self, _: B256, _: i64, _: DateTime<Utc>) -> anyhow::Result<Vec<B256>> {
            unimplemented!()
        }
        async fn choose_what_goes(&self, _: B256, _: B256, _: &[B256], _: i64, _: DateTime<Utc>) -> anyhow::Result<Vec<attestor_shared::agent_storage::AgentFile>> {
            unimplemented!()
        }
        async fn is_gone(&self, _: B256, _: &attestor_shared::agent_storage::AgentFile, _: DateTime<Utc>) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn stay(&self, _: B256, _: &[attestor_shared::agent_storage::AgentFile], _: DateTime<Utc>) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn kept_bytes(&self, _: B256, _: B256, _: &[B256]) -> anyhow::Result<Option<u64>> {
            unimplemented!()
        }
        async fn holds_up_a_start(&self, _: B256, _: [u8; 32], _: Option<DateTime<Utc>>) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn may_save(&self, _: B256, _: [u8; 32]) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn runs(&self, _: B256, _: [u8; 32]) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn crowded(&self, from: u64) -> anyhow::Result<Vec<(String, u64)>> {
            self.works()?;
            Ok(vec![("acc".into(), from)])
        }
        async fn no_more(&self, _: B256, _: [u8; 32], _: &serde_json::Value) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn leave_word(&self, _: B256, _: [u8; 32], _: Option<&str>) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn lost_before(&self, _: B256, _: [u8; 32]) -> anyhow::Result<Option<attestor_shared::commits::Loss>> {
            unimplemented!()
        }
        async fn last_save_expected(&self, _: B256, _: Age) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn last_block(&self, _: B256) -> anyhow::Result<u64> {
            unimplemented!()
        }
        async fn waiting(&self, _: DateTime<Utc>) -> anyhow::Result<attestor_shared::commits::Waiting> {
            anyhow::bail!("the database is away")
        }
        async fn files_of(&self, _: B256, _: B256) -> anyhow::Result<Option<Vec<attestor_shared::agent_storage::AgentFile>>> {
            unimplemented!()
        }
        async fn held_bytes(&self, _: &str) -> anyhow::Result<u64> {
            unimplemented!()
        }
        async fn held_with(&self, _: &str, _: &[attestor_shared::agent_storage::AgentFile]) -> anyhow::Result<u64> {
            unimplemented!()
        }
        async fn forget_undone(&self, _: DateTime<Utc>) -> anyhow::Result<u64> {
            unimplemented!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_outcome_that_cannot_be_written_is_written_later() {
        for (fails, outcome) in [(None, true), (Some("timeout"), false)] {
            let w = world("a");
            if let Some(error) = fails {
                w.fails(error);
            }
            let open = w.take(&commit("a", "b"), clock::now()).await;
            let clumsy = Clumsy {
                store: w.store.clone(),
                broken: 6.into(),
                kept: 0.into(),
            };
            carry_out(w.chain.as_ref(), &clumsy, open).await;
            assert_eq!(w.store.outcome(SEAL, 1).await.unwrap().is_some(), outcome);
            assert_eq!(w.sent(), usize::from(outcome));
            if !outcome {
                let (_, open) = w.next_try().await;
                assert_eq!(open.tries, 2, "it was put back");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn who_works_on_it_says_so() {
        let w = world("a");
        let open = w.take(&commit("a", "b"), clock::now()).await;
        let clumsy = Clumsy {
            store: w.store.clone(),
            broken: 5.into(),
            kept: 0.into(),
        };
        let from = tokio::time::Instant::now();
        carry_out(w.chain.as_ref(), &clumsy, open).await;
        let times = from.elapsed().as_secs() / KEEP_EVERY.as_secs();
        assert!(times > 0 && u64::from(clumsy.kept.load(Ordering::SeqCst)) == times, "every 15 s");
        assert!(KEEP_EVERY.as_secs() * 3 < attestor_shared::commits::CLAIM_LOST_AFTER_SECS as u64);
    }

    #[tokio::test(start_paused = true)]
    async fn saves_that_cannot_go_on_leave_their_places_to_others() {
        for stuck in ["pending", "insufficient funds for gas"] {
            let w = world("a");
            let seal = |n: usize| B256::repeat_byte(n as u8 + 1);
            for n in 0..AT_ONCE {
                if stuck == "pending" {
                    w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
                } else {
                    w.fails(stuck);
                }
                w.hand_in(&commit_of(seal(n), "a", "b"), clock::now()).await;
            }
            let running = tokio::spawn(w.run());
            tokio::time::sleep(Duration::from_secs(3)).await;
            w.hand_in(&commit_of(seal(AT_ONCE), "a", "b"), clock::now()).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert!(
                !w.store.is_open(seal(AT_ONCE)).await.unwrap(),
                "{stuck}: the ninth agent is not held up"
            );
            running.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_loop_takes_what_was_handed_in() {
        let w = world("a");
        let running = tokio::spawn(w.run());
        tokio::time::sleep(Duration::from_secs(5)).await;
        w.hand_in(&commit("a", "b"), clock::now()).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!w.store.is_open(SEAL).await.unwrap());
        assert_eq!(w.sent(), 1);
        running.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn the_wallet_is_looked_after_all_the_time() {
        let w = world("a");
        let now = tokio::time::Instant::now();
        let stuck = Stuck { nonce: 7, block: 100, since: now, refused_at: None, refused_for: Duration::ZERO };
        w.chain.updates.tends.lock().unwrap().extend([
            Ok(Tended { stuck: Some(stuck), pending: 1, ..Tended::default() }),
            Err(anyhow::anyhow!("the chain does not answer")),
            Ok(Tended { stuck: Some(stuck), pending: 1, hangs: true }),
        ]);
        let running = tokio::spawn(w.run());
        tokio::time::sleep(TEND_EVERY * 4 + IDLE).await;
        running.abort();
        let some = Some(stuck);
        assert_eq!(*w.chain.updates.tended.lock().unwrap(), [None, some, some, some, None]);
    }

    #[tokio::test]
    async fn the_alarms() {
        let w = world("a");
        let now = clock::now();
        *w.store.saves_a_day.lock().unwrap() = Some(100);
        assert_eq!(alarms(w.store.as_ref(), now).await, [] as [String; 0]);
        w.hand_in(&commit("a", "b"), now - Age::seconds(LATE_AFTER_SECS + 130)).await;
        assert!(alarms(w.store.as_ref(), now - Age::seconds(130)).await.is_empty());
        let said = alarms(w.store.as_ref(), now).await;
        assert!(said.len() == 1 && said[0].contains("1 of them, the oldest for 7 minutes"), "{said:?}");
        let open = w.store.claim("w", now).await.unwrap().unwrap();
        let update = |gas| SentUpdate { tx_hash: B256::ZERO, gas };
        w.store.sent(SEAL, 1, &open.claim, update(49 * GAS_OF_A_SAVE), now).await.unwrap();
        w.store.settle(SEAL, 1, &open.claim, &Outcome::Stale, true, now).await.unwrap();
        assert!(alarms(w.store.as_ref(), now).await.is_empty());
        w.store.know(B256::ZERO, KnownBoot { current: Some(BOOT), ..KnownBoot::default() });
        let open = w.take(&commit_of(B256::ZERO, "a", "b"), now).await;
        w.store.sent(B256::ZERO, 1, &open.claim, update(1), now).await.unwrap();
        w.store.settle(B256::ZERO, 1, &open.claim, &Outcome::Stale, true, now).await.unwrap();
        let said = alarms(w.store.as_ref(), now).await;
        assert!(said.len() == 1 && said[0].contains("50 saves in 24 hours, the attestor pays for 100"), "{said:?}");
        let clumsy = Clumsy { store: w.store.clone(), broken: 0.into(), kept: 0.into() };
        assert_eq!(alarms(&clumsy, now).await.len(), 1);
        let said = crowded_accounts(&clumsy).await;
        assert!(said.len() == 1 && said[0].contains("storage account acc has 50000 files"), "{said:?}");
        clumsy.broken.store(1, Ordering::SeqCst);
        assert_eq!(crowded_accounts(&clumsy).await, ["the files of the storage accounts could not be counted"]);

        *w.chain.updates.left.lock().unwrap() = Some(3);
        assert_eq!(nearly_empty(w.chain.as_ref(), 2000).await, None, "this attestor sends no saves");
        w.chain.updates.allowed.store(true, Ordering::SeqCst);
        assert!(nearly_empty(w.chain.as_ref(), 2000).await.unwrap().contains("3 more saves"));
        assert_eq!(nearly_empty(w.chain.as_ref(), 3).await, None, "that is a day's worth");
        assert!(nearly_empty(w.chain.as_ref(), 4).await.is_some());
        *w.chain.updates.left.lock().unwrap() = Some(FEW_LEFT);
        assert_eq!(nearly_empty(w.chain.as_ref(), 2000).await, None);
        *w.chain.updates.left.lock().unwrap() = None;
        assert_eq!(nearly_empty(w.chain.as_ref(), 2000).await, None);
    }
}
