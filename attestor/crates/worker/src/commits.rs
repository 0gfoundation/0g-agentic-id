use attestor_shared::chain::UpdateRefused;
use attestor_shared::commits::{version_of, CommitStore, OpenCommit, Outcome};
use attestor_shared::{ChainClient, Nonces, TransactionOutcome, Update};
use chrono::{DateTime, Duration as Age, Utc};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const AT_ONCE: usize = 8;
const IDLE: Duration = Duration::from_secs(1);
const STORE_AWAY: Duration = Duration::from_secs(5);
const KEEP_EVERY: Duration = Duration::from_secs(15);
const LONGEST_PAUSE: Duration = Duration::from_secs(120);
const FIRST_PAUSE: Duration = Duration::from_secs(5);
const LOOKS_AT_A_TRANSACTION: u32 = 20;
const PENDING_PAUSE: Duration = Duration::from_secs(10);
const LAGGING_READS: u32 = 3;
const FORGOTTEN_BY_THE_NODE_SECS: i64 = 120;
const GIVE_UP_TRYING_SECS: i64 = 30 * 60;
const GIVE_UP_FOR_A_GONE_CONTAINER_SECS: i64 = 6 * 60 * 60;
const WATCH_EVERY: Duration = Duration::from_secs(60);
const LATE_AFTER_SECS: i64 = 5 * 60;
const HANGS_AFTER: Duration = Duration::from_secs(3 * 60);
const FEW_LEFT: u64 = 100;

pub async fn run(chain: Arc<dyn ChainClient>, commits: Arc<dyn CommitStore>, worker: String) {
    tokio::spawn(watch(chain.clone(), commits.clone()));
    let slots = Arc::new(Semaphore::new(AT_ONCE));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        match commits.claim(&worker, Utc::now()).await {
            Ok(Some(open)) => {
                let (chain, commits) = (chain.clone(), commits.clone());
                tokio::spawn(async move {
                    carry_out(chain.as_ref(), commits.as_ref(), open).await;
                    drop(slot);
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
    Settled(Outcome),
    Again {
        after: Duration,
        why: String,
        out: bool,
    },
}

pub(crate) async fn carry_out(
    chain: &dyn ChainClient,
    commits: &dyn CommitStore,
    open: OpenCommit,
) {
    let (seal_id, number, claim) = (open.commit.seal_id, open.number, open.claim.clone());
    let (tried_at, taken_at, present) = (open.tried_at, open.taken_at, open.of_present_boot);
    let work = drive(chain, commits, open);
    tokio::pin!(work);
    let mut beat = tokio::time::interval(KEEP_EVERY);
    beat.tick().await;
    let ended = loop {
        tokio::select! {
            ended = &mut work => break ended,
            _ = beat.tick() => match commits.keep(seal_id, number, &claim, Utc::now()).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(?seal_id, number, "commit: another worker has it now");
                    return;
                }
                Err(error) => tracing::warn!(?seal_id, number, %error, "commit: could not say that it is still being worked on"),
            }
        }
    };
    let outcome = match ended {
        Ended::Settled(outcome) => Some(outcome),
        Ended::Again { after, why, out } => {
            let now = Utc::now();
            if !out && given_up(tried_at, taken_at, present, now) {
                Some(Outcome::Failed(why))
            } else {
                tracing::warn!(?seal_id, number, %why, "commit: again in {} s", after.as_secs());
                let again_at = now + Age::from_std(after).unwrap_or(Age::zero());
                write_down(seal_id, number, || commits.put_back(seal_id, number, &claim, again_at)).await;
                None
            }
        }
    };
    let Some(outcome) = outcome else { return };
    match &outcome {
        Outcome::Done { tx_hash, block } => tracing::info!(?seal_id, number, ?tx_hash, block, "commit: done"),
        Outcome::Stale => tracing::info!(?seal_id, number, "commit: the chain moved on, not sent"),
        Outcome::Failed(reason) => tracing::error!(?seal_id, number, %reason, "commit: given up"),
    }
    write_down(seal_id, number, || {
        commits.settle(seal_id, number, &claim, &outcome, Utc::now())
    })
    .await;
}

fn given_up(
    tried_at: DateTime<Utc>,
    taken_at: DateTime<Utc>,
    of_present_boot: bool,
    now: DateTime<Utc>,
) -> bool {
    if of_present_boot {
        (now - tried_at).num_seconds() > GIVE_UP_TRYING_SECS
    } else {
        (now - taken_at).num_seconds() > GIVE_UP_FOR_A_GONE_CONTAINER_SECS
    }
}

async fn write_down<F, Fut>(seal_id: attestor_shared::SealId, number: i64, write: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<bool>>,
{
    let mut pause = IDLE;
    loop {
        match write().await {
            Ok(true) => return,
            Ok(false) => {
                tracing::warn!(?seal_id, number, "commit: another worker has it now");
                return;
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
    let version = commit.version();
    let again = |why: String, out: bool| Ended::Again {
        after: pause_after(open.tries),
        why,
        out,
    };
    let mut sent = open.tx_hash.zip(open.sent_at);
    let (mut elsewhere, mut looks) = (0, 0);
    loop {
        if let Some((tx_hash, at)) = sent {
            match chain.transaction_outcome(tx_hash).await {
                Ok(TransactionOutcome::Mined(receipt)) if receipt.success => {
                    return Ended::Settled(Outcome::Done {
                        tx_hash: Some(tx_hash),
                        block: receipt.block_number,
                    })
                }
                Ok(TransactionOutcome::Mined(_)) => {
                    return Ended::Settled(Outcome::Failed(format!(
                        "its transaction {tx_hash:#x} reverted"
                    )))
                }
                Ok(TransactionOutcome::Unknown)
                    if (Utc::now() - at).num_seconds() > FORGOTTEN_BY_THE_NODE_SECS =>
                {
                    tracing::warn!(seal_id = ?commit.seal_id, ?tx_hash, "commit: the chain dropped its transaction");
                    sent = None;
                }
                Ok(_) => {
                    looks += 1;
                    if looks > LOOKS_AT_A_TRANSACTION {
                        return Ended::Again {
                            after: PENDING_PAUSE,
                            why: format!("its transaction {tx_hash:#x} is not mined yet"),
                            out: true,
                        };
                    }
                    tokio::time::sleep(IDLE).await;
                }
                Err(error) => {
                    return again(
                        format!("its transaction could not be looked up: {error:#}"),
                        true,
                    )
                }
            }
            continue;
        }
        match chain.entries_since(commit.agent_id, open.not_before).await {
            Ok((live, block)) => {
                let live = version_of(&live);
                if live == version {
                    return Ended::Settled(Outcome::Done {
                        tx_hash: open.tx_hash,
                        block,
                    });
                }
                if live != commit.base {
                    elsewhere += 1;
                    if elsewhere >= LAGGING_READS {
                        return Ended::Settled(Outcome::Stale);
                    }
                    tokio::time::sleep(IDLE).await;
                    continue;
                }
            }
            Err(error) => {
                return again(
                    format!("the agent's entries could not be read: {error:#}"),
                    false,
                )
            }
        }
        match chain.owner_of(commit.agent_id).await {
            Ok(owner) if owner != open.owner => {
                return Ended::Settled(Outcome::Failed(UpdateRefused::Sold.to_string()))
            }
            Ok(_) => {}
            Err(error) => {
                return again(format!("the agent's owner could not be read: {error:#}"), false)
            }
        }
        let update = Update {
            agent_id: commit.agent_id,
            entries: commit.entries.clone(),
            sealed_keys: commit.sealed_keys.clone(),
            base: commit.base,
            owner: open.owner,
            not_before: open.not_before,
        };
        match chain.update_i_data(update).await {
            Ok(update) => {
                let now = Utc::now();
                if let Err(error) = commits
                    .sent(commit.seal_id, open.number, &open.claim, update, now)
                    .await
                {
                    tracing::warn!(seal_id = ?commit.seal_id, tx_hash = ?update.tx_hash, %error, "commit: its transaction could not be written down");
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
                Some(refused) => return Ended::Settled(Outcome::Failed(refused.to_string())),
                None if format!("{error:#}").contains("insufficient funds") => {
                    tracing::error!(seal_id = ?commit.seal_id, "commit: the attestor's wallet cannot pay it");
                    return again(
                        "the attestor cannot pay transactions at the moment".into(),
                        false,
                    );
                }
                None => {
                    return again(format!("its transaction could not be sent: {error:#}"), false)
                }
            },
        }
    }
}

async fn watch(chain: Arc<dyn ChainClient>, commits: Arc<dyn CommitStore>) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    let mut minute = 0u64;
    let mut hangs = Hangs::default();
    loop {
        every.tick().await;
        for line in alarms(commits.as_ref(), Utc::now()).await {
            tracing::error!("{line}");
        }
        hangs.look(chain.as_ref(), tokio::time::Instant::now()).await;
        if minute % 10 == 0 {
            if let Some(empty) = nearly_empty(chain.as_ref()).await {
                tracing::error!("{empty}");
            }
        }
        if minute % 60 == 0 {
            if let Ok(Some((ours, theirs))) = chain.tip_below_the_nodes().await {
                tracing::warn!(ours, theirs, "the attestor offers a lower tip than the chain's nodes ask for; its transactions may hang");
            }
            match commits.forget_undone(Utc::now()).await {
                Ok(0) => {}
                Ok(forgotten) => tracing::info!(forgotten, "commits: old ones that never happened are gone"),
                Err(error) => tracing::warn!(%error, "commits: old ones could not be removed"),
            }
        }
        minute += 1;
    }
}

#[derive(Default)]
struct Hangs {
    at: Option<(u64, tokio::time::Instant)>,
}

impl Hangs {
    async fn look(&mut self, chain: &dyn ChainClient, now: tokio::time::Instant) {
        let Nonces { mined, given } = match chain.nonces().await {
            Ok(nonces) => nonces,
            Err(error) => {
                tracing::warn!(%error, "the wallet's nonces could not be read");
                return;
            }
        };
        if given <= mined {
            self.at = None;
            return;
        }
        let since = match self.at {
            Some((nonce, since)) if nonce == mined => since,
            _ => {
                self.at = Some((mined, now));
                return;
            }
        };
        if now - since < HANGS_AFTER {
            return;
        }
        tracing::error!(mined, given, "{} transactions of the attestor's wallet hang", given - mined);
        match chain.replace_hanging(mined).await {
            Ok(replaced) => tracing::warn!(replaced, "hanging transactions were replaced by empty ones"),
            Err(error) => tracing::error!(%error, "hanging transactions could not be replaced"),
        }
        self.at = Some((mined, now));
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

async fn nearly_empty(chain: &dyn ChainClient) -> Option<String> {
    if !chain.attestor_may_update().await.ok()? {
        return None;
    }
    let left = chain.updates_left().await.ok()??;
    (left < FEW_LEFT).then(|| {
        format!("the attestor's wallet pays for {left} more saves at the highest price it offers; without money no agent can save")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, Address, B256, U256};
    use attestor_shared::commits::{AgentCommit, InMemoryCommitStore, KnownBoot, Submitted, GAS_OF_A_SAVE};
    use attestor_shared::mocks::{MockChain, UpdateFate};
    use attestor_shared::{IntelligentData, SentUpdate};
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

    fn commit_of(seal: B256, from: &str, to: &str) -> AgentCommit {
        let to = entry(to);
        AgentCommit::parse(
            &json!({
                "v": 1, "seal_id": seal, "agent_id": "42", "base": version_of(&[entry(from)]),
                "entries": [{"description": to.description, "hash": to.data_hash}],
                "sealed_keys": ["0xaabb"], "files": [],
            })
            .to_string(),
        )
        .unwrap()
    }

    fn commit(from: &str, to: &str) -> AgentCommit {
        commit_of(SEAL, from, to)
    }

    struct World {
        chain: Arc<MockChain>,
        store: Arc<InMemoryCommitStore>,
    }

    fn world(on_chain: &str) -> World {
        let chain = Arc::new(MockChain::new());
        chain.seed_idata(vec![entry(on_chain)], vec![]);
        chain.set_owner_of(OWNER);
        World {
            chain,
            store: InMemoryCommitStore::new(),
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
            let now = Utc::now();
            for seconds in 0..3600 {
                let at = now + Age::seconds(seconds);
                if let Some(open) = self.store.claim("w", at).await.unwrap() {
                    return (Duration::from_secs(seconds as u64), open);
                }
            }
            panic!("nothing to do for an hour");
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
            open.tried_at = Utc::now() - Age::seconds(seconds);
            open.taken_at = Utc::now() - Age::seconds(seconds);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn it_is_sent_once_as_it_was_handed_in() {
        let w = world("a");
        w.chain.updates.head.store(30, Ordering::SeqCst);
        let c = commit("a", "b");
        let outcome = w.through(&c, Utc::now()).await;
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
        w.through(&next, Utc::now()).await;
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
                w.through(&commit(from, "b"), Utc::now()).await,
                Some(Outcome::Done { tx_hash: None, block: 8 })
            );
            assert_eq!(w.sent(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_from_another_version_is_not_sent() {
        let w = world("somebody else's");
        assert_eq!(
            w.through(&commit("a", "b"), Utc::now()).await,
            Some(Outcome::Stale)
        );
        assert_eq!(w.sent(), 0);
        let w = world("a");
        w.chain.updates.errors.lock().unwrap().extend((0..LAGGING_READS).map(|_| UpdateRefused::Moved.into()));
        assert_eq!(
            w.through(&commit("a", "b"), Utc::now()).await,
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
        let open = w.take(&commit("a", "b"), Utc::now()).await;
        assert_eq!(w.work_on(open).await, Some(Outcome::Stale), "three times is the chain itself");

        let w = world("a");
        w.reads(vec![Ok(vec![entry("before a")])]);
        w.chain.updates.errors.lock().unwrap().push(UpdateRefused::Moved.into());
        let outcome = w.through(&commit("a", "b"), Utc::now()).await;
        assert!(matches!(outcome, Some(Outcome::Done { .. })), "{outcome:?}");
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_has_not_seen_the_last_save_is_not_believed() {
        let w = world("a");
        let open = w.take(&commit("a", "b"), Utc::now()).await;
        w.store
            .settle(SEAL, 1, &open.claim, &Outcome::Done { tx_hash: None, block: 50 }, Utc::now())
            .await
            .unwrap();
        w.chain.seed_idata(vec![entry("c")], vec![]);
        w.chain.updates.head.store(49, Ordering::SeqCst);
        assert_eq!(w.through(&commit("b", "c"), Utc::now()).await, None, "it shows a state of long ago");
        w.chain.seed_idata(vec![entry("b")], vec![]);
        w.chain.updates.head.store(50, Ordering::SeqCst);
        let (_, open) = w.next_try().await;
        let outcome = w.work_on(open).await;
        assert!(matches!(outcome, Some(Outcome::Done { tx_hash: Some(_), .. })), "{outcome:?}");
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_contract_refuses_is_given_up_at_once() {
        for refused in [
            UpdateRefused::Reverts("EnforcedPause".into()),
            UpdateRefused::TooMuchGas(12_000_001),
            UpdateRefused::Sold,
        ] {
            let w = world("a");
            let said = refused.to_string();
            w.chain.updates.errors.lock().unwrap().push(refused.into());
            assert_eq!(
                w.through(&commit("a", "b"), Utc::now()).await,
                Some(Outcome::Failed(said))
            );
        }
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Reverted);
        let outcome = w.through(&commit("a", "b"), Utc::now()).await;
        assert!(
            matches!(&outcome, Some(Outcome::Failed(why)) if why.contains("reverted")),
            "{outcome:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_sold_agents_save_ends_even_while_nothing_can_be_paid() {
        let w = world("a");
        w.chain.set_owner_of(Address::repeat_byte(0xbb));
        w.fails("insufficient funds for gas");
        let outcome = w.through(&commit("a", "b"), Utc::now()).await;
        assert_eq!(outcome, Some(Outcome::Failed(UpdateRefused::Sold.to_string())), "its buyer waits for it");
        let w = world("a");
        w.chain.set_owner_of_failure(true);
        assert_eq!(w.through(&commit("a", "b"), Utc::now()).await, None);
        w.chain.set_owner_of_failure(false);
        let (_, open) = w.next_try().await;
        assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn what_fails_outside_does_not_count_against_it() {
        let w = world("a");
        let c = commit("a", "b");
        w.hand_in(&c, Utc::now() - Age::hours(5)).await;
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
            (true, GIVE_UP_TRYING_SECS + 1, true),
            (false, GIVE_UP_TRYING_SECS + 1, false),
            (false, GIVE_UP_FOR_A_GONE_CONTAINER_SECS - 5, false),
            (false, GIVE_UP_FOR_A_GONE_CONTAINER_SECS + 1, true),
        ] {
            let w = world("a");
            let mut open = w.take(&commit("a", "b"), Utc::now()).await;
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
        let mut open = w.take(&commit("a", "b"), Utc::now()).await;
        w.started_long_ago(&mut open, 2 * GIVE_UP_FOR_A_GONE_CONTAINER_SECS);
        let outcome = w.work_on(open).await;
        assert!(
            matches!(outcome, Some(Outcome::Done { .. })),
            "after a long outage it is tried all the same: {outcome:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_runs_from_the_first_try_not_from_the_queue() {
        let w = world("a");
        w.hand_in(&commit("a", "b"), Utc::now() - Age::hours(3)).await;
        w.fails("timeout");
        let open = w.store.claim("w", Utc::now()).await.unwrap().unwrap();
        assert!(open.of_present_boot);
        assert_eq!(w.work_on(open).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_under_way_is_followed_not_sent_again() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let mut open = w.take(&commit("a", "b"), Utc::now()).await;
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
            let mut open = w.take(&commit("a", "b"), Utc::now()).await;
            open.tx_hash = Some(B256::repeat_byte(9));
            open.sent_at = Some(Utc::now() - Age::seconds(FORGOTTEN_BY_THE_NODE_SECS + 1));
            assert!(matches!(w.work_on(open).await, Some(Outcome::Done { .. })));
            assert_eq!(w.sent(), sent, "{on_chain}");
        }
        let w = world("a");
        let mut open = w.take(&commit("a", "b"), Utc::now()).await;
        open.tx_hash = Some(B256::repeat_byte(9));
        open.sent_at = Some(Utc::now() - Age::seconds(FORGOTTEN_BY_THE_NODE_SECS - 30));
        assert_eq!(w.work_on(open).await, None, "a node may not know it for a while");
        assert_eq!(w.sent(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn who_lost_a_commit_stops_working_on_it() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let mut open = w.take(&commit("a", "b"), Utc::now()).await;
        let theirs = std::mem::replace(&mut open.claim, "w/somebody".into());
        let from = tokio::time::Instant::now();
        assert_eq!(w.work_on(open).await, None);
        assert_eq!(from.elapsed(), KEEP_EVERY);
        assert!(w.store.keep(SEAL, 1, &theirs, Utc::now()).await.unwrap());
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
        async fn sent(&self, seal: B256, n: i64, claim: &str, update: SentUpdate, now: DateTime<Utc>) -> anyhow::Result<()> {
            self.works()?;
            self.store.sent(seal, n, claim, update, now).await
        }
        async fn put_back(&self, seal: B256, n: i64, claim: &str, at: DateTime<Utc>) -> anyhow::Result<bool> {
            self.works()?;
            self.store.put_back(seal, n, claim, at).await
        }
        async fn settle(&self, seal: B256, n: i64, claim: &str, outcome: &Outcome, now: DateTime<Utc>) -> anyhow::Result<bool> {
            self.works()?;
            self.store.settle(seal, n, claim, outcome, now).await
        }
        async fn is_open(&self, _: B256) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn no_more(&self, _: B256, _: [u8; 32]) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn last_save_expected(&self, _: B256, _: Age) -> anyhow::Result<bool> {
            unimplemented!()
        }
        async fn leave_to_the_disk(&self, _: B256, _: [u8; 32], _: DateTime<Utc>) -> anyhow::Result<bool> {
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
            let open = w.take(&commit("a", "b"), Utc::now()).await;
            let clumsy = Clumsy {
                store: w.store.clone(),
                broken: 6.into(),
                kept: 0.into(),
            };
            carry_out(w.chain.as_ref(), &clumsy, open).await;
            assert_eq!(w.store.outcome(SEAL, 1).await.unwrap().is_some(), outcome);
            assert_eq!(w.sent(), usize::from(outcome));
            if !outcome {
                assert!(w.store.claim("w", Utc::now()).await.unwrap().is_none(), "put back for later");
                w.next_try().await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn who_works_on_it_says_so() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let open = w.take(&commit("a", "b"), Utc::now()).await;
        let clumsy = Clumsy {
            store: w.store.clone(),
            broken: 0.into(),
            kept: 0.into(),
        };
        carry_out(w.chain.as_ref(), &clumsy, open).await;
        assert_eq!(clumsy.kept.load(Ordering::SeqCst), 1, "20 s of work, every 15 s");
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
                w.hand_in(&commit_of(seal(n), "a", "b"), Utc::now()).await;
            }
            let running = tokio::spawn(run(w.chain.clone(), w.store.clone(), "w".into()));
            tokio::time::sleep(Duration::from_secs(3)).await;
            w.hand_in(&commit_of(seal(AT_ONCE), "a", "b"), Utc::now()).await;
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
        let running = tokio::spawn(run(w.chain.clone(), w.store.clone(), "w".into()));
        tokio::time::sleep(Duration::from_secs(5)).await;
        w.hand_in(&commit("a", "b"), Utc::now()).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!w.store.is_open(SEAL).await.unwrap());
        assert_eq!(w.sent(), 1);
        running.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn transactions_that_hang_are_replaced() {
        let w = world("a");
        let mut hangs = Hangs::default();
        let start = tokio::time::Instant::now();
        let replaced = || w.chain.updates.replaced.lock().unwrap().clone();
        let mut look = async |minutes: u64, mined: u64, given: u64| {
            *w.chain.updates.nonces.lock().unwrap() = vec![Nonces { mined, given }];
            hangs
                .look(w.chain.as_ref(), start + Duration::from_secs(60 * minutes))
                .await;
        };
        for minute in 0..10 {
            look(minute, 7, 7).await;
        }
        for minute in 10..30 {
            look(minute, minute, minute + 3).await;
        }
        look(30, 30, 33).await;
        look(31, 30, 33).await;
        look(32, 30, 33).await;
        assert!(replaced().is_empty(), "the first one is mined every minute, or not long under way");
        look(33, 30, 33).await;
        assert_eq!(replaced(), [30]);
        look(34, 30, 33).await;
        look(35, 30, 33).await;
        assert_eq!(replaced(), [30], "the empty ones get their time too");
        look(36, 30, 33).await;
        assert_eq!(replaced(), [30, 30]);
        look(37, 33, 33).await;
        look(38, 33, 34).await;
        look(40, 33, 34).await;
        assert_eq!(replaced(), [30, 30]);
        w.chain.updates.nonces.lock().unwrap().clear();
        hangs.look(w.chain.as_ref(), start + Duration::from_secs(3600)).await;
        assert_eq!(replaced(), [30, 30], "nothing is known, nothing is done");
    }

    #[tokio::test]
    async fn the_alarms() {
        let w = world("a");
        let now = Utc::now();
        *w.store.saves_a_day.lock().unwrap() = Some(100);
        assert_eq!(alarms(w.store.as_ref(), now).await, [] as [String; 0]);
        w.hand_in(&commit("a", "b"), now - Age::seconds(LATE_AFTER_SECS + 130)).await;
        assert!(alarms(w.store.as_ref(), now - Age::seconds(130)).await.is_empty());
        let said = alarms(w.store.as_ref(), now).await;
        assert!(said.len() == 1 && said[0].contains("1 of them, the oldest for 7 minutes"), "{said:?}");
        let open = w.store.claim("w", now).await.unwrap().unwrap();
        let update = |gas| SentUpdate { tx_hash: B256::ZERO, gas };
        w.store.sent(SEAL, 1, &open.claim, update(49 * GAS_OF_A_SAVE), now).await.unwrap();
        w.store.settle(SEAL, 1, &open.claim, &Outcome::Stale, now).await.unwrap();
        assert!(alarms(w.store.as_ref(), now).await.is_empty());
        w.store.know(B256::ZERO, KnownBoot { current: Some(BOOT), ..KnownBoot::default() });
        let open = w.take(&commit_of(B256::ZERO, "a", "b"), now).await;
        w.store.sent(B256::ZERO, 1, &open.claim, update(1), now).await.unwrap();
        w.store.settle(B256::ZERO, 1, &open.claim, &Outcome::Stale, now).await.unwrap();
        let said = alarms(w.store.as_ref(), now).await;
        assert!(said.len() == 1 && said[0].contains("50 saves in 24 hours, the attestor pays for 100"), "{said:?}");
        let clumsy = Clumsy { store: w.store.clone(), broken: 0.into(), kept: 0.into() };
        assert_eq!(alarms(&clumsy, now).await.len(), 1);

        *w.chain.updates.left.lock().unwrap() = Some(3);
        assert_eq!(nearly_empty(w.chain.as_ref()).await, None, "this attestor sends no saves");
        w.chain.updates.allowed.store(true, Ordering::SeqCst);
        assert!(nearly_empty(w.chain.as_ref()).await.unwrap().contains("3 more saves"));
        *w.chain.updates.left.lock().unwrap() = Some(FEW_LEFT);
        assert_eq!(nearly_empty(w.chain.as_ref()).await, None);
        *w.chain.updates.left.lock().unwrap() = None;
        assert_eq!(nearly_empty(w.chain.as_ref()).await, None);
    }
}
