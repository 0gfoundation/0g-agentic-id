use attestor_shared::chain::UpdateRefused;
use attestor_shared::commits::{version_of, CommitStore, OpenCommit, Outcome};
use attestor_shared::{ChainClient, TransactionOutcome};
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const AT_ONCE: usize = 8;
const IDLE: Duration = Duration::from_secs(1);
const STORE_AWAY: Duration = Duration::from_secs(5);
const KEEP_EVERY: Duration = Duration::from_secs(15);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
const LAGGING_READS: u32 = 3;
const FORGOTTEN_BY_THE_NODE_SECS: i64 = 120;
const GIVE_UP_AFTER_SECS: i64 = 30 * 60;
const WATCH_EVERY: Duration = Duration::from_secs(60);
const LATE_AFTER_SECS: i64 = 5 * 60;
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
                let (chain, commits, worker) = (chain.clone(), commits.clone(), worker.clone());
                tokio::spawn(async move {
                    carry_out(chain.as_ref(), commits.as_ref(), &worker, open).await;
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

pub(crate) async fn carry_out(
    chain: &dyn ChainClient,
    commits: &dyn CommitStore,
    worker: &str,
    open: OpenCommit,
) {
    let (seal_id, number) = (open.commit.seal_id, open.number);
    let work = drive(chain, commits, worker, open);
    tokio::pin!(work);
    let mut beat = tokio::time::interval(KEEP_EVERY);
    beat.tick().await;
    let outcome = loop {
        tokio::select! {
            outcome = &mut work => break outcome,
            _ = beat.tick() => match commits.keep(seal_id, number, worker, Utc::now()).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(?seal_id, number, "commit: another worker has it now");
                    return;
                }
                Err(error) => tracing::warn!(?seal_id, number, %error, "commit: could not say that it is still being worked on"),
            }
        }
    };
    match &outcome {
        Outcome::Done { tx_hash } => tracing::info!(?seal_id, number, ?tx_hash, "commit: done"),
        Outcome::Stale => tracing::info!(?seal_id, number, "commit: the chain moved on, not sent"),
        Outcome::Failed(reason) => tracing::error!(?seal_id, number, %reason, "commit: given up"),
    }
    let mut pause = IDLE;
    loop {
        match commits
            .settle(seal_id, number, worker, &outcome, Utc::now())
            .await
        {
            Ok(true) => return,
            Ok(false) => {
                tracing::warn!(?seal_id, number, "commit: another worker has it now");
                return;
            }
            Err(error) => {
                tracing::warn!(?seal_id, number, %error, "commit: its outcome could not be written down");
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
        }
    }
}

async fn drive(
    chain: &dyn ChainClient,
    commits: &dyn CommitStore,
    worker: &str,
    open: OpenCommit,
) -> Outcome {
    let commit = open.commit;
    let version = commit.version();
    let mut sent = open.tx_hash.zip(open.sent_at);
    let mut elsewhere = 0;
    let mut pause = IDLE;
    let too_old = || (Utc::now() - open.taken_at).num_seconds() > GIVE_UP_AFTER_SECS;
    loop {
        if let Some((tx_hash, at)) = sent {
            match chain.transaction_outcome(tx_hash).await {
                Ok(TransactionOutcome::Mined(receipt)) if receipt.success => {
                    return Outcome::Done {
                        tx_hash: Some(tx_hash),
                    }
                }
                Ok(TransactionOutcome::Mined(_)) => {
                    return Outcome::Failed(format!("its transaction {tx_hash:#x} reverted"))
                }
                Ok(TransactionOutcome::Unknown)
                    if (Utc::now() - at).num_seconds() > FORGOTTEN_BY_THE_NODE_SECS =>
                {
                    tracing::warn!(seal_id = ?commit.seal_id, ?tx_hash, "commit: the chain dropped its transaction");
                    sent = None;
                }
                Ok(_) => tokio::time::sleep(IDLE).await,
                Err(error) => {
                    tracing::warn!(seal_id = ?commit.seal_id, ?tx_hash, %error, "commit: its transaction could not be looked up");
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(LONGEST_PAUSE);
                }
            }
            continue;
        }
        match chain.intelligent_datas_of(commit.agent_id).await {
            Ok(live) => {
                let live = version_of(&live);
                if live == version {
                    return Outcome::Done {
                        tx_hash: open.tx_hash,
                    };
                }
                if live != commit.base {
                    elsewhere += 1;
                    if elsewhere >= LAGGING_READS {
                        return Outcome::Stale;
                    }
                    tokio::time::sleep(IDLE).await;
                    continue;
                }
            }
            Err(error) => {
                tracing::warn!(seal_id = ?commit.seal_id, %error, "commit: the agent's entries could not be read");
                if too_old() {
                    return Outcome::Failed("the chain did not answer".into());
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(LONGEST_PAUSE);
                continue;
            }
        }
        match chain
            .update_i_data(
                commit.agent_id,
                commit.entries.clone(),
                commit.sealed_keys.clone(),
            )
            .await
        {
            Ok(update) => {
                let now = Utc::now();
                if let Err(error) = commits
                    .sent(commit.seal_id, open.number, worker, update, now)
                    .await
                {
                    tracing::warn!(seal_id = ?commit.seal_id, tx_hash = ?update.tx_hash, %error, "commit: its transaction could not be written down");
                }
                sent = Some((update.tx_hash, now));
                pause = IDLE;
            }
            Err(error) => {
                if let Some(refused) = error.downcast_ref::<UpdateRefused>() {
                    return Outcome::Failed(refused.to_string());
                }
                tracing::error!(seal_id = ?commit.seal_id, %error, "commit: its transaction could not be sent; trying again");
                if too_old() {
                    let broke = format!("{error:#}").contains("insufficient funds");
                    return Outcome::Failed(if broke {
                        "the attestor cannot pay transactions at the moment".into()
                    } else {
                        "the chain did not take its transaction".into()
                    });
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
        }
    }
}

async fn watch(chain: Arc<dyn ChainClient>, commits: Arc<dyn CommitStore>) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    let mut minute = 0u64;
    loop {
        every.tick().await;
        if let Some(late) = late(commits.as_ref()).await {
            tracing::error!("{late}");
        }
        if minute % 10 == 0 {
            if let Some(empty) = nearly_empty(chain.as_ref()).await {
                tracing::error!("{empty}");
            }
        }
        if minute % 60 == 0 {
            match commits.forget_undone(Utc::now()).await {
                Ok(0) => {}
                Ok(forgotten) => tracing::info!(forgotten, "commits: old ones that never happened are gone"),
                Err(error) => tracing::warn!(%error, "commits: old ones could not be removed"),
            }
        }
        minute += 1;
    }
}

async fn late(commits: &dyn CommitStore) -> Option<String> {
    let waiting = commits.waiting().await.ok()?;
    let seconds = (Utc::now() - waiting.since?).num_seconds();
    (seconds > LATE_AFTER_SECS).then(|| {
        format!(
            "saves of agents are waiting: {} of them, the oldest for {} minutes; look at the attestor's wallet and its pending transactions",
            waiting.commits,
            seconds / 60
        )
    })
}

async fn nearly_empty(chain: &dyn ChainClient) -> Option<String> {
    let left = chain.updates_left().await.ok()??;
    (left < FEW_LEFT).then(|| {
        format!("the attestor's wallet pays for {left} more saves at the highest price it offers; without money no agent can save")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, B256, U256};
    use attestor_shared::commits::{AgentCommit, InMemoryCommitStore, Submitted};
    use attestor_shared::mocks::{MockChain, UpdateFate};
    use attestor_shared::IntelligentData;
    use chrono::{DateTime, Duration as Age};
    use serde_json::json;
    use std::sync::atomic::Ordering;

    const SEAL: B256 = B256::repeat_byte(0xaa);

    fn entry(name: &str) -> IntelligentData {
        IntelligentData {
            description: json!({"role": name}).to_string(),
            data_hash: keccak256(name.as_bytes()),
        }
    }

    fn commit(from: &str, to: &str) -> AgentCommit {
        let to = entry(to);
        AgentCommit::parse(
            &json!({
                "v": 1, "seal_id": SEAL, "agent_id": "42", "base": version_of(&[entry(from)]),
                "entries": [{"description": to.description, "hash": to.data_hash}],
                "sealed_keys": ["0xaabb"], "files": [],
            })
            .to_string(),
        )
        .unwrap()
    }

    struct World {
        chain: Arc<MockChain>,
        store: Arc<InMemoryCommitStore>,
    }

    fn world(on_chain: &str) -> World {
        let chain = Arc::new(MockChain::new());
        chain.seed_idata(vec![entry(on_chain)], vec![]);
        World {
            chain,
            store: InMemoryCommitStore::new(),
        }
    }

    impl World {
        async fn take(&self, c: &AgentCommit, at: DateTime<Utc>) -> OpenCommit {
            assert_eq!(
                self.store.submit(c, [1; 32], at).await.unwrap(),
                Submitted::Open(1)
            );
            self.store.claim("w", at).await.unwrap().unwrap()
        }

        async fn through(&self, c: &AgentCommit, at: DateTime<Utc>) -> Option<Outcome> {
            let open = self.take(c, at).await;
            carry_out(self.chain.as_ref(), self.store.as_ref(), "w", open).await;
            self.store.outcome(SEAL, 1).await.unwrap()
        }

        fn sent(&self) -> usize {
            self.chain.updates.sent.lock().unwrap().len()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn it_is_sent_once_as_it_was_handed_in() {
        let w = world("a");
        let c = commit("a", "b");
        let outcome = w.through(&c, Utc::now()).await;
        assert!(matches!(outcome, Some(Outcome::Done { tx_hash: Some(_) })), "{outcome:?}");
        let sent = w.chain.updates.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, U256::from(42));
        assert_eq!(sent[0].1, c.entries);
        assert_eq!(sent[0].2, c.sealed_keys);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_on_chain_already_costs_no_transaction() {
        let w = world("b");
        assert_eq!(
            w.through(&commit("a", "b"), Utc::now()).await,
            Some(Outcome::Done { tx_hash: None })
        );
        let same = world("a");
        assert_eq!(
            same.through(&commit("a", "a"), Utc::now()).await,
            Some(Outcome::Done { tx_hash: None })
        );
        assert_eq!((w.sent(), same.sent()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn one_from_another_version_is_not_sent() {
        let w = world("somebody else's");
        assert_eq!(
            w.through(&commit("a", "b"), Utc::now()).await,
            Some(Outcome::Stale)
        );
        assert_eq!(w.sent(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_lags_behind_is_asked_again() {
        let w = world("a");
        w.chain.updates.reads.lock().unwrap().extend([
            Ok(vec![entry("before a")]),
            Err(anyhow::anyhow!("no answer")),
            Ok(vec![entry("before a")]),
        ]);
        let outcome = w.through(&commit("a", "b"), Utc::now()).await;
        assert!(matches!(outcome, Some(Outcome::Done { .. })), "{outcome:?}");
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_contract_refuses_is_given_up_at_once() {
        for refused in [
            UpdateRefused::Reverts("EnforcedPause".into()),
            UpdateRefused::TooMuchGas(9_000_000),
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
    async fn an_outage_is_waited_for_but_not_for_ever() {
        let w = world("a");
        for _ in 0..6 {
            w.chain.updates.errors.lock().unwrap().push(anyhow::anyhow!("timeout"));
        }
        let outcome = w.through(&commit("a", "b"), Utc::now()).await;
        assert!(matches!(outcome, Some(Outcome::Done { .. })), "{outcome:?}");

        let long_ago = Utc::now() - Age::seconds(GIVE_UP_AFTER_SECS + 1);
        for (error, why) in [
            ("insufficient funds for gas", "the attestor cannot pay transactions at the moment"),
            ("http://10.0.0.1 timed out", "the chain did not take its transaction"),
        ] {
            let w = world("a");
            w.chain.updates.errors.lock().unwrap().push(anyhow::anyhow!(error));
            assert_eq!(
                w.through(&commit("a", "b"), long_ago).await,
                Some(Outcome::Failed(why.into()))
            );
        }
        let w = world("a");
        w.chain.updates.reads.lock().unwrap().push(Err(anyhow::anyhow!("no answer")));
        assert_eq!(
            w.through(&commit("a", "b"), long_ago).await,
            Some(Outcome::Failed("the chain did not answer".into()))
        );
        let w = world("a");
        let outcome = w.through(&commit("a", "b"), long_ago).await;
        assert!(
            matches!(outcome, Some(Outcome::Done { .. })),
            "after an outage of the worker it is still tried once: {outcome:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_under_way_is_followed_not_sent_again() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let c = commit("a", "b");
        let open = w.take(&c, Utc::now()).await;
        let (chain, store) = (w.chain.clone(), w.store.clone());
        let work = tokio::spawn(async move {
            carry_out(chain.as_ref(), store.as_ref(), "w", open).await;
        });
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert_eq!(w.sent(), 1);
        assert!(w.store.is_open(SEAL).await.unwrap());
        let tx = *w.chain.updates.fates.lock().unwrap().keys().next().unwrap();
        w.chain.mine(tx, true);
        work.await.unwrap();
        assert_eq!(
            w.store.outcome(SEAL, 1).await.unwrap(),
            Some(Outcome::Done { tx_hash: Some(tx) })
        );
        assert_eq!(w.sent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn one_the_node_forgot_is_sent_again_unless_it_landed() {
        for (on_chain, sent) in [("a", 1), ("b", 0)] {
            let w = world(on_chain);
            let c = commit("a", "b");
            let mut open = w.take(&c, Utc::now()).await;
            open.tx_hash = Some(B256::repeat_byte(9));
            open.sent_at = Some(Utc::now() - Age::seconds(FORGOTTEN_BY_THE_NODE_SECS + 1));
            carry_out(w.chain.as_ref(), w.store.as_ref(), "w", open).await;
            assert!(matches!(
                w.store.outcome(SEAL, 1).await.unwrap(),
                Some(Outcome::Done { .. })
            ));
            assert_eq!(w.sent(), sent, "{on_chain}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn who_lost_a_commit_stops_working_on_it() {
        let w = world("a");
        w.chain.updates.next.lock().unwrap().push(UpdateFate::Pending);
        let open = w.take(&commit("a", "b"), Utc::now()).await;
        carry_out(w.chain.as_ref(), w.store.as_ref(), "another", open).await;
        assert!(w.store.is_open(SEAL).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn the_loop_takes_what_was_handed_in() {
        let w = world("a");
        let running = tokio::spawn(run(w.chain.clone(), w.store.clone(), "w".into()));
        tokio::time::sleep(Duration::from_secs(5)).await;
        w.store
            .submit(&commit("a", "b"), [1; 32], Utc::now())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!w.store.is_open(SEAL).await.unwrap());
        assert_eq!(w.sent(), 1);
        running.abort();
    }

    #[tokio::test]
    async fn the_alarms() {
        let w = world("a");
        assert_eq!(late(w.store.as_ref()).await, None);
        let at = Utc::now() - Age::seconds(LATE_AFTER_SECS + 130);
        w.store.submit(&commit("a", "b"), [1; 32], at).await.unwrap();
        let said = late(w.store.as_ref()).await.unwrap();
        assert!(said.contains("1 of them, the oldest for 7 minutes"), "{said}");
        assert_eq!(nearly_empty(w.chain.as_ref()).await, None);
        *w.chain.updates.left.lock().unwrap() = Some(FEW_LEFT);
        assert_eq!(nearly_empty(w.chain.as_ref()).await, None);
        *w.chain.updates.left.lock().unwrap() = Some(3);
        assert!(nearly_empty(w.chain.as_ref()).await.unwrap().contains("3 more saves"));
        assert!(!w.chain.updates.allowed.load(Ordering::SeqCst));
    }
}
