use attestor_shared::agent_storage::{AgentStorage, Deletion};
use attestor_shared::commits::{CommitStore, FilesOnChain};
use attestor_shared::{clock, repo, SealId};
use futures::future::join_all;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

const EVERY: Duration = Duration::from_secs(3600);
const AGENTS_IN_A_PAGE: i64 = 200;
const MOST_FILES_IN_A_PASS: i64 = 500;
const AT_ONCE: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cleaned {
    agents: u64,
    files: u64,
    bytes: u64,
    held_back: u64,
}

pub fn spawn(files: Arc<FilesOnChain>, storage: Arc<dyn AgentStorage>, pool: PgPool) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            let lock = match repo::try_session_lock(&pool, repo::CLEAN_UP_LOCK_ID).await {
                Ok(Some(lock)) => lock,
                Ok(None) => continue,
                Err(error) => {
                    tracing::warn!(%error, "clean-up: its lock could not be taken; again in an hour");
                    continue;
                }
            };
            let run = pass(&files, storage.as_ref()).await;
            lock.release().await;
            match run {
                Ok(Cleaned { files: 0, held_back: 0, .. }) => {}
                Ok(Cleaned { agents, files, bytes, held_back }) => {
                    tracing::info!(agents, files, bytes, held_back, "clean-up: files that nobody needs are deleted")
                }
                Err(error) => tracing::error!("clean-up: {error:#}"),
            }
        }
    });
}

async fn pass(files: &FilesOnChain, storage: &dyn AgentStorage) -> anyhow::Result<Cleaned> {
    let mut all = Cleaned::default();
    let mut after = SealId::ZERO;
    loop {
        let agents = files.commits.with_files_to_go(after, AGENTS_IN_A_PAGE, clock::now()).await?;
        let Some(last) = agents.last() else { return Ok(all) };
        after = *last;
        for agent in agents {
            let mut cleaned = Cleaned::default();
            if let Err(error) = clean(files, storage, agent, &mut cleaned).await {
                tracing::warn!(?agent, "clean-up: its files stay for now: {error:#}");
                all.held_back += 1;
            }
            all.agents += u64::from(cleaned.files > 0);
            all.files += cleaned.files;
            all.bytes += cleaned.bytes;
        }
    }
}

async fn clean(
    files: &FilesOnChain,
    storage: &dyn AgentStorage,
    agent: SealId,
    cleaned: &mut Cleaned,
) -> anyhow::Result<()> {
    let (on_chain, needed) = files.what_stays(agent).await?;
    let Some(key) = storage.clean_up_key(agent).await.map_err(|e| anyhow::anyhow!("{e}"))? else {
        return Ok(());
    };
    let commits: &dyn CommitStore = files.commits.as_ref();
    let now = clock::now();
    let going = commits.choose_what_goes(agent, on_chain, &needed, MOST_FILES_IN_A_PASS, now).await?;
    if going.iter().any(|f| f.account != key.account) {
        commits.stay(agent, &going, now).await?;
        anyhow::bail!("some of its files are on record in another account");
    }
    let (mut left, mut silent) = (going.as_slice(), None);
    while !left.is_empty() {
        let (some, rest) = left.split_at(left.len().min(AT_ONCE));
        left = rest;
        let (mut refused, mut answered) = (None, false);
        let answers = join_all(some.iter().map(|file| storage.delete_file(&key, file.hash))).await;
        for (file, answer) in some.iter().zip(answers) {
            match answer {
                Ok(Deletion::Gone) => {
                    commits.is_gone(agent, file, clock::now()).await?;
                    answered = true;
                    cleaned.files += 1;
                    cleaned.bytes += file.size;
                }
                Ok(Deletion::NotServed(word)) => {
                    commits.stay(agent, std::slice::from_ref(file), now).await?;
                    refused = Some(format!("the storage does not serve its account: {word}"));
                }
                Err(error) => silent = Some(error.to_string()),
            }
        }
        if let Some(why) = refused.or_else(|| silent.clone().filter(|_| !answered)) {
            commits.stay(agent, left, now).await?;
            anyhow::bail!(why);
        }
    }
    silent.map_or(Ok(()), |why| Err(anyhow::anyhow!(why)))
}

#[cfg(test)]
mod family;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, Address, B256, U256};
    use attestor_shared::agent_storage::mocks::{MockAgentStorage, StorageCall};
    use attestor_shared::agent_storage::{CleanUpKey, StorageError};
    use attestor_shared::commits::{AgentCommit, InMemoryCommitStore, Outcome, Submitted};
    use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
    use attestor_shared::types::CloneRetryParams;
    use attestor_shared::DeploymentRepo;
    use serde_json::json;

    pub(super) const BOOT: [u8; 32] = [1; 32];
    const A_DAY: Duration = Duration::from_secs(24 * 3600 + 60);

    pub(super) struct World {
        pub(super) files: FilesOnChain,
        pub(super) store: Arc<InMemoryCommitStore>,
        pub(super) deployments: Arc<InMemoryDeploymentRepo>,
        pub(super) chain: Arc<MockChain>,
        pub(super) storage: Arc<MockAgentStorage>,
    }

    pub(super) fn hash(name: &str) -> B256 {
        keccak256(name.as_bytes())
    }

    pub(super) fn world() -> World {
        let (store, chain) = (InMemoryCommitStore::new(), Arc::new(MockChain::new()));
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        chain.updates.head.store(1_000, std::sync::atomic::Ordering::SeqCst);
        let files = FilesOnChain {
            commits: store.clone(),
            chain: chain.clone(),
            deployments: deployments.clone(),
        };
        World { files, store, deployments, chain, storage: MockAgentStorage::new() }
    }

    impl World {
        fn agent(&self, n: u16, from: Option<SealId>) -> SealId {
            let mut d = deployment_fixture(SealId::from(U256::from(n)));
            d.agent_id = Some(U256::from(n));
            d.created_at = clock::now();
            d.clone_params = from.map(|source_seal_id| CloneRetryParams {
                source_seal_id,
                name: String::new(),
                description: String::new(),
                image: None,
                authorization: Default::default(),
                owner_signer: None,
            });
            self.deployments.seed(d.clone());
            let key = CleanUpKey { account: format!("account {n}"), private_key: [7; 32] };
            self.storage.cleaners.lock().unwrap().insert(d.seal_id, key);
            d.seal_id
        }

        fn save(&self, agent: SealId, name: &str, files: &[String]) -> AgentCommit {
            let payload = json!({
                "v": 1, "seal_id": agent, "agent_id": U256::from_be_bytes(agent.0).to_string(), "base": B256::ZERO,
                "entries": [{"description": "{\"role\":\"memory/\"}", "hash": hash(name)}],
                "sealed_keys": ["0xaa"],
                "files": files.iter().map(|f| json!({"account": format!("account {}", U256::from_be_bytes(agent.0)), "hash": hash(f), "size": 10})).collect::<Vec<_>>(),
            });
            AgentCommit::parse(&payload.to_string()).unwrap()
        }

        async fn hands_in(&self, agent: SealId, name: &str, files: &[String]) -> Submitted {
            let commit = self.save(agent, name, files);
            self.store.submit(&commit, BOOT, Address::ZERO, clock::now()).await.unwrap()
        }

        async fn saves(&self, agent: SealId, name: &str, files: &[String]) {
            assert!(matches!(self.hands_in(agent, name, files).await, Submitted::Open(_)));
            let open = self.store.claim("w", clock::now()).await.unwrap().unwrap();
            let done = Outcome::Done { tx_hash: None, block: 1 };
            assert!(self.store.settle(agent, open.number, &open.claim, &done, false, clock::now()).await.unwrap());
            self.chain.idata_of.lock().unwrap().insert(open.commit.agent_id, open.commit.entries.clone());
            tokio::time::sleep(EVERY).await;
        }

        async fn eight_saves(&self, agent: SealId) {
            for n in 1..=8 {
                self.saves(agent, &format!("v{n}"), &["stays".into(), format!("f{n}")]).await;
            }
        }

        pub(super) async fn pass(&self) -> Cleaned {
            pass(&self.files, self.storage.as_ref()).await.unwrap()
        }

        fn deleted(&self) -> Vec<(String, B256)> {
            let deleted = self.storage.calls().into_iter().filter_map(|call| match call {
                StorageCall::DeleteFile(account, hash) => Some((account, hash)),
                _ => None,
            });
            let mut deleted: Vec<_> = deleted.collect();
            deleted.sort();
            deleted
        }
    }

    fn of(account: &str, files: &[&str]) -> Vec<(String, B256)> {
        let mut all: Vec<_> = files.iter().map(|f| (account.to_string(), hash(f))).collect();
        all.sort();
        all
    }

    #[tokio::test(start_paused = true)]
    async fn what_nobody_needs_is_deleted_once() {
        let w = world();
        let agent = w.agent(1, None);
        w.eight_saves(agent).await;
        assert_eq!(w.pass().await, Cleaned::default());
        assert_eq!(w.storage.calls(), [], "nothing is old enough, and nobody is asked for a key");
        tokio::time::sleep(A_DAY).await;
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 2, bytes: 20, held_back: 0 });
        assert_eq!(w.deleted(), of("account 1", &["f1", "f2"]));
        assert_eq!(w.store.held_bytes("account 1").await.unwrap(), 70);
        assert_eq!(w.pass().await, Cleaned::default());
        assert_eq!(w.deleted().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_marked_where_nothing_can_be_deleted() {
        let w = world();
        let agent = w.agent(1, None);
        for n in 1..=8 {
            let files: Vec<_> = (0..10).map(|k| format!("{n} {k}")).collect();
            w.saves(agent, &format!("v{n}"), &files).await;
        }
        tokio::time::sleep(A_DAY).await;
        let back = |n: u32| (0..10).map(|k| format!("1 {k}")).chain([format!("new {n}")]).collect::<Vec<_>>();

        let key = w.storage.cleaners.lock().unwrap().remove(&agent).unwrap();
        assert_eq!(w.pass().await, Cleaned::default(), "it has no storage account");
        w.storage.cleaners.lock().unwrap().insert(agent, key);

        w.storage.not_served.lock().unwrap().insert("account 1".into(), "no_funds".into());
        assert_eq!(w.pass().await, Cleaned { held_back: 1, ..Cleaned::default() });
        assert_eq!(w.deleted().len(), AT_ONCE, "one answer is enough for the account");
        assert!(matches!(w.hands_in(agent, "back", &back(1)).await, Submitted::Open(_)));
        let open = w.store.claim("w", clock::now()).await.unwrap().unwrap();
        w.store.settle(agent, open.number, &open.claim, &Outcome::Stale, false, clock::now()).await.unwrap();
        tokio::time::sleep(A_DAY).await;

        w.storage.not_served.lock().unwrap().clear();
        w.storage.refuse("delete_file", StorageError::Unavailable("no answer".into()));
        assert_eq!(w.pass().await.files, 0);
        let Submitted::Gone(going) = w.hands_in(agent, "back", &back(2)).await else {
            panic!("nobody knows whether those that were asked for are there");
        };
        assert!(going.len() <= AT_ONCE && going.iter().all(|f| !f.gone), "{going:?}");
        w.storage.allow("delete_file");
        tokio::time::sleep(EVERY).await;
        w.storage.not_served.lock().unwrap().insert("account 1".into(), "sponsor_cap".into());
        assert_eq!(w.pass().await.files, 0);
        assert_eq!(w.hands_in(agent, "back", &back(2)).await, Submitted::Gone(going), "they may have been deleted then");
        w.storage.not_served.lock().unwrap().clear();
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 21, bytes: 210, held_back: 0 });
    }

    #[tokio::test(start_paused = true)]
    async fn the_trouble_of_one_agent_holds_no_other_up() {
        let w = world();
        let (one, two) = (w.agent(1, None), w.agent(2, None));
        w.eight_saves(one).await;
        w.eight_saves(two).await;
        tokio::time::sleep(A_DAY).await;
        w.storage.not_served.lock().unwrap().insert("account 1".into(), "no_funds".into());
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 2, bytes: 20, held_back: 1 });
        assert_eq!(w.store.held_bytes("account 2").await.unwrap(), 70);
        w.storage.not_served.lock().unwrap().clear();
        let clone = w.agent(3, Some(one));
        let first = w.save(one, "v1", &["stays".into(), "f1".into()]).version();
        w.deployments.note_source_version(clone, first).await.unwrap();
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 1, bytes: 10, held_back: 0 }, "a clone was made from the first");
        assert_eq!(w.store.held_bytes("account 1").await.unwrap(), 80);
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_the_storage_never_answers_for_holds_no_other_up() {
        let w = world();
        let agent = w.agent(1, None);
        let files: Vec<_> = (0..400).map(|n| format!("old {n}")).collect();
        w.saves(agent, "v0", &files).await;
        w.eight_saves(agent).await;
        tokio::time::sleep(A_DAY).await;
        let mut silent: Vec<_> = files.iter().map(|f| hash(f)).collect();
        silent.sort();
        w.storage.silent.lock().unwrap().extend(&silent[..3]);
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 399, bytes: 3990, held_back: 1 });
        for n in 9..=11 {
            w.saves(agent, &format!("v{n}"), &["stays".into(), format!("f{n}")]).await;
        }
        tokio::time::sleep(A_DAY).await;
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 3, bytes: 30, held_back: 1 }, "what is new goes first");
        w.storage.silent.lock().unwrap().clear();
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 3, bytes: 30, held_back: 0 });
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_on_record_in_another_account_is_not_deleted() {
        let w = world();
        let agent = w.agent(1, None);
        w.eight_saves(agent).await;
        tokio::time::sleep(A_DAY).await;
        let key = CleanUpKey { account: "account 2".into(), private_key: [7; 32] };
        let own = w.storage.cleaners.lock().unwrap().insert(agent, key).unwrap();
        assert_eq!(w.pass().await, Cleaned { held_back: 1, ..Cleaned::default() });
        assert_eq!(w.deleted(), []);
        let first = w.save(agent, "v1", &[]).version();
        assert!(w.store.files_of(agent, first).await.unwrap().is_some(), "nothing is marked");
        w.storage.cleaners.lock().unwrap().insert(agent, own);
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 2, bytes: 20, held_back: 0 });
    }

    #[tokio::test(start_paused = true)]
    async fn a_mark_waits_while_nobody_knows_what_stays() {
        let w = world();
        let agent = w.agent(1, None);
        w.eight_saves(agent).await;
        tokio::time::sleep(A_DAY).await;
        w.storage.refuse("delete_file", StorageError::Unavailable("no answer".into()));
        assert_eq!(w.pass().await, Cleaned { held_back: 1, ..Cleaned::default() });
        w.storage.allow("delete_file");
        let asked = w.deleted().len();
        let newest = w.chain.idata_of.lock().unwrap().insert(U256::from(1), w.save(agent, "v1", &[]).entries);
        assert_eq!(w.pass().await, Cleaned::default(), "the chain is at the version whose files are marked");
        assert_eq!(w.deleted().len(), asked);
        w.chain.idata_of.lock().unwrap().insert(U256::from(1), newest.unwrap());
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 2, bytes: 20, held_back: 0 });
    }

    #[tokio::test(start_paused = true)]
    async fn many_files_and_many_agents_take_their_turns() {
        let w = world();
        let agent = w.agent(1, None);
        let files: Vec<_> = (0..700).map(|n| format!("old {n}")).collect();
        w.saves(agent, "v0", &files).await;
        w.eight_saves(agent).await;
        for n in 2..=250 {
            let agent = w.agent(n, None);
            let loose = w.hands_in(agent, "never", &["l".into()]).await;
            assert!(matches!(loose, Submitted::Open(_)));
            let open = w.store.claim("w", clock::now()).await.unwrap().unwrap();
            w.store.settle(agent, open.number, &open.claim, &Outcome::Stale, false, clock::now()).await.unwrap();
            w.saves(agent, "v1", &["f".into()]).await;
        }
        tokio::time::sleep(A_DAY).await;
        w.storage.slow_down("delete_file", Duration::from_secs(1));
        let started = tokio::time::Instant::now();
        assert_eq!(w.pass().await, Cleaned { agents: 250, files: 500 + 249, bytes: 7490, held_back: 0 });
        assert_eq!(started.elapsed().as_secs(), 500 / AT_ONCE as u64 + 249);
        assert_eq!(w.pass().await, Cleaned { agents: 1, files: 202, bytes: 2020, held_back: 0 });
        assert_eq!(w.pass().await, Cleaned::default());
    }
}
