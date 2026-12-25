use alloy::primitives::{keccak256, Address, B256, U256};
use async_trait::async_trait;
use attestor_shared::agent_storage::{AgentFile, AgentFiles};
use attestor_shared::commits::{
    is_on_v2, saves_a_day, version_of, AgentCommit, BadCommit, BootSeen, CommitStore, FilesOnChain,
    Handed, InMemoryCommitStore, KnownBoot, OpenCommit, Outcome, PostgresCommitStore, Question,
    Standing, Submitted, Waiting, CLAIM_LOST_AFTER_SECS, CLOSED_BOOT_SAVES_SECS, DAY_IS_FULL_SECS,
    GAS_OF_A_SAVE, KEEP_UNDONE_DAYS, MAX_ENTRIES, MAX_FILES, MAX_SEALED_KEY, SAVES_A_DAY,
    THEN_EVERY_SECS,
};
use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
use attestor_shared::repo::PostgresDeploymentRepo;
use attestor_shared::types::{CloneRetryParams, ContainerRecord, ProviderInstance, SealId};
use attestor_shared::{DeploymentRepo, IntelligentData, SentUpdate, StageStatus};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

const OWN: &str = "01a2aca3-507e-7766-93af-0bffe322d384";
const OWNER: Address = Address::repeat_byte(0x0e);

fn in_tx(tx_hash: B256) -> SentUpdate {
    SentUpdate {
        tx_hash,
        gas: GAS_OF_A_SAVE,
    }
}

fn hash(name: &str) -> B256 {
    keccak256(name.as_bytes())
}

fn on_v2(role: &str) -> String {
    json!({"role": role, "storage_ptr": {"root_hash": "0x", "indexer": "r", "size": 1, "storage": "0g-storage-v2"}}).to_string()
}

fn payload(seal: SealId, base: B256, entries: &[&str], files: &[(&str, u64)], last: bool) -> String {
    let mut p = json!({
        "v": 1,
        "seal_id": seal,
        "agent_id": "42",
        "base": base,
        "entries": entries.iter().map(|e| json!({"description": on_v2(e), "hash": hash(e)})).collect::<Vec<_>>(),
        "sealed_keys": entries.iter().map(|_| "0xaa").collect::<Vec<_>>(),
        "files": files.iter().map(|(f, size)| json!({"account": OWN, "hash": hash(f), "size": size})).collect::<Vec<_>>(),
    });
    if last {
        p["last"] = json!(true);
    }
    p.to_string()
}

fn commit(seal: SealId, entries: &[&str], files: &[(&str, u64)]) -> AgentCommit {
    AgentCommit::parse(&payload(seal, B256::ZERO, entries, files, false)).unwrap()
}

fn files(named: &[(&str, u64)]) -> Vec<AgentFile> {
    let mut files: Vec<_> = named
        .iter()
        .map(|(f, size)| AgentFile {
            account: OWN.into(),
            hash: hash(f),
            size: *size,
        })
        .collect();
    files.sort_by(|a, b| a.hash.cmp(&b.hash));
    files
}

fn loose(text: String, more: &[(&str, u64)]) -> AgentCommit {
    let mut p: serde_json::Value = serde_json::from_str(&text).unwrap();
    p["loose"] = more
        .iter()
        .map(|(f, size)| json!({"account": OWN, "hash": hash(f), "size": size}))
        .collect();
    AgentCommit::parse(&p.to_string()).unwrap()
}

fn farewell(seal: SealId, name: &str) -> AgentCommit {
    AgentCommit::parse(&payload(seal, B256::ZERO, &[name], &[(name, 1)], true)).unwrap()
}

#[async_trait]
trait Boots: Sync {
    async fn agent(&self) -> SealId;
    async fn boot(&self, seal: SealId, boot: [u8; 32]);
    async fn stop(&self, seal: SealId);
    async fn reset(&self, seal: SealId, ticket: [u8; 32]);
    async fn ago(&self, seal: SealId, seconds: i64);
}

const FIRST_DISK: [u8; 32] = [0xd1; 32];

struct InMemory(Arc<InMemoryCommitStore>);

impl InMemory {
    fn change(&self, seal: SealId, f: impl FnOnce(&mut KnownBoot)) {
        let mut known = self.0.known(seal).unwrap_or_default();
        f(&mut known);
        self.0.know(seal, known);
    }
}

#[async_trait]
impl Boots for InMemory {
    async fn agent(&self) -> SealId {
        let seal = B256::from(rand::random::<[u8; 32]>());
        self.0.know(
            seal,
            KnownBoot {
                ticket: Some(FIRST_DISK),
                ..KnownBoot::default()
            },
        );
        seal
    }
    async fn boot(&self, seal: SealId, boot: [u8; 32]) {
        self.change(seal, |k| (k.current, k.closed) = (Some(boot), None));
    }
    async fn stop(&self, seal: SealId) {
        self.change(seal, |k| {
            if let Some(boot) = k.current.take() {
                k.closed = Some((boot, Utc::now()));
                k.closed_ticket = k.ticket;
            }
        });
    }
    async fn reset(&self, seal: SealId, ticket: [u8; 32]) {
        self.stop(seal).await;
        self.change(seal, |k| k.ticket = Some(ticket));
    }
    async fn ago(&self, seal: SealId, seconds: i64) {
        self.change(seal, |k| {
            k.closed = k.closed.map(|(b, at)| (b, at - Duration::seconds(seconds)))
        });
    }
}

struct Pg(PgPool);

impl Pg {
    async fn run(&self, sql: &str, seal: SealId) {
        sqlx::query(sql).bind(seal.as_slice()).execute(&self.0).await.unwrap();
    }
}

#[async_trait]
impl Boots for Pg {
    async fn agent(&self) -> SealId {
        let seal = B256::from(rand::random::<[u8; 32]>());
        let repo = PostgresDeploymentRepo::new(self.0.clone());
        repo.insert(&deployment_fixture(seal)).await.unwrap();
        repo.prepare_status_boot(seal, Some(FIRST_DISK), OWNER).await.unwrap().unwrap();
        repo.set_sandbox_id(seal, "sb".into(), None).await.unwrap();
        seal
    }
    async fn boot(&self, seal: SealId, boot: [u8; 32]) {
        sqlx::query("UPDATE deployments SET container_stage = $2 WHERE seal_id = $1")
            .bind(seal.as_slice())
            .bind(serde_json::to_value(StageStatus::Confirmed { at: Utc::now() }).unwrap())
            .execute(&self.0)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE container_status_bindings SET binding_hash = $2, enabled = TRUE, closed_hash = NULL WHERE seal_id = $1",
        )
        .bind(seal.as_slice())
        .bind(boot.as_slice())
        .execute(&self.0)
        .await
        .unwrap();
    }
    async fn stop(&self, seal: SealId) {
        let repo = PostgresDeploymentRepo::new(self.0.clone());
        let generation = repo.boot_authorization(seal).await.unwrap().unwrap().generation;
        let stopped = StageStatus::Stopped {
            at: Utc::now(),
            reason: "user_stop".into(),
        };
        let sandbox = repo.get(seal).await.unwrap().unwrap().sandbox_id;
        assert!(repo
            .complete_runtime_stop(seal, sandbox.as_deref(), Some(generation), stopped)
            .await
            .unwrap());
    }
    async fn reset(&self, seal: SealId, ticket: [u8; 32]) {
        PostgresDeploymentRepo::new(self.0.clone())
            .prepare_status_boot(seal, Some(ticket), OWNER)
            .await
            .unwrap()
            .unwrap();
    }
    async fn ago(&self, seal: SealId, seconds: i64) {
        self.run(
            &format!("UPDATE container_status_bindings SET closed_at = closed_at - make_interval(secs => {seconds}) WHERE seal_id = $1"),
            seal,
        )
        .await;
    }
}

fn record() -> ContainerRecord {
    ContainerRecord {
        pubkey: vec![2u8; 33].into(),
        image_hash: B256::repeat_byte(3),
        provider: ProviderInstance {
            chain_id: 1,
            registry_address: Address::repeat_byte(4),
            app_id: "sandbox".into(),
            registered_at: 1,
            signer: Address::repeat_byte(5),
        },
    }
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap()
}

fn secs(n: i64) -> Duration {
    Duration::seconds(n)
}

const ONE: [u8; 32] = [1; 32];
const TWO: [u8; 32] = [2; 32];

fn nothing_sent(block: u64) -> Outcome {
    Outcome::Done {
        tx_hash: None,
        block,
    }
}

async fn take(store: &dyn CommitStore, c: &AgentCommit, at: DateTime<Utc>) -> OpenCommit {
    let Submitted::Open(number) = store.submit(c, ONE, OWNER, at).await.unwrap() else {
        panic!("not taken");
    };
    let open = store.claim("w", at).await.unwrap().unwrap();
    assert_eq!((open.commit.seal_id, open.number), (c.seal_id, number));
    open
}

async fn settle(store: &dyn CommitStore, open: &OpenCommit, outcome: &Outcome, at: DateTime<Utc>) {
    let (seal, n) = (open.commit.seal_id, open.number);
    assert!(store.settle(seal, n, &open.claim, outcome, at).await.unwrap());
    assert!(!store.settle(seal, n, &open.claim, outcome, at).await.unwrap());
}

async fn done(store: &dyn CommitStore, c: &AgentCommit, at: DateTime<Utc>) -> i64 {
    let open = take(store, c, at).await;
    settle(store, &open, &nothing_sent(open.number as u64), at).await;
    open.number
}

async fn paid_and_done(store: &dyn CommitStore, c: &AgentCommit, gas: u64, at: DateTime<Utc>) -> i64 {
    let open = take(store, c, at).await;
    let update = SentUpdate {
        tx_hash: B256::ZERO,
        gas,
    };
    store.sent(c.seal_id, open.number, &open.claim, update, at).await.unwrap();
    settle(store, &open, &nothing_sent(open.number as u64), at).await;
    open.number
}

async fn one_at_a_time(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let first = commit(seal, &["p1", "s1"], &[("p1", 10), ("s1", 20), ("a", 5)]);
    assert!(!store.is_open(seal).await.unwrap());
    assert_eq!(store.boot(seal, ONE).await.unwrap(), BootSeen::Current);
    assert_eq!(store.boot(seal, TWO).await.unwrap(), BootSeen::Other);
    assert_eq!(
        store.submit(&first, TWO, OWNER, t).await.unwrap(),
        Submitted::NotTheCurrentBoot
    );
    assert_eq!(store.submit(&first, ONE, OWNER, t).await.unwrap(), Submitted::Open(1));
    assert_eq!(store.submit(&first, ONE, OWNER, t).await.unwrap(), Submitted::Open(1));
    let other = commit(seal, &["p2"], &[("p2", 1)]);
    assert_eq!(
        store.submit(&other, ONE, OWNER, t).await.unwrap(),
        Submitted::AnotherOpen(1)
    );
    assert_eq!(
        store.submit(&farewell(seal, "p3"), ONE, OWNER, t).await.unwrap(),
        Submitted::AnotherOpen(1)
    );
    let asked = Standing {
        open: Some(1),
        ..Standing::default()
    };
    assert_eq!(store.standing(seal, ONE, false, t).await.unwrap(), asked);
    assert_eq!(store.standing(seal, ONE, true, t).await.unwrap(), asked);
    assert!(store.is_open(seal).await.unwrap());
    let waiting = store.waiting(t).await.unwrap();
    assert_eq!((waiting.commits, waiting.since), (1, Some(t)));
    assert_eq!(store.outcome(seal, 1).await.unwrap(), None);
    assert!(store.outcome(seal, 9).await.is_err());
    assert_eq!(
        store.files_of(seal, first.version()).await.unwrap().unwrap(),
        first.files,
        "a list counts from the moment its commit is taken"
    );

    boots.reset(seal, TWO).await;
    boots.boot(seal, TWO).await;
    let open = store.claim("a", t).await.unwrap().unwrap();
    assert_eq!(
        (open.number, open.taken_at, open.tried_at, open.tries, open.tx_hash, open.sent_at),
        (1, t, t, 1, None, None)
    );
    assert_eq!(open.commit, first, "it is carried out for a container that is gone");
    assert_eq!((open.owner, open.of_present_boot, open.not_before), (OWNER, false, 0));
    assert!(store.claim("a", t).await.unwrap().is_none());
    let soon = t + secs(CLAIM_LOST_AFTER_SECS - 1);
    assert!(store.keep(seal, 1, &open.claim, soon).await.unwrap());
    assert!(!store.keep(seal, 1, "a", soon).await.unwrap());
    let tx = B256::repeat_byte(7);
    store.sent(seal, 1, "a", in_tx(B256::repeat_byte(8)), soon).await.unwrap();
    store.sent(seal, 1, &open.claim, in_tx(tx), soon).await.unwrap();
    assert!(store
        .claim("a", soon + secs(CLAIM_LOST_AFTER_SECS))
        .await
        .unwrap()
        .is_none());
    let late = soon + secs(CLAIM_LOST_AFTER_SECS + 1);
    let again = store.claim("a", late).await.unwrap().unwrap();
    assert_eq!(
        (again.tx_hash, again.sent_at, again.tried_at, again.tries),
        (Some(tx), Some(soon), t, 2)
    );
    assert_ne!(again.claim, open.claim, "who lost it does not hold it again under the same name");
    assert!(!store.keep(seal, 1, &open.claim, late).await.unwrap());
    assert!(!store.put_back(seal, 1, &open.claim, late).await.unwrap());
    let outcome = nothing_sent(12);
    assert!(!store.settle(seal, 1, &open.claim, &outcome, late).await.unwrap());
    assert_eq!(store.last_block(seal).await.unwrap(), 0);
    settle(store, &again, &outcome, late).await;
    assert_eq!(
        store.outcome(seal, 1).await.unwrap(),
        Some(Outcome::Done { tx_hash: Some(tx), block: 12 }),
        "the transaction that was written down stays with it"
    );
    assert!(!store.is_open(seal).await.unwrap());
    assert_eq!(store.last_block(seal).await.unwrap(), 12);
    assert_eq!(
        store.standing(seal, TWO, false, late).await.unwrap(),
        Standing {
            block: 12,
            ..Standing::default()
        }
    );
}

async fn the_same_save_again(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let c = commit(seal, &["again"], &[("again", 1)]);
    assert_eq!(paid_and_done(store, &c, 100 * GAS_OF_A_SAVE, t).await, 1);
    let other = commit(seal, &["other"], &[("other", 1)]);
    assert!(matches!(
        store.submit(&other, ONE, OWNER, t).await.unwrap(),
        Submitted::TooSoon { .. }
    ));
    let open = take(store, &c, t).await;
    assert_eq!(
        (open.number, open.not_before),
        (2, 1),
        "it is looked at anew: the chain may have gone back"
    );
    settle(store, &open, &nothing_sent(5), t).await;
    assert_eq!(store.last_block(seal).await.unwrap(), 5);
    let retry_at = match store.submit(&other, ONE, OWNER, t).await.unwrap() {
        Submitted::TooSoon { retry_at } => retry_at,
        o => panic!("{o:?}"),
    };
    assert_eq!(retry_at, t + secs(THEN_EVERY_SECS) * 91, "what costs nothing is not counted");
    let failed = take(store, &c, t).await;
    settle(store, &failed, &Outcome::Failed("no".into()), t).await;
    assert_eq!(
        store.submit(&c, ONE, OWNER, t).await.unwrap(),
        Submitted::TooSoon { retry_at },
        "one that never happened is under the pace like every other"
    );
}

async fn lists_belong_to_versions(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let before = store.held_bytes(OWN).await.unwrap();
    let held = || async { store.held_bytes(OWN).await.unwrap() - before };
    let lists: [(&[&str], &[(&str, u64)]); 4] = [
        (&["v1"], &[("v1", 100), ("k1", 1), ("k2", 2)]),
        (&["v2"], &[("v2", 100), ("k1", 1), ("k3", 4)]),
        (&["v3"], &[("v3", 100), ("k2", 2), ("k3", 4)]),
        (&["v2", "v3"], &[("v2", 100), ("v3", 100), ("k1", 1), ("k2", 2), ("k3", 4)]),
    ];
    let commits: Vec<_> = lists.iter().map(|(e, f)| commit(seal, e, f)).collect();
    for c in &commits {
        done(store, c, t).await;
    }
    for (c, (_, f)) in commits.iter().zip(lists) {
        assert_eq!(
            store.files_of(seal, c.version()).await.unwrap(),
            Some(files(f))
        );
    }
    assert_eq!(store.files_of(seal, hash("never")).await.unwrap(), None);
    assert_eq!(
        store.files_of(boots.agent().await, commits[0].version()).await.unwrap(),
        None
    );
    assert_eq!(held().await, 307, "every file once, former versions included");
    assert_eq!(
        store
            .held_with(OWN, &files(&[("k1", 1), ("new", 1000)]))
            .await
            .unwrap()
            - before,
        1307
    );
    let elsewhere = AgentFile {
        account: "another".into(),
        hash: hash("x"),
        size: 9,
    };
    assert_eq!(
        store.held_with(OWN, &[elsewhere.clone()]).await.unwrap() - before,
        307
    );
    assert_eq!(store.held_with("another", &[elsewhere]).await.unwrap(), 9);

    let never = loose(
        payload(seal, B256::ZERO, &["v9"], &[("v9", 5000), ("k1", 1)], false),
        &[("left over", 70), ("v1", 100)],
    );
    let mut settled = t;
    for (n, outcome) in [(5, Outcome::Stale), (6, Outcome::Failed("no".into()))] {
        let open = take(store, &never, t).await;
        assert_eq!(open.number, n, "a commit that never happened does not stand in the way of the next");
        settled += secs(1);
        settle(store, &open, &outcome, settled).await;
        assert_eq!(store.outcome(seal, n).await.unwrap(), Some(outcome));
        assert_eq!(
            store.files_of(seal, never.version()).await.unwrap(),
            Some(never.files.clone()),
            "it may have landed all the same: the list of a version is right whatever became of the save"
        );
        assert_eq!(held().await, 5377, "what it has uploaded lies there");
    }
    let once_more = commit(seal, &["v1"], &[("v1", 100), ("k2", 2)]);
    let again = commit(seal, &["v2"], &[("v2", 100), ("k1", 1), ("k3", 4), ("more", 3)]);
    let open = take(store, &again, t).await;
    settle(store, &open, &Outcome::Stale, settled).await;
    assert_eq!(
        store.files_of(seal, again.version()).await.unwrap(),
        Some(files(lists[1].1)),
        "a list of a save that is done goes first"
    );
    assert_eq!(held().await, 5380);

    let eight = loose(
        payload(seal, B256::ZERO, &["v8"], &[("v8", 10)], false),
        &[("loose", 20), ("k2", 2)],
    );
    assert_eq!(done(store, &eight, settled).await, 8);
    assert_eq!(held().await, 5410);
    assert_eq!(store.files_of(seal, eight.version()).await.unwrap(), Some(files(&[("v8", 10)])));
    assert_eq!(
        store.files_of(seal, never.version()).await.unwrap(),
        None,
        "a later save is on the chain now"
    );
    for (c, (_, f)) in commits.iter().zip(lists) {
        assert_eq!(store.files_of(seal, c.version()).await.unwrap(), Some(files(f)));
    }
    assert_eq!(done(store, &once_more, settled).await, 9);
    assert_eq!(
        store.files_of(seal, once_more.version()).await.unwrap(),
        Some(once_more.files.clone()),
        "the newest list of a version"
    );

    let week = Duration::days(KEEP_UNDONE_DAYS);
    assert_eq!(store.forget_undone(t + secs(1) + week).await.unwrap(), 0);
    assert_eq!(store.forget_undone(settled + week).await.unwrap(), 1);
    assert!(store.outcome(seal, 5).await.is_err());
    assert!(store.outcome(seal, 6).await.is_ok());
    assert_eq!(store.forget_undone(settled + week + secs(1)).await.unwrap(), 2);
    let open = take(store, &never, settled).await;
    settle(store, &open, &Outcome::Failed("no".into()), settled).await;
    assert_eq!(store.forget_undone(settled + week * 9).await.unwrap(), 0);
    assert!(
        store.outcome(seal, 10).await.is_ok(),
        "the newest stays, its number is not used twice"
    );
    assert_eq!(done(store, &commit(seal, &["v7"], &[("v7", 1)]), settled).await, 11);
}

async fn the_pace(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let nth = |n: i64| commit(seal, &[&format!("n{n}")], &[(&format!("n{n}"), 1)]);
    for n in 1..=10 {
        assert_eq!(store.standing(seal, ONE, false, t).await.unwrap().retry_at, None);
        assert_eq!(paid_and_done(store, &nth(n), 1, t).await, n);
    }
    let refused = |c: AgentCommit, boot: [u8; 32], at: DateTime<Utc>| async move {
        let last = c.last;
        match store.submit(&c, boot, OWNER, at).await.unwrap() {
            Submitted::TooSoon { retry_at } => {
                let told = store.standing(seal, boot, last, at).await.unwrap();
                assert_eq!((told.open, told.retry_at), (None, Some(retry_at)), "told before");
                retry_at
            }
            other => panic!("{other:?}"),
        }
    };
    let next = t + secs(THEN_EVERY_SECS);
    assert_eq!(refused(nth(11), ONE, t).await, next);
    assert_eq!(refused(nth(11), ONE, next - secs(1)).await, next);
    assert_eq!(paid_and_done(store, &nth(11), 1, next).await, 11);
    assert_eq!(refused(nth(12), ONE, next).await, next + secs(THEN_EVERY_SECS));
    assert_eq!(store.standing(seal, ONE, true, next).await.unwrap().retry_at, None);
    let open = take(store, &farewell(seal, "bye"), next).await;
    assert_eq!(open.number, 12);
    settle(store, &open, &Outcome::Stale, next).await;
    assert_eq!(
        done(store, &farewell(seal, "bye"), next).await,
        13,
        "one that never happened was not the last one"
    );
    refused(farewell(seal, "bye again"), ONE, next).await;
    boots.reset(seal, TWO).await;
    boots.boot(seal, TWO).await;
    assert_eq!(
        store.submit(&farewell(seal, "bye again"), TWO, OWNER, next).await.unwrap(),
        Submitted::Open(14),
        "another container has a last one too"
    );
    let open = store.claim("w", next).await.unwrap().unwrap();
    settle(store, &open, &Outcome::Stale, next).await;
    let rested = next + Duration::days(1);
    boots.boot(seal, ONE).await;
    for n in 15..25 {
        assert_eq!(paid_and_done(store, &nth(n), 1, rested).await, n);
    }
    refused(nth(25), ONE, rested).await;
}

async fn a_dear_save_counts_for_several(store: &dyn CommitStore, boots: &dyn Boots) {
    for (gas, saves) in [(1, 1), (GAS_OF_A_SAVE, 1), (GAS_OF_A_SAVE + 1, 2), (12_000_000, 16)] {
        let (seal, t) = (boots.agent().await, now());
        boots.boot(seal, ONE).await;
        let make = |n: i64| commit(seal, &[&format!("d{n}")], &[(&format!("d{n}"), 1)]);
        let mut n = 1;
        let mut gas = gas;
        let retry_at = loop {
            match store.submit(&make(n), ONE, OWNER, t).await.unwrap() {
                Submitted::Open(number) => assert_eq!(number, n),
                Submitted::TooSoon { retry_at } => break retry_at,
                other => panic!("{other:?}"),
            }
            paid_and_done(store, &make(n), gas, t).await;
            gas = 1;
            n += 1;
        };
        let after_the_first = (10 - saves).max(0);
        assert_eq!(n - 1, 1 + after_the_first, "after {saves}");
        let paid_for = saves + after_the_first;
        assert_eq!(
            retry_at,
            t + secs(THEN_EVERY_SECS * (paid_for - 9)),
            "after {saves}"
        );
    }
}

async fn agents_do_not_wait_for_each_other(store: &dyn CommitStore, boots: &dyn Boots) {
    let (a, b, t) = (boots.agent().await, boots.agent().await, now());
    boots.boot(a, ONE).await;
    boots.boot(b, ONE).await;
    let first = commit(a, &["x"], &[("x", 1)]);
    let second = commit(b, &["x"], &[("x", 1)]);
    assert_eq!(store.submit(&second, ONE, OWNER, t + secs(1)).await.unwrap(), Submitted::Open(1));
    assert_eq!(store.submit(&first, ONE, OWNER, t).await.unwrap(), Submitted::Open(1));
    let waiting = store.waiting(t).await.unwrap();
    assert_eq!((waiting.commits, waiting.since), (2, Some(t)));
    let mut open = vec![];
    while let Some(next) = store.claim("w", t).await.unwrap() {
        open.push(next);
    }
    assert_eq!(
        open.iter().map(|o| o.commit.seal_id).collect::<Vec<_>>(),
        [a, b],
        "who waits longest goes first"
    );
    for open in &open {
        assert!(open.of_present_boot);
        settle(store, open, &Outcome::Stale, t).await;
    }
    let waiting = store.waiting(t).await.unwrap();
    assert_eq!((waiting.commits, waiting.since), (0, None));
}

async fn put_back_and_taken_again(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let c = commit(seal, &["later"], &[("later", 1)]);
    let open = take(store, &c, t).await;
    assert!(
        !store.leave_to_the_disk(seal, FIRST_DISK, t).await.unwrap(),
        "somebody works on it"
    );
    assert!(store.put_back(seal, 1, &open.claim, t + secs(9)).await.unwrap());
    assert!(!store.keep(seal, 1, &open.claim, t).await.unwrap());
    assert!(store.is_open(seal).await.unwrap());
    assert!(store.claim("w", t + secs(8)).await.unwrap().is_none());
    assert_eq!(store.submit(&c, ONE, OWNER, t).await.unwrap(), Submitted::Open(1));
    let again = store.claim("w", t + secs(9)).await.unwrap().unwrap();
    assert_eq!((again.number, again.tries, again.tried_at), (1, 2, t));
    assert!(store.put_back(seal, 1, &again.claim, t + secs(60)).await.unwrap());

    assert!(
        !store.leave_to_the_disk(seal, [0xd2; 32], t).await.unwrap(),
        "a container with another disk does not have it"
    );
    assert!(store.leave_to_the_disk(seal, FIRST_DISK, t).await.unwrap());
    assert!(!store.is_open(seal).await.unwrap());
    assert_eq!(store.outcome(seal, 1).await.unwrap(), Some(Outcome::Stale));
    assert!(store.claim("w", t + secs(99)).await.unwrap().is_none());

    assert_eq!(store.submit(&c, ONE, OWNER, t).await.unwrap(), Submitted::Open(2));
    assert!(
        !store.leave_to_the_disk(seal, FIRST_DISK, t).await.unwrap(),
        "nothing stands in its way, it will be done in a moment"
    );
    let sent = store.claim("w", t).await.unwrap().unwrap();
    store.sent(seal, 2, &sent.claim, in_tx(B256::repeat_byte(3)), t).await.unwrap();
    assert!(store.put_back(seal, 2, &sent.claim, t + secs(5)).await.unwrap());
    assert!(
        !store.leave_to_the_disk(seal, FIRST_DISK, t).await.unwrap(),
        "its transaction may land"
    );
    let followed = store.claim("w", t + secs(5)).await.unwrap().unwrap();
    assert_eq!((followed.tx_hash, followed.sent_at), (Some(B256::repeat_byte(3)), Some(t)));
    settle(store, &followed, &nothing_sent(1), t).await;
}

async fn the_last_save_of_a_boot_that_was_ended(store: &dyn CommitStore, boots: &dyn Boots) {
    let t = now();
    for reset in [false, true] {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        assert!(!store.last_save_expected(seal, secs(20)).await.unwrap());
        done(store, &commit(seal, &["before"], &[("before", 1)]), t).await;
        if reset {
            boots.reset(seal, TWO).await;
        } else {
            boots.stop(seal).await;
        }
        assert_eq!(store.boot(seal, ONE).await.unwrap(), BootSeen::JustClosed);
        assert_eq!(store.boot(seal, TWO).await.unwrap(), BootSeen::Other);
        assert_eq!(
            store.submit(&commit(seal, &["b"], &[("b", 1)]), ONE, OWNER, t).await.unwrap(),
            Submitted::NotTheCurrentBoot,
            "only its last one"
        );
        assert_eq!(
            store.last_save_expected(seal, secs(20)).await.unwrap(),
            reset,
            "after a stop the disk has it"
        );
        store.no_more(seal, TWO).await.unwrap();
        assert_eq!(store.last_save_expected(seal, secs(20)).await.unwrap(), reset, "not its word");
        boots.ago(seal, 21).await;
        assert!(!store.last_save_expected(seal, secs(20)).await.unwrap());
        let open = take(store, &farewell(seal, "bye"), t).await;
        assert!(!open.of_present_boot);
        settle(store, &open, &Outcome::Stale, t).await;
        assert_eq!(store.last_save_expected(seal, secs(60)).await.unwrap(), reset);
        done(store, &farewell(seal, "bye"), t).await;
        assert!(!store.last_save_expected(seal, secs(60)).await.unwrap());
        boots.ago(seal, CLOSED_BOOT_SAVES_SECS - 20).await;
        assert_eq!(store.boot(seal, ONE).await.unwrap(), BootSeen::Other);
        assert_eq!(
            store.submit(&farewell(seal, "too late"), ONE, OWNER, t).await.unwrap(),
            Submitted::NotTheCurrentBoot
        );
    }
    for before in [true, false] {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        if before {
            store.no_more(seal, ONE).await.unwrap();
            assert_eq!(store.boot(seal, ONE).await.unwrap(), BootSeen::Current);
        }
        boots.reset(seal, TWO).await;
        assert_eq!(store.last_save_expected(seal, secs(20)).await.unwrap(), !before);
        store.no_more(seal, ONE).await.unwrap();
        assert!(!store.last_save_expected(seal, secs(20)).await.unwrap(), "it has said so");
        boots.boot(seal, TWO).await;
        boots.reset(seal, [3; 32]).await;
        assert!(store.last_save_expected(seal, secs(20)).await.unwrap(), "the next one has not");
    }
    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    boots.reset(seal, TWO).await;
    let open = take(store, &farewell(seal, "of the old disk"), t).await;
    assert!(store.put_back(seal, 1, &open.claim, t).await.unwrap());
    assert!(!store.leave_to_the_disk(seal, TWO, t).await.unwrap(), "the new disk does not have it");
    boots.boot(seal, TWO).await;
    assert_eq!(
        store.submit(&farewell(seal, "after the next one"), ONE, OWNER, t).await.unwrap(),
        Submitted::NotTheCurrentBoot,
        "the next container has begun with what is on the chain"
    );
    assert!(store.leave_to_the_disk(seal, FIRST_DISK, t).await.unwrap());
}

async fn a_day_has_an_end(store: &dyn CommitStore, boots: &dyn Boots, a_day: i64) {
    let other = boots.agent().await;
    let t = now() + Duration::days(40);
    boots.boot(other, ONE).await;
    assert_eq!(store.waiting(t).await.unwrap().saves_today, 0);
    let mut spent = 0;
    while spent < a_day {
        let (busy, name) = (boots.agent().await, format!("s{spent}"));
        boots.boot(busy, ONE).await;
        let gas = GAS_OF_A_SAVE * (a_day - spent).min(7) as u64;
        let at = t + Duration::minutes(spent);
        paid_and_done(store, &commit(busy, &[&name], &[(&name, 1)]), gas, at).await;
        spent += (a_day - spent).min(7);
    }
    let end = t + Duration::minutes(spent);
    assert_eq!(
        store.waiting(end).await.unwrap(),
        Waiting {
            commits: 0,
            since: None,
            saves_today: a_day,
            saves_a_day: a_day
        }
    );
    let c = commit(other, &["mine"], &[("mine", 1)]);
    let retry_at = end + secs(DAY_IS_FULL_SECS);
    assert_eq!(
        store.submit(&c, ONE, OWNER, end).await.unwrap(),
        Submitted::TooSoon { retry_at }
    );
    assert_eq!(store.standing(other, ONE, false, end).await.unwrap().retry_at, Some(retry_at));
    assert_eq!(store.standing(other, ONE, true, end).await.unwrap().retry_at, None);
    done(store, &farewell(other, "bye"), end).await;
    let tomorrow = t + Duration::days(1);
    assert!(store.waiting(tomorrow).await.unwrap().saves_today < a_day);
    done(store, &c, tomorrow).await;
    assert_eq!(store.waiting(end + Duration::days(1)).await.unwrap().saves_today, 0);
}

async fn all(store: &dyn CommitStore, boots: &dyn Boots) {
    one_at_a_time(store, boots).await;
    the_same_save_again(store, boots).await;
    lists_belong_to_versions(store, boots).await;
    the_pace(store, boots).await;
    a_dear_save_counts_for_several(store, boots).await;
    agents_do_not_wait_for_each_other(store, boots).await;
    put_back_and_taken_again(store, boots).await;
    the_last_save_of_a_boot_that_was_ended(store, boots).await;
}

#[tokio::test]
async fn the_mock_keeps_commits_as_the_contract_says() {
    let store = InMemoryCommitStore::new();
    all(store.as_ref(), &InMemory(store.clone())).await;
    let store = InMemoryCommitStore::new();
    *store.saves_a_day.lock().unwrap() = Some(40);
    a_day_has_an_end(store.as_ref(), &InMemory(store.clone()), 40).await;
}

async fn empty_db() -> PgPool {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    for table in ["agent_commits", "agent_files"] {
        sqlx::query(&format!("DELETE FROM {table}")).execute(&pool).await.unwrap();
    }
    pool
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_keeps_commits_as_the_contract_says() {
    let pool = empty_db().await;
    all(PostgresCommitStore::new(pool.clone()).as_ref(), &Pg(pool.clone())).await;
    let pool = empty_db().await;
    let store = PostgresCommitStore::with_saves_a_day(pool.clone(), 40);
    a_day_has_an_end(store.as_ref(), &Pg(pool.clone()), 40).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_takes_one_of_many_at_once_and_none_of_a_former_boot() {
    let pool = empty_db().await;
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    let tries: Vec<_> = (0..12)
        .map(|n| {
            let store = store.clone();
            let c = commit(seal, &[&format!("r{n}")], &[(&format!("r{n}"), 1)]);
            tokio::spawn(async move { store.submit(&c, ONE, OWNER, now()).await.unwrap() })
        })
        .collect();
    let mut taken = 0;
    for t in tries {
        match t.await.unwrap() {
            Submitted::Open(1) => taken += 1,
            Submitted::AnotherOpen(1) => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(taken, 1);

    let claims: Vec<_> = (0..6)
        .map(|n| {
            let store = store.clone();
            tokio::spawn(async move { store.claim(&format!("w{n}"), now()).await.unwrap() })
        })
        .collect();
    let mut claimed = 0;
    for c in claims {
        claimed += usize::from(c.await.unwrap().is_some());
    }
    assert_eq!(claimed, 1);
    boots.run("DELETE FROM deployments WHERE seal_id = $1", seal).await;
    assert!(store.outcome(seal, 1).await.is_err(), "it goes with its agent");
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_one_that_cannot_be_read_any_more_holds_nobody_up() {
    let pool = empty_db().await;
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let (a, b, t) = (boots.agent().await, boots.agent().await, now());
    for (seal, at) in [(a, t), (b, t + secs(1))] {
        boots.boot(seal, ONE).await;
        let c = commit(seal, &["x"], &[("x", 1)]);
        assert_eq!(store.submit(&c, ONE, OWNER, at).await.unwrap(), Submitted::Open(1));
    }
    boots
        .run(r#"UPDATE agent_commits SET payload = replace(payload, '"v":1', '"v":2') WHERE seal_id = $1"#, a)
        .await;
    let open = store.claim("w", t + secs(2)).await.unwrap().unwrap();
    assert_eq!(open.commit.seal_id, b);
    assert_eq!(
        store.outcome(a, 1).await.unwrap(),
        Some(Outcome::Failed("this attestor cannot read it any more".into()))
    );
    assert!(!store.is_open(a).await.unwrap());
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_keeps_the_text_of_a_save_until_a_later_one_is_done() {
    let pool = empty_db().await;
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let texts = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT payload IS NOT NULL FROM agent_commits WHERE seal_id = $1 ORDER BY number",
        )
        .bind(seal.as_slice())
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let c = |n: &str| commit(seal, &[n], &[(n, 1)]);
    let open = take(store.as_ref(), &c("a"), t).await;
    settle(store.as_ref(), &open, &Outcome::Stale, t).await;
    let open = take(store.as_ref(), &c("b"), t).await;
    assert_eq!(texts().await, [true, true]);
    settle(store.as_ref(), &open, &nothing_sent(1), t).await;
    assert_eq!(texts().await, [false, false]);
    let open = take(store.as_ref(), &c("d"), t).await;
    settle(store.as_ref(), &open, &Outcome::Failed("no".into()), t).await;
    assert_eq!(texts().await, [false, false, true]);
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_who_ends_a_boot_leaves_it_its_last_save_or_not() {
    use attestor_shared::auth::status::BootClaim;
    use BootSeen::{JustClosed, Other};
    let pool = empty_db().await;
    let repo = PostgresDeploymentRepo::new(pool.clone());
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let running = || async {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        seal
    };
    let left = |seal: SealId| {
        let store = store.clone();
        async move {
            let expected = store.last_save_expected(seal, secs(20)).await.unwrap();
            (store.boot(seal, ONE).await.unwrap(), expected)
        }
    };
    let ended = |failed: bool| {
        let (at, reason) = (Utc::now(), "x".to_string());
        if failed {
            StageStatus::Failed { at, reason }
        } else {
            StageStatus::Stopped { at, reason }
        }
    };
    let (new_disk, buyer) = (Some([5; 32]), Address::repeat_byte(0xbb));

    for failed in [false, true] {
        let seal = running().await;
        repo.set_container_stage(seal, ended(failed)).await.unwrap();
        assert_eq!(left(seal).await, (JustClosed, false));
        let seal = running().await;
        assert!(repo
            .set_container_stage_if(seal, "sb", "confirmed", None, ended(failed))
            .await
            .unwrap());
        assert_eq!(left(seal).await, (JustClosed, false));
    }
    for (ticket, owner, leaves) in [
        (None, OWNER, (JustClosed, false)),
        (new_disk, OWNER, (JustClosed, true)),
        (new_disk, buyer, (Other, false)),
    ] {
        let seal = running().await;
        repo.prepare_status_boot(seal, ticket, owner).await.unwrap().unwrap();
        assert_eq!(left(seal).await, leaves, "{ticket:?} {owner}");
        let seal = running().await;
        boots.stop(seal).await;
        repo.prepare_status_boot(seal, ticket, owner).await.unwrap().unwrap();
        assert_eq!(left(seal).await, leaves, "stopped before: {ticket:?} {owner}");
    }
    let seal = running().await;
    repo.reset_container_track(seal, None).await.unwrap();
    assert_eq!(left(seal).await, (Other, false));

    let seal = running().await;
    boots.stop(seal).await;
    boots.ago(seal, CLOSED_BOOT_SAVES_SECS + 1).await;
    repo.set_container_stage(seal, ended(true)).await.unwrap();
    boots.reset(seal, TWO).await;
    assert_eq!(left(seal).await, (Other, false), "the time runs from the first end");

    let seal = running().await;
    let before = repo.boot_authorization(seal).await.unwrap().unwrap();
    let generation = repo.prepare_status_boot(seal, new_disk, OWNER).await.unwrap().unwrap();
    assert!(repo.give_back_boot(seal, generation, &before, "no sandbox").await.unwrap());
    assert_eq!(left(seal).await, (JustClosed, false), "its old disk is the one it goes on with");

    let seal = running().await;
    let generation = repo.prepare_status_boot(seal, new_disk, OWNER).await.unwrap().unwrap();
    repo.set_sandbox_id(seal, "sb-2".into(), None).await.unwrap();
    let claim = BootClaim {
        generation,
        ticket_hash: [5; 32],
        boot_id: B256::repeat_byte(1),
        started_at: 100,
    };
    assert_eq!(left(seal).await, (JustClosed, true));
    assert!(repo.bind_status_boot(seal, &record(), TWO, None, &claim).await.unwrap());
    assert_eq!(left(seal).await, (Other, false), "the next container has begun");
    assert_eq!(store.boot(seal, TWO).await.unwrap(), BootSeen::Current);
}

/// The same history on both stores: every answer is the same.
#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_and_the_mock_answer_alike_whatever_happens() {
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    let histories: u64 = std::env::var("HISTORIES").ok().and_then(|n| n.parse().ok()).unwrap_or(40);
    let first: u64 = std::env::var("FIRST").ok().and_then(|n| n.parse().ok()).unwrap_or(1);
    let pool = empty_db().await;
    let pg_store = PostgresCommitStore::with_saves_a_day(pool.clone(), 25);
    let pg_boots = Pg(pool.clone());
    for seed in first..first + histories {
        for table in ["agent_commits", "agent_files"] {
            sqlx::query(&format!("DELETE FROM {table}")).execute(&pool).await.unwrap();
        }
        let mut rng = StdRng::seed_from_u64(seed);
        let mock = InMemoryCommitStore::new();
        *mock.saves_a_day.lock().unwrap() = Some(25);
        let mock_boots = InMemory(mock.clone());
        let mut agents = vec![];
        for _ in 0..2 {
            let seal = pg_boots.agent().await;
            mock.know(
                seal,
                KnownBoot {
                    ticket: Some(FIRST_DISK),
                    ..KnownBoot::default()
                },
            );
            agents.push(seal);
        }
        let mut running = [false; 2];
        let mut held: Vec<(OpenCommit, OpenCommit)> = vec![];
        let mut t = now();
        let mut history = vec![];
        for step in 0..70 {
            t += secs([0, 1, 5, 30, 70, 200, 500, 4000][rng.gen_range(0..8)]) + Duration::microseconds(1);
            let a = rng.gen_range(0..2);
            let seal = agents[a];
            let boot = [ONE, TWO][rng.gen_range(0..2)];
            let what = rng.gen_range(0..16);
            history.push((step, what, a, boot[0]));
            let context = || format!("seed {seed}, {history:?}");
            match what {
                0 => {
                    pg_boots.boot(seal, boot).await;
                    mock_boots.boot(seal, boot).await;
                    running[a] = true;
                }
                1 if running[a] => {
                    pg_boots.stop(seal).await;
                    mock_boots.stop(seal).await;
                    running[a] = false;
                }
                2 if running[a] => {
                    let ticket = [rng.gen_range(1..4); 32];
                    pg_boots.reset(seal, ticket).await;
                    mock_boots.reset(seal, ticket).await;
                    running[a] = false;
                }
                3 => {
                    pg_boots.ago(seal, 25).await;
                    mock_boots.ago(seal, 25).await;
                }
                4..=8 => {
                    let name = ["n1", "n2", "n3"][rng.gen_range(0..3)];
                    let more = ["f1", "f2", "f3"][rng.gen_range(0..3)];
                    let left: &[(&str, u64)] = if rng.gen_bool(0.3) { &[("l1", 7)] } else { &[] };
                    let last = rng.gen_bool(0.3);
                    let c = loose(
                        payload(seal, B256::ZERO, &[name], &[(name, 10), (more, 1)], last),
                        left,
                    );
                    let (x, y) = (
                        pg_store.submit(&c, boot, OWNER, t).await.unwrap(),
                        mock.submit(&c, boot, OWNER, t).await.unwrap(),
                    );
                    assert_eq!(x, y, "{}", context());
                }
                9 | 10 => {
                    let (x, y) = (pg_store.claim("w", t).await.unwrap(), mock.claim("w", t).await.unwrap());
                    let known = |o: &Option<OpenCommit>| {
                        o.as_ref().map(|o| OpenCommit {
                            claim: String::new(),
                            ..o.clone()
                        })
                    };
                    assert_eq!(known(&x), known(&y), "{}", context());
                    if let (Some(x), Some(y)) = (x, y) {
                        held.push((x, y));
                    }
                }
                _ if held.is_empty() => {}
                _ => {
                    let at = rng.gen_range(0..held.len());
                    let (x, y) = &held[at];
                    let (seal, n) = (x.commit.seal_id, x.number);
                    match what {
                        11 => assert_eq!(
                            pg_store.keep(seal, n, &x.claim, t).await.unwrap(),
                            mock.keep(seal, n, &y.claim, t).await.unwrap(),
                            "{}",
                            context()
                        ),
                        12 => {
                            let update = SentUpdate {
                                tx_hash: B256::from(rng.gen::<[u8; 32]>()),
                                gas: rng.gen_range(1..3_000_000),
                            };
                            pg_store.sent(seal, n, &x.claim, update, t).await.unwrap();
                            mock.sent(seal, n, &y.claim, update, t).await.unwrap();
                        }
                        13 => {
                            let again = t + secs(rng.gen_range(0..100));
                            assert_eq!(
                                pg_store.put_back(seal, n, &x.claim, again).await.unwrap(),
                                mock.put_back(seal, n, &y.claim, again).await.unwrap(),
                                "{}",
                                context()
                            );
                        }
                        _ => {
                            let outcome = match rng.gen_range(0..4) {
                                0 => Outcome::Stale,
                                1 => Outcome::Failed("no".into()),
                                _ => nothing_sent(rng.gen_range(1..1000)),
                            };
                            assert_eq!(
                                pg_store.settle(seal, n, &x.claim, &outcome, t).await.unwrap(),
                                mock.settle(seal, n, &y.claim, &outcome, t).await.unwrap(),
                                "{}",
                                context()
                            );
                        }
                    }
                }
            }
            if rng.gen_bool(0.1) {
                let ticket = [rng.gen_range(1..4); 32];
                assert_eq!(
                    pg_store.leave_to_the_disk(seal, ticket, t).await.unwrap(),
                    mock.leave_to_the_disk(seal, ticket, t).await.unwrap(),
                    "{}",
                    context()
                );
            }
            if rng.gen_bool(0.1) {
                pg_store.no_more(seal, boot).await.unwrap();
                mock.no_more(seal, boot).await.unwrap();
            }
            if rng.gen_bool(0.05) {
                let at = t + Duration::days(8);
                assert_eq!(
                    pg_store.forget_undone(at).await.unwrap(),
                    mock.forget_undone(at).await.unwrap(),
                    "{}",
                    context()
                );
            }
            for seal in &agents {
                for boot in [ONE, TWO] {
                    assert_eq!(
                        pg_store.boot(*seal, boot).await.unwrap(),
                        mock.boot(*seal, boot).await.unwrap(),
                        "{}",
                        context()
                    );
                    let last = rng.gen_bool(0.5);
                    assert_eq!(
                        pg_store.standing(*seal, boot, last, t).await.unwrap(),
                        mock.standing(*seal, boot, last, t).await.unwrap(),
                        "{}",
                        context()
                    );
                }
                for n in 1..=4 {
                    assert_eq!(
                        pg_store.outcome(*seal, n).await.ok(),
                        mock.outcome(*seal, n).await.ok(),
                        "{}",
                        context()
                    );
                }
                assert_eq!(
                    pg_store.last_save_expected(*seal, secs(20)).await.unwrap(),
                    mock.last_save_expected(*seal, secs(20)).await.unwrap(),
                    "{}",
                    context()
                );
                for name in ["n1", "n2", "n3"] {
                    let version = keccak256(hash(name));
                    assert_eq!(
                        pg_store.files_of(*seal, version).await.unwrap(),
                        mock.files_of(*seal, version).await.unwrap(),
                        "{name}: {}",
                        context()
                    );
                }
            }
            assert_eq!(
                pg_store.waiting(t).await.unwrap(),
                mock.waiting(t).await.unwrap(),
                "{}",
                context()
            );
            assert_eq!(
                pg_store.held_bytes(OWN).await.unwrap(),
                mock.held_bytes(OWN).await.unwrap(),
                "{}",
                context()
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_a_save_costs_the_same_however_many_came_before() {
    let pool = empty_db().await;
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let steady: Vec<_> = (0..200).map(|n| format!("steady{n}")).collect();
    let nth = |n: i64| {
        let (entry, changed) = (format!("m{n}"), format!("c{n}"));
        let mut f: Vec<(&str, u64)> = steady.iter().map(|s| (s.as_str(), 100)).collect();
        f.push((&entry, 100));
        f.push((&changed, 100));
        commit(seal, &[&entry], &f)
    };
    let mut took = vec![];
    for n in 1..=1500i64 {
        let start = std::time::Instant::now();
        assert_eq!(done(store.as_ref(), &nth(n), t).await, n);
        took.push(start.elapsed());
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_files WHERE seal_id = $1")
        .bind(seal.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 200 + 2 * 1500, "only what changed adds rows");
    let median = |part: &[std::time::Duration]| {
        let mut part = part.to_vec();
        part.sort();
        part[part.len() / 2]
    };
    let (early, late) = (median(&took[100..300]), median(&took[1300..]));
    assert!(late < early * 3, "a save took {early:?} at first and {late:?} later");
    let start = std::time::Instant::now();
    assert_eq!(
        store.files_of(seal, nth(700).version()).await.unwrap().unwrap().len(),
        202
    );
    store.held_bytes(OWN).await.unwrap();
    assert!(start.elapsed() < std::time::Duration::from_millis(500), "{:?}", start.elapsed());
    sqlx::query("DELETE FROM deployments WHERE seal_id = $1")
        .bind(seal.as_slice())
        .execute(&pool)
        .await
        .unwrap();
}

#[test]
fn what_a_commit_must_be() {
    let seal = B256::repeat_byte(1);
    let good = payload(seal, hash("base"), &["p"], &[("p", 1), ("q", 2)], false);
    let c = AgentCommit::parse(&good).unwrap();
    assert_eq!((c.seal_id, c.agent_id, c.base, c.last), (seal, U256::from(42), hash("base"), false));
    assert_eq!(c.version(), keccak256(hash("p")));
    assert!(AgentCommit::parse(&payload(seal, B256::ZERO, &["p"], &[("p", 1)], true)).unwrap().last);
    let change = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        f(&mut v);
        AgentCommit::parse(&v.to_string()).map(|_| ()).unwrap_err()
    };
    assert_eq!(change(&|v| { v.as_object_mut().unwrap().remove("files"); }), BadCommit::FilesMissing);
    assert_eq!(change(&|v| v["files"] = json!([])), BadCommit::FilesMissing);
    assert_eq!(change(&|v| { v["files"].as_array_mut().unwrap().remove(0); }), BadCommit::FilesMissing);
    let malformed: [&dyn Fn(&mut serde_json::Value); 12] = [
        &|v| v["v"] = json!(2),
        &|v| v["files"][0]["size"] = json!(i64::MAX as u64 + 1),
        &|v| v["loose"] = json!([v["files"][0]]),
        &|v| v["loose"] = json!([{"account": "", "hash": hash("l"), "size": 1}]),
        &|v| v["agent_id"] = json!("0x2a"),
        &|v| v["agent_id"] = json!("042"),
        &|v| {
            v["entries"] = json!([]);
            v["sealed_keys"] = json!([]);
        },
        &|v| v["sealed_keys"] = json!([]),
        &|v| v["sealed_keys"] = json!(["0x"]),
        &|v| v["files"][0]["account"] = json!(""),
        &|v| v["files"][1] = v["files"][0].clone(),
        &|v| { v.as_object_mut().unwrap().remove("base"); },
    ];
    for (n, f) in malformed.iter().enumerate() {
        assert!(matches!(change(f), BadCommit::Malformed(_)), "{n}");
    }
    let long = "x".repeat(5000);
    let many = |from: usize, to: usize| -> serde_json::Value {
        (from..to).map(|n| json!({"account": "a", "hash": hash(&n.to_string()), "size": 1})).collect()
    };
    let large: [&dyn Fn(&mut serde_json::Value); 5] = [
        &|v| {
            v["entries"] = json!(vec![v["entries"][0].clone(); MAX_ENTRIES + 1]);
            v["sealed_keys"] = json!(vec!["0xaa"; MAX_ENTRIES + 1]);
        },
        &|v| v["entries"][0]["description"] = json!(long),
        &|v| v["sealed_keys"] = json!([format!("0x{}", "ab".repeat(MAX_SEALED_KEY + 1))]),
        &|v| v["files"] = many(0, MAX_FILES + 1),
        &|v| v["loose"] = many(0, MAX_FILES - 1),
    ];
    for (n, f) in large.iter().enumerate() {
        assert!(matches!(change(f), BadCommit::TooLarge(_)), "{n}");
    }
    let mut hybrid: serde_json::Value = serde_json::from_str(&good).unwrap();
    let key = attestor_shared::hybrid_kem::OVERHEAD + 32;
    hybrid["sealed_keys"] = json!([format!("0x{}", "ab".repeat(key))]);
    AgentCommit::parse(&hybrid.to_string()).unwrap();
    let mut left: serde_json::Value = serde_json::from_str(&good).unwrap();
    left["loose"] = json!([{"account": OWN, "hash": hash("l"), "size": 7}]);
    let left = AgentCommit::parse(&left.to_string()).unwrap();
    assert_eq!((left.loose, left.files), (files(&[("l", 7)]), files(&[("p", 1), ("q", 2)])));
    let v1 = json!({"v": 1, "seal_id": seal, "agent_id": "1", "base": B256::ZERO, "entries": [{"description": "{\"role\":\"p\",\"storage_ptr\":{\"indexer\":\"i\"}}", "hash": hash("p")}], "sealed_keys": ["0xaa"], "files": []});
    AgentCommit::parse(&v1.to_string()).unwrap();
}

#[test]
fn a_question_is_told_from_a_commit() {
    let seal = B256::repeat_byte(1);
    let ask = |more: serde_json::Value| {
        let mut q = json!({"v": 1, "seal_id": seal, "agent_id": "42", "ask": true});
        q.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        Handed::parse(&q.to_string())
    };
    for last in [false, true] {
        let handed = ask(json!({ "last": last })).unwrap();
        assert_eq!(
            handed,
            Handed::Question(Question { seal_id: seal, agent_id: U256::from(42), last, over: false })
        );
        assert_eq!((handed.seal_id(), handed.agent_id(), handed.last()), (seal, U256::from(42), last));
    }
    assert!(!ask(json!({})).unwrap().last());
    assert!(matches!(ask(json!({"over": true})), Ok(Handed::Question(Question { over: true, .. }))));
    assert!(matches!(ask(json!({"v": 2})), Err(BadCommit::Malformed(_))));
    assert!(matches!(ask(json!({"agent_id": "042"})), Err(BadCommit::Malformed(_))));
    assert!(matches!(ask(json!({"seal_id": "0x01"})), Err(BadCommit::Malformed(_))));
    assert!(matches!(ask(json!({"ask": false})), Err(BadCommit::Malformed(_))), "a commit without anything in it");
    let text = payload(seal, B256::ZERO, &["p"], &[("p", 1)], true);
    let handed = Handed::parse(&text).unwrap();
    assert_eq!((handed.seal_id(), handed.agent_id(), handed.last()), (seal, U256::from(42), true));
    assert_eq!(handed, Handed::Commit(Box::new(AgentCommit::parse(&text).unwrap())));
}

#[test]
fn a_version_is_all_its_entries_in_order() {
    let (a, b) = (entry("a"), entry("b"));
    let both = [hash("a").0, hash("b").0].concat();
    assert_eq!(version_of(&[a.clone(), b.clone()]), keccak256(both));
    assert_ne!(version_of(&[a.clone(), b.clone()]), version_of(&[b.clone(), a]));
    assert_ne!(version_of(&[b.clone(), b.clone()]), version_of(&[b]));
}

#[test]
fn what_is_on_the_new_storage() {
    assert!(is_on_v2(&on_v2("p")));
    for other in [
        json!({"role": "p", "storage_ptr": {"root_hash": "0x", "indexer": "r", "size": 1}}).to_string(),
        json!({"role": "p", "storage_ptr": {"storage": "0g-storage-v1"}}).to_string(),
        json!({"role": "p", "storage": "0g-storage-v2"}).to_string(),
        "not json: 0g-storage-v2".into(),
        String::new(),
    ] {
        assert!(!is_on_v2(&other), "{other}");
    }
}

#[test]
fn the_saves_a_day_are_a_setting() {
    assert_eq!(saves_a_day(None).unwrap(), SAVES_A_DAY);
    assert_eq!(saves_a_day(Some(" ")).unwrap(), SAVES_A_DAY);
    assert_eq!(saves_a_day(Some(" 300 ")).unwrap(), 300);
    for wrong in ["0", "-1", "many", "1.5"] {
        assert!(saves_a_day(Some(wrong)).is_err(), "{wrong}");
    }
}

fn entry(name: &str) -> IntelligentData {
    IntelligentData {
        description: on_v2(name),
        data_hash: hash(name),
    }
}

#[tokio::test]
async fn the_files_are_those_of_the_version_on_chain() {
    let store = InMemoryCommitStore::new();
    let deployments = Arc::new(InMemoryDeploymentRepo::new());
    let chain = Arc::new(MockChain::new());
    let known = FilesOnChain {
        commits: store.clone(),
        chain: chain.clone(),
        deployments: deployments.clone(),
    };
    let [source, clone, grandchild, unminted] = [1u8, 2, 3, 4].map(B256::repeat_byte);
    for (seal, id, from) in [
        (source, Some(5u64), None),
        (clone, Some(6), Some(source)),
        (grandchild, Some(7), Some(clone)),
        (unminted, None, None),
    ] {
        let mut d = deployment_fixture(seal);
        d.agent_id = id.map(U256::from);
        d.clone_params = from.map(|source_seal_id| CloneRetryParams {
            source_seal_id,
            name: "c".into(),
            description: String::new(),
            image: None,
            authorization: Default::default(),
            owner_signer: None,
        });
        deployments.seed(d);
    }
    let old = commit(source, &["a1"], &[("a1", 1)]);
    let new = commit(source, &["a2"], &[("a2", 2), ("k", 3)]);
    done(store.as_ref(), &old, now()).await;
    done(store.as_ref(), &new, now()).await;
    let head = |block| chain.updates.head.store(block, std::sync::atomic::Ordering::SeqCst);

    assert_eq!(known.current_files(unminted).await.unwrap(), vec![]);
    assert!(known.current_files(B256::ZERO).await.is_err());
    head(2);
    chain.seed_idata(
        vec![IntelligentData {
            description: "{\"role\":\"p\"}".into(),
            data_hash: hash("a2"),
        }],
        vec![],
    );
    assert_eq!(known.current_files(source).await.unwrap(), vec![], "nothing on v2");
    chain.seed_idata(vec![entry("a2")], vec![]);
    head(1);
    assert!(
        known.current_files(source).await.is_err(),
        "a node that has not seen its last save shows an older version"
    );
    head(2);
    assert_eq!(known.current_files(source).await.unwrap(), new.files);
    assert_eq!(known.current_files(clone).await.unwrap(), new.files);
    assert_eq!(known.current_files(grandchild).await.unwrap(), new.files);
    chain.seed_idata(vec![entry("a1")], vec![]);
    assert_eq!(known.current_files(clone).await.unwrap(), old.files, "the version it was made from");
    chain.seed_idata(vec![entry("a3")], vec![]);
    assert!(known.current_files(source).await.is_err(), "another version's list is not told");
    assert!(known.current_files(clone).await.is_err());

    let own = commit(clone, &["a1"], &[("a1", 1), ("mine", 9)]);
    done(store.as_ref(), &own, now()).await;
    chain.seed_idata(vec![entry("a1")], vec![]);
    assert_eq!(known.current_files(clone).await.unwrap(), own.files, "its own list goes before its source's");
    assert_eq!(known.held_bytes(OWN).await.unwrap(), 15);
    assert_eq!(version_of(&[entry("a1")]), own.version());
}
