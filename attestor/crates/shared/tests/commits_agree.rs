use alloy::primitives::{keccak256, B256, U256};
use async_trait::async_trait;
use attestor_shared::agent_storage::{AgentFile, AgentFiles};
use attestor_shared::commits::{
    version_of, AgentCommit, BadCommit, CommitStore, FilesOnChain, InMemoryCommitStore, Outcome,
    PostgresCommitStore, Submitted, Waiting, CLAIM_LOST_AFTER_SECS, KEEP_UNDONE_DAYS, MAX_ENTRIES,
    GAS_OF_A_SAVE, MAX_FILES, MAX_SEALED_KEY, THEN_EVERY_SECS,
};
use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
use attestor_shared::repo::PostgresDeploymentRepo;
use attestor_shared::types::{CloneRetryParams, SealId};
use attestor_shared::{DeploymentRepo, IntelligentData, SentUpdate};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

const OWN: &str = "01a2aca3-507e-7766-93af-0bffe322d384";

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

#[async_trait]
trait Boots {
    async fn agent(&self) -> SealId;
    async fn boot(&self, seal: SealId, boot: [u8; 32]);
}

struct InMemory(Arc<InMemoryCommitStore>);

#[async_trait]
impl Boots for InMemory {
    async fn agent(&self) -> SealId {
        B256::from(rand::random::<[u8; 32]>())
    }
    async fn boot(&self, seal: SealId, boot: [u8; 32]) {
        self.0.only_boot(seal, boot);
    }
}

struct Pg(PgPool);

#[async_trait]
impl Boots for Pg {
    async fn agent(&self) -> SealId {
        let seal = B256::from(rand::random::<[u8; 32]>());
        PostgresDeploymentRepo::new(self.0.clone())
            .insert(&deployment_fixture(seal))
            .await
            .unwrap();
        seal
    }
    async fn boot(&self, seal: SealId, boot: [u8; 32]) {
        sqlx::query(
            "INSERT INTO container_status_bindings (seal_id, binding_hash) VALUES ($1, $2) \
             ON CONFLICT (seal_id) DO UPDATE SET binding_hash = EXCLUDED.binding_hash",
        )
        .bind(seal.as_slice())
        .bind(boot.as_slice())
        .execute(&self.0)
        .await
        .unwrap();
    }
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap()
}

const ONE: [u8; 32] = [1; 32];
const TWO: [u8; 32] = [2; 32];

async fn done(store: &dyn CommitStore, c: &AgentCommit, at: DateTime<Utc>) -> i64 {
    let Submitted::Open(number) = store.submit(c, ONE, at).await.unwrap() else {
        panic!("not taken");
    };
    let open = store.claim("w", at).await.unwrap().unwrap();
    assert_eq!((open.commit.seal_id, open.number), (c.seal_id, number));
    assert!(store
        .settle(c.seal_id, number, "w", &Outcome::Done { tx_hash: None }, at)
        .await
        .unwrap());
    number
}

async fn one_at_a_time(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let first = commit(seal, &["p1", "s1"], &[("p1", 10), ("s1", 20), ("a", 5)]);
    assert!(!store.is_open(seal).await.unwrap());
    assert_eq!(
        store.submit(&first, TWO, t).await.unwrap(),
        Submitted::NotTheCurrentBoot
    );
    assert_eq!(store.submit(&first, ONE, t).await.unwrap(), Submitted::Open(1));
    assert_eq!(store.submit(&first, ONE, t).await.unwrap(), Submitted::Open(1));
    let other = commit(seal, &["p2"], &[("p2", 1)]);
    assert_eq!(
        store.submit(&other, ONE, t).await.unwrap(),
        Submitted::AnotherOpen(1)
    );
    assert!(store.is_open(seal).await.unwrap());
    assert_eq!(
        store.waiting().await.unwrap(),
        Waiting {
            commits: 1,
            since: Some(t)
        }
    );
    assert_eq!(store.outcome(seal, 1).await.unwrap(), None);
    assert!(store.outcome(seal, 9).await.is_err());
    assert_eq!(
        store.files_of(seal, first.version()).await.unwrap().unwrap(),
        first.files,
        "a list counts from the moment its commit is taken"
    );

    boots.boot(seal, TWO).await;
    let open = store.claim("a", t).await.unwrap().unwrap();
    assert_eq!(
        (open.number, open.taken_at, open.tx_hash, open.sent_at),
        (1, t, None, None)
    );
    assert_eq!(open.commit, first, "it is carried out for a container that is gone");
    assert!(store.claim("b", t).await.unwrap().is_none());
    let soon = t + Duration::seconds(CLAIM_LOST_AFTER_SECS - 1);
    assert!(store.keep(seal, 1, "a", soon).await.unwrap());
    assert!(!store.keep(seal, 1, "b", soon).await.unwrap());
    let tx = B256::repeat_byte(7);
    store.sent(seal, 1, "b", in_tx(B256::repeat_byte(8)), soon).await.unwrap();
    store.sent(seal, 1, "a", in_tx(tx), soon).await.unwrap();
    assert!(store
        .claim("b", soon + Duration::seconds(CLAIM_LOST_AFTER_SECS))
        .await
        .unwrap()
        .is_none());
    let late = soon + Duration::seconds(CLAIM_LOST_AFTER_SECS + 1);
    let open = store.claim("b", late).await.unwrap().unwrap();
    assert_eq!((open.tx_hash, open.sent_at), (Some(tx), Some(soon)));
    let outcome = Outcome::Done { tx_hash: None };
    assert!(!store.settle(seal, 1, "a", &outcome, late).await.unwrap());
    assert!(store.settle(seal, 1, "b", &outcome, late).await.unwrap());
    assert!(!store.settle(seal, 1, "b", &outcome, late).await.unwrap());
    assert_eq!(
        store.outcome(seal, 1).await.unwrap(),
        Some(Outcome::Done { tx_hash: Some(tx) }),
        "the transaction that was written down stays with it"
    );
    assert!(!store.is_open(seal).await.unwrap());
    assert_eq!(
        store.submit(&first, TWO, late).await.unwrap(),
        Submitted::Done {
            number: 1,
            tx_hash: Some(tx)
        }
    );
}

async fn lists_belong_to_versions(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let before = store.held_bytes(OWN).await.unwrap();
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
    assert_eq!(
        store.held_bytes(OWN).await.unwrap() - before,
        307,
        "every file once, former versions included"
    );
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

    let never = commit(seal, &["v9"], &[("v9", 5000)]);
    for outcome in [Outcome::Stale, Outcome::Failed("no".into())] {
        let Submitted::Open(n) = store.submit(&never, ONE, t).await.unwrap() else {
            panic!("a commit that never happened stands in the way of the next");
        };
        store.claim("w", t).await.unwrap().unwrap();
        assert!(store.settle(seal, n, "w", &outcome, t).await.unwrap());
        assert_eq!(store.outcome(seal, n).await.unwrap(), Some(outcome));
        assert_eq!(store.files_of(seal, never.version()).await.unwrap(), None);
    }
    assert_eq!(store.held_bytes(OWN).await.unwrap() - before, 307);
    assert_eq!(
        store.files_of(seal, commits[3].version()).await.unwrap(),
        Some(files(lists[3].1))
    );

    assert_eq!(
        store
            .forget_undone(t + Duration::days(KEEP_UNDONE_DAYS))
            .await
            .unwrap(),
        0
    );
    let later = t + Duration::days(KEEP_UNDONE_DAYS) + Duration::seconds(1);
    assert_eq!(store.forget_undone(later).await.unwrap(), 1);
    assert!(store.outcome(seal, 5).await.is_err());
    assert_eq!(
        store.outcome(seal, 6).await.unwrap(),
        Some(Outcome::Failed("no".into())),
        "the newest stays, its number is not used twice"
    );
    assert_eq!(done(store, &commit(seal, &["v7"], &[("v7", 1)]), later).await, 7);
}

async fn the_pace(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let nth = |n: i64| commit(seal, &[&format!("n{n}")], &[(&format!("n{n}"), 1)]);
    let send = |n: i64, at: DateTime<Utc>| async move {
        let c = nth(n);
        assert_eq!(store.submit(&c, ONE, at).await.unwrap(), Submitted::Open(n));
        store.claim("w", at).await.unwrap().unwrap();
        store.sent(seal, n, "w", in_tx(B256::ZERO), at).await.unwrap();
        store
            .settle(seal, n, "w", &Outcome::Done { tx_hash: None }, at)
            .await
            .unwrap();
    };
    for n in 1..=10 {
        send(n, t).await;
    }
    let refused = |c: AgentCommit, boot: [u8; 32], at: DateTime<Utc>| async move {
        match store.submit(&c, boot, at).await.unwrap() {
            Submitted::TooSoon { retry_at } => retry_at,
            other => panic!("{other:?}"),
        }
    };
    let next = t + Duration::seconds(THEN_EVERY_SECS);
    assert_eq!(refused(nth(11), ONE, t).await, next);
    assert_eq!(
        refused(nth(11), ONE, next - Duration::seconds(1)).await,
        next
    );
    send(11, next).await;
    assert_eq!(
        refused(nth(12), ONE, next).await,
        next + Duration::seconds(THEN_EVERY_SECS)
    );
    let farewell = |n: &str| {
        AgentCommit::parse(&payload(seal, B256::ZERO, &[n], &[(n, 1)], true)).unwrap()
    };
    assert_eq!(done(store, &farewell("bye"), next).await, 12);
    refused(farewell("bye again"), ONE, next).await;
    boots.boot(seal, TWO).await;
    assert_eq!(
        store.submit(&farewell("bye again"), TWO, next).await.unwrap(),
        Submitted::Open(13),
        "another container has a last one too"
    );
    store.claim("w", next).await.unwrap().unwrap();
    store.settle(seal, 13, "w", &Outcome::Stale, next).await.unwrap();
    let rested = next + Duration::days(1);
    boots.boot(seal, ONE).await;
    for n in 14..24 {
        send(n, rested).await;
    }
    refused(nth(24), ONE, rested).await;
}

async fn a_dear_save_counts_for_several(store: &dyn CommitStore, boots: &dyn Boots) {
    for (gas, saves) in [(1, 1), (GAS_OF_A_SAVE, 1), (GAS_OF_A_SAVE + 1, 2), (12_000_000, 20)] {
        let (seal, t) = (boots.agent().await, now());
        boots.boot(seal, ONE).await;
        let make = |n: i64| commit(seal, &[&format!("d{n}")], &[(&format!("d{n}"), 1)]);
        let mut n = 1;
        let mut gas = gas;
        let retry_at = loop {
            match store.submit(&make(n), ONE, t).await.unwrap() {
                Submitted::Open(number) => assert_eq!(number, n),
                Submitted::TooSoon { retry_at } => break retry_at,
                other => panic!("{other:?}"),
            }
            store.claim("w", t).await.unwrap().unwrap();
            let update = SentUpdate {
                tx_hash: B256::ZERO,
                gas,
            };
            store.sent(seal, n, "w", update, t).await.unwrap();
            let outcome = Outcome::Done { tx_hash: None };
            store.settle(seal, n, "w", &outcome, t).await.unwrap();
            gas = 1;
            n += 1;
        };
        let after_the_first = (10 - saves).max(0);
        assert_eq!(n - 1, 1 + after_the_first, "after {saves}");
        let paid_for = saves + after_the_first;
        assert_eq!(
            retry_at,
            t + Duration::seconds(THEN_EVERY_SECS * (paid_for - 9)),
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
    assert_eq!(store.submit(&first, ONE, t).await.unwrap(), Submitted::Open(1));
    assert_eq!(
        store.submit(&second, ONE, t + Duration::seconds(1)).await.unwrap(),
        Submitted::Open(1)
    );
    assert_eq!(
        store.waiting().await.unwrap(),
        Waiting {
            commits: 2,
            since: Some(t)
        }
    );
    let mut seen = vec![];
    while let Some(open) = store.claim("w", t).await.unwrap() {
        seen.push(open.commit.seal_id);
    }
    seen.sort();
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(seen, both);
    for seal in both {
        assert!(store.settle(seal, 1, "w", &Outcome::Stale, t).await.unwrap());
    }
    assert_eq!(store.waiting().await.unwrap(), Waiting::default());
}

async fn all(store: &dyn CommitStore, boots: &dyn Boots) {
    one_at_a_time(store, boots).await;
    lists_belong_to_versions(store, boots).await;
    the_pace(store, boots).await;
    a_dear_save_counts_for_several(store, boots).await;
    agents_do_not_wait_for_each_other(store, boots).await;
}

#[tokio::test]
async fn the_mock_keeps_commits_as_the_contract_says() {
    let store = InMemoryCommitStore::new();
    all(store.as_ref(), &InMemory(store.clone())).await;
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_keeps_commits_as_the_contract_says() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    sqlx::query("DELETE FROM agent_commits").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM agent_files").execute(&pool).await.unwrap();
    let store = PostgresCommitStore::new(pool.clone());
    all(store.as_ref(), &Pg(pool.clone())).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_takes_one_of_many_at_once_and_none_of_a_former_boot() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    let tries: Vec<_> = (0..12)
        .map(|n| {
            let store = store.clone();
            let c = commit(seal, &[&format!("r{n}")], &[(&format!("r{n}"), 1)]);
            tokio::spawn(async move { store.submit(&c, ONE, now()).await.unwrap() })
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
    sqlx::query("DELETE FROM deployments WHERE seal_id = $1")
        .bind(seal.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.outcome(seal, 1).await.is_err(), "it goes with its agent");
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_a_save_costs_the_same_however_many_came_before() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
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
    let malformed: [&dyn Fn(&mut serde_json::Value); 9] = [
        &|v| v["v"] = json!(2),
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
    let large: [&dyn Fn(&mut serde_json::Value); 4] = [
        &|v| {
            v["entries"] = json!(vec![v["entries"][0].clone(); MAX_ENTRIES + 1]);
            v["sealed_keys"] = json!(vec!["0xaa"; MAX_ENTRIES + 1]);
        },
        &|v| v["entries"][0]["description"] = json!(long),
        &|v| v["sealed_keys"] = json!([format!("0x{}", "ab".repeat(MAX_SEALED_KEY + 1))]),
        &|v| {
            v["files"] = (0..=MAX_FILES).map(|n| json!({"account": "a", "hash": hash(&n.to_string()), "size": 1})).collect()
        },
    ];
    for (n, f) in large.iter().enumerate() {
        assert!(matches!(change(f), BadCommit::TooLarge(_)), "{n}");
    }
    let mut hybrid: serde_json::Value = serde_json::from_str(&good).unwrap();
    let key = attestor_shared::hybrid_kem::OVERHEAD + 32;
    hybrid["sealed_keys"] = json!([format!("0x{}", "ab".repeat(key))]);
    AgentCommit::parse(&hybrid.to_string()).unwrap();
    let v1 = json!({"v": 1, "seal_id": seal, "agent_id": "1", "base": B256::ZERO, "entries": [{"description": "{\"role\":\"p\",\"storage_ptr\":{\"indexer\":\"i\"}}", "hash": hash("p")}], "sealed_keys": ["0xaa"], "files": []});
    AgentCommit::parse(&v1.to_string()).unwrap();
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

    assert_eq!(known.current_files(unminted).await.unwrap(), vec![]);
    assert!(known.current_files(B256::ZERO).await.is_err());
    chain.seed_idata(
        vec![IntelligentData {
            description: "{\"role\":\"p\"}".into(),
            data_hash: hash("a2"),
        }],
        vec![],
    );
    assert_eq!(known.current_files(source).await.unwrap(), vec![], "nothing on v2");
    chain.seed_idata(vec![entry("a2")], vec![]);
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
