use alloy::primitives::{keccak256, Address, B256, U256};
use async_trait::async_trait;
use attestor_shared::agent_storage::{AgentFile, AgentFiles};
use attestor_shared::commits::{
    did_not_get_on_chain, is_on_v2, saves_a_day, share_of, version_of, AgentCommit, BadCommit, BootSeen,
    CommitStore, FilesOnChain, Handed, InMemoryCommitStore, KnownBoot, LastWord, OpenCommit, Outcome,
    PostgresCommitStore, Question, Standing, Submitted, Waiting, AT_ONCE, CHANGED_BY_ANOTHER,
    CLAIM_LOST_AFTER_SECS, CLOSED_BOOT_SAVES_SECS, DAY_IS_FULL_SECS, ENDED_WITHOUT_A_WORD,
    FOR_NOTHING_SECS, GAS_OF_A_SAVE, KEEP_UNDONE_DAYS, KEPT_TEXTS, LAST_ONES_AHEAD,
    LONGEST_WORDS, MAX_CALL, MAX_ENTRIES, MAX_FILE, MAX_FILES, MAX_SEALED_KEY, MOST_BASES, MOST_NAMED,
    NOT_SAVED_YET, SAVES_A_DAY, THEN_EVERY_SECS,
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
    from_base(seal, B256::ZERO, name, true)
}

fn from_base(seal: SealId, base: B256, name: &str, last: bool) -> AgentCommit {
    AgentCommit::parse(&payload(seal, base, &[name], &[(name, 1)], last)).unwrap()
}

fn version(name: &str) -> B256 {
    keccak256(hash(name))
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
const OTHER_DISK: [u8; 32] = [0xd2; 32];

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

fn nth(n: i64) -> [u8; 32] {
    let mut boot = [7; 32];
    boot[..8].copy_from_slice(&n.to_be_bytes());
    boot
}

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
    assert!(store.settle(seal, n, &open.claim, outcome, false, at).await.unwrap());
    assert!(!store.settle(seal, n, &open.claim, outcome, false, at).await.unwrap());
}

async fn mined(store: &dyn CommitStore, open: &OpenCommit, gas: u64, at: DateTime<Utc>) {
    let (seal, n, claim) = (open.commit.seal_id, open.number, &open.claim);
    let update = SentUpdate {
        tx_hash: B256::ZERO,
        gas,
    };
    assert!(store.sent(seal, n, claim, update, at).await.unwrap());
    assert!(store.settle(seal, n, claim, &nothing_sent(n as u64), true, at).await.unwrap());
}

async fn start(store: &dyn CommitStore, boots: &dyn Boots, seal: SealId, boot: [u8; 32]) {
    boots.boot(seal, boot).await;
    assert!(store.may_save(seal, boot).await.unwrap());
}

async fn done(store: &dyn CommitStore, c: &AgentCommit, at: DateTime<Utc>) -> i64 {
    let open = take(store, c, at).await;
    settle(store, &open, &nothing_sent(open.number as u64), at).await;
    open.number
}

async fn paid_and_done(store: &dyn CommitStore, c: &AgentCommit, gas: u64, at: DateTime<Utc>) -> i64 {
    let open = take(store, c, at).await;
    mined(store, &open, gas, at).await;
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
    let asked = Standing {
        open: Some(1),
        under_way: true,
        ..Standing::default()
    };
    assert_eq!(store.standing(seal, ONE, false, t).await.unwrap(), asked);
    assert_eq!(
        store.standing(seal, ONE, true, t).await.unwrap(),
        Standing { open: None, ..asked },
        "its last one is taken all the same"
    );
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
    assert_eq!((open.disk_is_there, open.bases), (false, vec![B256::ZERO]));
    assert!(store.claim("a", t).await.unwrap().is_none());
    let soon = t + secs(CLAIM_LOST_AFTER_SECS - 1);
    assert!(store.keep(seal, 1, &open.claim, soon).await.unwrap());
    assert!(!store.keep(seal, 1, "a", soon).await.unwrap());
    let tx = B256::repeat_byte(7);
    assert!(!store.sent(seal, 1, "a", in_tx(B256::repeat_byte(8)), soon).await.unwrap());
    assert!(store.sent(seal, 1, &open.claim, in_tx(tx), soon).await.unwrap());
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
    assert!(!store.reverted(seal, 1, &open.claim, late).await.unwrap());
    assert!(!store.settle(seal, 1, &open.claim, &outcome, true, late).await.unwrap());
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
    let same = store.submit(&c, ONE, OWNER, t).await.unwrap();
    assert_eq!(same, Submitted::Open(1), "it is told what became of it, and is paid once");
    assert!(store.claim("w", t).await.unwrap().is_none());
    let rested = t + secs(THEN_EVERY_SECS) * 91;
    let open = take(store, &c, rested).await;
    assert_eq!(
        (open.number, open.not_before),
        (2, 1),
        "it is looked at anew: the chain may have gone back"
    );
    settle(store, &open, &nothing_sent(5), rested).await;
    assert_eq!(store.last_block(seal).await.unwrap(), 5);
    let later = rested + secs(FOR_NOTHING_SECS);
    assert_eq!(
        store.submit(&other, ONE, OWNER, rested).await.unwrap(),
        Submitted::TooSoon { retry_at: later },
        "what costs nothing is counted a little"
    );
    let failed = take(store, &c, later).await;
    settle(store, &failed, &Outcome::Failed("no".into()), later).await;
    assert_eq!(
        store.submit(&c, ONE, OWNER, later).await.unwrap(),
        Submitted::TooSoon { retry_at: later + secs(FOR_NOTHING_SECS) },
        "one that never happened is under the pace like every other"
    );
}

async fn saves_that_cost_nothing_have_an_end_too(store: &dyn CommitStore, boots: &dyn Boots) {
    for outcome in [nothing_sent(1), Outcome::Stale] {
        let (seal, t) = (boots.agent().await, now());
        boots.boot(seal, ONE).await;
        for days in [0, 2] {
            let mut taken = 0;
            for n in 0..300 {
                let at = t + Duration::days(days) + secs(3 * n);
                let name = format!("free {days} {n}");
                let c = commit(seal, &[&name], &[(&name, 1)]);
                match store.submit(&c, ONE, OWNER, at).await.unwrap() {
                    Submitted::Open(_) => {
                        let open = store.claim("w", at).await.unwrap().unwrap();
                        settle(store, &open, &outcome, at).await;
                        taken += 1;
                    }
                    Submitted::TooSoon { .. } => {}
                    other => panic!("{other:?}"),
                }
            }
            let at_once = THEN_EVERY_SECS * i64::from(AT_ONCE - 1) / FOR_NOTHING_SECS;
            let more = 3 * 300 / FOR_NOTHING_SECS;
            assert!((at_once..at_once + more + 5).contains(&taken), "{taken} after {days} days of rest");
        }
    }
}

async fn one_that_gives_its_place_has_its_price(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    let at_once = THEN_EVERY_SECS * i64::from(AT_ONCE - 1) / FOR_NOTHING_SECS;
    let mut taken = 0;
    let the_open_one_is_done = || async {
        let open = store.claim("w", t).await.unwrap().unwrap();
        settle(store, &open, &nothing_sent(1), t).await;
    };
    for boot in [ONE, TWO].iter().cycle().take(at_once as usize + 20) {
        boots.boot(seal, *boot).await;
        let name = format!("r{taken}");
        match store.submit(&commit(seal, &[&name], &[(&name, 1)]), *boot, OWNER, t).await.unwrap() {
            Submitted::Open(number) => {
                taken += 1;
                assert_eq!(number, taken);
                if taken % 20 == 0 {
                    the_open_one_is_done().await;
                }
            }
            Submitted::TooSoon { .. } => break,
            other => panic!("{other:?}"),
        }
    }
    assert!((at_once..at_once + 3).contains(&taken), "{taken} at one moment, {at_once} would do");
    if store.is_open(seal).await.unwrap() {
        the_open_one_is_done().await;
    }
}

async fn the_texts_of_what_never_happened_do_not_pile_up(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let nth = |n: i64| commit(seal, &[&format!("t{n}")], &[(&format!("t{n}"), 1)]);
    for n in 1..=15 {
        let open = take(store, &nth(n), t).await;
        settle(store, &open, &Outcome::Stale, t).await;
    }
    for n in 1..=15 {
        let kept = store.files_of(seal, nth(n).version()).await.unwrap().is_some();
        assert_eq!(kept, n > 15 - KEPT_TEXTS, "{n}");
    }
}

async fn one_that_reverted_is_paid_and_tried_again(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let today = store.waiting(t).await.unwrap().saves_today;
    let paid = || async { store.waiting(t).await.unwrap().saves_today - today };
    let mut open = take(store, &commit(seal, &["r"], &[("r", 1)]), t).await;
    for n in 1..=2 {
        assert_eq!(open.reverts, n - 1);
        let update = SentUpdate { tx_hash: B256::repeat_byte(n as u8), gas: 2 * GAS_OF_A_SAVE };
        assert!(store.sent(seal, 1, &open.claim, update, t).await.unwrap());
        assert!(!store.reverted(seal, 1, "nobody", t).await.unwrap());
        assert!(store.reverted(seal, 1, &open.claim, t).await.unwrap());
        assert!(store.is_open(seal).await.unwrap());
        assert_eq!(paid().await, i64::from(2 * n + 1), "two each, and it is still open");
        assert!(store.put_back(seal, 1, &open.claim, t).await.unwrap());
        open = store.claim("w", t).await.unwrap().unwrap();
        assert_eq!((open.tx_hash, open.sent_at), (None, None));
    }
    mined(store, &open, GAS_OF_A_SAVE, t).await;
    assert_eq!(paid().await, 5);
    for n in 0..5 {
        let name = format!("s{n}");
        paid_and_done(store, &commit(seal, &[&name], &[(&name, 1)]), 1, t).await;
    }
    assert_eq!(store.standing(seal, ONE, false, t).await.unwrap().retry_at, Some(t + secs(THEN_EVERY_SECS)));
}

async fn who_hands_in_what_is_open(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let (a, b) = (commit(seal, &["o1"], &[("o1", 1), ("o2", 1)]), commit(seal, &["o2"], &[("o2", 1)]));
    let before = store.files_held(OWN).await.unwrap();
    assert!(!store.has_open(&a).await.unwrap());
    let open = take(store, &a, t).await;
    assert_eq!((store.has_open(&a).await.unwrap(), store.has_open(&b).await.unwrap()), (true, false));
    settle(store, &open, &Outcome::Stale, t).await;
    assert!(!store.has_open(&a).await.unwrap());
    assert_eq!(store.files_held(OWN).await.unwrap() - before, 2);
    assert_eq!(store.files_held("nobody's").await.unwrap(), 0);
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
        done(store, &farewell(seal, "bye, made anew"), next).await,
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
    assert!(store.put_back(seal, 1, &open.claim, t + secs(9)).await.unwrap());
    assert!(!store.keep(seal, 1, &open.claim, t).await.unwrap());
    assert!(store.is_open(seal).await.unwrap());
    assert!(store.claim("w", t + secs(8)).await.unwrap().is_none());
    assert_eq!(store.submit(&c, ONE, OWNER, t).await.unwrap(), Submitted::Open(1));
    let again = store.claim("w", t + secs(9)).await.unwrap().unwrap();
    assert_eq!((again.number, again.tries, again.tried_at), (1, 2, t));
    let tx = B256::repeat_byte(3);
    assert!(store.sent(seal, 1, &again.claim, in_tx(tx), t).await.unwrap());
    assert!(store.put_back(seal, 1, &again.claim, t + secs(10)).await.unwrap());
    let followed = store.claim("w", t + secs(10)).await.unwrap().unwrap();
    assert_eq!((followed.tx_hash, followed.sent_at), (Some(tx), Some(t)));
    assert!(store.reverted(seal, 1, &followed.claim, t).await.unwrap());
    assert!(store.put_back(seal, 1, &followed.claim, t + secs(11)).await.unwrap());
    let anew = store.claim("w", t + secs(11)).await.unwrap().unwrap();
    assert_eq!((anew.tx_hash, anew.sent_at), (None, None), "the chain has dropped it");
    settle(store, &anew, &nothing_sent(1), t).await;
    assert_eq!(store.outcome(seal, 1).await.unwrap(), Some(nothing_sent(1)));

    let (behind, fresh) = (boots.agent().await, boots.agent().await);
    for seal in [behind, fresh] {
        boots.boot(seal, ONE).await;
    }
    let open = take(store, &commit(behind, &["b"], &[("b", 1)]), t).await;
    assert!(store.sent(behind, 1, &open.claim, in_tx(tx), t).await.unwrap());
    assert!(store.put_back(behind, 1, &open.claim, t).await.unwrap());
    let c = commit(fresh, &["f"], &[("f", 1)]);
    assert_eq!(store.submit(&c, ONE, OWNER, t + secs(1)).await.unwrap(), Submitted::Open(1));
    for expected in [fresh, behind] {
        let open = store.claim("w", t + secs(1)).await.unwrap().unwrap();
        assert_eq!(open.commit.seal_id, expected, "one that only waits for its transaction goes last");
        settle(store, &open, &Outcome::Stale, t).await;
    }
}

async fn a_start_waits_for_what_another_disk_saves(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let waits = |disk: [u8; 32], since: Option<DateTime<Utc>>| async move {
        store.holds_up_a_start(seal, disk, since).await.unwrap()
    };
    let long_ago = Some(t - secs(1_000_000));
    assert!(!waits(OTHER_DISK, long_ago).await);
    let open = take(store, &commit(seal, &["mine"], &[("mine", 1)]), t).await;
    for since in [None, long_ago, Some(t + secs(60))] {
        assert!(waits(OTHER_DISK, since).await, "it is not on that disk");
        assert!(!waits(FIRST_DISK, since).await, "it is on its own disk");
    }
    settle(store, &open, &Outcome::Stale, t).await;
    for (since, still) in [(None, false), (Some(t), false), (Some(t - secs(1)), true)] {
        assert_eq!(waits(OTHER_DISK, since).await, still, "{since:?}");
        assert!(!waits(FIRST_DISK, since).await);
    }
}

async fn the_last_save_and_the_one_before(store: &dyn CommitStore, boots: &dyn Boots) {
    let t = now();
    let sub = |c: AgentCommit, boot: [u8; 32]| async move {
        store.submit(&c, boot, OWNER, t).await.unwrap()
    };
    let set_up = || async {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        assert_eq!(sub(from_base(seal, version("v0"), "v1", false), ONE).await, Submitted::Open(1));
        seal
    };
    let of_v1 = vec![version("v0"), version("v1")];

    let seal = set_up().await;
    assert_eq!(sub(from_base(seal, version("v0"), "v2", false), ONE).await, Submitted::AnotherOpen(1));
    assert_eq!(
        sub(from_base(seal, version("v0"), "bye", true), ONE).await,
        Submitted::Open(2),
        "it holds what the first one has"
    );
    assert_eq!(store.outcome(seal, 1).await.unwrap(), Some(Outcome::Stale));
    assert_eq!(sub(from_base(seal, version("v0"), "bye", true), ONE).await, Submitted::Open(2));
    assert_eq!(sub(from_base(seal, version("v0"), "bye bye", true), ONE).await, Submitted::AnotherOpen(2));
    let open = store.claim("w", t).await.unwrap().unwrap();
    assert_eq!((open.number, &open.bases), (2, &of_v1), "the first one may have landed unseen");
    assert!(open.commit.last);
    settle(store, &open, &nothing_sent(1), t).await;
    assert!(store.claim("w", t).await.unwrap().is_none());

    for (noted, waiting) in [(false, false), (true, false), (true, true)] {
        let seal = set_up().await;
        let first = store.claim("w", t).await.unwrap().unwrap();
        if noted {
            assert!(store.sent(seal, 1, &first.claim, in_tx(B256::repeat_byte(1)), t).await.unwrap());
        }
        if waiting {
            assert!(store.put_back(seal, 1, &first.claim, t + secs(5)).await.unwrap());
        }
        assert_eq!(sub(from_base(seal, version("v0"), "bye", true), ONE).await, Submitted::Open(2));
        assert_eq!(store.outcome(seal, 1).await.unwrap(), None, "it may be under way");
        assert_eq!(store.waiting(t).await.unwrap().commits, 2);
        assert_eq!(sub(from_base(seal, version("v0"), "third", true), ONE).await, Submitted::AnotherOpen(2));
        assert_eq!(store.standing(seal, ONE, true, t).await.unwrap().open, Some(2));
        assert!(store.claim("w", t).await.unwrap().is_none(), "one after the other");
        let late = t + secs(CLAIM_LOST_AFTER_SECS + 1);
        let first = store.claim("w", late).await.unwrap().unwrap();
        assert_eq!(first.number, 1);
        assert!(store.claim("w", late).await.unwrap().is_none());
        mined(store, &first, 100 * GAS_OF_A_SAVE, late).await;
        let last = store.claim("w", late).await.unwrap().unwrap();
        assert_eq!((last.number, last.bases.clone(), last.not_before), (2, of_v1.clone(), 1));
        settle(store, &last, &nothing_sent(2), late).await;
        assert_eq!(
            store.standing(seal, ONE, false, late).await.unwrap().retry_at,
            Some(late + secs(THEN_EVERY_SECS) * 91 + secs(FOR_NOTHING_SECS)),
            "what the first one cost is not forgotten"
        );
    }

    for (disk, takes_its_place) in [(FIRST_DISK, true), (OTHER_DISK, false)] {
        for last in [false, true] {
            let seal = set_up().await;
            boots.reset(seal, disk).await;
            boots.boot(seal, TWO).await;
            let next = from_base(seal, version("v0"), "v2", last);
            if !takes_its_place {
                assert_eq!(sub(next, TWO).await, Submitted::AnotherOpen(1));
                let open = store.claim("w", t).await.unwrap().unwrap();
                settle(store, &open, &Outcome::Stale, t).await;
                continue;
            }
            assert_eq!(sub(next, TWO).await, Submitted::Open(2), "its disk has what the first one held");
            assert_eq!(store.outcome(seal, 1).await.unwrap(), Some(Outcome::Stale));
            let open = store.claim("w", t).await.unwrap().unwrap();
            assert_eq!((open.number, &open.bases, open.of_present_boot), (2, &of_v1, true));
            settle(store, &open, &Outcome::Stale, t).await;
        }
    }
    for last in [false, true] {
        let seal = set_up().await;
        let first = store.claim("w", t).await.unwrap().unwrap();
        assert!(store.sent(seal, 1, &first.claim, in_tx(B256::repeat_byte(1)), t).await.unwrap());
        assert_eq!(sub(from_base(seal, version("v0"), "bye", true), ONE).await, Submitted::Open(2));
        boots.boot(seal, TWO).await;
        assert_eq!(
            sub(from_base(seal, version("v0"), "v3", last), TWO).await,
            Submitted::Open(3),
            "the last one of the boot before has not been sent"
        );
        assert_eq!(store.outcome(seal, 1).await.unwrap(), None);
        assert_eq!(store.outcome(seal, 2).await.unwrap(), Some(Outcome::Stale));
        assert!(store.claim("w", t).await.unwrap().is_none(), "never two behind the first");
        settle(store, &first, &nothing_sent(1), t).await;
        let next = store.claim("w", t).await.unwrap().unwrap();
        let all = vec![version("v0"), version("v1"), version("bye")];
        assert_eq!((next.number, next.bases.clone()), (3, all));
        settle(store, &next, &Outcome::Stale, t).await;
    }

    let seal = set_up().await;
    let first = store.claim("w", t).await.unwrap().unwrap();
    assert!(first.of_present_boot && first.disk_is_there);
    boots.stop(seal).await;
    assert!(store.put_back(seal, 1, &first.claim, t).await.unwrap());
    let first = store.claim("w", t).await.unwrap().unwrap();
    assert!(!first.of_present_boot && first.disk_is_there, "it is stopped");
    boots.boot(seal, TWO).await;
    assert_eq!(sub(from_base(seal, version("v0"), "v2", false), TWO).await, Submitted::AnotherOpen(1));
    assert_eq!(sub(from_base(seal, version("v0"), "bye", true), TWO).await, Submitted::Open(2));
    assert!(store.put_back(seal, 1, &first.claim, t).await.unwrap());
    let first = store.claim("w", t).await.unwrap().unwrap();
    assert!(first.of_present_boot, "another boot of the same disk can make it anew");
    settle(store, &first, &Outcome::Stale, t).await;
    let last = store.claim("w", t).await.unwrap().unwrap();
    settle(store, &last, &Outcome::Stale, t).await;

    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    assert_eq!(paid_and_done(store, &from_base(seal, version("v0"), "v1", false), 15 * GAS_OF_A_SAVE, t).await, 1);
    assert_eq!(sub(from_base(seal, version("v1"), "bye", true), ONE).await, Submitted::Open(2));
    boots.boot(seal, TWO).await;
    assert!(matches!(
        sub(from_base(seal, version("v1"), "v2", false), TWO).await,
        Submitted::TooSoon { .. }
    ));
    let open = store.claim("w", t).await.unwrap().unwrap();
    assert_eq!(open.number, 2, "one that is not taken takes nobody's place");
    settle(store, &open, &nothing_sent(2), t).await;
}

async fn only_what_was_mined_is_paid(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let make = |n: &str| commit(seal, &[n], &[(n, 1)]);
    let today = store.waiting(t).await.unwrap().saves_today;
    let paid = || async { store.waiting(t).await.unwrap().saves_today - today };
    let open = take(store, &make("e1"), t).await;
    assert_eq!(paid().await, 1, "one that is open counts already");
    for n in 1..=20 {
        assert!(store.sent(seal, 1, &open.claim, in_tx(B256::repeat_byte(n)), t).await.unwrap());
    }
    assert_eq!(paid().await, 1);
    settle(store, &open, &Outcome::Failed("no".into()), t).await;
    assert_eq!(paid().await, 0);
    assert_eq!(store.standing(seal, ONE, false, t).await.unwrap().retry_at, None);
    let open = take(store, &make("e2"), t).await;
    let dear = SentUpdate {
        tx_hash: B256::ZERO,
        gas: 10 * GAS_OF_A_SAVE,
    };
    assert!(store.sent(seal, 2, &open.claim, dear, t).await.unwrap());
    assert!(store
        .settle(seal, 2, &open.claim, &Outcome::Failed("reverted".into()), true, t)
        .await
        .unwrap());
    assert_eq!(paid().await, 10, "one that reverted has cost its gas");
    assert_eq!(
        store.standing(seal, ONE, false, t).await.unwrap().retry_at,
        Some(t + secs(THEN_EVERY_SECS + FOR_NOTHING_SECS))
    );
}

async fn a_save_says_from_which_block_on_it_was_made(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let from_block = |name: &str, block: u64| {
        let mut p: serde_json::Value =
            serde_json::from_str(&payload(seal, B256::ZERO, &[name], &[(name, 1)], false)).unwrap();
        p["block"] = json!(block);
        AgentCommit::parse(&p.to_string()).unwrap()
    };
    let open = take(store, &from_block("w1", 77), t).await;
    assert_eq!((open.commit.block, open.not_before), (77, 77));
    settle(store, &open, &nothing_sent(80), t).await;
    for (block, not_before) in [(79, 80), (81, 81)] {
        let open = take(store, &from_block("w2", block), t).await;
        assert_eq!(open.not_before, not_before);
        settle(store, &open, &Outcome::Stale, t).await;
    }
    assert_eq!(store.standing(seal, ONE, false, t).await.unwrap().block, 80);
}

async fn the_last_save_of_a_boot_that_was_ended(store: &dyn CommitStore, boots: &dyn Boots) {
    let t = now();
    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    assert!(!store.may_save(seal, TWO).await.unwrap());
    boots.reset(seal, TWO).await;
    assert!(!store.may_save(seal, ONE).await.unwrap(), "it was ended before its answer");
    assert!(
        !store.last_save_expected(seal, secs(20)).await.unwrap(),
        "nobody waits for one that does not know of saves"
    );
    for reset in [false, true] {
        let seal = boots.agent().await;
        start(store, boots, seal, ONE).await;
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
        store.no_more(seal, TWO, &all_on_chain()).await.unwrap();
        assert_eq!(store.last_save_expected(seal, secs(20)).await.unwrap(), reset, "not its word");
        boots.ago(seal, 21).await;
        assert!(!store.last_save_expected(seal, secs(20)).await.unwrap());
        let open = take(store, &farewell(seal, "bye"), t).await;
        assert!(!open.of_present_boot);
        settle(store, &open, &Outcome::Stale, t).await;
        assert_eq!(store.last_save_expected(seal, secs(60)).await.unwrap(), reset);
        let again = store.submit(&farewell(seal, "bye"), ONE, OWNER, t).await.unwrap();
        assert_eq!(again, Submitted::Open(open.number), "it is told what became of it");
        assert!(store.claim("w", t).await.unwrap().is_none());
        let n = done(store, &farewell(seal, "bye, made anew"), t).await;
        for _ in 0..2 {
            let again = store.submit(&farewell(seal, "bye, made anew"), ONE, OWNER, t).await.unwrap();
            assert_eq!(again, Submitted::Open(n));
        }
        assert_eq!(store.outcome(seal, n).await.unwrap(), Some(nothing_sent(n as u64)));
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
        start(store, boots, seal, ONE).await;
        if before {
            store.no_more(seal, ONE, &all_on_chain()).await.unwrap();
            assert_eq!(store.boot(seal, ONE).await.unwrap(), BootSeen::Current);
        }
        boots.reset(seal, TWO).await;
        assert_eq!(store.last_save_expected(seal, secs(20)).await.unwrap(), !before);
        store.no_more(seal, ONE, &all_on_chain()).await.unwrap();
        store.no_more(seal, [9; 32], &all_on_chain()).await.unwrap();
        assert!(!store.last_save_expected(seal, secs(20)).await.unwrap(), "it has said so");
        start(store, boots, seal, TWO).await;
        boots.reset(seal, [3; 32]).await;
        assert!(store.last_save_expected(seal, secs(20)).await.unwrap(), "the next one has not");
    }
    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    boots.reset(seal, TWO).await;
    let open = take(store, &farewell(seal, "of the old disk"), t).await;
    assert!(store.holds_up_a_start(seal, TWO, None).await.unwrap());
    boots.boot(seal, TWO).await;
    assert_eq!(
        store.submit(&farewell(seal, "after the next one"), ONE, OWNER, t).await.unwrap(),
        Submitted::NotTheCurrentBoot,
        "the next container has begun with what is on the chain"
    );
    settle(store, &open, &Outcome::Stale, t).await;
}

async fn last_saves_run_ahead_of_the_pace_and_not_for_ever(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    let mut taken = 0;
    for n in 0..40u8 {
        let boot = [n + 1; 32];
        boots.boot(seal, boot).await;
        let last = farewell(seal, &format!("bye {n}"));
        match store.submit(&last, boot, OWNER, t).await.unwrap() {
            Submitted::Open(number) => {
                let open = store.claim("w", t).await.unwrap().unwrap();
                assert_eq!(open.number, number);
                mined(store, &open, GAS_OF_A_SAVE, t).await;
                taken += 1;
            }
            Submitted::TooSoon { retry_at } => assert_eq!(retry_at, t + secs(THEN_EVERY_SECS)),
            other => panic!("{other:?}"),
        }
        boots.stop(seal).await;
    }
    assert_eq!(taken, AT_ONCE + LAST_ONES_AHEAD);
}

fn word(on_chain: bool, saved_in: &[B256], without: &[B256]) -> LastWord {
    LastWord {
        on_chain,
        saved_in: saved_in.to_vec(),
        without: without.to_vec(),
    }
}

fn all_on_chain() -> LastWord {
    word(true, &[], &[])
}

fn told(why: &str) -> Option<String> {
    Some(did_not_get_on_chain(why, false))
}

async fn what_a_container_did_not_get_saved(store: &dyn CommitStore, boots: &dyn Boots) {
    let t = now();
    let without_a_word = Some(ENDED_WITHOUT_A_WORD.to_string());
    let running = || async {
        let seal = boots.agent().await;
        start(store, boots, seal, ONE).await;
        store.runs(seal, ONE).await.unwrap();
        seal
    };
    let lost = |seal: SealId| async move { store.lost_before(seal, TWO).await.unwrap() };

    let seal = running().await;
    boots.stop(seal).await;
    assert_eq!(store.lost_before(seal, FIRST_DISK).await.unwrap(), None, "its disk has it");
    boots.reset(seal, TWO).await;
    assert_eq!(lost(seal).await, without_a_word);
    store.leave_word(seal, TWO, Some("not its word")).await.unwrap();
    store.no_more(seal, TWO, &all_on_chain()).await.unwrap();
    assert_eq!(lost(seal).await, without_a_word);
    store.leave_word(seal, ONE, Some("storage refused: no_funds")).await.unwrap();
    assert_eq!(lost(seal).await, told("storage refused: no_funds"));
    store.no_more(seal, ONE, &word(false, &[], &[])).await.unwrap();
    assert_eq!(lost(seal).await, told("storage refused: no_funds"));
    for last in [false, true] {
        start(store, boots, seal, TWO).await;
        assert_eq!(lost(seal).await, told("storage refused: no_funds"), "until the new one runs");
        if last {
            store.runs(seal, ONE).await.unwrap();
            assert_eq!(lost(seal).await, told("storage refused: no_funds"), "not its word");
            store.runs(seal, TWO).await.unwrap();
        }
    }
    assert_eq!(lost(seal).await, None, "it runs, and has been told");
    boots.reset(seal, FIRST_DISK).await;
    assert_eq!(store.lost_before(seal, FIRST_DISK).await.unwrap(), without_a_word);
    store.no_more(seal, TWO, &all_on_chain()).await.unwrap();
    assert_eq!(store.lost_before(seal, FIRST_DISK).await.unwrap(), None, "all is saved");

    for (on_chain, says) in [(true, None), (false, told("no_funds"))] {
        let seal = running().await;
        store.leave_word(seal, ONE, Some("no_funds")).await.unwrap();
        store.no_more(seal, ONE, &word(on_chain, &[], &[])).await.unwrap();
        boots.reset(seal, OTHER_DISK).await;
        start(store, boots, seal, [3; 32]).await;
        store.leave_word(seal, [3; 32], Some("the agent did not start")).await.unwrap();
        store.no_more(seal, [3; 32], &word(!on_chain, &[], &[])).await.unwrap();
        boots.reset(seal, TWO).await;
        assert_eq!(lost(seal).await, says, "one whose agent never ran has nothing to say about it");
    }

    for knows in [false, true] {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        if knows {
            assert!(store.may_save(seal, ONE).await.unwrap());
        } else {
            store.runs(seal, ONE).await.unwrap();
        }
        boots.reset(seal, TWO).await;
        assert_eq!(lost(seal).await, None, "it did not know of saves, or never ran");
    }
    let seal = running().await;
    boots.reset(seal, OTHER_DISK).await;
    boots.boot(seal, TWO).await;
    store.runs(seal, TWO).await.unwrap();
    boots.reset(seal, TWO).await;
    assert_eq!(lost(seal).await, None, "the one that ran last saved by itself");
}

async fn what_a_last_word_comes_to(store: &dyn CommitStore, boots: &dyn Boots) {
    let t = now();
    let (a, b) = (version("a"), version("b"));
    let changed = || Some(CHANGED_BY_ANOTHER.to_string());
    let failed = || Outcome::Failed("it reverted".into());
    let done = || Some(nothing_sent(3));
    let not_yet = || told(NOT_SAVED_YET);
    type Case = (&'static str, Vec<(&'static str, Option<Outcome>)>, LastWord, Option<&'static str>, Option<String>);
    let cases: Vec<Case> = vec![
        ("all is on chain", vec![], word(true, &[], &[]), None, None),
        ("nothing says why it is not", vec![], word(false, &[], &[]), None, not_yet()),
        ("it says why it is not", vec![], word(false, &[], &[]), Some("no_funds"), told("no_funds")),
        ("the open one has it, and lands", vec![("a", done())], word(false, &[a], &[]), Some("x"), None),
        ("the open one has it, and is still open", vec![("a", None)], word(false, &[a], &[]), Some("x"), None),
        ("the open one has it, and fails", vec![("a", Some(failed()))], word(false, &[a], &[]), Some("x"), told("it reverted")),
        ("the open one has it, and comes too late", vec![("a", Some(Outcome::Stale))], word(false, &[a], &[]), Some("x"), changed()),
        ("nobody ever took the one that has it", vec![], word(false, &[a], &[]), None, not_yet()),
        ("nobody took it, and it says so", vec![("b", done())], word(false, &[a], &[]), Some("x"), told("x")),
        ("a change was taken back, and the open one lands", vec![("a", done())], word(true, &[], &[a]), None, not_yet()),
        ("a change was taken back, and the open one fails", vec![("a", Some(failed()))], word(true, &[], &[a]), None, None),
        ("a change was taken back, and the open one is open", vec![("a", None)], word(true, &[], &[a]), None, None),
        ("a change was taken back, and nobody took the other", vec![], word(true, &[], &[a]), None, None),
        ("more was written than the open one has", vec![("a", done())], word(false, &[], &[a]), None, not_yet()),
        ("either has it, and the newer fails", vec![("a", done()), ("b", Some(failed()))], word(false, &[a, b], &[]), None, None),
        ("only the newer has it, and it fails", vec![("a", done()), ("b", Some(failed()))], word(false, &[b], &[a]), None, told("it reverted")),
        ("only the newer has it, and it lands", vec![("a", done()), ("b", done())], word(false, &[b], &[a]), None, None),
        ("only the older has it, and both land", vec![("a", done()), ("b", done())], word(false, &[a], &[b]), None, not_yet()),
        ("it landed, and the same again came too late", vec![("a", done()), ("a", Some(Outcome::Stale))], word(false, &[a], &[]), None, None),
        ("another one failed that nobody counts on", vec![("b", Some(failed()))], word(true, &[], &[]), None, None),
        ("it was there once, and comes back in one that fails", vec![("a", done()), ("b", done()), ("a", Some(failed()))], word(false, &[a], &[]), None, told("it reverted")),
        ("it was there once, and nobody took the one that brings it back", vec![("a", Some(failed())), ("a", done()), ("b", done())], word(false, &[a], &[]), Some("x"), told("x")),
        ("it comes back and lands", vec![("a", done()), ("b", done()), ("a", done())], word(false, &[a], &[]), None, None),
        ("what is not wanted was there once, and fails now", vec![("a", done()), ("b", done()), ("a", Some(failed()))], word(true, &[], &[a]), None, None),
        ("what is not wanted was there once, and nobody took it now", vec![("a", done()), ("b", done())], word(true, &[], &[a]), None, None),
    ];
    for (what, saves, said, left, says) in cases {
        let seal = boots.agent().await;
        start(store, boots, seal, ONE).await;
        store.runs(seal, ONE).await.unwrap();
        let mut base = B256::ZERO;
        let mut at = t;
        for (name, outcome) in saves {
            at += secs(3600);
            let open = take(store, &from_base(seal, base, name, false), at).await;
            match outcome {
                Some(outcome) => settle(store, &open, &outcome, at).await,
                None => assert!(store.put_back(seal, open.number, &open.claim, at + secs(9)).await.unwrap()),
            }
            base = version(name);
        }
        store.leave_word(seal, ONE, left).await.unwrap();
        store.no_more(seal, ONE, &said).await.unwrap();
        boots.reset(seal, TWO).await;
        assert_eq!(store.lost_before(seal, TWO).await.unwrap(), says, "{what}");
        if store.is_open(seal).await.unwrap() {
            let open = store.claim("w", at + secs(10)).await.unwrap().unwrap();
            settle(store, &open, &nothing_sent(3), at).await;
        }
    }

    for (outcome, says) in [(nothing_sent(3), None), (Outcome::Stale, changed()), (failed(), told("it reverted"))] {
        let seal = boots.agent().await;
        start(store, boots, seal, ONE).await;
        store.runs(seal, ONE).await.unwrap();
        store.leave_word(seal, ONE, Some("the first try failed")).await.unwrap();
        let open = take(store, &farewell(seal, "bye"), t).await;
        boots.reset(seal, TWO).await;
        assert_eq!(store.lost_before(seal, TWO).await.unwrap(), None, "its last one is on its way");
        settle(store, &open, &outcome, t).await;
        assert_eq!(store.lost_before(seal, TWO).await.unwrap(), says, "it was killed before it said a word");
        let again = store.submit(&farewell(seal, "bye"), ONE, OWNER, t).await.unwrap();
        let anew = i64::from(matches!(outcome, Outcome::Failed(_)));
        assert_eq!(again, Submitted::Open(open.number + anew), "one that failed is tried anew");
        if anew == 1 {
            let open = store.claim("w", t).await.unwrap().unwrap();
            settle(store, &open, &nothing_sent(3), t).await;
            assert_eq!(store.lost_before(seal, TWO).await.unwrap(), None);
        }
    }

    let seal = boots.agent().await;
    start(store, boots, seal, ONE).await;
    let open = take(store, &from_base(seal, B256::ZERO, "a", false), t).await;
    boots.stop(seal).await;
    start(store, boots, seal, TWO).await;
    store.runs(seal, TWO).await.unwrap();
    store.no_more(seal, TWO, &word(false, &[a], &[])).await.unwrap();
    boots.reset(seal, OTHER_DISK).await;
    settle(store, &open, &failed(), t).await;
    let says = store.lost_before(seal, OTHER_DISK).await.unwrap();
    assert_eq!(says, told("it reverted"), "the boot before had handed it in");
}

async fn what_is_open_keeps_its_text(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let first = from_base(seal, B256::ZERO, "b", false);
    let open = take(store, &first, t).await;
    let update = in_tx(B256::repeat_byte(9));
    assert!(store.sent(seal, 1, &open.claim, update, t).await.unwrap());
    let soon = t + secs(10);
    assert!(store.put_back(seal, 1, &open.claim, soon).await.unwrap());
    let bye = store.submit(&farewell(seal, "bye"), ONE, OWNER, t).await.unwrap();
    assert_eq!(bye, Submitted::Open(2), "it goes behind the one whose transaction hangs");
    let newest = KEPT_TEXTS + 5;
    for n in 3..=newest {
        boots.boot(seal, nth(n)).await;
        let next = from_base(seal, B256::ZERO, &format!("v{n}"), false);
        let said = store.submit(&next, nth(n), OWNER, t).await.unwrap();
        assert_eq!(said, Submitted::Open(n), "the same disk starts again");
    }
    let open = store.claim("w", soon).await.unwrap().unwrap();
    assert_eq!((open.number, &open.commit), (1, &first));
    settle(store, &open, &Outcome::Done { tx_hash: None, block: 5 }, soon).await;
    let open = store.claim("w", soon).await.unwrap().unwrap();
    assert_eq!(open.number, newest);
    settle(store, &open, &Outcome::Stale, soon).await;
    assert!(!store.holds_up_a_start(seal, OTHER_DISK, None).await.unwrap());
}

async fn what_a_save_goes_on_from_does_not_pile_up(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    let mut taken = 0;
    let at = |n: i64| t + secs(FOR_NOTHING_SECS * n);
    loop {
        let boot = nth(taken + 1);
        boots.boot(seal, boot).await;
        let next = from_base(seal, B256::ZERO, &format!("v{taken}"), false);
        match store.submit(&next, boot, OWNER, at(taken)).await.unwrap() {
            Submitted::Open(number) => assert_eq!(number, taken + 1),
            said => {
                assert_eq!(said, Submitted::AnotherOpen(taken));
                let standing = store.standing(seal, boot, false, at(taken)).await.unwrap();
                assert_eq!(standing.open, Some(taken), "it hears so before it uploads anything");
                break;
            }
        }
        taken += 1;
    }
    assert_eq!(taken as usize, MOST_BASES - 1);
    let open = store.claim("w", at(taken)).await.unwrap().unwrap();
    assert!(open.bases.len() < MOST_BASES, "{}", open.bases.len());
    settle(store, &open, &Outcome::Stale, at(taken)).await;
    let next = from_base(seal, B256::ZERO, "and on", false);
    let said = store.submit(&next, nth(taken + 1), OWNER, at(taken + 1)).await.unwrap();
    assert_eq!(said, Submitted::Open(taken + 1));
    settle(store, &store.claim("w", at(taken + 1)).await.unwrap().unwrap(), &Outcome::Stale, at(taken + 1)).await;
}

async fn accounts_with_many_files(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let account = seal.to_string()[2..42].to_string();
    let text = payload(seal, B256::ZERO, &["m"], &[("m", 1), ("c1", 1), ("c2", 1)], false);
    let mut p: serde_json::Value = serde_json::from_str(&text).unwrap();
    for file in p["files"].as_array_mut().unwrap() {
        file["account"] = json!(account);
    }
    done(store, &AgentCommit::parse(&p.to_string()).unwrap(), t).await;
    assert_eq!(store.files_held(&account).await.unwrap(), 3);
    assert!(store.crowded(3).await.unwrap().contains(&(account.clone(), 3)));
    assert!(store.crowded(4).await.unwrap().iter().all(|(a, _)| *a != account));
}

async fn nobody_uses_up_the_day_of_all(store: &dyn CommitStore, boots: &dyn Boots, a_day: i64) {
    let t = now() + Duration::days(80);
    let share = share_of(a_day);
    assert!(share < a_day);
    for starts_anew in [false, true] {
        let at_first = t + Duration::days(2 * i64::from(starts_anew));
        let (busy, mut taken) = (boots.agent().await, 0);
        for n in 0..(24 * 12 - 1) {
            let at = at_first + Duration::minutes(5 * n);
            let mut boot = ONE;
            if starts_anew {
                boot[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            }
            boots.boot(busy, boot).await;
            let c = from_base(busy, B256::ZERO, &format!("busy {n}"), starts_anew);
            if let Submitted::Open(_) = store.submit(&c, boot, OWNER, at).await.unwrap() {
                let open = store.claim("w", at).await.unwrap().unwrap();
                mined(store, &open, GAS_OF_A_SAVE, at).await;
                taken += 1;
            }
        }
        let most = share + if starts_anew { i64::from(LAST_ONES_AHEAD) } else { 0 };
        assert_eq!(taken, most, "in a day; starts anew each time: {starts_anew}");
        if !starts_anew {
            let other = boots.agent().await;
            boots.boot(other, ONE).await;
            let at = at_first + Duration::hours(23);
            done(store, &commit(other, &["mine too"], &[("mine too", 1)]), at).await;
        }
    }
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
    let later = t + Duration::days(1) + Duration::minutes(a_day - 10);
    assert_eq!(
        store.waiting(later).await.unwrap().saves_today,
        a_day - 35,
        "each for a day from when it was mined"
    );
    let tomorrow = t + Duration::days(1);
    assert!(store.waiting(tomorrow).await.unwrap().saves_today < a_day);
    done(store, &c, tomorrow).await;
    assert_eq!(store.waiting(end + Duration::days(1)).await.unwrap().saves_today, 0);
}

async fn all(store: &dyn CommitStore, boots: &dyn Boots) {
    one_at_a_time(store, boots).await;
    the_same_save_again(store, boots).await;
    saves_that_cost_nothing_have_an_end_too(store, boots).await;
    the_texts_of_what_never_happened_do_not_pile_up(store, boots).await;
    one_that_reverted_is_paid_and_tried_again(store, boots).await;
    who_hands_in_what_is_open(store, boots).await;
    lists_belong_to_versions(store, boots).await;
    the_pace(store, boots).await;
    a_dear_save_counts_for_several(store, boots).await;
    agents_do_not_wait_for_each_other(store, boots).await;
    put_back_and_taken_again(store, boots).await;
    a_start_waits_for_what_another_disk_saves(store, boots).await;
    the_last_save_and_the_one_before(store, boots).await;
    only_what_was_mined_is_paid(store, boots).await;
    a_save_says_from_which_block_on_it_was_made(store, boots).await;
    the_last_save_of_a_boot_that_was_ended(store, boots).await;
    last_saves_run_ahead_of_the_pace_and_not_for_ever(store, boots).await;
    what_a_container_did_not_get_saved(store, boots).await;
    what_a_last_word_comes_to(store, boots).await;
    what_is_open_keeps_its_text(store, boots).await;
    what_a_save_goes_on_from_does_not_pile_up(store, boots).await;
    accounts_with_many_files(store, boots).await;
    one_that_gives_its_place_has_its_price(store, boots).await;
}

#[tokio::test]
async fn the_mock_keeps_commits_as_the_contract_says() {
    let store = InMemoryCommitStore::new();
    all(store.as_ref(), &InMemory(store.clone())).await;
    let store = InMemoryCommitStore::new();
    *store.saves_a_day.lock().unwrap() = Some(40);
    a_day_has_an_end(store.as_ref(), &InMemory(store.clone()), 40).await;
    nobody_uses_up_the_day_of_all(store.as_ref(), &InMemory(store.clone()), 40).await;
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
    nobody_uses_up_the_day_of_all(store.as_ref(), &Pg(pool.clone()), 40).await;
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
    for waits in [false, true] {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        let first = commit(seal, &["first"], &[("first", 1)]);
        if waits {
            assert_eq!(store.submit(&first, ONE, OWNER, now()).await.unwrap(), Submitted::Open(1));
        } else {
            take(store.as_ref(), &first, now()).await;
        }
        let tries: Vec<_> = (0..12)
            .map(|n| {
                let (store, c) = (store.clone(), farewell(seal, &format!("r{n}")));
                tokio::spawn(async move { store.submit(&c, ONE, OWNER, now()).await.unwrap() })
            })
            .collect();
        let mut taken = 0;
        for t in tries {
            match t.await.unwrap() {
                Submitted::Open(2) => taken += 1,
                Submitted::AnotherOpen(2) => {}
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(taken, 1, "one last save");
        assert_eq!(store.outcome(seal, 1).await.unwrap().is_some(), waits);
        boots.run("DELETE FROM agent_commits WHERE seal_id = $1", seal).await;
    }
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
        start(store.as_ref(), &boots, seal, ONE).await;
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

    for (sandbox_gone, owner, told) in [(false, OWNER, true), (true, OWNER, true), (false, buyer, false)] {
        let seal = running().await;
        store.runs(seal, ONE).await.unwrap();
        if sandbox_gone {
            repo.reset_container_track(seal, None).await.unwrap();
        }
        repo.prepare_status_boot(seal, new_disk, owner).await.unwrap().unwrap();
        let lost = store.lost_before(seal, new_disk.unwrap()).await.unwrap();
        assert_eq!(lost.is_some(), told, "a new owner hears nothing of the former one's work");
    }

    let seal = running().await;
    store.runs(seal, ONE).await.unwrap();
    store.no_more(seal, ONE, &all_on_chain()).await.unwrap();
    sqlx::query("UPDATE container_status_bindings SET last_word = '{\"on_chain\": \"?\"}' WHERE seal_id = $1")
        .bind(seal.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    repo.prepare_status_boot(seal, new_disk, OWNER).await.unwrap().unwrap();
    let lost = store.lost_before(seal, new_disk.unwrap()).await.unwrap();
    assert_eq!(lost.as_deref(), Some(ENDED_WITHOUT_A_WORD), "a word nobody can read does not keep the agent from starting");

    let grant = || attestor_shared::auth::operator::OperatorGrant {
        version: 1,
        owner: OWNER,
        signed_message_b64: String::new(),
        signature: vec![1u8].into(),
        checkpoint_acceptance: None,
    };
    for deleted in [false, true] {
        let seal = running().await;
        if deleted {
            repo.compare_and_swap_operator(seal, 0, grant()).await.unwrap().unwrap();
        } else {
            boots.stop(seal).await;
        }
        let open = take(store.as_ref(), &farewell(seal, "bye"), now()).await;
        assert_eq!(open.disk_is_there, !deleted, "a sandbox that is about to be deleted has no disk");
        settle(store.as_ref(), &open, &nothing_sent(1), now()).await;
    }

    let seal = running().await;
    let update = repo.compare_and_swap_operator(seal, 0, grant()).await.unwrap().unwrap();
    assert_eq!(update.retired_sandbox_id.as_deref(), Some("sb"));
    assert_eq!(left(seal).await, (JustClosed, false), "the owner is the same");
    assert!(repo.pending_operator_teardowns().await.unwrap().contains(&(seal, "sb".to_string())));
    assert!(repo.teardown_is_to_stop_first(seal, "sb").await.unwrap());
    repo.teardown_was_told_to_stop(seal, "sb").await.unwrap();
    assert!(!repo.teardown_is_to_stop_first(seal, "sb").await.unwrap());
    repo.complete_operator_teardown(seal, "sb").await.unwrap();
    boots.reset(seal, [5; 32]).await;
    assert_eq!(left(seal).await, (JustClosed, true));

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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_one_that_ends_and_one_that_comes_do_not_wait_for_each_other() {
    let pool = empty_db().await;
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let seal = boots.agent().await;
    boots.boot(seal, ONE).await;
    let mut refused = vec![];
    for n in 0..100i64 {
        let t = now() + secs(n * FOR_NOTHING_SECS);
        let names: Vec<String> = (0..500).map(|k| format!("f{n}-{k}")).collect();
        let named: Vec<(&str, u64)> = names.iter().map(|f| (f.as_str(), 1)).collect();
        let c = commit(seal, &[&names[0]], &named);
        let open = take(store.as_ref(), &c, t).await;
        let ends = tokio::spawn({
            let store = store.clone();
            async move { store.settle(seal, open.number, &open.claim, &nothing_sent(1), false, t).await.map(|_| ()) }
        });
        let comes = tokio::spawn({
            let store = store.clone();
            async move { store.submit(&c, ONE, OWNER, t).await.map(|_| ()) }
        });
        for said in [ends.await.unwrap(), comes.await.unwrap()] {
            refused.extend(said.err().map(|e| format!("round {n}: {e:#}")));
        }
        if let Some(open) = store.claim("w", t).await.unwrap() {
            settle(store.as_ref(), &open, &Outcome::Stale, t).await;
        }
    }
    assert!(refused.is_empty(), "{}: {:?}", refused.len(), refused.first());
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
            let what = rng.gen_range(0..19);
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
                    let base = version(["n1", "n2", "n3"][rng.gen_range(0..3)]);
                    let c = loose(
                        payload(seal, base, &[name], &[(name, 10), (more, 1)], last),
                        left,
                    );
                    assert_eq!(
                        pg_store.has_open(&c).await.unwrap(),
                        mock.has_open(&c).await.unwrap(),
                        "{}",
                        context()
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
                            assert_eq!(
                                pg_store.sent(seal, n, &x.claim, update, t).await.unwrap(),
                                mock.sent(seal, n, &y.claim, update, t).await.unwrap(),
                                "{}",
                                context()
                            );
                        }
                        14 | 15 => assert_eq!(
                            pg_store.reverted(seal, n, &x.claim, t).await.unwrap(),
                            mock.reverted(seal, n, &y.claim, t).await.unwrap(),
                            "{}",
                            context()
                        ),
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
                            let paid = rng.gen_bool(0.6);
                            assert_eq!(
                                pg_store.settle(seal, n, &x.claim, &outcome, paid, t).await.unwrap(),
                                mock.settle(seal, n, &y.claim, &outcome, paid, t).await.unwrap(),
                                "{}",
                                context()
                            );
                        }
                    }
                }
            }
            let disk = [FIRST_DISK, [1; 32], [2; 32], [3; 32]][rng.gen_range(0..4)];
            let since = rng.gen_bool(0.5).then(|| t - secs(rng.gen_range(0..600)));
            assert_eq!(
                pg_store.holds_up_a_start(seal, disk, since).await.unwrap(),
                mock.holds_up_a_start(seal, disk, since).await.unwrap(),
                "{}",
                context()
            );
            if rng.gen_bool(0.2) {
                assert_eq!(
                    pg_store.may_save(seal, boot).await.unwrap(),
                    mock.may_save(seal, boot).await.unwrap(),
                    "{}",
                    context()
                );
            }
            if rng.gen_bool(0.1) {
                let mut some = || {
                    let names = ["n1", "n2", "n3"].into_iter().filter(|_| rng.gen_bool(0.4));
                    names.map(version).collect::<Vec<_>>()
                };
                let (saved_in, without) = (some(), some());
                let said = word(rng.gen_bool(0.5), &saved_in, &without);
                pg_store.no_more(seal, boot, &said).await.unwrap();
                mock.no_more(seal, boot, &said).await.unwrap();
            }
            if rng.gen_bool(0.2) {
                pg_store.runs(seal, boot).await.unwrap();
                mock.runs(seal, boot).await.unwrap();
            }
            if rng.gen_bool(0.1) {
                let words = rng.gen_bool(0.7).then_some("no_funds");
                pg_store.leave_word(seal, boot, words).await.unwrap();
                mock.leave_word(seal, boot, words).await.unwrap();
            }
            assert_eq!(
                pg_store.lost_before(seal, disk).await.unwrap(),
                mock.lost_before(seal, disk).await.unwrap(),
                "{}",
                context()
            );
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
                    let version = version(name);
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
async fn postgres_what_an_account_may_hold_is_counted_in_rows() {
    let pool = empty_db().await;
    let (store, boots) = (PostgresCommitStore::new(pool.clone()), Pg(pool.clone()));
    let (seal, t) = (boots.agent().await, now());
    boots.boot(seal, ONE).await;
    let lists = ["x", "y"].map(|l| (0..500).map(|k| format!("{l}{k}")).collect::<Vec<_>>());
    for n in 0..20i64 {
        let mut named: Vec<(&str, u64)> = vec![("b", 1)];
        named.extend(lists[n as usize % 2].iter().map(|f| (f.as_str(), 0)));
        let at = t + secs(FOR_NOTHING_SECS * n);
        done(store.as_ref(), &commit(seal, &["b"], &named), at).await;
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_files WHERE seal_id = $1")
            .bind(seal.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1 + 500 * (n + 1), "the lists take turns");
        assert_eq!(store.files_held(OWN).await.unwrap(), rows as u64);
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
        let (start, at) = (std::time::Instant::now(), t + secs(n * FOR_NOTHING_SECS));
        assert_eq!(done(store.as_ref(), &nth(n), at).await, n);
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
        &|v| v["files"][0]["size"] = json!(MAX_FILE + 1),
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
    let many_entries = |each: usize| {
        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        let description = format!("{{\"role\":\"p\",\"x\":\"{}\"}}", "x".repeat(each));
        let room = MAX_CALL / MAX_ENTRIES - 1;
        v["entries"] = (0..MAX_ENTRIES).map(|n| json!({"description": description, "hash": hash(&n.to_string())})).collect();
        v["sealed_keys"] = json!(vec!["0xaa"; MAX_ENTRIES]);
        v["files"] = json!([]);
        (description.len() <= room, AgentCommit::parse(&v.to_string()).map(|_| ()))
    };
    let fits = many_entries(MAX_CALL / MAX_ENTRIES - 40);
    assert!(fits.0 && fits.1.is_ok(), "{fits:?}");
    let long_keys = |each: usize| {
        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        let description = format!("{{\"role\":\"p\",\"x\":\"{}\"}}", "x".repeat(2000));
        v["entries"] = (0..MAX_ENTRIES).map(|n| json!({"description": description, "hash": hash(&n.to_string())})).collect();
        v["sealed_keys"] = json!(vec![format!("0x{}", "ab".repeat(each)); MAX_ENTRIES]);
        v["files"] = json!([]);
        AgentCommit::parse(&v.to_string()).map(|_| ())
    };
    assert!(long_keys(1000).is_ok() && matches!(long_keys(2000), Err(BadCommit::TooLarge(_))));
    let one_more = many_entries(MAX_CALL / MAX_ENTRIES);
    assert!(!one_more.0 && matches!(one_more.1, Err(BadCommit::TooLarge(_))), "{one_more:?}");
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
fn the_share_of_one_agent() {
    for (a_day, share) in [(2000, 400), (100, 20), (50, 20), (20, 20), (7, 7)] {
        assert_eq!(share_of(a_day), share, "of {a_day}");
    }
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
            Handed::Question(Question { seal_id: seal, agent_id: U256::from(42), last, over: None, left: None })
        );
        assert_eq!((handed.seal_id(), handed.agent_id(), handed.last()), (seal, U256::from(42), last));
    }
    assert!(!ask(json!({})).unwrap().last());
    for (over, says) in [
        (json!({"on_chain": true}), all_on_chain()),
        (json!({"on_chain": false, "in": [hash("a")], "without": [hash("b")]}), word(false, &[hash("a")], &[hash("b")])),
    ] {
        match ask(json!({"over": over})).unwrap() {
            Handed::Question(q) => assert_eq!(q.over, Some(says)),
            other => panic!("{other:?}"),
        }
    }
    let many = |n: usize| ask(json!({"over": {"on_chain": true, "in": vec![hash("a"); n], "without": [hash("b")]}}));
    assert!(many(MOST_NAMED - 1).is_ok());
    for bad in [many(MOST_NAMED), ask(json!({"over": true})), ask(json!({"over": {"in": []}}))] {
        assert!(matches!(bad, Err(BadCommit::Malformed(_))), "{bad:?}");
    }
    let words = "没存上".repeat(LONGEST_WORDS);
    match ask(json!({"last": true, "left": words})).unwrap() {
        Handed::Question(q) => assert_eq!(q.left.unwrap(), "没存上".repeat(LONGEST_WORDS / 3)),
        other => panic!("{other:?}"),
    }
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
    let [source, clone, grandchild, unminted, new_clone, orphan] = [1u8, 2, 3, 4, 5, 6].map(B256::repeat_byte);
    for (seal, id, from) in [
        (source, Some(5u64), None),
        (clone, Some(6), Some(source)),
        (grandchild, Some(7), Some(clone)),
        (unminted, None, None),
        (new_clone, None, Some(clone)),
        (orphan, None, Some(B256::repeat_byte(9))),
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
    assert_eq!(known.current_files(new_clone).await.unwrap(), vec![], "nor has its clone");
    assert!(known.current_files(orphan).await.is_err(), "nobody knows where its data is");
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
    assert_eq!(known.current_files(new_clone).await.unwrap(), new.files, "it is on v2 before its mint is noted");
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
