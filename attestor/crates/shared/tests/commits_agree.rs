use alloy::primitives::{keccak256, Address, B256, U256};
use async_trait::async_trait;
use attestor_shared::agent_storage::{AgentFile, AgentFiles};
use attestor_shared::commits::{
    did_not_get_on_chain, is_on_v2, saves_a_day, share_of, version_of, AgentCommit, BadCommit, BootSeen,
    CommitStore, FilesOnChain, Going, Handed, InMemoryCommitStore, KnownBoot, Loss, Needed, OpenCommit, Outcome,
    PostgresCommitStore, Question, Standing, Submitted, Waiting, AT_ONCE, CHANGED_MEANWHILE,
    CLAIM_LOST_AFTER_SECS, CLOSED_BOOT_SAVES_SECS, DAY_IS_FULL_SECS, ENDED_WITHOUT_A_WORD,
    FOR_NOTHING_SECS, GAS_OF_A_SAVE, KEEP_UNDONE_DAYS, KEPT_TEXTS, LAST_ONES_AHEAD,
    LONGEST_LAST_WORD, LONGEST_WORDS, MAX_CALL, MAX_ENTRIES, MAX_FILE, MAX_FILES, MAX_SEALED_KEY,
    MOST_BASES, NOT_SAVED_YET, SAVES_A_DAY, THEN_EVERY_SECS,
};
use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
use attestor_shared::repo::PostgresDeploymentRepo;
use attestor_shared::types::{CloneRetryParams, ContainerRecord, ProviderInstance, SealId};
use attestor_shared::{DeploymentRepo, IntelligentData, SentUpdate, StageStatus};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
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
    assert_eq!(store.files_on_their_way(seal).await.unwrap(), vec![]);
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
    assert_eq!(store.files_on_their_way(seal).await.unwrap(), first.files);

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
        store.no_more(seal, TWO, &word(1)).await.unwrap();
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
            store.no_more(seal, ONE, &word(1)).await.unwrap();
            assert_eq!(store.boot(seal, ONE).await.unwrap(), BootSeen::Current);
        }
        boots.reset(seal, TWO).await;
        assert_eq!(store.last_save_expected(seal, secs(20)).await.unwrap(), !before);
        store.no_more(seal, ONE, &word(1)).await.unwrap();
        store.no_more(seal, [9; 32], &word(1)).await.unwrap();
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

fn word(n: u8) -> serde_json::Value {
    json!({"stored": {"memory/": [B256::repeat_byte(n)]}})
}

fn loss(words: &str, last_word: Option<serde_json::Value>) -> Option<Loss> {
    Some(Loss { words: words.to_string(), last_word })
}

fn told(why: &str, last_word: Option<serde_json::Value>) -> Option<Loss> {
    loss(&did_not_get_on_chain(why, false), last_word)
}

async fn what_a_container_did_not_get_saved(store: &dyn CommitStore, boots: &dyn Boots) {
    let without_a_word = || loss(ENDED_WITHOUT_A_WORD, None);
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
    assert_eq!(lost(seal).await, without_a_word());
    store.leave_word(seal, TWO, Some("not its word")).await.unwrap();
    store.no_more(seal, TWO, &word(9)).await.unwrap();
    assert_eq!(lost(seal).await, without_a_word());
    store.leave_word(seal, ONE, Some("storage refused: no_funds")).await.unwrap();
    assert_eq!(lost(seal).await, told("storage refused: no_funds", None));
    store.no_more(seal, ONE, &word(1)).await.unwrap();
    let says = || told("storage refused: no_funds", Some(word(1)));
    assert_eq!(lost(seal).await, says());
    for last in [false, true] {
        start(store, boots, seal, TWO).await;
        assert_eq!(lost(seal).await, says(), "until the new one runs");
        if last {
            store.runs(seal, ONE).await.unwrap();
            assert_eq!(lost(seal).await, says(), "not its word");
            store.runs(seal, TWO).await.unwrap();
        }
    }
    assert_eq!(lost(seal).await, None, "it runs, and has been told");
    boots.reset(seal, FIRST_DISK).await;
    assert_eq!(store.lost_before(seal, FIRST_DISK).await.unwrap(), without_a_word());
    store.no_more(seal, TWO, &word(2)).await.unwrap();
    assert_eq!(store.lost_before(seal, FIRST_DISK).await.unwrap(), told(NOT_SAVED_YET, Some(word(2))));

    let next = [3; 32];
    for (what, says) in [
        ("nothing", told("no_funds", Some(word(1)))),
        ("why", told("the card has ended", None)),
        ("the last word", told(NOT_SAVED_YET, Some(word(3)))),
        ("a save", loss(ENDED_WITHOUT_A_WORD, None)),
    ] {
        for same_disk in [false, true] {
            let seal = running().await;
            store.leave_word(seal, ONE, Some("no_funds")).await.unwrap();
            store.no_more(seal, ONE, &word(1)).await.unwrap();
            if same_disk {
                boots.stop(seal).await;
            } else {
                boots.reset(seal, OTHER_DISK).await;
            }
            start(store, boots, seal, next).await;
            match what {
                "why" => store.leave_word(seal, next, Some("the card has ended")).await.unwrap(),
                "the last word" => store.no_more(seal, next, &word(3)).await.unwrap(),
                "a save" => {
                    let c = from_base(seal, B256::ZERO, "a", false);
                    assert_eq!(store.submit(&c, next, OWNER, now()).await.unwrap(), Submitted::Open(1));
                    let open = store.claim("w", now()).await.unwrap().unwrap();
                    settle(store, &open, &nothing_sent(3), now()).await;
                }
                _ => {}
            }
            boots.reset(seal, TWO).await;
            assert_eq!(lost(seal).await, says, "nobody heard that it runs, and it left {what}, same disk {same_disk}");
        }
    }

    let seal = running().await;
    boots.reset(seal, OTHER_DISK).await;
    start(store, boots, seal, next).await;
    boots.reset(seal, TWO).await;
    store.no_more(seal, next, &word(3)).await.unwrap();
    let says = "its word comes when it is closed, and nobody had heard that it ran";
    assert_eq!(lost(seal).await, told(NOT_SAVED_YET, Some(word(3))), "{says}");

    for knows in [false, true] {
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        if knows {
            assert!(store.may_save(seal, ONE).await.unwrap());
        } else {
            store.runs(seal, ONE).await.unwrap();
            store.no_more(seal, ONE, &word(1)).await.unwrap();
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

async fn why_it_was_lost(store: &dyn CommitStore, boots: &dyn Boots) {
    let t = now();
    let failed = || Outcome::Failed("it reverted".into());
    type Case = (&'static str, Vec<Outcome>, Option<&'static str>, &'static str);
    let cases: Vec<Case> = vec![
        ("nothing was handed in", vec![], None, NOT_SAVED_YET),
        ("it says why nothing could be", vec![], Some("no_funds"), "no_funds"),
        ("the newest one failed", vec![failed()], Some("x"), "it reverted"),
        ("the newest one failed after one that landed", vec![nothing_sent(3), failed()], None, "it reverted"),
        ("one failed before one that landed", vec![failed(), nothing_sent(3)], None, NOT_SAVED_YET),
        ("the newest one landed, and it says why more could not", vec![nothing_sent(3)], Some("x"), "x"),
        ("the newest one came too late", vec![Outcome::Stale], None, NOT_SAVED_YET),
    ];
    for (what, saves, left, says) in cases {
        let seal = boots.agent().await;
        start(store, boots, seal, ONE).await;
        store.runs(seal, ONE).await.unwrap();
        let (mut base, mut at) = (B256::ZERO, t);
        for (n, outcome) in saves.iter().enumerate() {
            at += secs(3600);
            let name = format!("v{n}");
            let open = take(store, &from_base(seal, base, &name, false), at).await;
            settle(store, &open, outcome, at).await;
            base = version(&name);
        }
        store.leave_word(seal, ONE, left).await.unwrap();
        store.no_more(seal, ONE, &word(1)).await.unwrap();
        boots.reset(seal, TWO).await;
        assert_eq!(store.lost_before(seal, TWO).await.unwrap(), told(says, Some(word(1))), "{what}");
    }

    let killed = [
        (nothing_sent(3), None),
        (Outcome::Stale, loss(CHANGED_MEANWHILE, None)),
        (failed(), told("it reverted", None)),
    ];
    for (outcome, says) in killed {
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

    for same_disk in [true, false] {
        let seal = boots.agent().await;
        start(store, boots, seal, ONE).await;
        let open = take(store, &from_base(seal, B256::ZERO, "a", false), t).await;
        if same_disk {
            boots.stop(seal).await;
        } else {
            boots.reset(seal, TWO).await;
        }
        settle(store, &open, &failed(), t).await;
        start(store, boots, seal, TWO).await;
        store.no_more(seal, TWO, &word(2)).await.unwrap();
        boots.reset(seal, OTHER_DISK).await;
        let why = if same_disk { "it reverted" } else { NOT_SAVED_YET };
        let says = store.lost_before(seal, OTHER_DISK).await.unwrap();
        assert_eq!(says, told(why, Some(word(2))), "a save of the same disk {same_disk} failed");
    }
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
    why_it_was_lost(store, boots).await;
    what_is_open_keeps_its_text(store, boots).await;
    what_a_save_goes_on_from_does_not_pile_up(store, boots).await;
    accounts_with_many_files(store, boots).await;
    one_that_gives_its_place_has_its_price(store, boots).await;
    what_nobody_needs_goes(store, boots).await;
    what_is_gone_comes_back_when_it_is_uploaded_again(store, boots).await;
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
                let said = word(rng.gen_range(1..4));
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
                assert_eq!(
                    pg_store.files_on_their_way(*seal).await.unwrap(),
                    mock.files_on_their_way(*seal).await.unwrap(),
                    "{}",
                    context()
                );
                assert_eq!(pg_store.needs_of(*seal).await.unwrap(), mock.needs_of(*seal).await.unwrap(), "{}", context());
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

#[derive(Default)]
struct Watched {
    done: Vec<(String, BTreeSet<&'static str>)>,
    seen: BTreeMap<&'static str, DateTime<Utc>>,
    marked: BTreeMap<&'static str, bool>,
}

impl Watched {
    fn names(&self, file: &str) -> bool {
        self.done.last().is_some_and(|(_, files)| files.contains(file))
    }

    fn ended(&mut self, done: bool, name: &str, files: &[&'static str], loose: &[&'static str], at: DateTime<Utc>) {
        let mut told: Vec<_> = loose.to_vec();
        if done {
            let last = self.done.last().map(|(_, files)| files.clone()).unwrap_or_default();
            let out_of_use = last.into_iter().filter(|f| !files.contains(f));
            self.seen.extend(out_of_use.map(|f| (f, at)));
            self.done.push((name.into(), files.iter().copied().collect()));
        } else {
            told.extend(files);
        }
        for file in told {
            if !self.marked.contains_key(file) && !self.names(file) {
                self.seen.insert(file, at);
            }
        }
    }

    fn newest_six(&self) -> Vec<&BTreeSet<&'static str>> {
        let mut names = BTreeSet::new();
        let newest = self.done.iter().rev().filter(|(name, _)| names.insert(name));
        newest.take(6).map(|(_, files)| files).collect()
    }

    fn may_go(&self, file: &str, needed: &[String], at: DateTime<Utc>) -> bool {
        let stays = |(name, files): &(String, BTreeSet<&str>)| needed.contains(name) && files.contains(file);
        !self.marked.contains_key(file)
            && !self.newest_six().iter().any(|files| files.contains(file))
            && !self.done.iter().any(stays)
            && self.seen.get(file).is_some_and(|seen| *seen <= at - hours(24))
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_and_the_mock_let_go_what_nobody_needs_and_nothing_else() {
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};
    const FILES: [&str; 9] = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let histories: u64 = std::env::var("HISTORIES").ok().and_then(|n| n.parse().ok()).unwrap_or(40);
    let first: u64 = std::env::var("FIRST").ok().and_then(|n| n.parse().ok()).unwrap_or(1);
    let pool = empty_db().await;
    let pg = PostgresCommitStore::new(pool.clone());
    let (mut went, mut refused, mut came_back) = (0, 0, 0);
    for seed in first..first + histories {
        for table in ["agent_commits", "agent_files"] {
            sqlx::query(&format!("DELETE FROM {table}")).execute(&pool).await.unwrap();
        }
        let mut rng = StdRng::seed_from_u64(seed);
        let mock = InMemoryCommitStore::new();
        let boots = Pg(pool.clone());
        let seal = boots.agent().await;
        boots.boot(seal, ONE).await;
        let some = |rng: &mut StdRng, of: &[&'static str], chance: f64| -> Vec<&'static str> {
            of.iter().copied().filter(|_| rng.gen_bool(chance)).collect()
        };
        let stores: [&dyn CommitStore; 2] = [pg.as_ref(), mock.as_ref()];
        let account = stored(seal, &["a"])[0].account.clone();
        let mut lists: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
        let mut watched = Watched::default();
        let mut open: Option<(String, Vec<&'static str>, Vec<&'static str>, i64, [OpenCommit; 2])> = None;
        let (mut t, mut history) = (now(), vec![]);
        for step in 0..80 {
            t += [secs(1), secs(600), hours(1), hours(7), hours(23), hours(24), hours(25)][rng.gen_range(0..7)];
            let what = rng.gen_range(0..12);
            history.push((step, what));
            let context = || format!("seed {seed}, {history:?}");
            match what {
                0..=5 if open.is_none() => {
                    let known: Vec<_> = lists.keys().cloned().collect();
                    let present = watched.done.last().map(|(name, _)| name.clone());
                    let name = match known.choose(&mut rng) {
                        _ if present.is_some() && rng.gen_bool(0.2) => present.unwrap(),
                        Some(known) if rng.gen_bool(0.25) => known.clone(),
                        _ => format!("v{step}"),
                    };
                    let files = lists.entry(name.clone()).or_insert_with(|| some(&mut rng, &FILES, 0.4)).clone();
                    let others: Vec<_> = FILES.into_iter().filter(|f| !files.contains(f)).collect();
                    let loose = some(&mut rng, &others, 0.15);
                    let gone: Vec<_> = watched.marked.iter().filter(|(_, gone)| **gone).map(|(f, _)| *f).collect();
                    let again = [some(&mut rng, &gone, 0.7), some(&mut rng, &FILES, 0.05)].concat();
                    let c = save(seal, &on_the_old_storage(&name), &files, &loose, &again);
                    let is_back = |f: &&str| watched.marked.get(*f) == Some(&true) && again.contains(f);
                    let blocked: Vec<_> = files.iter().copied().filter(|f| watched.marked.contains_key(f) && !is_back(f)).collect();
                    let said = pg.submit(&c, ONE, OWNER, t).await.unwrap();
                    assert_eq!(said, mock.submit(&c, ONE, OWNER, t).await.unwrap(), "{}", context());
                    let number = match said {
                        Submitted::TooSoon { .. } => continue,
                        Submitted::Gone(told) => {
                            let mut going: Vec<_> = blocked.iter().map(|f| Going { hash: hash(f), gone: watched.marked[f] }).collect();
                            going.sort_by_key(|g| g.hash);
                            assert!(!going.is_empty(), "{}", context());
                            assert_eq!(told, going, "{}", context());
                            refused += 1;
                            continue;
                        }
                        Submitted::Open(number) => number,
                        other => panic!("{other:?}: {}", context()),
                    };
                    assert_eq!(blocked, Vec::<&str>::new(), "{}", context());
                    let back: Vec<_> = files.iter().chain(&loose).copied().filter(|f| is_back(&f)).collect();
                    came_back += back.len();
                    watched.marked.retain(|f, _| !back.contains(f));
                    let claims = [pg.claim("w", t).await.unwrap().unwrap(), mock.claim("w", t).await.unwrap().unwrap()];
                    open = Some((name, files, loose, number, claims));
                }
                6 | 7 if open.is_some() => {
                    let (name, files, loose, number, claims) = open.take().unwrap();
                    let outcome = match rng.gen_range(0..5) {
                        0 => Outcome::Stale,
                        1 => Outcome::Failed("no".into()),
                        _ => nothing_sent(1),
                    };
                    for (store, claim) in stores.iter().zip(&claims) {
                        assert!(store.settle(seal, number, &claim.claim, &outcome, false, t).await.unwrap());
                    }
                    watched.ended(matches!(outcome, Outcome::Done { .. }), &name, &files, &loose, t);
                }
                8 | 9 => {
                    let Some((newest, _)) = watched.done.last().cloned() else { continue };
                    let of = |name: &str| version_of(&on_the_old_storage(name));
                    let is_there = rng.gen_bool(0.9);
                    let on_chain = if is_there { of(&newest) } else { of("elsewhere") };
                    let some_names = |rng: &mut StdRng| -> Vec<String> {
                        (0..rng.gen_range(0..3)).filter_map(|_| Some(watched.done.choose(rng)?.0.clone())).collect()
                    };
                    let (made_from, has_merged) = (some_names(&mut rng), some_names(&mut rng));
                    let needed = Needed {
                        versions: made_from.iter().map(|name| of(name)).collect(),
                        digests: has_merged.iter().map(|name| keccak256(hash(name))).collect(),
                    };
                    let names = [made_from, has_merged].concat();
                    let at_most = rng.gen_range(1..8);
                    let before = watched.marked.clone();
                    let waits = before.values().filter(|gone| !**gone).count();
                    let could: Vec<_> = FILES.into_iter().filter(|f| watched.may_go(f, &names, t)).collect();
                    let listed = pg.with_files_to_go(B256::ZERO, 1000, t).await.unwrap().contains(&seal);
                    assert_eq!(listed, mock.with_files_to_go(B256::ZERO, 1000, t).await.unwrap().contains(&seal), "{}", context());
                    assert!(listed || could.is_empty() && waits == 0, "{}", context());
                    let chosen = pg.choose_what_goes(seal, on_chain, &needed, at_most, t).await.unwrap();
                    assert_eq!(chosen, mock.choose_what_goes(seal, on_chain, &needed, at_most, t).await.unwrap(), "{}", context());
                    let name_of = |file: &AgentFile| FILES.into_iter().find(|f| hash(f) == file.hash).unwrap();
                    let new: Vec<_> = chosen.iter().map(name_of).filter(|f| !before.contains_key(f)).collect();
                    assert!(new.iter().all(|f| could.contains(f)), "{new:?} of {could:?}: {}", context());
                    let room = (at_most as usize).saturating_sub(waits);
                    let expected = if is_there && open.is_none() { could.len().min(room) } else { 0 };
                    assert_eq!(new.len(), expected, "{}", context());
                    let still: Vec<_> = before.iter().filter(|(_, gone)| !**gone).map(|(f, _)| *f).collect();
                    if still.len() < at_most as usize {
                        assert!(still.iter().all(|f| chosen.iter().map(name_of).any(|c| c == *f)), "{}", context());
                    }
                    went += new.len();
                    watched.marked.extend(new.into_iter().map(|f| (f, false)));
                    let kept = pg.kept_bytes(seal, on_chain, &needed).await.unwrap();
                    assert_eq!(kept, mock.kept_bytes(seal, on_chain, &needed).await.unwrap(), "{}", context());
                    let stays = |f: &&str| {
                        !watched.marked.contains_key(*f)
                            && (watched.newest_six().iter().any(|files| files.contains(*f))
                                || watched.done.iter().any(|(name, files)| names.contains(name) && files.contains(*f)))
                    };
                    let files: Vec<_> = FILES.into_iter().filter(stays).collect();
                    let bytes: u64 = stored(seal, &files).iter().map(|f| f.size).sum();
                    assert_eq!(kept, is_there.then_some(bytes), "{}", context());
                }
                10 | 11 => {
                    let file = *FILES.choose(&mut rng).unwrap();
                    let row = &stored(seal, &[file])[0];
                    let is_gone = rng.gen_bool(0.8);
                    for store in stores {
                        if is_gone {
                            store.is_gone(seal, row, t).await.unwrap();
                        } else {
                            store.stay(seal, std::slice::from_ref(row)).await.unwrap();
                        }
                    }
                    match watched.marked.get_mut(file) {
                        Some(gone) if is_gone => *gone = true,
                        Some(false) => drop(watched.marked.remove(file)),
                        _ => {}
                    }
                }
                _ => {}
            }
            for (name, files) in &lists {
                let version = version_of(&on_the_old_storage(name));
                let list = pg.files_of(seal, version).await.unwrap();
                assert_eq!(list, mock.files_of(seal, version).await.unwrap(), "{name}: {}", context());
                let was_done = watched.done.iter().any(|(done, _)| done == name);
                let is_open = open.as_ref().is_some_and(|(open, ..)| open == name);
                if was_done && !is_open {
                    let is_whole = !files.iter().any(|f| watched.marked.contains_key(f));
                    assert_eq!(list, is_whole.then(|| stored(seal, files)), "{name}: {}", context());
                }
            }
            let needs = pg.needs_of(seal).await.unwrap();
            assert_eq!(needs, mock.needs_of(seal).await.unwrap(), "{}", context());
            let merged: BTreeSet<_> = watched.done.iter().filter_map(|(name, _)| merged_by(name)).collect();
            assert_eq!(needs.map_or(vec![], |n| n.digests), Vec::from_iter(merged), "{}", context());
            assert_eq!(pg.held_bytes(&account).await.unwrap(), mock.held_bytes(&account).await.unwrap(), "{}", context());
            assert_eq!(pg.files_held(&account).await.unwrap(), mock.files_held(&account).await.unwrap(), "{}", context());
        }
    }
    println!("{histories} histories: {went} files went, {refused} saves refused, {came_back} files came back");
    assert!(histories < 40 || went > 100 && refused > 20 && came_back > 20);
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
    let counting = || async {
        let mut took = vec![];
        for _ in 0..9 {
            let start = std::time::Instant::now();
            store.held_with(OWN, &files(&[("new", 1)])).await.unwrap();
            store.files_held(OWN).await.unwrap();
            took.push(start.elapsed());
        }
        median(&took)
    };
    let before = counting().await;
    sqlx::query(
        r#"INSERT INTO agent_files (seal_id, account, hash, size, since, until, going, gone)
           SELECT $1, $2, sha256(n::text::bytea), 100, 1, 2, now(), now() FROM generate_series(1, 100000) n"#,
    )
    .bind(seal.as_slice())
    .bind(OWN)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("VACUUM ANALYZE agent_files").execute(&pool).await.unwrap();
    let after = counting().await;
    assert!(after < before * 4, "what is held took {before:?} to count, and {after:?} once 100,000 files were gone");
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
    let over = json!({"stored": {"memory/": [hash("a"), ""]}, "more": 1});
    match ask(json!({"over": over})).unwrap() {
        Handed::Question(q) => assert_eq!(q.over, Some(over)),
        other => panic!("{other:?}"),
    }
    let long = |n: usize| ask(json!({"over": {"x": "y".repeat(n - r#"{"x":""}"#.len())}}));
    assert!(long(LONGEST_LAST_WORD).is_ok());
    assert!(matches!(long(LONGEST_LAST_WORD + 1), Err(BadCommit::TooLarge(_))));
    for bad in [json!(true), json!([]), json!("{}")] {
        assert!(matches!(ask(json!({"over": bad})), Err(BadCommit::Malformed(_))), "{bad}");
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

fn memory(name: &str, upstream: Option<B256>) -> Vec<IntelligentData> {
    let mut entries = vec![entry(name), entry("framework")];
    entries[0].description = on_v2("memory/");
    if let Some(digest) = upstream {
        let description = json!({"role": "upstream", "upstream": {"source": "5", "digest": digest, "merge": "m"}});
        entries.push(IntelligentData { description: description.to_string(), data_hash: hash("record") });
    }
    entries
}

fn merged_by(name: &str) -> Option<B256> {
    let last = name.chars().last()?.to_digit(10)?;
    (last < 4).then(|| hash(&format!("upstream {last}")))
}

fn on_the_old_storage(name: &str) -> Vec<IntelligentData> {
    let mut entries = memory(name, merged_by(name));
    entries[0].description = "{\"role\":\"memory/\"}".into();
    entries[1].description = "{\"role\":\"framework\"}".into();
    entries
}

fn stored(seal: SealId, names: &[&str]) -> Vec<AgentFile> {
    let account = &seal.to_string()[..40];
    let mut files: Vec<_> = names
        .iter()
        .map(|f| AgentFile {
            account: account.into(),
            hash: hash(f),
            size: f.bytes().map(u64::from).sum(),
        })
        .collect();
    files.sort_by_key(|f| f.hash);
    files
}

fn save(seal: SealId, entries: &[IntelligentData], files: &[&str], loose: &[&str], again: &[&str]) -> AgentCommit {
    save_from(seal, B256::ZERO, entries, files, loose, again)
}

fn save_from(
    seal: SealId,
    base: B256,
    entries: &[IntelligentData],
    files: &[&str],
    loose: &[&str],
    again: &[&str],
) -> AgentCommit {
    let named = |files: &[&str]| {
        let files = stored(seal, files).into_iter();
        files.map(|f| json!({"account": f.account, "hash": f.hash, "size": f.size})).collect::<Vec<_>>()
    };
    let payload = json!({
        "v": 1, "seal_id": seal, "agent_id": "42", "base": base,
        "entries": entries.iter().map(|e| json!({"description": e.description, "hash": e.data_hash})).collect::<Vec<_>>(),
        "sealed_keys": entries.iter().map(|_| "0xaa").collect::<Vec<_>>(),
        "files": named(files),
        "loose": named(loose),
        "again": again.iter().map(|f| hash(f)).collect::<Vec<_>>(),
    });
    AgentCommit::parse(&payload.to_string()).unwrap()
}

fn remembers(seal: SealId, name: &str, loose: &[&str], again: &[&str]) -> AgentCommit {
    save(seal, &memory(name, None), &["framework", "skill", name], loose, again)
}

fn hours(n: i64) -> Duration {
    Duration::hours(n)
}

async fn goes(store: &dyn CommitStore, newest: &AgentCommit, needed: &Needed, at_most: i64, at: DateTime<Utc>) -> Vec<AgentFile> {
    store.choose_what_goes(newest.seal_id, newest.version(), needed, at_most, at).await.unwrap()
}

async fn eight_saves(store: &dyn CommitStore, seal: SealId, t: DateTime<Utc>) -> Vec<AgentCommit> {
    let mut saves = vec![];
    for n in 0..8 {
        let loose: &[&str] = if n == 0 { &["loose"] } else { &[] };
        saves.push(remembers(seal, &format!("m{}", n + 1), loose, &[]));
        done(store, &saves[n], t + hours(n as i64)).await;
    }
    saves
}

async fn what_nobody_needs_goes(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t, nobody) = (boots.agent().await, now(), Needed::default());
    boots.boot(seal, ONE).await;
    let saves = eight_saves(store, seal, t).await;
    let newest = &saves[7];
    let files = |names: &[&str]| stored(seal, names);
    let bytes = |names: &[&str]| stored(seal, names).iter().map(|f| f.size).sum::<u64>();
    let account = files(&["skill"])[0].account.clone();
    let first = Needed { versions: vec![saves[0].version()], digests: vec![] };
    let second = Needed { versions: vec![], digests: vec![keccak256(hash("m2"))] };
    let on_chain = newest.version();
    let last_six = ["framework", "skill", "m3", "m4", "m5", "m6", "m7", "m8"];
    let with = |more: &[&'static str]| [&last_six[..], more].concat();

    let day = t + hours(24) - secs(1);
    assert!(!store.with_files_to_go(B256::ZERO, 1000, day).await.unwrap().contains(&seal));
    assert_eq!(goes(store, newest, &nobody, 100, day).await, vec![], "nothing goes on the day it was last told");
    let day = day + secs(1);
    let listed = store.with_files_to_go(B256::ZERO, 1000, day).await.unwrap();
    assert!(listed.contains(&seal) && listed.is_sorted());
    assert!(!store.with_files_to_go(seal, 1000, day).await.unwrap().contains(&seal), "only those after it");
    assert_eq!(store.with_files_to_go(B256::ZERO, 1, day).await.unwrap(), listed[..1]);

    assert_eq!(store.kept_bytes(seal, on_chain, &nobody).await.unwrap(), Some(bytes(&last_six)));
    assert_eq!(store.kept_bytes(seal, on_chain, &first).await.unwrap(), Some(bytes(&with(&["m1"]))));
    assert_eq!(store.kept_bytes(seal, on_chain, &second).await.unwrap(), Some(bytes(&with(&["m2"]))));
    assert_eq!(store.kept_bytes(seal, saves[6].version(), &nobody).await.unwrap(), None);
    let later = t + hours(26);
    assert_eq!(goes(store, &saves[6], &nobody, 100, later).await, vec![], "the chain is not at its newest save");
    let more = take(store, &remembers(seal, "never", &[], &[]), t + hours(8)).await;
    assert_eq!(goes(store, newest, &nobody, 100, later).await, vec![], "a save is under way");
    settle(store, &more, &Outcome::Stale, t + hours(8)).await;

    assert_eq!(goes(store, newest, &nobody, 100, day).await, files(&["loose"]), "m1 went out of use an hour later");
    assert_eq!(goes(store, newest, &nobody, 1, later).await, files(&["loose"]), "it has not gone yet");
    assert_eq!(goes(store, newest, &first, 100, later).await, files(&["loose", "m2"]));
    store.stay(seal, &files(&["m2", "m3"])).await.unwrap();
    assert_eq!(goes(store, newest, &second, 100, later).await, files(&["loose", "m1"]));
    assert_eq!(goes(store, newest, &nobody, 100, later).await, files(&["loose", "m1", "m2"]));
    assert_eq!(store.files_of(seal, saves[1].version()).await.unwrap(), None, "one of its files is on its way out");
    assert_eq!(store.files_of(seal, saves[2].version()).await.unwrap(), Some(saves[2].files.clone()));
    assert_eq!(store.kept_bytes(seal, on_chain, &first).await.unwrap(), Some(bytes(&last_six)), "m1 cannot be kept any more");
    assert_eq!(store.held_bytes(&account).await.unwrap(), bytes(&with(&["loose", "m1", "m2", "never"])));
    for file in files(&["loose", "m1", "m2", "m3"]) {
        store.is_gone(seal, &file, later).await.unwrap();
    }
    let left = with(&["never"]);
    assert_eq!(store.held_bytes(&account).await.unwrap(), bytes(&left), "m3 was never marked");
    for n in 0..5 {
        done(store, newest, t + hours(10 + n)).await;
    }
    assert_eq!(store.files_held(&account).await.unwrap(), left.len() as u64);
    assert!(store.crowded(9).await.unwrap().contains(&(account.clone(), 9)));
    assert!(!store.crowded(10).await.unwrap().iter().any(|(of, _)| *of == account));
    assert_eq!(goes(store, newest, &nobody, 100, later).await, vec![]);
    assert!(!store.with_files_to_go(B256::ZERO, 1000, later).await.unwrap().contains(&seal));
    let year = t + hours(24 * 365);
    assert_eq!(goes(store, newest, &nobody, 100, year).await, files(&["never"]), "the present one and the five before it stay");
    store.stay(seal, &files(&["m1"])).await.unwrap();
    assert_eq!(store.files_of(seal, saves[0].version()).await.unwrap(), None, "what is gone does not come back by a word");
}

async fn what_is_gone_comes_back_when_it_is_uploaded_again(store: &dyn CommitStore, boots: &dyn Boots) {
    let (seal, t, nobody) = (boots.agent().await, now(), Needed::default());
    boots.boot(seal, ONE).await;
    let saves = eight_saves(store, seal, t).await;
    let files = |names: &[&str]| stored(seal, names);
    let refused = |gone: &[&str], going: &[&str]| {
        let told = files(&[gone, going].concat()).into_iter();
        Submitted::Gone(told.map(|f| Going { hash: f.hash, gone: gone.iter().any(|name| hash(name) == f.hash) }).collect())
    };
    let names = |loose: &[&str], again: &[&str]| save(seal, &memory("m2", None), &["framework", "m1", "m2"], loose, again);
    let at = t + hours(30);
    assert_eq!(goes(store, &saves[7], &nobody, 100, at).await, files(&["loose", "m1", "m2"]));
    let hand_in = |c: AgentCommit| async move { store.submit(&c, ONE, OWNER, at).await.unwrap() };
    assert_eq!(hand_in(names(&[], &[])).await, refused(&[], &["m1", "m2"]));
    assert_eq!(hand_in(names(&[], &["m1", "m2"])).await, refused(&[], &["m1", "m2"]), "what is there now may go still");
    for file in files(&["loose", "m1"]) {
        store.is_gone(seal, &file, at).await.unwrap();
    }
    assert_eq!(hand_in(names(&["loose"], &["m1"])).await, refused(&[], &["m2"]));
    store.is_gone(seal, &files(&["m2"])[0], at).await.unwrap();
    assert_eq!(hand_in(names(&["loose"], &[])).await, refused(&["m1", "m2"], &[]));
    assert_eq!(hand_in(names(&["loose"], &["m1"])).await, refused(&["m2"], &[]));
    let left = ["framework", "skill", "m3", "m4", "m5", "m6", "m7", "m8"];
    let bytes = files(&left).iter().map(|f| f.size).sum::<u64>();
    let account = files(&["m1"])[0].account.clone();
    assert_eq!(store.held_bytes(&account).await.unwrap(), bytes, "a save that was refused changes nothing");
    let tells = take(store, &save(seal, &memory("m8", None), &["framework", "m8"], &["m1"], &[]), at).await;
    settle(store, &tells, &Outcome::Failed("no".into()), at).await;
    assert_eq!(store.held_bytes(&account).await.unwrap(), bytes, "it is gone as long as nobody says that it is back");

    let open = take(store, &names(&["loose"], &["m1", "m2", "loose"]), at).await;
    assert_eq!(goes(store, &saves[7], &nobody, 100, at).await, vec![]);
    settle(store, &open, &Outcome::Failed("no".into()), at).await;
    assert_eq!(store.files_of(seal, saves[0].version()).await.unwrap(), Some(saves[0].files.clone()), "all of it is there again");
    let next = at + hours(24) - secs(1);
    assert_eq!(goes(store, &saves[7], &nobody, 100, next).await, vec![], "told less than a day ago");
    let told_again = take(store, &names(&[], &[]), next).await;
    settle(store, &told_again, &Outcome::Failed("no".into()), next).await;
    assert_eq!(goes(store, &saves[7], &nobody, 100, next + secs(1)).await, files(&["loose"]), "the others were told again");
    done(store, &names(&[], &[]), next + hours(1)).await;
    assert_eq!(goes(store, &names(&[], &[]), &nobody, 100, next + hours(100)).await, files(&["loose", "m3"]));
}

fn entry(name: &str) -> IntelligentData {
    IntelligentData {
        description: on_v2(name),
        data_hash: hash(name),
    }
}

struct Family {
    store: Arc<InMemoryCommitStore>,
    deployments: Arc<InMemoryDeploymentRepo>,
    chain: Arc<MockChain>,
    known: FilesOnChain,
}

impl Family {
    fn new() -> Self {
        let (store, chain) = (InMemoryCommitStore::new(), Arc::new(MockChain::new()));
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        chain.updates.head.store(1_000, std::sync::atomic::Ordering::SeqCst);
        let known = FilesOnChain {
            commits: store.clone(),
            chain: chain.clone(),
            deployments: deployments.clone(),
        };
        Self { store, deployments, chain, known }
    }

    fn agent(&self, n: u8, id: Option<u64>, from: Option<SealId>, age: Duration) -> SealId {
        let mut d = deployment_fixture(B256::repeat_byte(n));
        d.agent_id = id.map(U256::from);
        d.created_at = Utc::now() - age;
        d.clone_params = from.map(|source_seal_id| CloneRetryParams {
            source_seal_id,
            name: "c".into(),
            description: String::new(),
            image: None,
            authorization: Default::default(),
            owner_signer: None,
        });
        self.deployments.seed(d.clone());
        d.seal_id
    }

    fn shows(&self, id: u64, entries: Vec<IntelligentData>) {
        self.chain.idata_of.lock().unwrap().insert(U256::from(id), entries);
    }

    async fn stays(&self, agent: SealId) -> Result<Needed, String> {
        let (_, mut needed) = self.known.what_stays(agent).await.map_err(|e| e.to_string())?;
        needed.versions.sort();
        needed.versions.dedup();
        needed.digests.sort();
        Ok(needed)
    }
}

fn version_with(name: &str, upstream: Option<B256>) -> B256 {
    version_of(&memory(name, upstream))
}

fn needed(versions: &[B256], digests: &[B256]) -> Result<Needed, String> {
    let mut needed = Needed { versions: versions.to_vec(), digests: digests.to_vec() };
    needed.versions.sort();
    needed.digests.sort();
    Ok(needed)
}

#[tokio::test]
async fn what_the_clones_of_an_agent_need_stays() {
    let (f, young, old) = (Family::new(), hours(1), hours(24 * 8));
    let source = f.agent(1, Some(1), None, old);
    let from = |seal, base, name, upstream| save_from(seal, base, &memory(name, upstream), &[name, "framework"], &[], &[]);
    for name in ["s1", "s2", "s3"] {
        done(f.store.as_ref(), &from(source, B256::ZERO, name, None), now()).await;
    }
    f.shows(1, memory("s3", None));
    assert_eq!(f.known.what_stays(source).await.unwrap().0, version_with("s3", None));
    assert_eq!(f.stays(source).await, needed(&[], &[]));

    let clone = f.agent(2, None, Some(source), young);
    assert!(f.stays(source).await.unwrap_err().contains("not minted yet"));
    assert!(f.known.kept_bytes(source).await.is_err());
    f.agent(2, None, Some(source), old);
    assert_eq!(f.stays(source).await, needed(&[], &[]), "it never came to be");
    f.agent(2, Some(2), Some(source), young);
    f.shows(2, vec![]);
    assert!(f.stays(source).await.is_err(), "a node that has not seen its mint");
    f.shows(2, vec![IntelligentData { description: "{\"role\":\"memory/\"}".into(), data_hash: hash("s1") }]);
    assert_eq!(f.stays(source).await, needed(&[], &[]), "its data is on the old storage");
    f.shows(2, memory("s1", None));
    assert_eq!(f.stays(source).await, needed(&[version_with("s1", None)], &[]), "it reads what it was made from");
    let kept: u64 = stored(source, &["framework", "s1", "s2", "s3"]).iter().map(|f| f.size).sum();
    assert_eq!(f.known.kept_bytes(source).await.unwrap(), kept);

    let grandchild = f.agent(3, Some(3), Some(clone), young);
    f.shows(3, memory("s1", None));
    assert_eq!(f.stays(source).await, needed(&[version_with("s1", None)], &[]), "what it has came through the clone");
    assert_eq!(f.stays(clone).await, needed(&[], &[]), "its own clone reads from the source");
    f.shows(3, memory("s9", None));
    assert_eq!(f.stays(clone).await.unwrap_err(), "nobody knows where the data of a clone of it is");

    done(f.store.as_ref(), &from(clone, version_with("s1", None), "c1", None), now()).await;
    f.shows(2, memory("c1", None));
    f.shows(3, memory("c1", None));
    assert_eq!(f.stays(source).await, needed(&[version_with("s1", None)], &[]), "the base of its next merge");
    assert_eq!(f.stays(clone).await, needed(&[version_with("c1", None)], &[]));
    let (second, third) = (keccak256(hash("s2")), keccak256(hash("s3")));
    done(f.store.as_ref(), &from(clone, version_with("c1", None), "c2", Some(second)), now()).await;
    done(f.store.as_ref(), &from(clone, version_with("c2", Some(second)), "c3", Some(second)), now()).await;
    done(f.store.as_ref(), &from(clone, version_with("c3", Some(second)), "c4", Some(third)), now()).await;
    let all = needed(&[version_with("s1", None)], &[second, third]);
    assert_eq!(f.stays(source).await, all, "every version it has merged");
    done(f.store.as_ref(), &from(grandchild, version_with("c1", None), "g1", None), now()).await;
    assert_eq!(f.stays(source).await, all);
    assert_eq!(f.stays(clone).await, needed(&[version_with("c1", None)], &[]));
    assert_eq!(f.stays(grandchild).await, needed(&[], &[]));
    let fourth = B256::repeat_byte(4);
    f.deployments.note_merging(clone, fourth).await.unwrap();
    let while_it_merges = needed(&[version_with("s1", None)], &[second, third, fourth]);
    assert_eq!(f.stays(source).await, while_it_merges, "a merge can wait for the owner for days");
    assert_eq!(f.stays(grandchild).await, needed(&[], &[]));
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_knows_the_clones_of_an_agent() {
    let pool = empty_db().await;
    let repo = PostgresDeploymentRepo::new(pool.clone());
    let mock = InMemoryDeploymentRepo::new();
    let [source, one, two, other] = [(); 4].map(|_| B256::from(rand::random::<[u8; 32]>()));
    let id = U256::from(rand::random::<u64>());
    for (seal, from, id) in [(source, None, None), (one, Some(source), Some(id)), (two, Some(source), None), (other, Some(one), None)] {
        let mut d = deployment_fixture(seal);
        d.agent_id = id;
        d.created_at = now();
        d.clone_params = from.map(|source_seal_id| CloneRetryParams {
            source_seal_id,
            name: "c".into(),
            description: String::new(),
            image: None,
            authorization: Default::default(),
            owner_signer: None,
        });
        mock.seed(d.clone());
        repo.insert(&d).await.unwrap();
        if let Some(id) = id {
            sqlx::query("UPDATE deployments SET agent_id = $2 WHERE seal_id = $1").bind(seal.as_slice()).bind(id.to_string()).execute(&pool).await.unwrap();
        }
    }
    for repo in [repo.as_ref() as &dyn DeploymentRepo, &mock] {
        repo.note_merging(one, hash("then")).await.unwrap();
        repo.note_merging(one, hash("now")).await.unwrap();
    }
    assert_eq!(repo.clones_of(source).await.unwrap().iter().filter_map(|c| c.merging).collect::<Vec<_>>(), [hash("now")]);
    for (of, clones) in [(source, 2), (one, 1), (two, 0)] {
        let known = repo.clones_of(of).await.unwrap();
        assert_eq!(known.len(), clones);
        let seen = |list: Vec<attestor_shared::types::CloneOf>| list.into_iter().map(|c| (c.seal_id, c.agent_id, c.merging)).collect::<Vec<_>>();
        assert!(known.iter().all(|c| (c.created_at - now()).num_seconds().abs() < 60));
        assert_eq!(seen(known), seen(mock.clones_of(of).await.unwrap()));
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
    let moves = commit(source, &["a4"], &[("a4", 4), ("k", 3)]);
    let open = take(store.as_ref(), &moves, now()).await;
    assert_eq!(known.current_files(source).await.unwrap(), moves.files, "its move there is on its way");
    settle(store.as_ref(), &open, &Outcome::Failed("no".into()), now()).await;
    assert_eq!(known.current_files(source).await.unwrap(), vec![], "it did not get there");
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
    assert_eq!(known.held_bytes(OWN).await.unwrap(), 19);
    assert_eq!(version_of(&[entry("a1")]), own.version());
}
