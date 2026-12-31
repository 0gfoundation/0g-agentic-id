use super::tests::{hash, world, World, BOOT};
use super::*;
use alloy::primitives::{Address, B256, U256};
use attestor_shared::agent_storage::mocks::StorageCall;
use attestor_shared::agent_storage::{AgentFile, AgentFiles, CleanUpKey, StorageError};
use attestor_shared::commits::{version_of, AgentCommit, Outcome, Submitted};
use attestor_shared::mocks::deployment_fixture;
use attestor_shared::types::CloneRetryParams;
use attestor_shared::IntelligentData;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use serde_json::json;
use std::collections::BTreeSet;

type Stored = BTreeSet<(String, B256)>;

#[derive(Clone)]
struct Role {
    name: &'static str,
    entry: B256,
    children: Vec<B256>,
}

#[derive(Clone)]
struct Version {
    account: String,
    roles: Vec<Role>,
    record: Option<B256>,
}

impl Version {
    fn entries(&self) -> Vec<IntelligentData> {
        let on_v2 = json!({"storage": "0g-storage-v2"});
        let roles = self.roles.iter().map(|r| IntelligentData {
            description: json!({"role": r.name, "storage_ptr": on_v2}).to_string(),
            data_hash: r.entry,
        });
        let record = self.record.iter().map(|record| IntelligentData {
            description: json!({"role": "upstream", "storage_ptr": on_v2}).to_string(),
            data_hash: *record,
        });
        roles.chain(record).collect()
    }

    fn id(&self) -> B256 {
        version_of(&self.entries())
    }

    fn files(&self) -> Stored {
        let all = self.roles.iter().flat_map(|r| [vec![r.entry], r.children.clone()].concat());
        all.chain(self.record).map(|h| (self.account.clone(), h)).collect()
    }

    fn merged(&self) -> Stored {
        let mut merged = self.clone();
        merged.roles.retain(|r| r.name != "framework");
        merged.record = None;
        merged.files()
    }
}

struct Life {
    seal: SealId,
    account: String,
    from: Option<usize>,
    mints_at: tokio::time::Instant,
    minted: bool,
    present: Version,
    past: Vec<Version>,
    base: Option<Version>,
    deferred: Vec<Version>,
    merging: Option<(Version, tokio::time::Instant)>,
    ever: Vec<Version>,
    untold: Stored,
}

impl Life {
    fn saves(&self) -> bool {
        self.present.account == self.account
    }

    fn reads(&self) -> Vec<(&'static str, Stored)> {
        let mut reads = vec![("a start", self.present.files())];
        reads.extend(self.base.iter().map(|v| ("the base of a merge", v.merged())));
        reads.extend(self.deferred.iter().map(|v| ("the base of what a merge has deferred", v.merged())));
        reads.extend(self.merging.iter().map(|(v, _)| ("the base after the merge under way", v.merged())));
        reads
    }
}

struct Family {
    w: World,
    rng: StdRng,
    lives: Vec<Life>,
    there: Stored,
    names: u64,
    told: usize,
    log: Vec<String>,
    refused: usize,
    merges: usize,
}

impl Family {
    fn new(seed: u64) -> Self {
        let mut f = Family {
            w: world(),
            rng: StdRng::seed_from_u64(seed),
            lives: vec![],
            there: Stored::new(),
            names: 0,
            told: 0,
            log: vec![format!("seed {seed}")],
            refused: 0,
            merges: 0,
        };
        let present = Version {
            account: "account 1".into(),
            roles: ["framework", "memory/", "skills/"]
                .map(|name| Role { name, entry: B256::ZERO, children: vec![] })
                .to_vec(),
            record: None,
        };
        f.born(None, present, Duration::ZERO);
        for at in 0..3 {
            f.lives[0].present.roles[at].entry = f.new_file(0);
        }
        f
    }

    fn new_file(&mut self, i: usize) -> B256 {
        self.names += 1;
        let file = hash(&format!("{} {}", self.names, self.rng.gen::<u32>()));
        self.stores(i, file);
        file
    }

    fn stores(&mut self, i: usize, file: B256) {
        let stored = (self.lives[i].account.clone(), file);
        self.there.insert(stored.clone());
        self.lives[i].untold.insert(stored);
    }

    fn born(&mut self, from: Option<usize>, present: Version, after: Duration) {
        let n = self.lives.len() as u16 + 1;
        let seal = SealId::from(U256::from(n));
        let account = format!("account {n}");
        let key = CleanUpKey { account: account.clone(), private_key: [7; 32] };
        self.w.storage.cleaners.lock().unwrap().insert(seal, key);
        self.lives.push(Life {
            seal,
            account,
            from,
            mints_at: tokio::time::Instant::now() + after,
            minted: false,
            base: from.map(|_| present.clone()),
            ever: from.map(|_| present.clone()).into_iter().collect(),
            present,
            past: vec![],
            deferred: vec![],
            merging: None,
            untold: Stored::new(),
        });
        self.seed_row(n as usize - 1, clock::now());
        self.uses(n as usize - 1, self.lives[n as usize - 1].present.id());
        self.mint(n as usize - 1);
    }

    fn uses(&self, i: usize, version: B256) {
        self.w.deployments.source_versions.lock().unwrap().entry(self.lives[i].seal).or_default().insert(version);
    }

    fn seed_row(&self, i: usize, created_at: chrono::DateTime<chrono::Utc>) {
        let life = &self.lives[i];
        let mut d = deployment_fixture(life.seal);
        d.agent_id = life.minted.then(|| U256::from(i + 1));
        d.created_at = created_at;
        d.clone_params = life.from.map(|from| CloneRetryParams {
            source_seal_id: self.lives[from].seal,
            name: String::new(),
            description: String::new(),
            image: None,
            authorization: Default::default(),
            owner_signer: None,
        });
        self.w.deployments.seed(d);
    }

    fn mint(&mut self, i: usize) {
        if self.lives[i].minted || tokio::time::Instant::now() < self.lives[i].mints_at {
            return;
        }
        self.lives[i].minted = true;
        self.log.push(format!("{i} is minted"));
        self.seed_row(i, clock::now());
        self.on_chain(i);
    }

    fn on_chain(&self, i: usize) {
        let entries = self.lives[i].present.entries();
        self.w.chain.idata_of.lock().unwrap().insert(U256::from(i + 1), entries);
    }

    fn changed(&mut self, i: usize) -> Version {
        let account = self.lives[i].account.clone();
        let mut next = self.lives[i].present.clone();
        if !self.lives[i].saves() {
            next.files().into_iter().for_each(|(_, file)| self.stores(i, file));
        }
        next.account = account;
        for at in 0..next.roles.len() {
            if at == 0 && self.lives[i].saves() || self.rng.gen_bool(0.4) {
                continue;
            }
            if let Some(before) = self.lives[i].past.choose(&mut self.rng).filter(|_| self.names % 5 == 0) {
                next.roles[at] = before.roles[at].clone();
                continue;
            }
            let mut children = next.roles[at].children.clone();
            children.retain(|_| self.rng.gen_bool(0.7));
            for _ in 0..self.rng.gen_range(0..3) {
                children.push(self.new_file(i));
            }
            next.roles[at] = Role { entry: self.new_file(i), children, ..next.roles[at].clone() };
        }
        next
    }

    async fn hand_in(&mut self, i: usize, mut next: Version) -> bool {
        let seal = self.lives[i].seal;
        for _ in 0..3 {
            let files: Vec<_> = next.files().into_iter().collect();
            let entries = next.entries();
            let list = |files: &[(String, B256)]| {
                files.iter().map(|(account, h)| json!({"account": account, "hash": h, "size": 1})).collect::<Vec<_>>()
            };
            let loose: Vec<_> = self.lives[i].untold.iter().filter(|f| !files.contains(f)).cloned().collect();
            let payload = json!({
                "v": 1, "seal_id": seal, "agent_id": (i + 1).to_string(),
                "base": self.lives[i].present.id(),
                "entries": entries.iter().map(|e| json!({"description": e.description, "hash": e.data_hash})).collect::<Vec<_>>(),
                "sealed_keys": entries.iter().map(|_| "0xaa").collect::<Vec<_>>(),
                "files": list(&files),
                "loose": list(&loose),
            });
            let commit = AgentCommit::parse(&payload.to_string()).unwrap();
            match self.w.store.submit(&commit, BOOT, Address::ZERO, clock::now()).await.unwrap() {
                Submitted::Open(_) => {
                    self.lives[i].untold.clear();
                    break;
                }
                Submitted::Gone(told) => {
                    self.refused += 1;
                    let told: BTreeSet<_> = told.into_iter().map(|g| g.mark.hash).collect();
                    for at in 0..next.roles.len() {
                        let mut role = next.roles[at].clone();
                        if role.children.iter().chain([&role.entry]).any(|h| told.contains(h)) {
                            role.children.iter_mut().filter(|h| told.contains(*h)).for_each(|h| *h = self.new_file(i));
                            role.entry = self.new_file(i);
                        }
                        next.roles[at] = role;
                    }
                }
                _ => return false,
            }
        }
        let open = self.w.store.claim("w", clock::now()).await.unwrap().unwrap();
        assert_eq!(open.commit.seal_id, seal);
        let outcome = match self.rng.gen_range(0..10) {
            0 => Outcome::Stale,
            1 => Outcome::Failed("no".into()),
            _ => Outcome::Done { tx_hash: None, block: 1 },
        };
        let done = matches!(outcome, Outcome::Done { .. });
        assert!(self.w.store.settle(seal, open.number, &open.claim, &outcome, false, clock::now()).await.unwrap());
        self.log.push(format!("{i} saves: {done}"));
        if done {
            let life = &mut self.lives[i];
            life.past.push(next.clone());
            life.present = next;
            self.on_chain(i);
        }
        done
    }

    async fn merge(&mut self, i: usize) {
        let now = tokio::time::Instant::now();
        let Some(from) = self.lives[i].from.filter(|from| self.lives[*from].minted) else { return };
        match self.lives[i].merging.clone() {
            None => {
                let theirs = self.lives[from].present.clone();
                self.uses(i, theirs.id());
                let waits = Duration::from_secs(3600 * [0, 1, 30, 100, 250][self.rng.gen_range(0..5)]);
                self.log.push(format!("{i} begins to merge from {from}, for {} h", waits.as_secs() / 3600));
                self.lives[i].ever.push(theirs.clone());
                self.lives[i].merging = Some((theirs, now + waits));
            }
            Some((theirs, until)) if now >= until => {
                let mut next = self.changed(i);
                next.record = Some(self.new_file(i));
                if self.hand_in(i, next).await {
                    let defers = self.rng.gen_bool(0.4);
                    self.log.push(format!("{i} has merged, and defers {defers}"));
                    let life = &mut self.lives[i];
                    let before = life.base.replace(theirs);
                    if defers {
                        life.deferred.extend(before);
                    } else {
                        life.deferred.clear();
                    }
                    life.merging = None;
                    self.merges += 1;
                }
            }
            Some(_) => {}
        }
    }

    async fn clean(&mut self, storage: &str) -> Cleaned {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let accounts = self.lives.iter().map(|l| (l.account.clone(), "no_funds".to_string()));
        *self.w.storage.not_served.lock().unwrap() = accounts.filter(|_| storage == "not served").collect();
        if storage == "no answer" {
            self.w.storage.refuse("delete_file", StorageError::Unavailable("no answer".into()));
        }
        let cleaned = self.w.pass().await;
        self.w.storage.allow("delete_file");
        for call in self.w.storage.calls().into_iter().skip(self.told) {
            self.told += 1;
            let StorageCall::DeleteFile(account, hash) = call else { continue };
            if storage == "well" || storage == "no answer" && self.rng.gen_bool(0.5) {
                self.there.remove(&(account, hash));
            }
        }
        self.log.push(format!("{storage}: {cleaned:?}"));
        cleaned
    }

    async fn everybody_finds_what_they_read(&self) {
        for (i, life) in self.lives.iter().enumerate() {
            for (what, files) in life.reads() {
                let missing: Vec<_> = files.difference(&self.there).collect();
                assert!(missing.is_empty(), "{what} of {i} misses {missing:?}\n{:#?}", self.log);
            }
            if life.minted {
                let told = self.w.files.current_files(life.seal).await;
                let told = told.unwrap_or_else(|e| panic!("{i}: {e}\n{:#?}", self.log));
                let told: Stored = told.into_iter().map(|f: AgentFile| (f.account, f.hash)).collect();
                assert!(told.is_subset(&self.there), "a start of {i} misses files\n{:#?}", self.log);
                let hashes = |files: &Stored| files.iter().map(|(_, h)| *h).collect::<BTreeSet<_>>();
                assert_eq!(hashes(&told), hashes(&life.present.files()), "{i}: {:#?}", self.log);
            }
        }
    }

    fn nothing_else_is_left(&self) {
        let mut needed = Stored::new();
        let ever = || self.lives.iter().flat_map(|l| &l.ever);
        let used: Vec<_> = ever().map(Version::id).collect();
        for life in &self.lives {
            let used = life.past.iter().filter(|v| used.contains(&v.id()));
            needed.extend(used.flat_map(Version::files));
            let mut versions: Vec<B256> = vec![];
            for v in life.past.iter().rev() {
                let version = v.id();
                if !versions.contains(&version) && versions.len() < 6 {
                    versions.push(version);
                }
                if versions.contains(&version) {
                    needed.extend(v.files());
                }
            }
            needed.extend(life.present.files());
            needed.extend(life.ever.iter().flat_map(Version::files));
        }
        let left: Vec<_> = self.there.iter().filter(|(account, _)| self.lives.iter().any(|l| l.saves() && l.account == *account)).filter(|f| !needed.contains(f)).collect();
        assert!(left.is_empty(), "{} files stay for nobody: {:?}\n{:#?}", left.len(), left.first(), self.log);
    }
}

#[tokio::test(start_paused = true)]
async fn whoever_reads_an_agents_files_finds_them() {
    let histories: u64 = std::env::var("HISTORIES").ok().and_then(|n| n.parse().ok()).unwrap_or(60);
    let first: u64 = std::env::var("FIRST").ok().and_then(|n| n.parse().ok()).unwrap_or(1);
    let (mut files, mut refused, mut merges, mut clones) = (0, 0, 0, 0);
    for seed in first..first + histories {
        let mut f = Family::new(seed);
        let first = f.changed(0);
        while !f.hand_in(0, first.clone()).await {}
        for _ in 0..160 {
            let pause = [60, 600, 3600, 5 * 3600, 20 * 3600, 30 * 3600, 72 * 3600][f.rng.gen_range(0..7)];
            tokio::time::sleep(Duration::from_secs(pause)).await;
            (0..f.lives.len()).for_each(|i| f.mint(i));
            let i = f.rng.gen_range(0..f.lives.len());
            let what = f.rng.gen_range(0..10);
            match what {
                0..=3 if f.lives[i].minted => {
                    let i = if f.rng.gen_bool(0.5) { 0 } else { i };
                    let next = f.changed(i);
                    f.hand_in(i, next).await;
                }
                4 if f.lives[i].minted && f.lives.len() < 8 => {
                    let after = Duration::from_secs(60 * [1, 5, 60, 1500, 9000][f.rng.gen_range(0..5)]);
                    f.log.push(format!("{i} is cloned, minted in {} min", after.as_secs() / 60));
                    let present = f.lives[i].present.clone();
                    f.born(Some(i), present, after);
                }
                5 | 6 if f.lives[i].minted => f.merge(i).await,
                7..=9 => {
                    let storage = ["well", "well", "no answer", "not served"][f.rng.gen_range(0..4)];
                    files += f.clean(storage).await.files;
                }
                _ => {}
            }
            f.everybody_finds_what_they_read().await;
        }
        for i in 0..f.lives.len() {
            f.lives[i].mints_at = tokio::time::Instant::now();
            f.mint(i);
        }
        tokio::time::sleep(Duration::from_secs(40 * 24 * 3600)).await;
        while f.clean("well").await.files > 0 {}
        f.everybody_finds_what_they_read().await;
        f.nothing_else_is_left();
        refused += f.refused;
        merges += f.merges;
        clones += f.lives.len() - 1;
    }
    println!("{histories} families: {clones} clones, {merges} merges, {files} files deleted, {refused} saves refused");
    assert!(histories < 60 || clones > 100 && merges > 100 && files > 1_000 && refused > 20);
}
