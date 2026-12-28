use crate::agent_storage::{AgentFile, AgentFiles};
use crate::clock;
use crate::repo::deployment_tx;
use crate::traits::{ChainClient, DeploymentRepo, SentUpdate};
use crate::types::{AgentId, CloneOf, IntelligentData, SealId};
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub const MAX_ENTRIES: usize = 32;
pub const MAX_DESCRIPTION: usize = 4096;
pub const MAX_SEALED_KEY: usize = 2048;
pub const MAX_FILES: usize = 25_000;
pub const MAX_FILE: u64 = 1 << 30;
pub const AT_ONCE: i32 = 10;
pub const LAST_ONES_AHEAD: i32 = 10;
pub const THEN_EVERY_SECS: i64 = 7 * 60;
pub const GAS_OF_A_SAVE: u64 = 750_000;
pub const SAVES_A_DAY: i64 = 2_000;
pub const DAY_IS_FULL_SECS: i64 = 15 * 60;
pub const FOR_NOTHING_SECS: i64 = 30;
pub const KEPT_TEXTS: i64 = 10;
pub const MOST_FILES_HELD: u64 = 100_000;
pub const REVERTS: i32 = 3;
pub const MOST_BASES: usize = 32;
pub const LONGEST_LAST_WORD: usize = 8_000;
pub const MAX_CALL: usize = 100_000;
pub const CLAIM_LOST_AFTER_SECS: i64 = 60;
pub const KEEP_UNDONE_DAYS: i64 = 7;
pub const CLOSED_BOOT_SAVES_SECS: i64 = 60;
pub const LAST_SAVE_WITHIN_SECS: i64 = 20;
pub const LONGEST_WORDS: usize = 300;
pub const STORAGE_V2: &str = "0g-storage-v2";
const CLONES_OF_CLONES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCommit {
    pub seal_id: SealId,
    pub agent_id: AgentId,
    pub base: B256,
    pub entries: Vec<IntelligentData>,
    pub sealed_keys: Vec<Bytes>,
    pub files: Vec<AgentFile>,
    pub loose: Vec<AgentFile>,
    pub again: Vec<B256>,
    pub last: bool,
    pub block: u64,
    payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub seal_id: SealId,
    pub agent_id: AgentId,
    pub last: bool,
    pub over: Option<Value>,
    pub left: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handed {
    Commit(Box<AgentCommit>),
    Question(Question),
}

impl Handed {
    pub fn parse(payload: &str) -> Result<Self, BadCommit> {
        #[derive(Deserialize)]
        struct Wire {
            v: u32,
            seal_id: SealId,
            agent_id: String,
            #[serde(default)]
            ask: bool,
            #[serde(default)]
            last: bool,
            over: Option<Value>,
            #[serde(default)]
            left: String,
        }
        let wire: Wire = serde_json::from_str(payload)
            .map_err(|e| BadCommit::Malformed(format!("the commit cannot be read: {e}")))?;
        if !wire.ask {
            return AgentCommit::parse(payload).map(|c| Self::Commit(Box::new(c)));
        }
        if wire.v != 1 {
            return Err(unknown_version(wire.v));
        }
        if wire.over.iter().any(|w| !w.is_object()) {
            return Err(BadCommit::Malformed("the last word is an object".into()));
        }
        if wire.over.iter().any(|w| w.to_string().len() > LONGEST_LAST_WORD) {
            return Err(BadCommit::TooLarge("the last word is too long".into()));
        }
        Ok(Self::Question(Question {
            seal_id: wire.seal_id,
            agent_id: agent_id(&wire.agent_id)?,
            last: wire.last,
            over: wire.over,
            left: (!wire.left.is_empty())
                .then(|| wire.left.chars().take(LONGEST_WORDS).collect()),
        }))
    }

    pub fn seal_id(&self) -> SealId {
        match self {
            Self::Commit(c) => c.seal_id,
            Self::Question(q) => q.seal_id,
        }
    }

    pub fn agent_id(&self) -> AgentId {
        match self {
            Self::Commit(c) => c.agent_id,
            Self::Question(q) => q.agent_id,
        }
    }

    pub fn last(&self) -> bool {
        match self {
            Self::Commit(c) => c.last,
            Self::Question(q) => q.last,
        }
    }
}

fn unknown_version(v: u32) -> BadCommit {
    BadCommit::Malformed(format!("commit version {v}, this attestor takes 1"))
}

fn agent_id(text: &str) -> Result<AgentId, BadCommit> {
    U256::from_str_radix(text, 10)
        .ok()
        .filter(|id| id.to_string() == text)
        .ok_or_else(|| BadCommit::Malformed("agent_id is not a decimal number".into()))
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BadCommit {
    #[error("the commit names no list of files")]
    FilesMissing,
    #[error("{0}")]
    Malformed(String),
    #[error("{0}")]
    TooLarge(String),
}

impl BadCommit {
    pub fn code(&self) -> &'static str {
        match self {
            Self::FilesMissing => "files_missing",
            Self::Malformed(_) => "malformed_commit",
            Self::TooLarge(_) => "commit_too_large",
        }
    }
}

impl AgentCommit {
    pub fn parse(payload: &str) -> Result<Self, BadCommit> {
        #[derive(Deserialize)]
        struct Entry {
            description: String,
            hash: B256,
        }
        #[derive(Deserialize)]
        struct File {
            account: String,
            hash: B256,
            size: u64,
        }
        #[derive(Deserialize)]
        struct Wire {
            v: u32,
            seal_id: SealId,
            agent_id: String,
            base: B256,
            entries: Vec<Entry>,
            sealed_keys: Vec<Bytes>,
            files: Option<Vec<File>>,
            #[serde(default)]
            loose: Vec<File>,
            #[serde(default)]
            again: Vec<B256>,
            #[serde(default)]
            last: bool,
            #[serde(default)]
            block: u64,
        }
        fn listed(files: Vec<File>) -> Vec<AgentFile> {
            in_order(
                files
                    .into_iter()
                    .map(|f| AgentFile {
                        account: f.account,
                        hash: f.hash,
                        size: f.size,
                    })
                    .collect(),
            )
        }
        let bad = |what: &str| BadCommit::Malformed(what.to_string());
        let wire: Wire = serde_json::from_str(payload)
            .map_err(|e| BadCommit::Malformed(format!("the commit cannot be read: {e}")))?;
        if wire.v != 1 {
            return Err(unknown_version(wire.v));
        }
        let agent_id = agent_id(&wire.agent_id)?;
        let files = wire.files.ok_or(BadCommit::FilesMissing)?;
        if wire.entries.is_empty() {
            return Err(bad("a commit without entries"));
        }
        if wire.entries.len() != wire.sealed_keys.len() {
            return Err(bad("entries and sealed_keys differ in number"));
        }
        if wire.entries.len() > MAX_ENTRIES
            || files.len() + wire.loose.len() > MAX_FILES
            || wire.entries.iter().any(|e| e.description.len() > MAX_DESCRIPTION)
            || wire.sealed_keys.iter().any(|k| k.len() > MAX_SEALED_KEY)
            || wire.entries.iter().map(|e| e.description.len()).sum::<usize>()
                + wire.sealed_keys.iter().map(|k| k.len()).sum::<usize>()
                > MAX_CALL
        {
            return Err(BadCommit::TooLarge("more than a commit may hold".into()));
        }
        if wire.sealed_keys.iter().any(|k| k.is_empty()) {
            return Err(bad("an entry without a key"));
        }
        let mut seen = HashSet::new();
        for file in files.iter().chain(&wire.loose) {
            if file.account.is_empty() || file.account.len() > 64 || file.size > MAX_FILE {
                return Err(bad("a file without an account or a size"));
            }
            if !seen.insert((&file.account, file.hash)) {
                return Err(bad("a file named twice"));
            }
        }
        for entry in &wire.entries {
            if is_on_v2(&entry.description) && !files.iter().any(|f| f.hash == entry.hash) {
                return Err(BadCommit::FilesMissing);
            }
        }
        Ok(Self {
            seal_id: wire.seal_id,
            agent_id,
            base: wire.base,
            entries: wire
                .entries
                .into_iter()
                .map(|e| IntelligentData {
                    description: e.description,
                    data_hash: e.hash,
                })
                .collect(),
            sealed_keys: wire.sealed_keys,
            files: listed(files),
            loose: listed(wire.loose),
            again: wire.again,
            last: wire.last,
            block: wire.block,
            payload: payload.to_string(),
        })
    }

    pub fn version(&self) -> B256 {
        version_of(&self.entries)
    }

    pub fn payload_hash(&self) -> B256 {
        keccak256(self.payload.as_bytes())
    }

    fn uploaded(&self) -> Vec<AgentFile> {
        self.files.iter().chain(&self.loose).cloned().collect()
    }
}

pub fn version_of(entries: &[IntelligentData]) -> B256 {
    keccak256(entries.iter().flat_map(|e| e.data_hash.0).collect::<Vec<u8>>())
}

pub const MERGED_ROLES: [&str; 4] = ["APPEND_SYSTEM.md", "skills/", "memory/", "memory-public/"];

fn role_of(description: &str) -> Option<String> {
    let description: Value = serde_json::from_str(description).ok()?;
    description["role"].as_str().map(str::to_owned)
}

pub fn is_merged_role(description: &str) -> bool {
    role_of(description).is_some_and(|role| MERGED_ROLES.contains(&role.as_str()))
}

pub fn digest_of(entries: &[IntelligentData]) -> Option<B256> {
    let merged: Vec<u8> = entries
        .iter()
        .filter(|e| is_merged_role(&e.description))
        .flat_map(|e| e.data_hash.0)
        .collect();
    (!merged.is_empty()).then(|| keccak256(merged))
}

pub fn upstream_of(entries: &[IntelligentData]) -> Option<B256> {
    entries.iter().find_map(|e| {
        let description: Value = serde_json::from_str(&e.description).ok()?;
        description["upstream"]["digest"].as_str()?.parse().ok()
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Going {
    pub hash: B256,
    pub gone: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Needed {
    pub versions: Vec<B256>,
    pub digests: Vec<B256>,
}

const UNMINTED_DAYS: i64 = 7;
pub const FORMER_VERSIONS_KEPT: usize = 5;
pub const FRESH_HOURS: i64 = 24;

fn in_order(mut files: Vec<AgentFile>) -> Vec<AgentFile> {
    files.sort_by(|a, b| (&a.account, a.hash).cmp(&(&b.account, b.hash)));
    files
}

pub fn is_on_v2(description: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(description)
        .ok()
        .is_some_and(|d| d["storage_ptr"]["storage"] == STORAGE_V2)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    Open(i64),
    AnotherOpen(i64),
    Gone(Vec<Going>),
    TooSoon { retry_at: DateTime<Utc> },
    NotTheCurrentBoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done { tx_hash: Option<B256>, block: u64 },
    Stale,
    Failed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSeen {
    Current,
    JustClosed,
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standing {
    pub open: Option<i64>,
    pub under_way: bool,
    pub retry_at: Option<DateTime<Utc>>,
    pub block: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCommit {
    pub number: i64,
    pub claim: String,
    pub commit: AgentCommit,
    pub bases: Vec<B256>,
    pub owner: Address,
    pub of_present_boot: bool,
    pub disk_is_there: bool,
    pub taken_at: DateTime<Utc>,
    pub tried_at: DateTime<Utc>,
    pub tries: i32,
    pub reverts: i32,
    pub tx_hash: Option<B256>,
    pub sent_at: Option<DateTime<Utc>>,
    pub not_before: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    pub commits: i64,
    pub since: Option<DateTime<Utc>>,
    pub saves_today: i64,
    pub saves_a_day: i64,
}

#[async_trait]
pub trait CommitStore: Send + Sync {
    async fn boot(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<BootSeen>;
    async fn standing(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        last: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Standing>;
    async fn submit(
        &self,
        commit: &AgentCommit,
        boot: [u8; 32],
        owner: Address,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Submitted>;
    async fn outcome(&self, seal_id: SealId, number: i64) -> anyhow::Result<Option<Outcome>>;
    async fn claim(&self, worker: &str, now: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>>;
    async fn keep(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn sent(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        update: SentUpdate,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn put_back(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        again_at: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn settle(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        outcome: &Outcome,
        paid_for: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn reverted(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn is_open(&self, seal_id: SealId) -> anyhow::Result<bool>;
    async fn files_on_their_way(&self, seal_id: SealId) -> anyhow::Result<Vec<AgentFile>>;
    async fn needs_of(&self, seal_id: SealId) -> anyhow::Result<Option<Needed>>;
    async fn has_version(&self, seal_id: SealId, version: B256) -> anyhow::Result<bool>;
    async fn with_files_to_go(
        &self,
        after: SealId,
        at_most: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<SealId>>;
    async fn choose_what_goes(
        &self,
        seal_id: SealId,
        on_chain: B256,
        needed: &Needed,
        at_most: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<AgentFile>>;
    async fn is_gone(&self, seal_id: SealId, file: &AgentFile, now: DateTime<Utc>) -> anyhow::Result<()>;
    async fn stay(&self, seal_id: SealId, files: &[AgentFile]) -> anyhow::Result<()>;
    async fn kept_bytes(
        &self,
        seal_id: SealId,
        on_chain: B256,
        needed: &Needed,
    ) -> anyhow::Result<Option<u64>>;
    async fn has_open(&self, commit: &AgentCommit) -> anyhow::Result<bool>;
    async fn holds_up_a_start(
        &self,
        seal_id: SealId,
        disk: [u8; 32],
        settled_since: Option<DateTime<Utc>>,
    ) -> anyhow::Result<bool>;
    async fn may_save(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<bool>;
    async fn runs(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()>;
    async fn no_more(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        word: &Value,
    ) -> anyhow::Result<()>;
    async fn leave_word(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        left: Option<&str>,
    ) -> anyhow::Result<()>;
    async fn lost_before(
        &self,
        seal_id: SealId,
        disk: [u8; 32],
    ) -> anyhow::Result<Option<Loss>>;
    async fn last_save_expected(
        &self,
        seal_id: SealId,
        within: Duration,
    ) -> anyhow::Result<bool>;
    async fn last_block(&self, seal_id: SealId) -> anyhow::Result<u64>;
    async fn waiting(&self, now: DateTime<Utc>) -> anyhow::Result<Waiting>;
    async fn files_of(
        &self,
        seal_id: SealId,
        version: B256,
    ) -> anyhow::Result<Option<Vec<AgentFile>>>;
    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64>;
    async fn held_with(&self, account: &str, files: &[AgentFile]) -> anyhow::Result<u64>;
    async fn files_held(&self, account: &str) -> anyhow::Result<u64>;
    async fn crowded(&self, from: u64) -> anyhow::Result<Vec<(String, u64)>>;
    async fn forget_undone(&self, now: DateTime<Utc>) -> anyhow::Result<u64>;
}

pub struct FilesOnChain {
    pub commits: Arc<dyn CommitStore>,
    pub chain: Arc<dyn ChainClient>,
    pub deployments: Arc<dyn DeploymentRepo>,
}

#[async_trait]
impl AgentFiles for FilesOnChain {
    async fn current_files(&self, agent: SealId) -> anyhow::Result<Vec<AgentFile>> {
        let mut holder = self
            .deployments
            .get(agent)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no such agent"))?;
        for _ in 0..CLONES_OF_CLONES {
            let (None, Some(clone)) = (holder.agent_id, &holder.clone_params) else {
                break;
            };
            holder = self
                .deployments
                .get(clone.source_seal_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("the agent that this clone is made from is not known"))?;
        }
        let Some(agent_id) = holder.agent_id else {
            return Ok(Vec::new());
        };
        let on_their_way = self.commits.files_on_their_way(holder.seal_id).await?;
        let seen = self.commits.last_block(holder.seal_id).await?;
        let (entries, _) = self.chain.entries_since(agent_id, seen).await?;
        if !entries.iter().any(|e| is_on_v2(&e.description)) {
            return Ok(on_their_way);
        }
        let version = version_of(&entries);
        for _ in 0..CLONES_OF_CLONES {
            if let Some(files) = self.commits.files_of(holder.seal_id, version).await? {
                return Ok(files);
            }
            let Some(source) = holder.clone_params.map(|p| p.source_seal_id) else {
                break;
            };
            let Some(source) = self.deployments.get(source).await? else {
                break;
            };
            holder = source;
        }
        anyhow::bail!("nobody has said which files the agent's version on chain consists of")
    }

    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64> {
        self.commits.held_bytes(account).await
    }

    async fn kept_bytes(&self, agent: SealId) -> anyhow::Result<u64> {
        let (on_chain, needed) = self.what_stays(agent).await?;
        self.commits
            .kept_bytes(agent, on_chain, &needed)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the agent's version on chain is not its newest save"))
    }
}

impl FilesOnChain {
    pub async fn what_stays(&self, agent: SealId) -> anyhow::Result<(B256, Needed)> {
        let known = self
            .deployments
            .get(agent)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no such agent"))?;
        let agent_id = known.agent_id.ok_or_else(|| anyhow::anyhow!("the agent is not minted"))?;
        let needed = self.needed_by_clones(agent).await?;
        Ok((version_of(&self.entries_of(agent, agent_id).await?), needed))
    }

    async fn entries_of(&self, seal_id: SealId, agent_id: AgentId) -> anyhow::Result<Vec<IntelligentData>> {
        let seen = self.commits.last_block(seal_id).await?;
        Ok(self.chain.entries_since(agent_id, seen).await?.0)
    }

    async fn needed_by_clones(&self, agent: SealId) -> anyhow::Result<Needed> {
        let mut needed = Needed::default();
        let mut layer = vec![agent];
        for _ in 0..CLONES_OF_CLONES {
            let mut next = Vec::new();
            for source in layer {
                for clone in self.deployments.clones_of(source).await? {
                    self.needed_by(agent, &clone, &mut needed).await?;
                    next.push(clone.seal_id);
                }
            }
            if next.is_empty() {
                return Ok(needed);
            }
            layer = next;
        }
        anyhow::bail!("clones of clones, deeper than {CLONES_OF_CLONES}")
    }

    async fn needed_by(&self, agent: SealId, clone: &CloneOf, needed: &mut Needed) -> anyhow::Result<()> {
        needed.digests.extend(clone.merging);
        if let Some(own) = self.commits.needs_of(clone.seal_id).await? {
            needed.versions.extend(own.versions);
            needed.digests.extend(own.digests);
            return Ok(());
        }
        let Some(agent_id) = clone.agent_id else {
            anyhow::ensure!(
                clone.created_at < clock::now() - Duration::days(UNMINTED_DAYS),
                "a clone of it is not minted yet"
            );
            return Ok(());
        };
        let entries = self.entries_of(clone.seal_id, agent_id).await?;
        anyhow::ensure!(!entries.is_empty(), "the chain shows nothing of a clone of it");
        if !entries.iter().any(|e| is_on_v2(&e.description)) {
            return Ok(());
        }
        let version = version_of(&entries);
        let mut holder = clone.seal_id;
        for _ in 0..CLONES_OF_CLONES {
            let Some(from) = self.deployments.get(holder).await?.and_then(|d| d.clone_params) else {
                break;
            };
            holder = from.source_seal_id;
            if self.commits.has_version(holder, version).await? {
                needed.versions.extend((holder == agent).then_some(version));
                return Ok(());
            }
        }
        anyhow::bail!("nobody knows where the data of a clone of it is")
    }
}

pub fn saves_a_day(setting: Option<&str>) -> anyhow::Result<i64> {
    let Some(setting) = setting.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(SAVES_A_DAY);
    };
    setting
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| anyhow::anyhow!("ATTESTOR_SAVES_A_DAY is {setting:?}, not a number above 0"))
}

pub fn share_of(saves_a_day: i64) -> i64 {
    (saves_a_day / 5).max(2 * i64::from(AT_ONCE)).min(saves_a_day)
}

pub fn did_not_get_on_chain(why: &str, disk_is_there: bool) -> String {
    let then = if disk_is_there {
        "its sandbox still has it and saves it at the next start; a reset loses it"
    } else {
        "it goes on from the save before"
    };
    let why = crate::without_addresses(why);
    format!("what the agent saved last did not get on chain ({why}): {then}")
}

pub const CHANGED_MEANWHILE: &str = "what the agent saved last did not get on chain: its data there had changed meanwhile, and it goes on from that";
pub const ENDED_WITHOUT_A_WORD: &str = "the agent's last container ended without saying that everything was saved; what it did last may be missing";
pub const NOT_SAVED_YET: &str = "it was not saved yet when the container stopped";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loss {
    pub words: String,
    pub last_word: Option<Value>,
}

fn loss(
    last_word: Option<Value>,
    left: Option<String>,
    newest: Option<(String, Option<String>)>,
) -> Option<Loss> {
    let told = |why: &str| did_not_get_on_chain(why, false);
    let (state, reason) = newest.unwrap_or_default();
    let failed = || told(reason.as_deref().unwrap_or("it failed"));
    let left = left.map(|left| told(&left));
    let words = match (state.as_str(), &last_word) {
        ("failed", _) => failed(),
        (_, Some(_)) => left.unwrap_or_else(|| told(NOT_SAVED_YET)),
        ("stale", None) => CHANGED_MEANWHILE.to_string(),
        ("", None) => left.unwrap_or_else(|| ENDED_WITHOUT_A_WORD.to_string()),
        (_, None) => return None,
    };
    Some(Loss { words, last_word })
}

fn too_soon(
    paid_until: Option<DateTime<Utc>>,
    ahead: i32,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let retry_at = paid_until? - Duration::seconds(THEN_EVERY_SECS) * (AT_ONCE - 1 + ahead);
    (retry_at > now).then_some(retry_at)
}

fn saves_of(gas: u64) -> i32 {
    gas.div_ceil(GAS_OF_A_SAVE).clamp(1, 100) as i32
}

fn paid(paid_until: Option<DateTime<Utc>>, now: DateTime<Utc>, gas: u64) -> Price {
    let (saves, from) = (saves_of(gas), paid_until.map_or(now, |t| t.max(now)));
    (saves, from + Duration::seconds(THEN_EVERY_SECS) * saves)
}

fn for_nothing(paid_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Price {
    let from = paid_until.map_or(now, |t| t.max(now));
    (0, from + Duration::seconds(FOR_NOTHING_SECS))
}

type Price = (i32, DateTime<Utc>);

struct Newest {
    number: i64,
    done: bool,
    stale: bool,
    payload_hash: B256,
    paid_until: Option<DateTime<Utc>>,
}

struct Open {
    number: i64,
    boot: [u8; 32],
    ticket: Option<[u8; 32]>,
    waits: bool,
    payload_hash: B256,
    bases: Vec<B256>,
    version: B256,
}

struct Seen {
    boot: [u8; 32],
    ticket: Option<[u8; 32]>,
    newest: Option<Newest>,
    open: Vec<Open>,
    said_farewell: bool,
    own_today: i64,
    saves_today: i64,
    saves_a_day: i64,
}

enum Verdict {
    Same(i64),
    Another(i64),
    Wait(DateTime<Utc>),
    Take(Place),
}

impl Verdict {
    fn place(self) -> Result<Place, Submitted> {
        match self {
            Verdict::Same(number) => Err(Submitted::Open(number)),
            Verdict::Another(number) => Err(Submitted::AnotherOpen(number)),
            Verdict::Wait(retry_at) => Err(Submitted::TooSoon { retry_at }),
            Verdict::Take(place) => Ok(place),
        }
    }
}

struct Place {
    number: i64,
    replaces: Option<i64>,
    bases: Vec<B256>,
}

impl Seen {
    fn judge(&self, payload: Option<B256>, last: bool, now: DateTime<Utc>) -> Verdict {
        if let Some(same) = self.open.iter().find(|o| Some(o.payload_hash) == payload) {
            return Verdict::Same(same.number);
        }
        let newest = self.newest.as_ref();
        let same = newest.filter(|n| Some(n.payload_hash) == payload);
        if let Some(over) = same.filter(|n| last && (n.done || n.stale)) {
            return Verdict::Same(over.number);
        }
        let farewell = last && !self.said_farewell;
        let mut replaces = None;
        if let Some(open) = self.open.last() {
            let of_this_disk = self.ticket.is_some() && open.ticket == self.ticket;
            let follows = farewell && (open.boot == self.boot || of_this_disk);
            let instead = open.waits && (follows || of_this_disk && open.boot != self.boot);
            if !follows && !instead {
                return Verdict::Another(open.number);
            }
            replaces = instead.then_some(open.number);
        }
        let mut bases = vec![];
        for base in self.open.iter().flat_map(|o| o.bases.iter().chain([&o.version])) {
            if !bases.contains(base) {
                bases.push(*base);
            }
        }
        if let Some(open) = self.open.last().filter(|_| bases.len() >= MOST_BASES) {
            return Verdict::Another(open.number);
        }
        let ahead = if farewell { LAST_ONES_AHEAD } else { 0 };
        let too_soon = too_soon(newest.and_then(|n| n.paid_until), ahead, now);
        let day_is_full = !farewell && self.saves_today >= self.saves_a_day
            || self.own_today >= share_of(self.saves_a_day) + i64::from(ahead);
        let day_is_full = day_is_full.then(|| now + Duration::seconds(DAY_IS_FULL_SECS));
        if let Some(retry_at) = too_soon.or(day_is_full) {
            let done = same.filter(|n| n.done);
            return done.map_or(Verdict::Wait(retry_at), |n| Verdict::Same(n.number));
        }
        Verdict::Take(Place {
            number: newest.map_or(1, |n| n.number + 1),
            replaces,
            bases,
        })
    }
}

fn bases(commit: &AgentCommit, place: &Place) -> Vec<B256> {
    let mut all = vec![commit.base];
    for base in &place.bases {
        if !all.contains(base) {
            all.push(*base);
        }
    }
    all
}

pub struct PostgresCommitStore {
    pool: PgPool,
    saves_a_day: i64,
}

async fn note_that_it_ran(on: &mut PgConnection, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()> {
    sqlx::query(
        r#"UPDATE container_status_bindings
              SET ran_hash = $2, last_word = NULL, left_words = NULL,
                  ran_ticket = CASE WHEN binding_hash = $2 THEN ticket_hash ELSE closed_ticket END
            WHERE seal_id = $1 AND saving_hash = $2 AND (binding_hash = $2 OR closed_hash = $2)
              AND ran_hash IS DISTINCT FROM $2"#,
    )
    .bind(seal_id.as_slice())
    .bind(boot.as_slice())
    .execute(on)
    .await?;
    Ok(())
}

impl PostgresCommitStore {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Self::with_saves_a_day(pool, SAVES_A_DAY)
    }

    pub fn with_saves_a_day(pool: PgPool, saves_a_day: i64) -> Arc<Self> {
        Arc::new(Self { pool, saves_a_day })
    }

    async fn seen(
        &self,
        on: &mut PgConnection,
        seal_id: SealId,
        boot: [u8; 32],
        ticket: Option<[u8; 32]>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Seen> {
        let rows = sqlx::query(
            r#"SELECT number, state, boot, ticket, payload_hash, bases, version, paid_until,
                      state = 'queued' AND tx_hash IS NULL AS waits
                 FROM agent_commits
                WHERE seal_id = $1 AND (state IN ('queued', 'sending')
                   OR number = (SELECT max(number) FROM agent_commits WHERE seal_id = $1))
                ORDER BY number FOR UPDATE"#,
        )
        .bind(seal_id.as_slice())
        .fetch_all(&mut *on)
        .await?;
        let mut open = Vec::new();
        let mut newest = None;
        for row in &rows {
            let state: String = row.try_get("state")?;
            newest = Some(Newest {
                number: row.try_get("number")?,
                done: state == "done",
                stale: state == "stale",
                payload_hash: hash_of(row, "payload_hash")?,
                paid_until: row.try_get("paid_until")?,
            });
            if matches!(state.as_str(), "queued" | "sending") {
                open.push(Open {
                    number: row.try_get("number")?,
                    boot: hash_of(row, "boot")?.0,
                    ticket: some_hash_of(row, "ticket")?.map(|t| t.0),
                    waits: row.try_get("waits")?,
                    payload_hash: hash_of(row, "payload_hash")?,
                    bases: bases_of(row)?,
                    version: hash_of(row, "version")?,
                });
            }
        }
        let said_farewell = sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM agent_commits
                WHERE seal_id = $1 AND boot = $2 AND last AND state IN ('queued', 'sending', 'done'))"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .fetch_one(&mut *on)
        .await?;
        Ok(Seen {
            boot,
            ticket,
            newest,
            open,
            said_farewell,
            own_today: saves_since(on, Some(seal_id), now - Duration::days(1)).await?,
            saves_today: saves_since(on, None, now - Duration::days(1)).await?,
            saves_a_day: self.saves_a_day,
        })
    }
}

fn bases_of(row: &PgRow) -> anyhow::Result<Vec<B256>> {
    row.try_get::<Vec<Vec<u8>>, _>("bases")?
        .iter()
        .map(|b| Ok(B256::try_from(b.as_slice())?))
        .collect()
}

async fn saves_since(
    on: &mut PgConnection,
    of: Option<SealId>,
    since: DateTime<Utc>,
) -> anyhow::Result<i64> {
    let whose = if of.is_some() { "seal_id = $2 AND" } else { "$2::bytea IS NULL AND" };
    Ok(sqlx::query_scalar(&format!(
        r#"SELECT ((SELECT COALESCE(SUM(saves), 0) FROM agent_commits
                     WHERE {whose} saves > 0 AND settled_at > $1)
                 + (SELECT COALESCE(SUM(saves + 1), 0) FROM agent_commits
                     WHERE {whose} state IN ('queued', 'sending')))::bigint"#
    ))
    .bind(since)
    .bind(of.map(|seal| seal.to_vec()))
    .fetch_one(on)
    .await?)
}

async fn boot_seen(
    on: &mut PgConnection,
    seal_id: SealId,
    boot: [u8; 32],
) -> anyhow::Result<(BootSeen, Option<[u8; 32]>)> {
    let row = sqlx::query(
        r#"SELECT COALESCE(enabled AND binding_hash = $2, FALSE) AS current,
                  COALESCE(closed_hash = $2 AND closed_at > now() - make_interval(secs => $3), FALSE) AS closed,
                  ticket_hash, closed_ticket
             FROM container_status_bindings WHERE seal_id = $1"#,
    )
    .bind(seal_id.as_slice())
    .bind(boot.as_slice())
    .bind(CLOSED_BOOT_SAVES_SECS as f64)
    .fetch_optional(on)
    .await?;
    let Some(row) = row else {
        return Ok((BootSeen::Other, None));
    };
    let disk = |column| anyhow::Ok(some_hash_of(&row, column)?.map(|t| t.0));
    Ok(if row.try_get("current")? {
        (BootSeen::Current, disk("ticket_hash")?)
    } else if row.try_get("closed")? {
        (BootSeen::JustClosed, disk("closed_ticket")?)
    } else {
        (BootSeen::Other, None)
    })
}

fn hash_of(row: &PgRow, column: &str) -> anyhow::Result<B256> {
    Ok(B256::try_from(row.try_get::<Vec<u8>, _>(column)?.as_slice())?)
}

fn some_hash_of(row: &PgRow, column: &str) -> anyhow::Result<Option<B256>> {
    row.try_get::<Option<Vec<u8>>, _>(column)?
        .map(|b| Ok(B256::try_from(b.as_slice())?))
        .transpose()
}

fn files_from(rows: Vec<PgRow>) -> anyhow::Result<Vec<AgentFile>> {
    rows.iter()
        .map(|row| {
            Ok(AgentFile {
                account: row.try_get("account")?,
                hash: hash_of(row, "hash")?,
                size: u64::try_from(row.try_get::<i64, _>("size")?)?,
            })
        })
        .collect()
}

async fn name_files(
    tx: &mut Transaction<'_, Postgres>,
    seal_id: SealId,
    number: i64,
    files: &[AgentFile],
) -> anyhow::Result<()> {
    let (accounts, hashes, sizes) = columns(files)?;
    sqlx::query(
        r#"UPDATE agent_files f SET until = $2
           WHERE f.seal_id = $1 AND f.until IS NULL
             AND NOT EXISTS (SELECT 1 FROM UNNEST($3::text[], $4::bytea[]) AS n(account, hash)
                             WHERE n.account = f.account AND n.hash = f.hash)"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(&accounts)
    .bind(&hashes)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r#"INSERT INTO agent_files (seal_id, account, hash, size, since)
           SELECT $1, n.account, n.hash, n.size, $2
             FROM UNNEST($3::text[], $4::bytea[], $5::bigint[]) AS n(account, hash, size)
            WHERE NOT EXISTS (SELECT 1 FROM agent_files f
                              WHERE f.seal_id = $1 AND f.until IS NULL
                                AND f.account = n.account AND f.hash = n.hash)"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(&accounts)
    .bind(&hashes)
    .bind(&sizes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn note_loose(
    tx: &mut Transaction<'_, Postgres>,
    seal_id: SealId,
    number: i64,
    files: &[AgentFile],
) -> anyhow::Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let (accounts, hashes, sizes) = columns(files)?;
    sqlx::query(
        r#"UPDATE agent_files f SET since = $2, until = $2
             FROM UNNEST($3::text[], $4::bytea[]) AS n(account, hash)
            WHERE f.seal_id = $1 AND f.account = n.account AND f.hash = n.hash
              AND f.since = f.until AND f.going IS NULL"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(&accounts)
    .bind(&hashes)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r#"INSERT INTO agent_files (seal_id, account, hash, size, since, until)
           SELECT DISTINCT ON (n.account, n.hash) $1, n.account, n.hash, n.size, $2, $2
             FROM UNNEST($3::text[], $4::bytea[], $5::bigint[]) AS n(account, hash, size)
            WHERE NOT EXISTS (SELECT 1 FROM agent_files f
                              WHERE f.seal_id = $1 AND f.account = n.account AND f.hash = n.hash
                                AND (f.until IS NULL OR f.since = f.until OR f.going IS NOT NULL))"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(&accounts)
    .bind(&hashes)
    .bind(&sizes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn what_is_gone(tx: &mut Transaction<'_, Postgres>, commit: &AgentCommit) -> anyhow::Result<Vec<Going>> {
    let raw = |hashes: &[B256]| hashes.iter().map(|h| h.to_vec()).collect::<Vec<_>>();
    let (accounts, hashes, _) = columns(&commit.files)?;
    let marked: Vec<(Vec<u8>, bool)> = sqlx::query_as(
        r#"SELECT DISTINCT f.hash, f.gone IS NOT NULL FROM agent_files f
             JOIN UNNEST($2::text[], $3::bytea[]) AS n(account, hash) USING (account, hash)
            WHERE f.seal_id = $1 AND f.going IS NOT NULL AND NOT (f.gone IS NOT NULL AND f.hash = ANY($4))
            ORDER BY f.hash"#,
    )
    .bind(commit.seal_id.as_slice())
    .bind(&accounts)
    .bind(&hashes)
    .bind(raw(&commit.again))
    .fetch_all(&mut **tx)
    .await?;
    if marked.is_empty() && !commit.again.is_empty() {
        let uploaded = commit.uploaded();
        let (accounts, hashes, _) = columns(&uploaded)?;
        sqlx::query(
            r#"UPDATE agent_files f SET going = NULL, gone = NULL
                 FROM UNNEST($2::text[], $3::bytea[]) AS n(account, hash)
                WHERE f.seal_id = $1 AND f.account = n.account AND f.hash = n.hash
                  AND f.gone IS NOT NULL AND f.hash = ANY($4)"#,
        )
        .bind(commit.seal_id.as_slice())
        .bind(&accounts)
        .bind(&hashes)
        .bind(raw(&commit.again))
        .execute(&mut **tx)
        .await?;
    }
    let going = |(hash, gone): (Vec<u8>, bool)| Ok(Going { hash: B256::try_from(hash.as_slice())?, gone });
    marked.into_iter().map(going).collect()
}

fn hashes_from(rows: Vec<Vec<u8>>) -> anyhow::Result<Vec<B256>> {
    rows.iter().map(|h| Ok(B256::try_from(h.as_slice())?)).collect()
}

struct KeptNumbers {
    from: i64,
    pinned: Vec<i64>,
}

async fn kept_numbers(
    on: &mut PgConnection,
    seal_id: SealId,
    on_chain: B256,
    needed: &Needed,
) -> anyhow::Result<Option<KeptNumbers>> {
    let newest: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        r#"SELECT max(number), version FROM agent_commits
            WHERE seal_id = $1 AND state = 'done' GROUP BY version ORDER BY 1 DESC LIMIT $2"#,
    )
    .bind(seal_id.as_slice())
    .bind(i64::try_from(FORMER_VERSIONS_KEPT + 1)?)
    .fetch_all(&mut *on)
    .await?;
    if newest.first().is_none_or(|(_, version)| version.as_slice() != on_chain.as_slice()) {
        return Ok(None);
    }
    let raw = |list: &[B256]| list.iter().map(|h| h.to_vec()).collect::<Vec<_>>();
    let pinned = sqlx::query_scalar(
        r#"SELECT number FROM agent_commits
            WHERE seal_id = $1 AND state = 'done' AND (version = ANY($2) OR digest = ANY($3))"#,
    )
    .bind(seal_id.as_slice())
    .bind(raw(&needed.versions))
    .bind(raw(&needed.digests))
    .fetch_all(&mut *on)
    .await?;
    Ok(Some(KeptNumbers {
        from: newest.last().map_or(0, |(number, _)| *number),
        pinned,
    }))
}

const IS_NEEDED: &str = r#"(f.until IS NULL OR (f.since < f.until AND f.until > $2)
    OR EXISTS (SELECT 1 FROM UNNEST($3::bigint[]) AS p(number) WHERE f.since <= p.number AND p.number < f.until))"#;

type Columns<'a> = (Vec<&'a str>, Vec<&'a [u8]>, Vec<i64>);

fn columns(files: &[AgentFile]) -> anyhow::Result<Columns<'_>> {
    Ok((
        files.iter().map(|f| f.account.as_str()).collect(),
        files.iter().map(|f| f.hash.as_slice()).collect(),
        files
            .iter()
            .map(|f| i64::try_from(f.size))
            .collect::<Result<_, _>>()?,
    ))
}

#[async_trait]
impl CommitStore for PostgresCommitStore {
    async fn boot(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<BootSeen> {
        let mut on = self.pool.acquire().await?;
        Ok(boot_seen(&mut on, seal_id, boot).await?.0)
    }

    async fn standing(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        last: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Standing> {
        let block = self.last_block(seal_id).await?;
        let mut on = self.pool.acquire().await?;
        let (_, ticket) = boot_seen(&mut on, seal_id, boot).await?;
        let seen = self.seen(&mut on, seal_id, boot, ticket, now).await?;
        Ok(standing(&seen, last, now, block))
    }

    async fn submit(
        &self,
        commit: &AgentCommit,
        boot: [u8; 32],
        owner: Address,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Submitted> {
        let (seal, payload_hash) = (commit.seal_id, commit.payload_hash());
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT 1 FROM deployments WHERE seal_id = $1 FOR UPDATE")
            .bind(seal.as_slice())
            .execute(&mut *tx)
            .await?;
        let (seen, ticket) = boot_seen(&mut tx, seal, boot).await?;
        if seen != BootSeen::Current && !(seen == BootSeen::JustClosed && commit.last) {
            tx.rollback().await?;
            return Ok(Submitted::NotTheCurrentBoot);
        }
        let seen = self.seen(&mut tx, seal, boot, ticket, now).await?;
        let place = match seen.judge(Some(payload_hash), commit.last, now).place() {
            Ok(place) => place,
            Err(said) => {
                tx.rollback().await?;
                return Ok(said);
            }
        };
        let gone = what_is_gone(&mut tx, commit).await?;
        if !gone.is_empty() {
            tx.rollback().await?;
            return Ok(Submitted::Gone(gone));
        }
        let mut paid_until = seen.newest.as_ref().and_then(|n| n.paid_until);
        if let Some(number) = place.replaces {
            let price = for_nothing(paid_until, now);
            paid_until = Some(price.1);
            let payload = sqlx::query_scalar("SELECT payload FROM agent_commits WHERE seal_id = $1 AND number = $2")
                .bind(seal.as_slice())
                .bind(number)
                .fetch_one(&mut *tx)
                .await?;
            end(&mut tx, seal, number, payload, &Outcome::Stale, price, now).await?;
        }
        let bases = bases(commit, &place);
        let bases: Vec<&[u8]> = bases.iter().map(|b| b.as_slice()).collect();
        sqlx::query(
            r#"INSERT INTO agent_commits
                 (seal_id, number, state, boot, last, payload_hash, payload, version, paid_until, created_at, owner, ticket, bases, digest, upstream)
               VALUES ($1, $2, 'queued', $3, $9, $4, $5, $6, $7, $8, $10, $11, $12, $13, $14)"#,
        )
        .bind(seal.as_slice())
        .bind(place.number)
        .bind(boot.as_slice())
        .bind(payload_hash.as_slice())
        .bind(&commit.payload)
        .bind(commit.version().as_slice())
        .bind(paid_until)
        .bind(now)
        .bind(commit.last)
        .bind(owner.as_slice())
        .bind(ticket.map(|t| t.to_vec()))
        .bind(&bases)
        .bind(digest_of(&commit.entries).map(|d| d.to_vec()))
        .bind(upstream_of(&commit.entries).map(|d| d.to_vec()))
        .execute(&mut *tx)
        .await?;
        note_that_it_ran(&mut tx, seal, boot).await?;
        tx.commit().await?;
        Ok(Submitted::Open(place.number))
    }

    async fn outcome(&self, seal_id: SealId, number: i64) -> anyhow::Result<Option<Outcome>> {
        let row = sqlx::query(
            "SELECT state, tx_hash, reason, block FROM agent_commits WHERE seal_id = $1 AND number = $2",
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("commit {number} is not known"))?;
        Ok(match row.try_get::<String, _>("state")?.as_str() {
            "done" => Some(Outcome::Done {
                tx_hash: some_hash_of(&row, "tx_hash")?,
                block: block_of(row.try_get("block")?)?,
            }),
            "stale" => Some(Outcome::Stale),
            "failed" => Some(Outcome::Failed(
                row.try_get::<Option<String>, _>("reason")?.unwrap_or_default(),
            )),
            _ => None,
        })
    }

    async fn claim(&self, worker: &str, now: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>> {
        loop {
            let claim = new_claim(worker);
            let row = sqlx::query(
                r#"WITH next AS (
                     SELECT n.seal_id, n.number FROM agent_commits n
                      WHERE (n.state = 'queued' AND (n.again_at IS NULL OR n.again_at <= $3)
                          OR n.state = 'sending' AND n.kept_at < $2)
                        AND NOT EXISTS (SELECT 1 FROM agent_commits o
                                         WHERE o.seal_id = n.seal_id AND o.number < n.number
                                           AND o.state IN ('queued', 'sending'))
                      ORDER BY n.tx_hash IS NOT NULL, n.created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                   UPDATE agent_commits c
                      SET state = 'sending', worker = $1, kept_at = $3, again_at = NULL,
                          tried_at = COALESCE(c.tried_at, $3), tries = c.tries + 1
                     FROM next WHERE c.seal_id = next.seal_id AND c.number = next.number
                   RETURNING c.seal_id, c.number, c.payload, c.created_at, c.tx_hash, c.sent_at, c.tried_at, c.tries, c.reverts, c.owner, c.bases,
                     (SELECT d.block FROM agent_commits d WHERE d.seal_id = c.seal_id AND d.state = 'done'
                       ORDER BY d.number DESC LIMIT 1) AS not_before,
                     EXISTS (SELECT 1 FROM container_status_bindings b
                              WHERE b.seal_id = c.seal_id AND b.enabled AND b.binding_hash IS NOT NULL
                                AND (b.binding_hash = c.boot OR b.ticket_hash = c.ticket)) AS present,
                     EXISTS (SELECT 1 FROM container_status_bindings b
                              WHERE b.seal_id = c.seal_id AND b.ticket_hash = c.ticket)
                       AND NOT EXISTS (SELECT 1 FROM operator_teardowns t WHERE t.seal_id = c.seal_id) AS disk"#,
            )
            .bind(&claim)
            .bind(now - Duration::seconds(CLAIM_LOST_AFTER_SECS))
            .bind(now)
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else { return Ok(None) };
            let number: i64 = row.try_get("number")?;
            let payload: Option<String> = row.try_get("payload")?;
            let commit = match AgentCommit::parse(payload.as_deref().unwrap_or_default()) {
                Ok(commit) => commit,
                Err(error) => {
                    let seal_id = SealId::try_from(row.try_get::<Vec<u8>, _>("seal_id")?.as_slice())?;
                    tracing::error!(?seal_id, number, %error, "a save cannot be read any more; it is given up");
                    let why = Outcome::Failed("this attestor cannot read it any more".into());
                    self.settle(seal_id, number, &claim, &why, false, now).await?;
                    continue;
                }
            };
            return Ok(Some(OpenCommit {
                number,
                claim,
                bases: bases_of(&row)?,
                not_before: block_of(row.try_get("not_before")?)?.max(commit.block),
                commit,
                owner: Address::try_from(row.try_get::<Vec<u8>, _>("owner")?.as_slice())?,
                of_present_boot: row.try_get("present")?,
                disk_is_there: row.try_get("disk")?,
                taken_at: row.try_get("created_at")?,
                tried_at: row.try_get("tried_at")?,
                tries: row.try_get("tries")?,
                reverts: row.try_get("reverts")?,
                tx_hash: some_hash_of(&row, "tx_hash")?,
                sent_at: row.try_get("sent_at")?,
            }));
        }
    }

    async fn keep(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let kept = sqlx::query(
            r#"UPDATE agent_commits SET kept_at = $4
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending'"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(claim)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(kept.rows_affected() == 1)
    }

    async fn sent(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        update: SentUpdate,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let sent = sqlx::query(
            r#"UPDATE agent_commits SET tx_hash = $4, sent_at = $5, kept_at = $5, gas = $6
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending'"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(claim)
        .bind(update.tx_hash.as_slice())
        .bind(now)
        .bind(i64::try_from(update.gas)?)
        .execute(&self.pool)
        .await?;
        Ok(sent.rows_affected() == 1)
    }

    async fn reverted(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let Some(row) = claimed(&mut tx, seal_id, number, claim).await? else {
            tx.rollback().await?;
            return Ok(false);
        };
        let price = paid(row.try_get("paid_until")?, now, gas_of(&row)?);
        sqlx::query(
            r#"UPDATE agent_commits SET tx_hash = NULL, sent_at = NULL, reverts = reverts + 1
               WHERE seal_id = $1 AND number = $2"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .execute(&mut *tx)
        .await?;
        charge(&mut tx, seal_id, number, price).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn put_back(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        again_at: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let put = sqlx::query(
            r#"UPDATE agent_commits SET state = 'queued', worker = NULL, kept_at = NULL, again_at = $4
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending'"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(claim)
        .bind(again_at)
        .execute(&self.pool)
        .await?;
        Ok(put.rows_affected() == 1)
    }

    async fn settle(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        outcome: &Outcome,
        paid_for: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let Some(row) = claimed(&mut tx, seal_id, number, claim).await? else {
            tx.rollback().await?;
            return Ok(false);
        };
        let paid_until = row.try_get("paid_until")?;
        let price = if paid_for {
            paid(paid_until, now, gas_of(&row)?)
        } else {
            for_nothing(paid_until, now)
        };
        end(&mut tx, seal_id, number, row.try_get("payload")?, outcome, price, now).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn is_open(&self, seal_id: SealId) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM agent_commits
                WHERE seal_id = $1 AND state IN ('queued', 'sending'))"#,
        )
        .bind(seal_id.as_slice())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn files_on_their_way(&self, seal_id: SealId) -> anyhow::Result<Vec<AgentFile>> {
        let payload = sqlx::query_scalar::<_, Option<String>>(
            r#"SELECT payload FROM agent_commits
               WHERE seal_id = $1 AND state IN ('queued', 'sending')
               ORDER BY number DESC LIMIT 1"#,
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .flatten();
        Ok(match payload {
            Some(payload) => AgentCommit::parse(&payload)?.files,
            None => Vec::new(),
        })
    }

    async fn has_open(&self, commit: &AgentCommit) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM agent_commits
                WHERE seal_id = $1 AND payload_hash = $2 AND state IN ('queued', 'sending'))"#,
        )
        .bind(commit.seal_id.as_slice())
        .bind(commit.payload_hash().as_slice())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn holds_up_a_start(
        &self,
        seal_id: SealId,
        disk: [u8; 32],
        settled_since: Option<DateTime<Utc>>,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM agent_commits
                WHERE seal_id = $1 AND ticket IS DISTINCT FROM $2
                  AND (state IN ('queued', 'sending') OR settled_at > $3))"#,
        )
        .bind(seal_id.as_slice())
        .bind(disk.as_slice())
        .bind(settled_since)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn may_save(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<bool> {
        let told = sqlx::query(
            r#"UPDATE container_status_bindings SET saving_hash = $2
               WHERE seal_id = $1 AND enabled AND binding_hash = $2"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(told.rows_affected() == 1)
    }

    async fn runs(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE container_status_bindings
                  SET ran_hash = CASE WHEN saving_hash = $2 THEN $2 END, ran_ticket = ticket_hash,
                      last_word = NULL, left_words = NULL
                WHERE seal_id = $1 AND enabled AND binding_hash = $2
                  AND ran_hash IS DISTINCT FROM CASE WHEN saving_hash = $2 THEN $2 END"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn no_more(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        word: &Value,
    ) -> anyhow::Result<()> {
        let mut on = self.pool.acquire().await?;
        note_that_it_ran(&mut on, seal_id, boot).await?;
        sqlx::query(
            r#"UPDATE container_status_bindings
                  SET over_hash = $2, last_word = CASE WHEN ran_hash = $2 THEN $3 ELSE last_word END
                WHERE seal_id = $1 AND (binding_hash = $2 OR closed_hash = $2)"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .bind(word)
        .execute(&mut *on)
        .await?;
        Ok(())
    }

    async fn leave_word(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        left: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut on = self.pool.acquire().await?;
        note_that_it_ran(&mut on, seal_id, boot).await?;
        sqlx::query(
            r#"UPDATE container_status_bindings SET left_words = $3
               WHERE seal_id = $1 AND ran_hash = $2"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .bind(left)
        .execute(&mut *on)
        .await?;
        Ok(())
    }

    async fn lost_before(
        &self,
        seal_id: SealId,
        disk: [u8; 32],
    ) -> anyhow::Result<Option<Loss>> {
        let row = sqlx::query(
            r#"SELECT b.last_word, b.left_words, c.state, c.reason
                 FROM container_status_bindings b
                 LEFT JOIN LATERAL (SELECT state, reason FROM agent_commits
                                     WHERE seal_id = b.seal_id AND ticket IS NOT DISTINCT FROM b.ran_ticket
                                       AND (b.last_word IS NOT NULL OR last AND boot = b.ran_hash)
                                     ORDER BY number DESC LIMIT 1) c ON TRUE
                WHERE b.seal_id = $1 AND b.ran_hash IS NOT NULL
                  AND b.ran_ticket IS DISTINCT FROM $2"#,
        )
        .bind(seal_id.as_slice())
        .bind(disk.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let state: Option<String> = row.try_get("state")?;
        let reason: Option<String> = row.try_get("reason")?;
        Ok(loss(row.try_get("last_word")?, row.try_get("left_words")?, state.map(|s| (s, reason))))
    }

    async fn last_save_expected(
        &self,
        seal_id: SealId,
        within: Duration,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM container_status_bindings b
                WHERE b.seal_id = $1 AND b.saving_hash = b.closed_hash
                  AND b.over_hash IS DISTINCT FROM b.closed_hash
                  AND b.closed_ticket IS DISTINCT FROM b.ticket_hash
                  AND b.closed_at > now() - make_interval(secs => $2)
                  AND NOT EXISTS (SELECT 1 FROM agent_commits c
                                  WHERE c.seal_id = $1 AND c.boot = b.closed_hash AND c.last AND c.state = 'done'))"#,
        )
        .bind(seal_id.as_slice())
        .bind(within.num_milliseconds() as f64 / 1000.0)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn last_block(&self, seal_id: SealId) -> anyhow::Result<u64> {
        let block: Option<Option<i64>> = sqlx::query_scalar(
            "SELECT block FROM agent_commits WHERE seal_id = $1 AND state = 'done' ORDER BY number DESC LIMIT 1",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        block_of(block.flatten())
    }

    async fn waiting(&self, now: DateTime<Utc>) -> anyhow::Result<Waiting> {
        let mut on = self.pool.acquire().await?;
        let row = sqlx::query(
            r#"SELECT count(*) AS commits, min(created_at) AS since FROM agent_commits
               WHERE state IN ('queued', 'sending')"#,
        )
        .fetch_one(&mut *on)
        .await?;
        Ok(Waiting {
            commits: row.try_get("commits")?,
            since: row.try_get("since")?,
            saves_today: saves_since(&mut on, None, now - Duration::days(1)).await?,
            saves_a_day: self.saves_a_day,
        })
    }

    async fn files_of(
        &self,
        seal_id: SealId,
        version: B256,
    ) -> anyhow::Result<Option<Vec<AgentFile>>> {
        let row = sqlx::query(
            r#"SELECT number, payload FROM agent_commits
               WHERE seal_id = $1 AND version = $2 AND (state = 'done' OR payload IS NOT NULL)
               ORDER BY state IN ('stale', 'failed'), number DESC LIMIT 1"#,
        )
        .bind(seal_id.as_slice())
        .bind(version.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        if let Some(payload) = row.try_get::<Option<String>, _>("payload")? {
            return Ok(Some(AgentCommit::parse(&payload)?.files));
        }
        let rows = sqlx::query(
            r#"SELECT account, hash, size, going IS NOT NULL AS going FROM agent_files
               WHERE seal_id = $1 AND since <= $2 AND (until IS NULL OR until > $2)
               ORDER BY account, hash"#,
        )
        .bind(seal_id.as_slice())
        .bind(row.try_get::<i64, _>("number")?)
        .fetch_all(&self.pool)
        .await?;
        for row in &rows {
            if row.try_get("going")? {
                return Ok(None);
            }
        }
        files_from(rows).map(Some)
    }

    async fn needs_of(&self, seal_id: SealId) -> anyhow::Result<Option<Needed>> {
        let first = sqlx::query(
            "SELECT bases FROM agent_commits WHERE seal_id = $1 AND state = 'done' ORDER BY number LIMIT 1",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(first) = first else { return Ok(None) };
        let digests: Vec<Vec<u8>> = sqlx::query_scalar(
            r#"SELECT DISTINCT upstream FROM agent_commits
                WHERE seal_id = $1 AND state = 'done' AND upstream IS NOT NULL ORDER BY upstream"#,
        )
        .bind(seal_id.as_slice())
        .fetch_all(&self.pool)
        .await?;
        Ok(Some(Needed {
            versions: bases_of(&first)?,
            digests: hashes_from(digests)?,
        }))
    }

    async fn has_version(&self, seal_id: SealId, version: B256) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM agent_commits WHERE seal_id = $1 AND state = 'done' AND version = $2)",
        )
        .bind(seal_id.as_slice())
        .bind(version.as_slice())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn with_files_to_go(
        &self,
        after: SealId,
        at_most: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<SealId>> {
        let seals = sqlx::query_scalar(
            r#"SELECT DISTINCT f.seal_id FROM agent_files f
                WHERE f.until IS NOT NULL AND f.gone IS NULL AND f.seal_id > $1
                  AND (f.going IS NOT NULL OR NOT EXISTS
                        (SELECT 1 FROM agent_commits c
                          WHERE c.seal_id = f.seal_id AND c.number = f.until AND c.settled_at > $3))
                  AND (f.going IS NOT NULL OR f.since = f.until OR $4 <
                        (SELECT count(DISTINCT c.version) FROM agent_commits c
                          WHERE c.seal_id = f.seal_id AND c.number >= f.until AND c.state = 'done'))
                ORDER BY f.seal_id LIMIT $2"#,
        )
        .bind(after.as_slice())
        .bind(at_most)
        .bind(now - Duration::hours(FRESH_HOURS))
        .bind(i64::try_from(FORMER_VERSIONS_KEPT)?)
        .fetch_all(&self.pool)
        .await?;
        hashes_from(seals)
    }

    async fn choose_what_goes(
        &self,
        seal_id: SealId,
        on_chain: B256,
        needed: &Needed,
        at_most: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<AgentFile>> {
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT 1 FROM deployments WHERE seal_id = $1 FOR UPDATE")
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;
        let (open, going): (bool, i64) = sqlx::query_as(
            r#"SELECT EXISTS (SELECT 1 FROM agent_commits WHERE seal_id = $1 AND state IN ('queued', 'sending')),
                      (SELECT count(DISTINCT (account, hash)) FROM agent_files
                        WHERE seal_id = $1 AND going IS NOT NULL AND gone IS NULL)"#,
        )
        .bind(seal_id.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        let kept = match open {
            true => None,
            false => kept_numbers(&mut tx, seal_id, on_chain, needed).await?,
        };
        if let Some(kept) = kept.filter(|_| going < at_most) {
            sqlx::query(&format!(
                r#"WITH spans AS (
                     SELECT f.account, f.hash, f.until, {IS_NEEDED}
                            OR EXISTS (SELECT 1 FROM agent_commits c
                                        WHERE c.seal_id = f.seal_id AND c.number = f.until AND c.settled_at > $4) AS stays
                       FROM agent_files f WHERE f.seal_id = $1 AND f.going IS NULL),
                   goes AS (
                     SELECT account, hash FROM spans GROUP BY account, hash HAVING NOT bool_or(stays)
                      ORDER BY MAX(until), account, hash LIMIT $5)
                   UPDATE agent_files f SET going = $6 FROM goes
                    WHERE f.seal_id = $1 AND f.account = goes.account AND f.hash = goes.hash"#
            ))
            .bind(seal_id.as_slice())
            .bind(kept.from)
            .bind(&kept.pinned)
            .bind(now - Duration::hours(FRESH_HOURS))
            .bind(at_most - going)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        let rows = sqlx::query(
            r#"SELECT account, hash, MAX(size) AS size FROM agent_files
                WHERE seal_id = $1 AND going IS NOT NULL AND gone IS NULL
                GROUP BY account, hash ORDER BY account, hash LIMIT $2"#,
        )
        .bind(seal_id.as_slice())
        .bind(at_most)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        files_from(rows)
    }

    async fn is_gone(&self, seal_id: SealId, file: &AgentFile, now: DateTime<Utc>) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE agent_files SET gone = $4
                WHERE seal_id = $1 AND account = $2 AND hash = $3 AND going IS NOT NULL AND gone IS NULL"#,
        )
        .bind(seal_id.as_slice())
        .bind(&file.account)
        .bind(file.hash.as_slice())
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn stay(&self, seal_id: SealId, files: &[AgentFile]) -> anyhow::Result<()> {
        let (accounts, hashes, _) = columns(files)?;
        sqlx::query(
            r#"UPDATE agent_files f SET going = NULL
                 FROM UNNEST($2::text[], $3::bytea[]) AS n(account, hash)
                WHERE f.seal_id = $1 AND f.account = n.account AND f.hash = n.hash AND f.gone IS NULL"#,
        )
        .bind(seal_id.as_slice())
        .bind(&accounts)
        .bind(&hashes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn kept_bytes(
        &self,
        seal_id: SealId,
        on_chain: B256,
        needed: &Needed,
    ) -> anyhow::Result<Option<u64>> {
        let mut on = self.pool.acquire().await?;
        let Some(kept) = kept_numbers(&mut on, seal_id, on_chain, needed).await? else {
            return Ok(None);
        };
        let bytes: i64 = sqlx::query_scalar(&format!(
            r#"SELECT COALESCE(SUM(size), 0)::bigint FROM (
                 SELECT MAX(f.size) AS size FROM agent_files f
                  WHERE f.seal_id = $1 AND f.going IS NULL AND {IS_NEEDED} GROUP BY f.account, f.hash) each"#
        ))
        .bind(seal_id.as_slice())
        .bind(kept.from)
        .bind(&kept.pinned)
        .fetch_one(&mut *on)
        .await?;
        Ok(Some(u64::try_from(bytes)?))
    }

    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64> {
        self.held_with(account, &[]).await
    }

    async fn held_with(&self, account: &str, files: &[AgentFile]) -> anyhow::Result<u64> {
        let more: Vec<_> = files
            .iter()
            .filter(|f| f.account == account)
            .cloned()
            .collect();
        let (_, hashes, sizes) = columns(&more)?;
        let bytes: i64 = sqlx::query_scalar(
            r#"SELECT COALESCE(SUM(size), 0)::bigint FROM (
                 SELECT hash, MAX(size) AS size FROM (
                   SELECT hash, size FROM agent_files WHERE account = $1 AND gone IS NULL
                   UNION ALL SELECT hash, size FROM UNNEST($2::bytea[], $3::bigint[]) AS n(hash, size)
                 ) f GROUP BY hash) each"#,
        )
        .bind(account)
        .bind(&hashes)
        .bind(&sizes)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(bytes)?)
    }

    async fn files_held(&self, account: &str) -> anyhow::Result<u64> {
        let files: i64 =
            sqlx::query_scalar("SELECT count(*) FROM agent_files WHERE account = $1 AND gone IS NULL")
                .bind(account)
                .fetch_one(&self.pool)
                .await?;
        Ok(u64::try_from(files)?)
    }

    async fn crowded(&self, from: u64) -> anyhow::Result<Vec<(String, u64)>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            r#"SELECT account, count(*) FROM agent_files WHERE gone IS NULL
               GROUP BY account HAVING count(*) >= $1 ORDER BY count(*) DESC, account LIMIT 20"#,
        )
        .bind(i64::try_from(from)?)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(account, files)| Ok((account, u64::try_from(files)?)))
            .collect()
    }

    async fn forget_undone(&self, now: DateTime<Utc>) -> anyhow::Result<u64> {
        let gone = sqlx::query(
            r#"DELETE FROM agent_commits c
               WHERE c.state IN ('stale', 'failed') AND c.settled_at < $1
                 AND EXISTS (SELECT 1 FROM agent_commits l
                             WHERE l.seal_id = c.seal_id AND l.number > c.number AND l.state = 'done')"#,
        )
        .bind(now - Duration::days(KEEP_UNDONE_DAYS))
        .execute(&self.pool)
        .await?;
        Ok(gone.rows_affected())
    }
}

async fn claimed(
    tx: &mut Transaction<'_, Postgres>,
    seal_id: SealId,
    number: i64,
    claim: &str,
) -> anyhow::Result<Option<PgRow>> {
    sqlx::query("SELECT 1 FROM deployments WHERE seal_id = $1 FOR UPDATE")
        .bind(seal_id.as_slice())
        .execute(&mut **tx)
        .await?;
    Ok(sqlx::query(
        r#"SELECT payload, gas, paid_until FROM agent_commits
           WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending' FOR UPDATE"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(claim)
    .fetch_optional(&mut **tx)
    .await?)
}

fn gas_of(row: &PgRow) -> anyhow::Result<u64> {
    let gas: Option<i64> = row.try_get("gas")?;
    Ok(gas.map_or(Ok(GAS_OF_A_SAVE), u64::try_from)?)
}

async fn charge(
    tx: &mut Transaction<'_, Postgres>,
    seal_id: SealId,
    number: i64,
    (saves, paid_until): Price,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"UPDATE agent_commits SET paid_until = $4, saves = CASE WHEN number = $2 THEN saves + $3 ELSE saves END
           WHERE seal_id = $1 AND number >= $2"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(saves)
    .bind(paid_until)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn end(
    tx: &mut Transaction<'_, Postgres>,
    seal_id: SealId,
    number: i64,
    payload: Option<String>,
    outcome: &Outcome,
    price: Price,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    sqlx::query("SET LOCAL plan_cache_mode = force_custom_plan")
        .execute(&mut **tx)
        .await?;
    let (state, tx_hash, block, reason) = match outcome {
        Outcome::Done { tx_hash, block } => ("done", *tx_hash, Some(i64::try_from(*block)?), None),
        Outcome::Stale => ("stale", None, None, None),
        Outcome::Failed(reason) => ("failed", None, None, Some(reason.as_str())),
    };
    if let Some(Ok(commit)) = payload.as_deref().map(AgentCommit::parse) {
        if state == "done" {
            name_files(tx, seal_id, number, &commit.files).await?;
            note_loose(tx, seal_id, number, &commit.loose).await?;
        } else {
            note_loose(tx, seal_id, number, &commit.uploaded()).await?;
        }
    }
    sqlx::query(
        r#"UPDATE agent_commits
              SET state = $3, tx_hash = COALESCE($4, tx_hash), block = $5, reason = $6, settled_at = $7,
                  payload = CASE WHEN $3 = 'done' THEN NULL ELSE payload END
            WHERE seal_id = $1 AND number = $2"#,
    )
    .bind(seal_id.as_slice())
    .bind(number)
    .bind(state)
    .bind(tx_hash.map(|h| h.to_vec()))
    .bind(block)
    .bind(reason)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    charge(tx, seal_id, number, price).await?;
    let kept_from = if state == "done" { number } else { number - KEPT_TEXTS + 1 };
    sqlx::query(
        "UPDATE agent_commits SET payload = NULL WHERE seal_id = $1 AND number < $2 AND payload IS NOT NULL
            AND state NOT IN ('queued', 'sending')",
    )
    .bind(seal_id.as_slice())
    .bind(kept_from)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn block_of(block: Option<i64>) -> anyhow::Result<u64> {
    Ok(u64::try_from(block.unwrap_or(0))?)
}

fn new_claim(worker: &str) -> String {
    format!("{worker}/{:016x}", rand::random::<u64>())
}

fn standing(seen: &Seen, last: bool, now: DateTime<Utc>, block: u64) -> Standing {
    let (open, retry_at) = match seen.judge(None, last, now) {
        Verdict::Same(number) | Verdict::Another(number) => (Some(number), None),
        Verdict::Wait(retry_at) => (None, Some(retry_at)),
        Verdict::Take(_) => (None, None),
    };
    Standing {
        open,
        under_way: !seen.open.is_empty(),
        retry_at,
        block,
    }
}

#[derive(Clone)]
struct Kept {
    number: i64,
    state: &'static str,
    boot: [u8; 32],
    ticket: Option<[u8; 32]>,
    owner: Address,
    last: bool,
    taken_at: DateTime<Utc>,
    tried_at: Option<DateTime<Utc>>,
    again_at: Option<DateTime<Utc>>,
    tries: i32,
    payload_hash: B256,
    commit: Option<AgentCommit>,
    version: B256,
    digest: Option<B256>,
    upstream: Option<B256>,
    bases: Vec<B256>,
    files: Vec<AgentFile>,
    outcome: Option<Outcome>,
    tx_hash: Option<B256>,
    gas: u64,
    claim: String,
    kept_at: Option<DateTime<Utc>>,
    sent_at: Option<DateTime<Utc>>,
    settled_at: Option<DateTime<Utc>>,
    paid_until: Option<DateTime<Utc>>,
    saves: i64,
    reverts: i32,
}

#[derive(Clone, Default)]
struct StoredFile {
    size: u64,
    spans: Vec<(i64, Option<i64>)>,
    going: bool,
    gone: bool,
}

type Stored = BTreeMap<(String, B256), StoredFile>;

impl StoredFile {
    fn is_named(&self) -> bool {
        self.spans.iter().any(|(_, until)| until.is_none())
    }
}

fn name_in(stored: &mut Stored, number: i64, files: &[AgentFile]) {
    let named: BTreeMap<_, _> = files.iter().map(|f| ((f.account.clone(), f.hash), f.size)).collect();
    for (_, file) in stored.iter_mut().filter(|(file, _)| !named.contains_key(file)) {
        file.spans.iter_mut().filter(|s| s.1.is_none()).for_each(|s| s.1 = Some(number));
    }
    for (name, size) in named {
        let file = stored.entry(name).or_default();
        file.size = file.size.max(size);
        if !file.is_named() {
            file.spans.push((number, None));
        }
    }
}

fn note_loose_in(stored: &mut Stored, number: i64, files: &[AgentFile]) {
    for f in files {
        let file = stored.entry((f.account.clone(), f.hash)).or_default();
        if file.going {
            continue;
        }
        if let Some(told) = file.spans.iter_mut().find(|(since, until)| *until == Some(*since)) {
            *told = (number, Some(number));
        } else if !file.is_named() {
            file.size = file.size.max(f.size);
            file.spans.push((number, Some(number)));
        }
    }
}

fn is_fresh(rows: &[Kept], until: Option<i64>, now: DateTime<Utc>) -> bool {
    let ended = rows.iter().find(|r| Some(r.number) == until && r.state != "forgotten");
    ended.and_then(|r| r.settled_at).is_some_and(|at| at > now - Duration::hours(FRESH_HOURS))
}

struct KeptRows {
    from: i64,
    pinned: Vec<i64>,
}

impl KeptRows {
    fn needs(&self, &(since, until): &(i64, Option<i64>)) -> bool {
        let Some(until) = until else { return true };
        since < until && until > self.from || self.pinned.iter().any(|p| since <= *p && *p < until)
    }
}

fn kept_of(rows: &[Kept], on_chain: B256, needed: &Needed) -> Option<KeptRows> {
    let done: Vec<_> = rows.iter().rev().filter(|r| r.state == "done").collect();
    if done.first()?.version != on_chain {
        return None;
    }
    let mut versions = HashSet::new();
    let newest = done.iter().filter(|r| versions.insert(r.version)).take(FORMER_VERSIONS_KEPT + 1);
    let is_pinned = |r: &&&Kept| {
        needed.versions.contains(&r.version) || r.digest.is_some_and(|d| needed.digests.contains(&d))
    };
    Some(KeptRows {
        from: newest.last().map_or(0, |r| r.number),
        pinned: done.iter().filter(is_pinned).map(|r| r.number).collect(),
    })
}

fn charge_kept(rows: &mut [Kept], number: i64, (saves, paid_until): Price) {
    for r in rows.iter_mut().filter(|r| r.number >= number) {
        r.paid_until = Some(paid_until);
        if r.number == number {
            r.saves += i64::from(saves);
        }
    }
}

fn end_kept(
    rows: &mut [Kept],
    stored: &mut Stored,
    number: i64,
    outcome: &Outcome,
    price: Price,
    now: DateTime<Utc>,
) {
    charge_kept(rows, number, price);
    let done = matches!(outcome, Outcome::Done { .. });
    let kept_from = if done { number } else { number - KEPT_TEXTS + 1 };
    for r in rows {
        if r.number == number {
            match &r.commit {
                Some(commit) if done => {
                    name_in(stored, number, &commit.files);
                    note_loose_in(stored, number, &commit.loose);
                }
                Some(commit) => note_loose_in(stored, number, &commit.uploaded()),
                None => {}
            }
            r.end(outcome, now);
        }
        if r.number < kept_from && !r.is_open() {
            r.commit = None;
        }
    }
}

impl Kept {
    fn is_open(&self) -> bool {
        matches!(self.state, "queued" | "sending")
    }

    fn end(&mut self, outcome: &Outcome, now: DateTime<Utc>) {
        self.settled_at = Some(now);
        self.state = match outcome {
            Outcome::Done { tx_hash, .. } => {
                self.tx_hash = tx_hash.or(self.tx_hash);
                self.files = self.commit.take().map_or_else(Vec::new, |c| c.files);
                "done"
            }
            Outcome::Stale => "stale",
            Outcome::Failed(_) => "failed",
        };
        self.outcome = Some(match outcome {
            Outcome::Done { block, .. } => Outcome::Done {
                tx_hash: self.tx_hash,
                block: *block,
            },
            other => other.clone(),
        });
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct KnownBoot {
    pub current: Option<[u8; 32]>,
    pub ticket: Option<[u8; 32]>,
    pub closed: Option<([u8; 32], DateTime<Utc>)>,
    pub closed_ticket: Option<[u8; 32]>,
    pub over: Option<[u8; 32]>,
    pub saving: Option<[u8; 32]>,
    pub ran: Option<([u8; 32], Option<[u8; 32]>)>,
}

#[derive(Default)]
pub struct InMemoryCommitStore {
    agents: Mutex<HashMap<SealId, Vec<Kept>>>,
    boots: Mutex<HashMap<SealId, KnownBoot>>,
    words: Mutex<HashMap<SealId, (Option<Value>, Option<String>)>>,
    pub told_to_save: Mutex<Vec<SealId>>,
    pub starts_held_up: Mutex<Vec<SealId>>,
    pub saves_a_day: Mutex<Option<i64>>,
    stored: Mutex<HashMap<SealId, Stored>>,
}

impl InMemoryCommitStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn only_boot(&self, seal_id: SealId, boot: [u8; 32]) {
        self.boots.lock().unwrap().insert(
            seal_id,
            KnownBoot {
                current: Some(boot),
                ..KnownBoot::default()
            },
        );
    }

    pub fn know(&self, seal_id: SealId, boot: KnownBoot) {
        self.boots.lock().unwrap().insert(seal_id, boot);
    }

    fn note_that_it_ran(&self, seal_id: SealId, boot: [u8; 32]) {
        if let Some(known) = self.boots.lock().unwrap().get_mut(&seal_id) {
            let ticket = if known.current == Some(boot) { known.ticket } else { known.closed_ticket };
            let is_known = known.current == Some(boot) || known.closed.is_some_and(|(b, _)| b == boot);
            if is_known && known.saving == Some(boot) && known.ran.is_none_or(|(b, _)| b != boot) {
                known.ran = Some((boot, ticket));
                self.words.lock().unwrap().remove(&seal_id);
            }
        }
    }

    fn mark(&self, seal_id: SealId, file: &AgentFile, set: impl Fn(&mut StoredFile)) {
        let mut stored = self.stored.lock().unwrap();
        let of = stored.entry(seal_id).or_default();
        of.get_mut(&(file.account.clone(), file.hash)).into_iter().for_each(set);
    }

    pub fn known(&self, seal_id: SealId) -> Option<KnownBoot> {
        self.boots.lock().unwrap().get(&seal_id).copied()
    }

    fn a_day(&self) -> i64 {
        self.saves_a_day.lock().unwrap().unwrap_or(SAVES_A_DAY)
    }

    fn boot_seen(&self, seal_id: SealId, boot: [u8; 32]) -> (BootSeen, Option<[u8; 32]>) {
        let Some(known) = self.boots.lock().unwrap().get(&seal_id).copied() else {
            return (BootSeen::Current, None);
        };
        let still = clock::now() - Duration::seconds(CLOSED_BOOT_SAVES_SECS);
        if known.current == Some(boot) {
            (BootSeen::Current, known.ticket)
        } else if known.closed.is_some_and(|(b, at)| b == boot && at > still) {
            (BootSeen::JustClosed, known.closed_ticket)
        } else {
            (BootSeen::Other, None)
        }
    }

    fn saves_today(&self, of: Option<SealId>, now: DateTime<Utc>) -> i64 {
        let since = now - Duration::days(1);
        self.agents
            .lock()
            .unwrap()
            .iter()
            .filter(|(seal, _)| of.is_none_or(|of| of == **seal))
            .flat_map(|(_, rows)| rows)
            .map(|r| {
                if r.is_open() {
                    r.saves + 1
                } else if r.settled_at.is_some_and(|t| t > since) {
                    r.saves
                } else {
                    0
                }
            })
            .sum()
    }

    fn seen(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        ticket: Option<[u8; 32]>,
        now: DateTime<Utc>,
    ) -> Seen {
        let (own_today, saves_today) = (self.saves_today(Some(seal_id), now), self.saves_today(None, now));
        let agents = self.agents.lock().unwrap();
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        Seen {
            boot,
            ticket,
            newest: rows.last().map(|r| Newest {
                number: r.number,
                done: r.state == "done",
                stale: r.state == "stale",
                payload_hash: r.payload_hash,
                paid_until: r.paid_until,
            }),
            open: rows
                .iter()
                .filter(|r| r.is_open())
                .map(|r| Open {
                    number: r.number,
                    boot: r.boot,
                    ticket: r.ticket,
                    waits: r.state == "queued" && r.tx_hash.is_none(),
                    payload_hash: r.payload_hash,
                    bases: r.bases.clone(),
                    version: r.version,
                })
                .collect(),
            said_farewell: rows
                .iter()
                .any(|r| r.last && r.boot == boot && (r.is_open() || r.state == "done")),
            own_today,
            saves_today,
            saves_a_day: self.a_day(),
        }
    }
}

#[async_trait]
impl CommitStore for InMemoryCommitStore {
    async fn boot(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<BootSeen> {
        Ok(self.boot_seen(seal_id, boot).0)
    }

    async fn standing(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        last: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Standing> {
        let block = self.last_block(seal_id).await?;
        let (_, ticket) = self.boot_seen(seal_id, boot);
        Ok(standing(&self.seen(seal_id, boot, ticket, now), last, now, block))
    }

    async fn submit(
        &self,
        commit: &AgentCommit,
        boot: [u8; 32],
        owner: Address,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Submitted> {
        let (seen, ticket) = self.boot_seen(commit.seal_id, boot);
        if seen != BootSeen::Current && !(seen == BootSeen::JustClosed && commit.last) {
            return Ok(Submitted::NotTheCurrentBoot);
        }
        let seen = self.seen(commit.seal_id, boot, ticket, now);
        let place = match seen.judge(Some(commit.payload_hash()), commit.last, now).place() {
            Ok(place) => place,
            Err(said) => return Ok(said),
        };
        let mut stored = self.stored.lock().unwrap();
        let stored = stored.entry(commit.seal_id).or_default();
        let is_back = |hash: &B256, f: &StoredFile| f.gone && commit.again.contains(hash);
        let marked: BTreeMap<_, _> = commit
            .files
            .iter()
            .filter_map(|f| Some((f.hash, stored.get(&(f.account.clone(), f.hash))?)))
            .filter(|(hash, f)| f.going && !is_back(hash, f))
            .collect();
        if !marked.is_empty() {
            return Ok(Submitted::Gone(marked.into_iter().map(|(hash, f)| Going { hash, gone: f.gone }).collect()));
        }
        for f in commit.uploaded() {
            if let Some(file) = stored.get_mut(&(f.account, f.hash)).filter(|file| is_back(&f.hash, file)) {
                (file.going, file.gone) = (false, false);
            }
        }
        let mut agents = self.agents.lock().unwrap();
        let rows = agents.entry(commit.seal_id).or_default();
        let mut paid_until = seen.newest.as_ref().and_then(|n| n.paid_until);
        if let Some(number) = place.replaces {
            let price = for_nothing(paid_until, now);
            paid_until = Some(price.1);
            end_kept(rows, stored, number, &Outcome::Stale, price, now);
        }
        rows.push(Kept {
            number: place.number,
            state: "queued",
            boot,
            ticket,
            owner,
            last: commit.last,
            taken_at: now,
            tried_at: None,
            again_at: None,
            tries: 0,
            payload_hash: commit.payload_hash(),
            commit: Some(commit.clone()),
            version: commit.version(),
            digest: digest_of(&commit.entries),
            upstream: upstream_of(&commit.entries),
            bases: bases(commit, &place),
            files: vec![],
            outcome: None,
            tx_hash: None,
            gas: GAS_OF_A_SAVE,
            claim: String::new(),
            kept_at: None,
            sent_at: None,
            settled_at: None,
            paid_until,
            saves: 0,
            reverts: 0,
        });
        drop(agents);
        self.note_that_it_ran(commit.seal_id, boot);
        Ok(Submitted::Open(place.number))
    }

    async fn outcome(&self, seal_id: SealId, number: i64) -> anyhow::Result<Option<Outcome>> {
        self.agents
            .lock()
            .unwrap()
            .get(&seal_id)
            .and_then(|rows| {
                rows.iter()
                    .find(|r| r.number == number && r.state != "forgotten")
            })
            .map(|r| r.outcome.clone())
            .ok_or_else(|| anyhow::anyhow!("commit {number} is not known"))
    }

    async fn claim(&self, worker: &str, now: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>> {
        let lost = now - Duration::seconds(CLAIM_LOST_AFTER_SECS);
        let boots = self.boots.lock().unwrap().clone();
        let mut agents = self.agents.lock().unwrap();
        let next = agents
            .values_mut()
            .flat_map(|rows| {
                let not_before = rows
                    .iter()
                    .rev()
                    .find_map(|r| match r.outcome {
                        Some(Outcome::Done { block, .. }) => Some(block),
                        _ => None,
                    })
                    .unwrap_or(0);
                let first = rows.iter().find(|r| r.is_open()).map(|r| r.number);
                rows.iter_mut()
                    .filter(move |r| Some(r.number) == first)
                    .map(move |r| (not_before, r))
            })
            .filter(|(_, r)| match r.state {
                "queued" => r.again_at.is_none_or(|t| t <= now),
                "sending" => r.kept_at.is_some_and(|t| t < lost),
                _ => false,
            })
            .min_by_key(|(_, r)| (r.tx_hash.is_some(), r.taken_at));
        Ok(next.map(|(not_before, r)| {
            r.state = "sending";
            r.claim = new_claim(worker);
            r.kept_at = Some(now);
            r.again_at = None;
            r.tried_at = r.tried_at.or(Some(now));
            r.tries += 1;
            let commit = r.commit.clone().unwrap();
            OpenCommit {
                number: r.number,
                claim: r.claim.clone(),
                of_present_boot: boots.get(&commit.seal_id).is_none_or(|b| {
                    b.current == Some(r.boot)
                        || b.current.is_some() && r.ticket.is_some() && b.ticket == r.ticket
                }),
                disk_is_there: boots
                    .get(&commit.seal_id)
                    .is_none_or(|b| r.ticket.is_some() && b.ticket == r.ticket),
                bases: r.bases.clone(),
                not_before: not_before.max(commit.block),
                commit,
                owner: r.owner,
                taken_at: r.taken_at,
                tried_at: r.tried_at.unwrap(),
                tries: r.tries,
                reverts: r.reverts,
                tx_hash: r.tx_hash,
                sent_at: r.sent_at,
            }
        }))
    }

    async fn keep(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        Ok(held(&mut agents, seal_id, number, claim)
            .map(|r| r.kept_at = Some(now))
            .is_some())
    }

    async fn sent(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        update: SentUpdate,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        Ok(held(&mut agents, seal_id, number, claim)
            .map(|r| {
                r.tx_hash = Some(update.tx_hash);
                r.sent_at = Some(now);
                r.kept_at = Some(now);
                r.gas = update.gas;
            })
            .is_some())
    }

    async fn reverted(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        let Some(r) = held(&mut agents, seal_id, number, claim) else {
            return Ok(false);
        };
        (r.tx_hash, r.sent_at) = (None, None);
        r.reverts += 1;
        let price = paid(r.paid_until, now, r.gas);
        charge_kept(agents.get_mut(&seal_id).unwrap(), number, price);
        Ok(true)
    }

    async fn put_back(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        again_at: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        Ok(held(&mut agents, seal_id, number, claim)
            .map(|r| {
                r.state = "queued";
                r.claim.clear();
                r.kept_at = None;
                r.again_at = Some(again_at);
            })
            .is_some())
    }

    async fn settle(
        &self,
        seal_id: SealId,
        number: i64,
        claim: &str,
        outcome: &Outcome,
        paid_for: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        let Some(r) = held(&mut agents, seal_id, number, claim) else {
            return Ok(false);
        };
        let price = if paid_for {
            paid(r.paid_until, now, r.gas)
        } else {
            for_nothing(r.paid_until, now)
        };
        let mut stored = self.stored.lock().unwrap();
        let stored = stored.entry(seal_id).or_default();
        end_kept(agents.get_mut(&seal_id).unwrap(), stored, number, outcome, price, now);
        Ok(true)
    }

    async fn is_open(&self, seal_id: SealId) -> anyhow::Result<bool> {
        Ok(self
            .agents
            .lock()
            .unwrap()
            .get(&seal_id)
            .is_some_and(|rows| rows.iter().any(Kept::is_open)))
    }

    async fn files_on_their_way(&self, seal_id: SealId) -> anyhow::Result<Vec<AgentFile>> {
        let agents = self.agents.lock().unwrap();
        let open = agents
            .get(&seal_id)
            .and_then(|rows| rows.iter().rev().find(|r| r.is_open()));
        Ok(open
            .and_then(|r| r.commit.as_ref())
            .map_or_else(Vec::new, |c| c.files.clone()))
    }

    async fn has_open(&self, commit: &AgentCommit) -> anyhow::Result<bool> {
        let agents = self.agents.lock().unwrap();
        Ok(agents.get(&commit.seal_id).is_some_and(|rows| {
            rows.iter()
                .any(|r| r.is_open() && r.payload_hash == commit.payload_hash())
        }))
    }

    async fn holds_up_a_start(
        &self,
        seal_id: SealId,
        disk: [u8; 32],
        settled_since: Option<DateTime<Utc>>,
    ) -> anyhow::Result<bool> {
        self.starts_held_up.lock().unwrap().push(seal_id);
        let agents = self.agents.lock().unwrap();
        Ok(agents.get(&seal_id).is_some_and(|rows| {
            rows.iter().filter(|r| r.ticket != Some(disk)).any(|r| {
                let settled = r.settled_at.filter(|_| r.state != "forgotten");
                r.is_open() || settled.zip(settled_since).is_some_and(|(at, since)| at > since)
            })
        }))
    }

    async fn may_save(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<bool> {
        self.told_to_save.lock().unwrap().push(seal_id);
        let mut boots = self.boots.lock().unwrap();
        let Some(known) = boots.get_mut(&seal_id) else {
            return Ok(true);
        };
        if known.current != Some(boot) {
            return Ok(false);
        }
        known.saving = Some(boot);
        Ok(true)
    }

    async fn runs(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()> {
        let Some(known) = self.known(seal_id).filter(|known| known.current == Some(boot)) else {
            return Ok(());
        };
        if known.saving == Some(boot) {
            self.note_that_it_ran(seal_id, boot);
        } else {
            self.know(seal_id, KnownBoot { ran: None, ..known });
        }
        Ok(())
    }

    async fn no_more(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        word: &Value,
    ) -> anyhow::Result<()> {
        self.note_that_it_ran(seal_id, boot);
        if let Some(known) = self.boots.lock().unwrap().get_mut(&seal_id) {
            if known.current == Some(boot) || known.closed.is_some_and(|(b, _)| b == boot) {
                known.over = Some(boot);
                if known.ran.is_some_and(|(b, _)| b == boot) {
                    self.words.lock().unwrap().entry(seal_id).or_default().0 = Some(word.clone());
                }
            }
        }
        Ok(())
    }

    async fn leave_word(
        &self,
        seal_id: SealId,
        boot: [u8; 32],
        left: Option<&str>,
    ) -> anyhow::Result<()> {
        self.note_that_it_ran(seal_id, boot);
        let known = self.known(seal_id).unwrap_or_default();
        if known.ran.is_some_and(|(b, _)| b == boot) {
            self.words.lock().unwrap().entry(seal_id).or_default().1 = left.map(str::to_string);
        }
        Ok(())
    }

    async fn lost_before(
        &self,
        seal_id: SealId,
        disk: [u8; 32],
    ) -> anyhow::Result<Option<Loss>> {
        let ran = self.known(seal_id).and_then(|known| known.ran);
        let Some((boot, ticket)) = ran.filter(|(_, ticket)| *ticket != Some(disk)) else {
            return Ok(None);
        };
        let (word, left) = self.words.lock().unwrap().get(&seal_id).cloned().unwrap_or_default();
        let agents = self.agents.lock().unwrap();
        let of_its_disk = agents.get(&seal_id).into_iter().flatten().rev().filter(|r| r.ticket == ticket);
        let newest = of_its_disk
            .filter(|r| r.state != "forgotten")
            .find(|r| word.is_some() || r.last && r.boot == boot)
            .map(|r| {
                let reason = match &r.outcome {
                    Some(Outcome::Failed(reason)) => Some(reason.clone()),
                    _ => None,
                };
                (r.state.to_string(), reason)
            });
        Ok(loss(word, left, newest))
    }

    async fn last_save_expected(
        &self,
        seal_id: SealId,
        within: Duration,
    ) -> anyhow::Result<bool> {
        let closed = self
            .boots
            .lock()
            .unwrap()
            .get(&seal_id)
            .filter(|b| b.closed_ticket != b.ticket)
            .and_then(|b| {
                b.closed
                    .filter(|(boot, _)| b.over != Some(*boot) && b.saving == Some(*boot))
            })
            .filter(|(_, at)| *at > clock::now() - within);
        let agents = self.agents.lock().unwrap();
        Ok(closed.is_some_and(|(boot, _)| {
            !agents.get(&seal_id).is_some_and(|rows| {
                rows.iter()
                    .any(|r| r.boot == boot && r.last && r.state == "done")
            })
        }))
    }

    async fn last_block(&self, seal_id: SealId) -> anyhow::Result<u64> {
        let agents = self.agents.lock().unwrap();
        Ok(agents
            .get(&seal_id)
            .and_then(|rows| {
                rows.iter().rev().find_map(|r| match r.outcome {
                    Some(Outcome::Done { block, .. }) => Some(block),
                    _ => None,
                })
            })
            .unwrap_or(0))
    }

    async fn waiting(&self, now: DateTime<Utc>) -> anyhow::Result<Waiting> {
        let saves_today = self.saves_today(None, now);
        let agents = self.agents.lock().unwrap();
        let open: Vec<_> = agents
            .values()
            .flatten()
            .filter(|r| r.is_open())
            .map(|r| r.taken_at)
            .collect();
        Ok(Waiting {
            commits: open.len() as i64,
            since: open.into_iter().min(),
            saves_today,
            saves_a_day: self.a_day(),
        })
    }

    async fn files_of(
        &self,
        seal_id: SealId,
        version: B256,
    ) -> anyhow::Result<Option<Vec<AgentFile>>> {
        let agents = self.agents.lock().unwrap();
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        let of = |undone: bool| {
            rows.iter().rev().find(|r| {
                r.version == version
                    && matches!(r.state, "stale" | "failed") == undone
                    && (r.state == "done" || r.commit.is_some())
            })
        };
        let Some(row) = of(false).or_else(|| of(true)) else { return Ok(None) };
        if let Some(commit) = &row.commit {
            return Ok(Some(commit.files.clone()));
        }
        let stored = self.stored.lock().unwrap();
        let goes = |f: &AgentFile| stored.get(&seal_id)?.get(&(f.account.clone(), f.hash)).filter(|f| f.going);
        Ok((!row.files.iter().any(|f| goes(f).is_some())).then(|| row.files.clone()))
    }

    async fn needs_of(&self, seal_id: SealId) -> anyhow::Result<Option<Needed>> {
        let agents = self.agents.lock().unwrap();
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        let done = || rows.iter().filter(|r| r.state == "done");
        let mut digests: Vec<_> = done().filter_map(|r| r.upstream).collect();
        digests.sort();
        digests.dedup();
        Ok(done().next().map(|r| Needed { versions: r.bases.clone(), digests }))
    }

    async fn has_version(&self, seal_id: SealId, version: B256) -> anyhow::Result<bool> {
        let agents = self.agents.lock().unwrap();
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        Ok(rows.iter().any(|r| r.state == "done" && r.version == version))
    }

    async fn with_files_to_go(
        &self,
        after: SealId,
        at_most: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<SealId>> {
        let (agents, stored) = (self.agents.lock().unwrap(), self.stored.lock().unwrap());
        let has_some = |seal: &SealId| {
            let rows = agents.get(seal).map_or(&[][..], Vec::as_slice);
            let done_since = |n: i64| {
                let done = rows.iter().filter(|r| r.state == "done" && r.number >= n);
                done.map(|r| r.version).collect::<HashSet<_>>().len()
            };
            stored[seal].values().filter(|f| !f.gone).any(|f| {
                f.spans.iter().any(|&(since, until)| {
                    until.is_some_and(|until| {
                        f.going
                            || !is_fresh(rows, Some(until), now)
                                && (since == until || done_since(until) > FORMER_VERSIONS_KEPT)
                    })
                })
            })
        };
        let mut seals: Vec<_> = stored.keys().filter(|seal| **seal > after && has_some(seal)).copied().collect();
        seals.sort();
        seals.truncate(usize::try_from(at_most)?);
        Ok(seals)
    }

    async fn choose_what_goes(
        &self,
        seal_id: SealId,
        on_chain: B256,
        needed: &Needed,
        at_most: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<AgentFile>> {
        let (agents, mut stored) = (self.agents.lock().unwrap(), self.stored.lock().unwrap());
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        let stored = stored.entry(seal_id).or_default();
        let at_most = usize::try_from(at_most)?;
        let room = at_most.saturating_sub(stored.values().filter(|f| f.going && !f.gone).count());
        if let Some(kept) = kept_of(rows, on_chain, needed).filter(|_| !rows.iter().any(Kept::is_open)) {
            let goes = |f: &StoredFile| {
                !f.going && !f.spans.iter().any(|s| kept.needs(s) || is_fresh(rows, s.1, now))
            };
            let mut chosen: Vec<_> = stored
                .iter()
                .filter(|(_, f)| goes(f))
                .map(|(name, f)| (f.spans.iter().filter_map(|s| s.1).max(), name.clone()))
                .collect();
            chosen.sort();
            for (_, name) in chosen.into_iter().take(room) {
                stored.entry(name).or_default().going = true;
            }
        }
        let going = stored.iter().filter(|(_, f)| f.going && !f.gone);
        Ok(going
            .take(at_most)
            .map(|((account, hash), f)| AgentFile { account: account.clone(), hash: *hash, size: f.size })
            .collect())
    }

    async fn is_gone(&self, seal_id: SealId, file: &AgentFile, _: DateTime<Utc>) -> anyhow::Result<()> {
        self.mark(seal_id, file, |f| f.gone = f.going);
        Ok(())
    }

    async fn stay(&self, seal_id: SealId, files: &[AgentFile]) -> anyhow::Result<()> {
        files.iter().for_each(|file| self.mark(seal_id, file, |f| f.going = f.gone));
        Ok(())
    }

    async fn kept_bytes(
        &self,
        seal_id: SealId,
        on_chain: B256,
        needed: &Needed,
    ) -> anyhow::Result<Option<u64>> {
        let (agents, stored) = (self.agents.lock().unwrap(), self.stored.lock().unwrap());
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        Ok(kept_of(rows, on_chain, needed).map(|kept| {
            let stored = stored.get(&seal_id).into_iter().flat_map(BTreeMap::values);
            let stays = stored.filter(|f| !f.going && f.spans.iter().any(|s| kept.needs(s)));
            stays.map(|f| f.size).sum()
        }))
    }

    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64> {
        self.held_with(account, &[]).await
    }

    async fn held_with(&self, account: &str, files: &[AgentFile]) -> anyhow::Result<u64> {
        let stored = self.stored.lock().unwrap();
        let there = stored.values().flatten().filter(|((of, _), f)| of == account && !f.gone);
        let more = files.iter().filter(|f| f.account == account);
        let mut held: HashMap<B256, u64> = HashMap::new();
        for (hash, size) in there.map(|((_, hash), f)| (*hash, f.size)).chain(more.map(|f| (f.hash, f.size))) {
            let held = held.entry(hash).or_default();
            *held = size.max(*held);
        }
        Ok(held.values().sum())
    }

    async fn files_held(&self, account: &str) -> anyhow::Result<u64> {
        let stored = self.stored.lock().unwrap();
        let there = stored.values().flatten().filter(|((of, _), f)| of == account && !f.gone);
        Ok(there.map(|(_, f)| f.spans.len() as u64).sum())
    }

    async fn crowded(&self, from: u64) -> anyhow::Result<Vec<(String, u64)>> {
        let mut held: HashMap<String, u64> = HashMap::new();
        for ((account, _), f) in self.stored.lock().unwrap().values().flatten().filter(|(_, f)| !f.gone) {
            *held.entry(account.clone()).or_default() += f.spans.len() as u64;
        }
        let mut crowded: Vec<_> = held.into_iter().filter(|(_, files)| *files >= from).collect();
        crowded.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        crowded.truncate(20);
        Ok(crowded)
    }

    async fn forget_undone(&self, now: DateTime<Utc>) -> anyhow::Result<u64> {
        let old = now - Duration::days(KEEP_UNDONE_DAYS);
        let mut gone = 0;
        for rows in self.agents.lock().unwrap().values_mut() {
            let done = rows.iter().rev().find(|r| r.state == "done").map(|r| r.number);
            for r in rows.iter_mut() {
                let forgotten = matches!(r.state, "stale" | "failed")
                    && r.settled_at.is_some_and(|t| t < old)
                    && done.is_some_and(|n| n > r.number);
                if forgotten {
                    r.state = "forgotten";
                    r.saves = 0;
                    gone += 1;
                }
            }
        }
        Ok(gone)
    }
}

fn held<'a>(
    agents: &'a mut HashMap<SealId, Vec<Kept>>,
    seal_id: SealId,
    number: i64,
    claim: &str,
) -> Option<&'a mut Kept> {
    agents
        .get_mut(&seal_id)?
        .iter_mut()
        .find(|r| r.number == number && r.state == "sending" && r.claim == claim)
}
