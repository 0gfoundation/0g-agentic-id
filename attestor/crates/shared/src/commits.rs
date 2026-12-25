use crate::agent_storage::{AgentFile, AgentFiles};
use crate::repo::deployment_tx;
use crate::traits::{ChainClient, DeploymentRepo, SentUpdate};
use crate::types::{AgentId, IntelligentData, SealId};
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub const MAX_ENTRIES: usize = 32;
pub const MAX_DESCRIPTION: usize = 4096;
pub const MAX_SEALED_KEY: usize = 2048;
pub const MAX_FILES: usize = 20_000;
pub const AT_ONCE: i32 = 10;
pub const THEN_EVERY_SECS: i64 = 7 * 60;
pub const GAS_OF_A_SAVE: u64 = 750_000;
pub const SAVES_A_DAY: i64 = 2_000;
pub const DAY_IS_FULL_SECS: i64 = 15 * 60;
pub const CLAIM_LOST_AFTER_SECS: i64 = 60;
pub const KEEP_UNDONE_DAYS: i64 = 7;
pub const CLOSED_BOOT_SAVES_SECS: i64 = 60;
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
    pub last: bool,
    payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub seal_id: SealId,
    pub agent_id: AgentId,
    pub last: bool,
    pub over: bool,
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
            #[serde(default)]
            over: bool,
        }
        let wire: Wire = serde_json::from_str(payload)
            .map_err(|e| BadCommit::Malformed(format!("the commit cannot be read: {e}")))?;
        if !wire.ask {
            return AgentCommit::parse(payload).map(|c| Self::Commit(Box::new(c)));
        }
        if wire.v != 1 {
            return Err(unknown_version(wire.v));
        }
        Ok(Self::Question(Question {
            seal_id: wire.seal_id,
            agent_id: agent_id(&wire.agent_id)?,
            last: wire.last,
            over: wire.over,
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
            last: bool,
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
        {
            return Err(BadCommit::TooLarge("more than a commit may hold".into()));
        }
        if wire.sealed_keys.iter().any(|k| k.is_empty()) {
            return Err(bad("an entry without a key"));
        }
        let mut seen = HashSet::new();
        for file in files.iter().chain(&wire.loose) {
            if file.account.is_empty() || file.account.len() > 64 || i64::try_from(file.size).is_err() {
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
            last: wire.last,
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
    pub retry_at: Option<DateTime<Utc>>,
    pub block: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCommit {
    pub number: i64,
    pub claim: String,
    pub commit: AgentCommit,
    pub owner: Address,
    pub of_present_boot: bool,
    pub taken_at: DateTime<Utc>,
    pub tried_at: DateTime<Utc>,
    pub tries: i32,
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
    ) -> anyhow::Result<()>;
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
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn is_open(&self, seal_id: SealId) -> anyhow::Result<bool>;
    async fn no_more(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()>;
    async fn last_save_expected(
        &self,
        seal_id: SealId,
        within: Duration,
    ) -> anyhow::Result<bool>;
    async fn leave_to_the_disk(
        &self,
        seal_id: SealId,
        ticket: [u8; 32],
        now: DateTime<Utc>,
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
        let Some(agent_id) = holder.agent_id else {
            return Ok(Vec::new());
        };
        let seen = self.commits.last_block(holder.seal_id).await?;
        let (entries, _) = self.chain.entries_since(agent_id, seen).await?;
        if !entries.iter().any(|e| is_on_v2(&e.description)) {
            return Ok(Vec::new());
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

fn too_soon(paid_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let retry_at = paid_until? - Duration::seconds(THEN_EVERY_SECS) * (AT_ONCE - 1);
    (retry_at > now).then_some(retry_at)
}

fn saves_of(gas: u64) -> i32 {
    gas.div_ceil(GAS_OF_A_SAVE).clamp(1, 100) as i32
}

fn paid(paid_until: Option<DateTime<Utc>>, now: DateTime<Utc>, gas: u64) -> DateTime<Utc> {
    paid_until.map_or(now, |t| t.max(now)) + Duration::seconds(THEN_EVERY_SECS) * saves_of(gas)
}

struct Newest {
    number: i64,
    open: bool,
    done: bool,
    payload_hash: B256,
    paid_until: Option<DateTime<Utc>>,
}

struct Seen {
    newest: Option<Newest>,
    said_farewell: bool,
    saves_today: i64,
    saves_a_day: i64,
}

enum Verdict {
    Same(i64),
    Another(i64),
    Wait(DateTime<Utc>),
    Take(i64),
}

impl Seen {
    fn judge(&self, payload: Option<B256>, last: bool, now: DateTime<Utc>) -> Verdict {
        let newest = self.newest.as_ref();
        let same = newest.is_some_and(|n| Some(n.payload_hash) == payload);
        if let Some(open) = newest.filter(|n| n.open) {
            return if same {
                Verdict::Same(open.number)
            } else {
                Verdict::Another(open.number)
            };
        }
        let repeats = same && newest.is_some_and(|n| n.done);
        let farewell = last && !self.said_farewell;
        if !repeats && !farewell {
            if let Some(retry_at) = too_soon(newest.and_then(|n| n.paid_until), now) {
                return Verdict::Wait(retry_at);
            }
            if self.saves_today >= self.saves_a_day {
                return Verdict::Wait(now + Duration::seconds(DAY_IS_FULL_SECS));
            }
        }
        Verdict::Take(newest.map_or(1, |n| n.number + 1))
    }
}

pub struct PostgresCommitStore {
    pool: PgPool,
    saves_a_day: i64,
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
        now: DateTime<Utc>,
    ) -> anyhow::Result<Seen> {
        let newest = sqlx::query(
            r#"SELECT number, state, payload_hash, paid_until FROM agent_commits
               WHERE seal_id = $1 ORDER BY number DESC LIMIT 1"#,
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&mut *on)
        .await?
        .map(|row| {
            let state: String = row.try_get("state")?;
            anyhow::Ok(Newest {
                number: row.try_get("number")?,
                open: matches!(state.as_str(), "queued" | "sending"),
                done: state == "done",
                payload_hash: hash_of(&row, "payload_hash")?,
                paid_until: row.try_get("paid_until")?,
            })
        })
        .transpose()?;
        let said_farewell = sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM agent_commits
                WHERE seal_id = $1 AND boot = $2 AND last AND state IN ('queued', 'sending', 'done'))"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .fetch_one(&mut *on)
        .await?;
        Ok(Seen {
            newest,
            said_farewell,
            saves_today: saves_since(on, now - Duration::days(1)).await?,
            saves_a_day: self.saves_a_day,
        })
    }
}

async fn saves_since(on: &mut PgConnection, since: DateTime<Utc>) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(SUM(saves), 0)::bigint FROM agent_commits WHERE sent_at > $1",
    )
    .bind(since)
    .fetch_one(on)
    .await?)
}

async fn boot_seen(
    on: &mut PgConnection,
    seal_id: SealId,
    boot: [u8; 32],
) -> anyhow::Result<(BootSeen, Option<Vec<u8>>)> {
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
    Ok(if row.try_get("current")? {
        (BootSeen::Current, row.try_get("ticket_hash")?)
    } else if row.try_get("closed")? {
        (BootSeen::JustClosed, row.try_get("closed_ticket")?)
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
        r#"INSERT INTO agent_files (seal_id, account, hash, size, since, until)
           SELECT DISTINCT ON (n.account, n.hash) $1, n.account, n.hash, n.size, $2, $2
             FROM UNNEST($3::text[], $4::bytea[], $5::bigint[]) AS n(account, hash, size)
            WHERE NOT EXISTS (SELECT 1 FROM agent_files f
                              WHERE f.seal_id = $1 AND f.account = n.account AND f.hash = n.hash)"#,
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
        let seen = self.seen(&mut on, seal_id, boot, now).await?;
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
            return Ok(Submitted::NotTheCurrentBoot);
        }
        let seen = self.seen(&mut tx, seal, boot, now).await?;
        let number = match seen.judge(Some(payload_hash), commit.last, now) {
            Verdict::Same(number) => return Ok(Submitted::Open(number)),
            Verdict::Another(number) => return Ok(Submitted::AnotherOpen(number)),
            Verdict::Wait(retry_at) => return Ok(Submitted::TooSoon { retry_at }),
            Verdict::Take(number) => number,
        };
        sqlx::query(
            r#"INSERT INTO agent_commits
                 (seal_id, number, state, boot, last, payload_hash, payload, version, paid_until, created_at, owner, ticket)
               VALUES ($1, $2, 'queued', $3, $9, $4, $5, $6, $7, $8, $10, $11)"#,
        )
        .bind(seal.as_slice())
        .bind(number)
        .bind(boot.as_slice())
        .bind(payload_hash.as_slice())
        .bind(&commit.payload)
        .bind(commit.version().as_slice())
        .bind(seen.newest.and_then(|n| n.paid_until))
        .bind(now)
        .bind(commit.last)
        .bind(owner.as_slice())
        .bind(ticket)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Submitted::Open(number))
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
                     SELECT seal_id, number FROM agent_commits
                      WHERE (state = 'queued' AND (again_at IS NULL OR again_at <= $3))
                         OR (state = 'sending' AND kept_at < $2)
                      ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                   UPDATE agent_commits c
                      SET state = 'sending', worker = $1, kept_at = $3, again_at = NULL,
                          tried_at = COALESCE(c.tried_at, $3), tries = c.tries + 1
                     FROM next WHERE c.seal_id = next.seal_id AND c.number = next.number
                   RETURNING c.seal_id, c.number, c.payload, c.created_at, c.tx_hash, c.sent_at, c.tried_at, c.tries, c.owner,
                     (SELECT d.block FROM agent_commits d WHERE d.seal_id = c.seal_id AND d.state = 'done'
                       ORDER BY d.number DESC LIMIT 1) AS not_before,
                     EXISTS (SELECT 1 FROM container_status_bindings b
                              WHERE b.seal_id = c.seal_id AND b.enabled AND b.binding_hash = c.boot) AS present"#,
            )
            .bind(&claim)
            .bind(now - Duration::seconds(CLAIM_LOST_AFTER_SECS))
            .bind(now)
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else { return Ok(None) };
            let number: i64 = row.try_get("number")?;
            let commit = match AgentCommit::parse(&row.try_get::<String, _>("payload")?) {
                Ok(commit) => commit,
                Err(error) => {
                    let seal_id = SealId::try_from(row.try_get::<Vec<u8>, _>("seal_id")?.as_slice())?;
                    tracing::error!(?seal_id, number, %error, "a save cannot be read any more; it is given up");
                    let why = Outcome::Failed("this attestor cannot read it any more".into());
                    self.settle(seal_id, number, &claim, &why, now).await?;
                    continue;
                }
            };
            return Ok(Some(OpenCommit {
                number,
                claim,
                commit,
                owner: Address::try_from(row.try_get::<Vec<u8>, _>("owner")?.as_slice())?,
                of_present_boot: row.try_get("present")?,
                taken_at: row.try_get("created_at")?,
                tried_at: row.try_get("tried_at")?,
                tries: row.try_get("tries")?,
                tx_hash: some_hash_of(&row, "tx_hash")?,
                sent_at: row.try_get("sent_at")?,
                not_before: block_of(row.try_get("not_before")?)?,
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
    ) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query(
            r#"SELECT paid_until FROM agent_commits
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending' FOR UPDATE"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(claim)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(()) };
        let paid_until: Option<DateTime<Utc>> = row.try_get("paid_until")?;
        sqlx::query(
            r#"UPDATE agent_commits SET tx_hash = $4, sent_at = $5, kept_at = $5, paid_until = $6, saves = saves + $7
               WHERE seal_id = $1 AND number = $2 AND worker = $3"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(claim)
        .bind(update.tx_hash.as_slice())
        .bind(now)
        .bind(paid(paid_until, now, update.gas))
        .bind(saves_of(update.gas))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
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
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query(
            r#"SELECT payload FROM agent_commits
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending' FOR UPDATE"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(claim)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        end(&mut tx, seal_id, number, row.try_get("payload")?, outcome, now).await?;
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

    async fn no_more(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE container_status_bindings SET over_hash = $2
               WHERE seal_id = $1 AND (binding_hash = $2 OR closed_hash = $2)"#,
        )
        .bind(seal_id.as_slice())
        .bind(boot.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn last_save_expected(
        &self,
        seal_id: SealId,
        within: Duration,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM container_status_bindings b
                WHERE b.seal_id = $1 AND b.closed_hash IS NOT NULL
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

    async fn leave_to_the_disk(
        &self,
        seal_id: SealId,
        ticket: [u8; 32],
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query(
            r#"SELECT number, payload FROM agent_commits
               WHERE seal_id = $1 AND ticket = $2 AND state = 'queued' AND again_at IS NOT NULL AND tx_hash IS NULL
               FOR UPDATE"#,
        )
        .bind(seal_id.as_slice())
        .bind(ticket.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        end(&mut tx, seal_id, row.try_get("number")?, row.try_get("payload")?, &Outcome::Stale, now).await?;
        tx.commit().await?;
        Ok(true)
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
            saves_today: saves_since(&mut on, now - Duration::days(1)).await?,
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
        files_from(
            sqlx::query(
                r#"SELECT account, hash, size FROM agent_files
                   WHERE seal_id = $1 AND since <= $2 AND (until IS NULL OR until > $2)
                   ORDER BY account, hash"#,
            )
            .bind(seal_id.as_slice())
            .bind(row.try_get::<i64, _>("number")?)
            .fetch_all(&self.pool)
            .await?,
        )
        .map(Some)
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
                   SELECT hash, size FROM agent_files WHERE account = $1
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

async fn end(
    tx: &mut Transaction<'_, Postgres>,
    seal_id: SealId,
    number: i64,
    payload: Option<String>,
    outcome: &Outcome,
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
    if state == "done" {
        sqlx::query(
            "UPDATE agent_commits SET payload = NULL WHERE seal_id = $1 AND number < $2 AND payload IS NOT NULL",
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .execute(&mut **tx)
        .await?;
    }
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
    files: Vec<AgentFile>,
    uploaded: Vec<AgentFile>,
    outcome: Option<Outcome>,
    tx_hash: Option<B256>,
    claim: String,
    kept_at: Option<DateTime<Utc>>,
    sent_at: Option<DateTime<Utc>>,
    settled_at: Option<DateTime<Utc>>,
    paid_until: Option<DateTime<Utc>>,
    saves: i64,
}

impl Kept {
    fn is_open(&self) -> bool {
        matches!(self.state, "queued" | "sending")
    }

    fn end(&mut self, outcome: &Outcome, now: DateTime<Utc>) {
        self.settled_at = Some(now);
        if let Some(commit) = &self.commit {
            self.uploaded = commit.uploaded();
        }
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
}

#[derive(Default)]
pub struct InMemoryCommitStore {
    agents: Mutex<HashMap<SealId, Vec<Kept>>>,
    boots: Mutex<HashMap<SealId, KnownBoot>>,
    pub saves_a_day: Mutex<Option<i64>>,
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
        let still = Utc::now() - Duration::seconds(CLOSED_BOOT_SAVES_SECS);
        if known.current == Some(boot) {
            (BootSeen::Current, known.ticket)
        } else if known.closed.is_some_and(|(b, at)| b == boot && at > still) {
            (BootSeen::JustClosed, known.closed_ticket)
        } else {
            (BootSeen::Other, None)
        }
    }

    fn saves_today(&self, now: DateTime<Utc>) -> i64 {
        let since = now - Duration::days(1);
        self.agents
            .lock()
            .unwrap()
            .values()
            .flatten()
            .filter(|r| r.sent_at.is_some_and(|t| t > since))
            .map(|r| r.saves)
            .sum()
    }

    fn seen(&self, seal_id: SealId, boot: [u8; 32], now: DateTime<Utc>) -> Seen {
        let saves_today = self.saves_today(now);
        let agents = self.agents.lock().unwrap();
        let rows = agents.get(&seal_id).map_or(&[][..], Vec::as_slice);
        Seen {
            newest: rows.last().map(|r| Newest {
                number: r.number,
                open: r.is_open(),
                done: r.state == "done",
                payload_hash: r.payload_hash,
                paid_until: r.paid_until,
            }),
            said_farewell: rows
                .iter()
                .any(|r| r.last && r.boot == boot && (r.is_open() || r.state == "done")),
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
        Ok(standing(&self.seen(seal_id, boot, now), last, now, block))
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
        let seen = self.seen(commit.seal_id, boot, now);
        let number = match seen.judge(Some(commit.payload_hash()), commit.last, now) {
            Verdict::Same(number) => return Ok(Submitted::Open(number)),
            Verdict::Another(number) => return Ok(Submitted::AnotherOpen(number)),
            Verdict::Wait(retry_at) => return Ok(Submitted::TooSoon { retry_at }),
            Verdict::Take(number) => number,
        };
        self.agents
            .lock()
            .unwrap()
            .entry(commit.seal_id)
            .or_default()
            .push(Kept {
                number,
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
                files: vec![],
                uploaded: vec![],
                outcome: None,
                tx_hash: None,
                claim: String::new(),
                kept_at: None,
                sent_at: None,
                settled_at: None,
                paid_until: seen.newest.and_then(|n| n.paid_until),
                saves: 0,
            });
        Ok(Submitted::Open(number))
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
                rows.iter_mut().map(move |r| (not_before, r))
            })
            .filter(|(_, r)| match r.state {
                "queued" => r.again_at.is_none_or(|t| t <= now),
                "sending" => r.kept_at.is_some_and(|t| t < lost),
                _ => false,
            })
            .min_by_key(|(_, r)| r.taken_at);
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
                of_present_boot: boots
                    .get(&commit.seal_id)
                    .is_none_or(|b| b.current == Some(r.boot)),
                commit,
                owner: r.owner,
                taken_at: r.taken_at,
                tried_at: r.tried_at.unwrap(),
                tries: r.tries,
                tx_hash: r.tx_hash,
                sent_at: r.sent_at,
                not_before,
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
    ) -> anyhow::Result<()> {
        let mut agents = self.agents.lock().unwrap();
        if let Some(r) = held(&mut agents, seal_id, number, claim) {
            r.tx_hash = Some(update.tx_hash);
            r.sent_at = Some(now);
            r.kept_at = Some(now);
            r.paid_until = Some(paid(r.paid_until, now, update.gas));
            r.saves += i64::from(saves_of(update.gas));
        }
        Ok(())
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
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        let Some(r) = held(&mut agents, seal_id, number, claim) else {
            return Ok(false);
        };
        r.end(outcome, now);
        if matches!(outcome, Outcome::Done { .. }) {
            for r in agents.get_mut(&seal_id).unwrap() {
                if r.number < number {
                    r.commit = None;
                }
            }
        }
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

    async fn no_more(&self, seal_id: SealId, boot: [u8; 32]) -> anyhow::Result<()> {
        if let Some(known) = self.boots.lock().unwrap().get_mut(&seal_id) {
            if known.current == Some(boot) || known.closed.is_some_and(|(b, _)| b == boot) {
                known.over = Some(boot);
            }
        }
        Ok(())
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
            .and_then(|b| b.closed.filter(|(boot, _)| b.over != Some(*boot)))
            .filter(|(_, at)| *at > Utc::now() - within);
        let agents = self.agents.lock().unwrap();
        Ok(closed.is_some_and(|(boot, _)| {
            !agents.get(&seal_id).is_some_and(|rows| {
                rows.iter()
                    .any(|r| r.boot == boot && r.last && r.state == "done")
            })
        }))
    }

    async fn leave_to_the_disk(
        &self,
        seal_id: SealId,
        ticket: [u8; 32],
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        let found = agents.get_mut(&seal_id).and_then(|rows| {
            rows.iter_mut().find(|r| {
                r.state == "queued"
                    && r.ticket == Some(ticket)
                    && r.again_at.is_some()
                    && r.tx_hash.is_none()
            })
        });
        Ok(found.map(|r| r.end(&Outcome::Stale, now)).is_some())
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
        let saves_today = self.saves_today(now);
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
        Ok(of(false).or_else(|| of(true)).map(|r| {
            r.commit
                .as_ref()
                .map_or_else(|| r.files.clone(), |c| c.files.clone())
        }))
    }

    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64> {
        self.held_with(account, &[]).await
    }

    async fn held_with(&self, account: &str, files: &[AgentFile]) -> anyhow::Result<u64> {
        let agents = self.agents.lock().unwrap();
        let mut held = HashMap::new();
        for f in agents
            .values()
            .flatten()
            .flat_map(|r| &r.uploaded)
            .chain(files)
        {
            if f.account == account {
                held.insert(f.hash, f.size);
            }
        }
        Ok(held.values().sum())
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
