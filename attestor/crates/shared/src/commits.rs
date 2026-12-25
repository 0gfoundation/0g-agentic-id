use crate::agent_storage::{AgentFile, AgentFiles};
use crate::repo::deployment_tx;
use crate::traits::{ChainClient, DeploymentRepo, SentUpdate};
use crate::types::{AgentId, IntelligentData, SealId};
use alloy::primitives::{keccak256, Bytes, B256, U256};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub const MAX_ENTRIES: usize = 32;
pub const MAX_DESCRIPTION: usize = 4096;
pub const MAX_SEALED_KEY: usize = 2048;
pub const MAX_FILES: usize = 20_000;
pub const AT_ONCE: i32 = 10;
pub const THEN_EVERY_SECS: i64 = 7 * 60;
pub const GAS_OF_A_SAVE: u64 = 600_000;
pub const CLAIM_LOST_AFTER_SECS: i64 = 60;
pub const KEEP_UNDONE_DAYS: i64 = 7;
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
    pub last: bool,
    payload: String,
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
            last: bool,
        }
        let bad = |what: &str| BadCommit::Malformed(what.to_string());
        let wire: Wire = serde_json::from_str(payload)
            .map_err(|e| BadCommit::Malformed(format!("the commit cannot be read: {e}")))?;
        if wire.v != 1 {
            return Err(BadCommit::Malformed(format!(
                "commit version {}, this attestor takes 1",
                wire.v
            )));
        }
        let agent_id = U256::from_str_radix(&wire.agent_id, 10)
            .ok()
            .filter(|id| id.to_string() == wire.agent_id)
            .ok_or_else(|| bad("agent_id is not a decimal number"))?;
        let files = wire.files.ok_or(BadCommit::FilesMissing)?;
        if wire.entries.is_empty() {
            return Err(bad("a commit without entries"));
        }
        if wire.entries.len() != wire.sealed_keys.len() {
            return Err(bad("entries and sealed_keys differ in number"));
        }
        if wire.entries.len() > MAX_ENTRIES
            || files.len() > MAX_FILES
            || wire.entries.iter().any(|e| e.description.len() > MAX_DESCRIPTION)
            || wire.sealed_keys.iter().any(|k| k.len() > MAX_SEALED_KEY)
        {
            return Err(BadCommit::TooLarge("more than a commit may hold".into()));
        }
        if wire.sealed_keys.iter().any(|k| k.is_empty()) {
            return Err(bad("an entry without a key"));
        }
        let mut seen = HashSet::new();
        for file in &files {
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
            files: in_order(
                files
                    .into_iter()
                    .map(|f| AgentFile {
                        account: f.account,
                        hash: f.hash,
                        size: f.size,
                    })
                    .collect(),
            ),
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
    Done { number: i64, tx_hash: Option<B256> },
    AnotherOpen(i64),
    TooSoon { retry_at: DateTime<Utc> },
    NotTheCurrentBoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done { tx_hash: Option<B256> },
    Stale,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCommit {
    pub number: i64,
    pub commit: AgentCommit,
    pub taken_at: DateTime<Utc>,
    pub tx_hash: Option<B256>,
    pub sent_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    pub commits: i64,
    pub since: Option<DateTime<Utc>>,
}

#[async_trait]
pub trait CommitStore: Send + Sync {
    async fn submit(
        &self,
        commit: &AgentCommit,
        boot: [u8; 32],
        now: DateTime<Utc>,
    ) -> anyhow::Result<Submitted>;
    async fn outcome(&self, seal_id: SealId, number: i64) -> anyhow::Result<Option<Outcome>>;
    async fn claim(&self, worker: &str, now: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>>;
    async fn keep(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn sent(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        update: SentUpdate,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()>;
    async fn settle(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        outcome: &Outcome,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool>;
    async fn is_open(&self, seal_id: SealId) -> anyhow::Result<bool>;
    async fn waiting(&self) -> anyhow::Result<Waiting>;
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
        let entries = self.chain.intelligent_datas_of(agent_id).await?;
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

fn too_soon(paid_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let retry_at = paid_until? - Duration::seconds(THEN_EVERY_SECS) * (AT_ONCE - 1);
    (retry_at > now).then_some(retry_at)
}

fn paid(paid_until: Option<DateTime<Utc>>, now: DateTime<Utc>, gas: u64) -> DateTime<Utc> {
    let saves = gas.div_ceil(GAS_OF_A_SAVE).clamp(1, 100) as i32;
    paid_until.map_or(now, |t| t.max(now)) + Duration::seconds(THEN_EVERY_SECS) * saves
}

pub struct PostgresCommitStore {
    pool: PgPool,
}

impl PostgresCommitStore {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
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
    let accounts: Vec<&str> = files.iter().map(|f| f.account.as_str()).collect();
    let hashes: Vec<&[u8]> = files.iter().map(|f| f.hash.as_slice()).collect();
    let sizes = files
        .iter()
        .map(|f| i64::try_from(f.size))
        .collect::<Result<Vec<_>, _>>()?;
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

#[async_trait]
impl CommitStore for PostgresCommitStore {
    async fn submit(
        &self,
        commit: &AgentCommit,
        boot: [u8; 32],
        now: DateTime<Utc>,
    ) -> anyhow::Result<Submitted> {
        let (seal, payload_hash) = (commit.seal_id, commit.payload_hash());
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT 1 FROM deployments WHERE seal_id = $1 FOR UPDATE")
            .bind(seal.as_slice())
            .execute(&mut *tx)
            .await?;
        let current: Option<Option<Vec<u8>>> = sqlx::query_scalar(
            "SELECT binding_hash FROM container_status_bindings WHERE seal_id = $1 AND enabled",
        )
        .bind(seal.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        if current.flatten().as_deref() != Some(boot.as_slice()) {
            return Ok(Submitted::NotTheCurrentBoot);
        }
        let last = sqlx::query(
            r#"SELECT number, state, payload_hash, tx_hash, paid_until FROM agent_commits
               WHERE seal_id = $1 ORDER BY number DESC LIMIT 1"#,
        )
        .bind(seal.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let mut number = 1;
        let mut paid_until = None;
        if let Some(last) = last {
            let before: i64 = last.try_get("number")?;
            let same = hash_of(&last, "payload_hash")? == payload_hash;
            match last.try_get::<String, _>("state")?.as_str() {
                "queued" | "sending" if same => return Ok(Submitted::Open(before)),
                "queued" | "sending" => return Ok(Submitted::AnotherOpen(before)),
                "done" if same => {
                    return Ok(Submitted::Done {
                        number: before,
                        tx_hash: some_hash_of(&last, "tx_hash")?,
                    })
                }
                _ => {}
            }
            number = before + 1;
            paid_until = last.try_get::<Option<DateTime<Utc>>, _>("paid_until")?;
        }
        let farewell: bool = commit.last
            && !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM agent_commits WHERE seal_id = $1 AND boot = $2 AND last)",
            )
            .bind(seal.as_slice())
            .bind(boot.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        if let Some(retry_at) = too_soon(paid_until, now).filter(|_| !farewell) {
            return Ok(Submitted::TooSoon { retry_at });
        }
        sqlx::query(
            r#"INSERT INTO agent_commits
                 (seal_id, number, state, boot, last, payload_hash, payload, version, paid_until, created_at)
               VALUES ($1, $2, 'queued', $3, $9, $4, $5, $6, $7, $8)"#,
        )
        .bind(seal.as_slice())
        .bind(number)
        .bind(boot.as_slice())
        .bind(payload_hash.as_slice())
        .bind(&commit.payload)
        .bind(commit.version().as_slice())
        .bind(paid_until)
        .bind(now)
        .bind(commit.last)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Submitted::Open(number))
    }

    async fn outcome(&self, seal_id: SealId, number: i64) -> anyhow::Result<Option<Outcome>> {
        let row = sqlx::query(
            "SELECT state, tx_hash, reason FROM agent_commits WHERE seal_id = $1 AND number = $2",
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("commit {number} is not known"))?;
        Ok(match row.try_get::<String, _>("state")?.as_str() {
            "done" => Some(Outcome::Done {
                tx_hash: some_hash_of(&row, "tx_hash")?,
            }),
            "stale" => Some(Outcome::Stale),
            "failed" => Some(Outcome::Failed(
                row.try_get::<Option<String>, _>("reason")?.unwrap_or_default(),
            )),
            _ => None,
        })
    }

    async fn claim(&self, worker: &str, now: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>> {
        let row = sqlx::query(
            r#"WITH next AS (
                 SELECT seal_id, number FROM agent_commits
                  WHERE state = 'queued' OR (state = 'sending' AND kept_at < $2)
                  ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
               UPDATE agent_commits c SET state = 'sending', worker = $1, kept_at = $3
                 FROM next WHERE c.seal_id = next.seal_id AND c.number = next.number
               RETURNING c.number, c.payload, c.created_at, c.tx_hash, c.sent_at"#,
        )
        .bind(worker)
        .bind(now - Duration::seconds(CLAIM_LOST_AFTER_SECS))
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(OpenCommit {
            number: row.try_get("number")?,
            commit: AgentCommit::parse(&row.try_get::<String, _>("payload")?)?,
            taken_at: row.try_get("created_at")?,
            tx_hash: some_hash_of(&row, "tx_hash")?,
            sent_at: row.try_get("sent_at")?,
        }))
    }

    async fn keep(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let kept = sqlx::query(
            r#"UPDATE agent_commits SET kept_at = $4
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending'"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(worker)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(kept.rows_affected() == 1)
    }

    async fn sent(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        update: SentUpdate,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let paid_until: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT paid_until FROM agent_commits WHERE seal_id = $1 AND number = $2 FOR UPDATE",
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            r#"UPDATE agent_commits SET tx_hash = $4, sent_at = $5, kept_at = $5, paid_until = $6
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending'"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(worker)
        .bind(update.tx_hash.as_slice())
        .bind(now)
        .bind(paid(paid_until, now, update.gas))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn settle(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        outcome: &Outcome,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let (state, tx_hash, reason) = match outcome {
            Outcome::Done { tx_hash } => ("done", *tx_hash, None),
            Outcome::Stale => ("stale", None, None),
            Outcome::Failed(reason) => ("failed", None, Some(reason.as_str())),
        };
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"SELECT payload FROM agent_commits
               WHERE seal_id = $1 AND number = $2 AND worker = $3 AND state = 'sending' FOR UPDATE"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(worker)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        if let Outcome::Done { .. } = outcome {
            let commit = AgentCommit::parse(&row.try_get::<String, _>("payload")?)?;
            name_files(&mut tx, seal_id, number, &commit.files).await?;
        }
        sqlx::query(
            r#"UPDATE agent_commits
                  SET state = $3, tx_hash = COALESCE($4, tx_hash), reason = $5, payload = NULL, settled_at = $6
                WHERE seal_id = $1 AND number = $2"#,
        )
        .bind(seal_id.as_slice())
        .bind(number)
        .bind(state)
        .bind(tx_hash.map(|h| h.to_vec()))
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await?;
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

    async fn waiting(&self) -> anyhow::Result<Waiting> {
        let row = sqlx::query(
            r#"SELECT count(*) AS commits, min(created_at) AS since FROM agent_commits
               WHERE state IN ('queued', 'sending')"#,
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(Waiting {
            commits: row.try_get("commits")?,
            since: row.try_get("since")?,
        })
    }

    async fn files_of(
        &self,
        seal_id: SealId,
        version: B256,
    ) -> anyhow::Result<Option<Vec<AgentFile>>> {
        let row = sqlx::query(
            r#"SELECT number, state, payload FROM agent_commits
               WHERE seal_id = $1 AND version = $2 AND state IN ('queued', 'sending', 'done')
               ORDER BY number DESC LIMIT 1"#,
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
        let more: Vec<_> = files.iter().filter(|f| f.account == account).collect();
        let hashes: Vec<&[u8]> = more.iter().map(|f| f.hash.as_slice()).collect();
        let sizes = more
            .iter()
            .map(|f| i64::try_from(f.size))
            .collect::<Result<Vec<_>, _>>()?;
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
                             WHERE l.seal_id = c.seal_id AND l.number > c.number)"#,
        )
        .bind(now - Duration::days(KEEP_UNDONE_DAYS))
        .execute(&self.pool)
        .await?;
        Ok(gone.rows_affected())
    }
}

#[derive(Clone)]
struct Kept {
    number: i64,
    state: &'static str,
    boot: [u8; 32],
    last: bool,
    taken_at: DateTime<Utc>,
    payload_hash: B256,
    commit: Option<AgentCommit>,
    version: B256,
    files: Vec<AgentFile>,
    outcome: Option<Outcome>,
    tx_hash: Option<B256>,
    worker: String,
    kept_at: Option<DateTime<Utc>>,
    sent_at: Option<DateTime<Utc>>,
    settled_at: Option<DateTime<Utc>>,
    paid_until: Option<DateTime<Utc>>,
}

impl Kept {
    fn is_open(&self) -> bool {
        matches!(self.state, "queued" | "sending")
    }
}

#[derive(Default)]
pub struct InMemoryCommitStore {
    agents: Mutex<HashMap<SealId, Vec<Kept>>>,
    boots: Mutex<HashMap<SealId, [u8; 32]>>,
}

impl InMemoryCommitStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn only_boot(&self, seal_id: SealId, boot: [u8; 32]) {
        self.boots.lock().unwrap().insert(seal_id, boot);
    }
}

#[async_trait]
impl CommitStore for InMemoryCommitStore {
    async fn submit(
        &self,
        commit: &AgentCommit,
        boot: [u8; 32],
        now: DateTime<Utc>,
    ) -> anyhow::Result<Submitted> {
        if self
            .boots
            .lock()
            .unwrap()
            .get(&commit.seal_id)
            .is_some_and(|b| *b != boot)
        {
            return Ok(Submitted::NotTheCurrentBoot);
        }
        let mut agents = self.agents.lock().unwrap();
        let rows = agents.entry(commit.seal_id).or_default();
        let last = rows.last().cloned();
        if let Some(last) = &last {
            let same = last.payload_hash == commit.payload_hash();
            match last.state {
                "queued" | "sending" if same => return Ok(Submitted::Open(last.number)),
                "queued" | "sending" => return Ok(Submitted::AnotherOpen(last.number)),
                "done" if same => {
                    return Ok(Submitted::Done {
                        number: last.number,
                        tx_hash: last.tx_hash,
                    })
                }
                _ => {}
            }
        }
        let paid_until = last.as_ref().and_then(|l| l.paid_until);
        let farewell = commit.last && !rows.iter().any(|r| r.last && r.boot == boot);
        if let Some(retry_at) = too_soon(paid_until, now).filter(|_| !farewell) {
            return Ok(Submitted::TooSoon { retry_at });
        }
        let number = last.map_or(1, |l| l.number + 1);
        rows.push(Kept {
            number,
            state: "queued",
            boot,
            last: commit.last,
            taken_at: now,
            payload_hash: commit.payload_hash(),
            commit: Some(commit.clone()),
            version: commit.version(),
            files: vec![],
            outcome: None,
            tx_hash: None,
            worker: String::new(),
            kept_at: None,
            sent_at: None,
            settled_at: None,
            paid_until,
        });
        Ok(Submitted::Open(number))
    }

    async fn outcome(&self, seal_id: SealId, number: i64) -> anyhow::Result<Option<Outcome>> {
        self.agents
            .lock()
            .unwrap()
            .get(&seal_id)
            .and_then(|rows| rows.iter().find(|r| r.number == number))
            .map(|r| r.outcome.clone())
            .ok_or_else(|| anyhow::anyhow!("commit {number} is not known"))
    }

    async fn claim(&self, worker: &str, now: DateTime<Utc>) -> anyhow::Result<Option<OpenCommit>> {
        let lost = now - Duration::seconds(CLAIM_LOST_AFTER_SECS);
        let mut agents = self.agents.lock().unwrap();
        for rows in agents.values_mut() {
            for r in rows.iter_mut() {
                let free = r.state == "queued"
                    || (r.state == "sending" && r.kept_at.is_some_and(|t| t < lost));
                if free {
                    r.state = "sending";
                    r.worker = worker.to_string();
                    r.kept_at = Some(now);
                    return Ok(Some(OpenCommit {
                        number: r.number,
                        commit: r.commit.clone().unwrap(),
                        taken_at: r.taken_at,
                        tx_hash: r.tx_hash,
                        sent_at: r.sent_at,
                    }));
                }
            }
        }
        Ok(None)
    }

    async fn keep(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        Ok(held(&mut agents, seal_id, number, worker)
            .map(|r| r.kept_at = Some(now))
            .is_some())
    }

    async fn sent(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        update: SentUpdate,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let mut agents = self.agents.lock().unwrap();
        if let Some(r) = held(&mut agents, seal_id, number, worker) {
            r.tx_hash = Some(update.tx_hash);
            r.sent_at = Some(now);
            r.kept_at = Some(now);
            r.paid_until = Some(paid(r.paid_until, now, update.gas));
        }
        Ok(())
    }

    async fn settle(
        &self,
        seal_id: SealId,
        number: i64,
        worker: &str,
        outcome: &Outcome,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let mut agents = self.agents.lock().unwrap();
        let Some(r) = held(&mut agents, seal_id, number, worker) else {
            return Ok(false);
        };
        let commit = r.commit.take().unwrap();
        r.settled_at = Some(now);
        r.state = match outcome {
            Outcome::Done { tx_hash } => {
                r.tx_hash = tx_hash.or(r.tx_hash);
                r.files = commit.files;
                "done"
            }
            Outcome::Stale => "stale",
            Outcome::Failed(_) => "failed",
        };
        r.outcome = Some(match outcome {
            Outcome::Done { .. } => Outcome::Done { tx_hash: r.tx_hash },
            other => other.clone(),
        });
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

    async fn waiting(&self) -> anyhow::Result<Waiting> {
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
        })
    }

    async fn files_of(
        &self,
        seal_id: SealId,
        version: B256,
    ) -> anyhow::Result<Option<Vec<AgentFile>>> {
        Ok(self
            .agents
            .lock()
            .unwrap()
            .get(&seal_id)
            .and_then(|rows| {
                rows.iter().rev().find(|r| {
                    r.version == version && matches!(r.state, "queued" | "sending" | "done")
                })
            })
            .map(|r| {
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
        for f in agents.values().flatten().flat_map(|r| &r.files).chain(files) {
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
            let last = rows.last().map(|r| r.number);
            rows.retain(|r| {
                let keep = !matches!(r.state, "stale" | "failed")
                    || r.settled_at.is_none_or(|t| t >= old)
                    || Some(r.number) == last;
                gone += u64::from(!keep);
                keep
            });
        }
        Ok(gone)
    }
}

fn held<'a>(
    agents: &'a mut HashMap<SealId, Vec<Kept>>,
    seal_id: SealId,
    number: i64,
    worker: &str,
) -> Option<&'a mut Kept> {
    agents
        .get_mut(&seal_id)?
        .iter_mut()
        .find(|r| r.number == number && r.state == "sending" && r.worker == worker)
}
