use crate::clock;
use crate::types::SealId;
use alloy::primitives::{Bytes, TxHash, B256};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const KEPT_AFTER_STORED_SECS: i64 = 24 * 60 * 60;
pub const KEPT_WITHOUT_AN_AGENT_SECS: i64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFile {
    pub root: B256,
    pub content: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentEntry {
    pub at: DateTime<Utc>,
    pub tx_hash: Option<TxHash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueFile {
    pub root: B256,
    pub seal_id: SealId,
    pub content: Bytes,
    pub sent: Option<SentEntry>,
    pub tries: u32,
    pub kept_since: DateTime<Utc>,
}

#[async_trait]
pub trait FirstData: Send + Sync {
    async fn keep(&self, seal_id: SealId, files: &[FirstFile]) -> anyhow::Result<()>;
    async fn drop_unsent(&self, seal_id: SealId) -> anyhow::Result<()>;
    async fn content(&self, root: B256) -> anyhow::Result<Option<Bytes>>;
    async fn kept_for(&self, agents: &[SealId]) -> anyhow::Result<Vec<B256>>;
    async fn claim(&self, for_secs: i64, at_most: usize) -> anyhow::Result<Vec<DueFile>>;
    async fn hold(&self, root: B256, for_secs: i64) -> anyhow::Result<()>;
    async fn sending(&self, root: B256, sent: Option<SentEntry>) -> anyhow::Result<()>;
    async fn stored(&self, root: B256) -> anyhow::Result<()>;
    async fn again(&self, root: B256, in_secs: i64, why: &str) -> anyhow::Result<()>;
    async fn forget(&self) -> anyhow::Result<u64>;
}

pub struct PostgresFirstData {
    pool: PgPool,
}

impl PostgresFirstData {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

fn due_from(row: &PgRow) -> anyhow::Result<DueFile> {
    let sent_at: Option<DateTime<Utc>> = row.try_get("sent_at")?;
    let tx_hash: Option<Vec<u8>> = row.try_get("tx_hash")?;
    Ok(DueFile {
        root: B256::from_slice(row.try_get("root")?),
        seal_id: B256::from_slice(row.try_get("seal_id")?),
        content: Bytes::from(row.try_get::<Vec<u8>, _>("content")?),
        sent: sent_at.map(|at| SentEntry {
            at,
            tx_hash: tx_hash.map(|h| TxHash::from_slice(&h)),
        }),
        tries: u32::try_from(row.try_get::<i32, _>("tries")?).unwrap_or(0),
        kept_since: row.try_get("created_at")?,
    })
}

#[async_trait]
impl FirstData for PostgresFirstData {
    async fn keep(&self, seal_id: SealId, files: &[FirstFile]) -> anyhow::Result<()> {
        let now = clock::now();
        let mut tx = self.pool.begin().await?;
        for file in files {
            sqlx::query(
                "INSERT INTO first_data (root, seal_id, content, created_at, next_try) VALUES ($1, $2, $3, $4, $4)
                 ON CONFLICT (root) DO UPDATE SET created_at = excluded.created_at WHERE first_data.stored_at IS NULL",
            )
            .bind(file.root.as_slice())
            .bind(seal_id.as_slice())
            .bind(file.content.as_ref())
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn drop_unsent(&self, seal_id: SealId) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM first_data WHERE seal_id = $1 AND sent_at IS NULL AND stored_at IS NULL")
            .bind(seal_id.as_slice())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn content(&self, root: B256) -> anyhow::Result<Option<Bytes>> {
        let content: Option<Vec<u8>> = sqlx::query_scalar("SELECT content FROM first_data WHERE root = $1")
            .bind(root.as_slice())
            .fetch_optional(&self.pool)
            .await?;
        Ok(content.map(Bytes::from))
    }

    async fn kept_for(&self, agents: &[SealId]) -> anyhow::Result<Vec<B256>> {
        let agents: Vec<Vec<u8>> = agents.iter().map(|a| a.to_vec()).collect();
        let roots: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT root FROM first_data WHERE seal_id = ANY($1) ORDER BY created_at, root")
                .bind(&agents)
                .fetch_all(&self.pool)
                .await?;
        Ok(roots.iter().map(|r| B256::from_slice(r)).collect())
    }

    async fn claim(&self, for_secs: i64, at_most: usize) -> anyhow::Result<Vec<DueFile>> {
        let now = clock::now();
        let rows = sqlx::query(
            "UPDATE first_data SET next_try = $2
             WHERE root IN (SELECT f.root FROM first_data f JOIN deployments d USING (seal_id)
                            WHERE f.stored_at IS NULL AND f.next_try <= $1 AND d.agent_id IS NOT NULL
                            ORDER BY f.next_try, f.root LIMIT $3 FOR UPDATE OF f SKIP LOCKED)
             RETURNING *",
        )
        .bind(now)
        .bind(now + Duration::seconds(for_secs))
        .bind(at_most as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(due_from).collect()
    }

    async fn hold(&self, root: B256, for_secs: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE first_data SET next_try = $2 WHERE root = $1 AND stored_at IS NULL")
            .bind(root.as_slice())
            .bind(clock::now() + Duration::seconds(for_secs))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn sending(&self, root: B256, sent: Option<SentEntry>) -> anyhow::Result<()> {
        sqlx::query("UPDATE first_data SET sent_at = $2, tx_hash = $3 WHERE root = $1")
            .bind(root.as_slice())
            .bind(sent.as_ref().map(|s| s.at))
            .bind(sent.as_ref().and_then(|s| s.tx_hash).map(|h| h.to_vec()))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn stored(&self, root: B256) -> anyhow::Result<()> {
        sqlx::query("UPDATE first_data SET stored_at = $2, last_error = NULL WHERE root = $1")
            .bind(root.as_slice())
            .bind(clock::now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn again(&self, root: B256, in_secs: i64, why: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE first_data SET next_try = $2, tries = tries + 1, last_error = $3 WHERE root = $1")
            .bind(root.as_slice())
            .bind(clock::now() + Duration::seconds(in_secs))
            .bind(why)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn forget(&self) -> anyhow::Result<u64> {
        let now = clock::now();
        let done = sqlx::query(
            "DELETE FROM first_data f WHERE stored_at < $1
                OR (created_at < $2 AND NOT EXISTS (SELECT 1 FROM deployments d WHERE d.seal_id = f.seal_id AND d.agent_id IS NOT NULL))",
        )
        .bind(now - Duration::seconds(KEPT_AFTER_STORED_SECS))
        .bind(now - Duration::seconds(KEPT_WITHOUT_AN_AGENT_SECS))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }
}

#[derive(Clone, Debug)]
struct Kept {
    due: DueFile,
    next_try: DateTime<Utc>,
    stored_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

type IsMinted = Arc<dyn Fn(SealId) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct InMemoryFirstData {
    kept: Arc<Mutex<BTreeMap<B256, Kept>>>,
    is_minted: IsMinted,
}

impl InMemoryFirstData {
    pub fn new() -> Arc<Self> {
        Self::where_minted(Arc::new(|_| true))
    }

    pub fn where_minted(is_minted: IsMinted) -> Arc<Self> {
        Arc::new(Self {
            kept: Arc::default(),
            is_minted,
        })
    }

    pub fn is_stored(&self, root: B256) -> Option<bool> {
        self.kept.lock().unwrap().get(&root).map(|k| k.stored_at.is_some())
    }

    pub fn last_error(&self, root: B256) -> Option<String> {
        self.kept.lock().unwrap().get(&root).and_then(|k| k.last_error.clone())
    }

    pub fn sent(&self, root: B256) -> Option<SentEntry> {
        self.kept.lock().unwrap().get(&root).and_then(|k| k.due.sent.clone())
    }

    fn change(&self, root: B256, change: impl FnOnce(&mut Kept)) -> anyhow::Result<()> {
        if let Some(kept) = self.kept.lock().unwrap().get_mut(&root) {
            change(kept);
        }
        Ok(())
    }
}

#[async_trait]
impl FirstData for InMemoryFirstData {
    async fn keep(&self, seal_id: SealId, files: &[FirstFile]) -> anyhow::Result<()> {
        let now = clock::now();
        let mut kept = self.kept.lock().unwrap();
        for file in files {
            if let Some(had) = kept.get_mut(&file.root).filter(|k| k.stored_at.is_none()) {
                had.due.kept_since = now;
            }
            kept.entry(file.root).or_insert_with(|| Kept {
                due: DueFile {
                    root: file.root,
                    seal_id,
                    content: file.content.clone(),
                    sent: None,
                    tries: 0,
                    kept_since: now,
                },
                next_try: now,
                stored_at: None,
                last_error: None,
            });
        }
        Ok(())
    }

    async fn drop_unsent(&self, seal_id: SealId) -> anyhow::Result<()> {
        self.kept
            .lock()
            .unwrap()
            .retain(|_, k| k.due.seal_id != seal_id || k.due.sent.is_some() || k.stored_at.is_some());
        Ok(())
    }

    async fn content(&self, root: B256) -> anyhow::Result<Option<Bytes>> {
        Ok(self.kept.lock().unwrap().get(&root).map(|k| k.due.content.clone()))
    }

    async fn kept_for(&self, agents: &[SealId]) -> anyhow::Result<Vec<B256>> {
        let kept = self.kept.lock().unwrap();
        let mut roots: Vec<_> = kept.values().filter(|k| agents.contains(&k.due.seal_id)).collect();
        roots.sort_by_key(|k| (k.due.kept_since, k.due.root));
        Ok(roots.iter().map(|k| k.due.root).collect())
    }

    async fn claim(&self, for_secs: i64, at_most: usize) -> anyhow::Result<Vec<DueFile>> {
        let now = clock::now();
        let mut kept = self.kept.lock().unwrap();
        let mut due: Vec<_> = kept
            .values_mut()
            .filter(|k| k.stored_at.is_none() && k.next_try <= now && (self.is_minted)(k.due.seal_id))
            .collect();
        due.sort_by_key(|k| (k.next_try, k.due.root));
        due.truncate(at_most);
        Ok(due
            .into_iter()
            .map(|k| {
                k.next_try = now + Duration::seconds(for_secs);
                k.due.clone()
            })
            .collect())
    }

    async fn hold(&self, root: B256, for_secs: i64) -> anyhow::Result<()> {
        self.change(root, |k| {
            if k.stored_at.is_none() {
                k.next_try = clock::now() + Duration::seconds(for_secs);
            }
        })
    }

    async fn sending(&self, root: B256, sent: Option<SentEntry>) -> anyhow::Result<()> {
        self.change(root, |k| k.due.sent = sent)
    }

    async fn stored(&self, root: B256) -> anyhow::Result<()> {
        self.change(root, |k| {
            k.stored_at = Some(clock::now());
            k.last_error = None;
        })
    }

    async fn again(&self, root: B256, in_secs: i64, why: &str) -> anyhow::Result<()> {
        self.change(root, |k| {
            k.next_try = clock::now() + Duration::seconds(in_secs);
            k.due.tries += 1;
            k.last_error = Some(why.to_string());
        })
    }

    async fn forget(&self) -> anyhow::Result<u64> {
        let now = clock::now();
        let mut kept = self.kept.lock().unwrap();
        let before = kept.len();
        kept.retain(|_, k| {
            let long_stored = k.stored_at.is_some_and(|at| at < now - Duration::seconds(KEPT_AFTER_STORED_SECS));
            let no_agent = k.due.kept_since < now - Duration::seconds(KEPT_WITHOUT_AN_AGENT_SECS)
                && !(self.is_minted)(k.due.seal_id);
            !long_stored && !no_agent
        });
        Ok((before - kept.len()) as u64)
    }
}
