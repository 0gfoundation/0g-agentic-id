use crate::auth::delegation::{DelegationWire, KIND_OPERATOR, KIND_SESSION};
use alloy::primitives::{Address, B256};
use async_trait::async_trait;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const MAX_STORED_RECORDS: usize = 500;
pub const RECORD_RETENTION_SECS: i64 = 7 * 86_400;
pub const NONCE_RETENTION_SECS: i64 = 600;
pub const LAST_SEEN_MIN_INTERVAL_SECS: i64 = 300;
pub const MAX_ENVELOPE_NONCE_CHARS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordInsert {
    Stored,
    Updated,
    Capped,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct SeenDelegation {
    pub owner: Address,
    pub holder: Address,
    pub kind: String,
    pub agents: Vec<String>,
    pub permissions: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub id: B256,
    pub signature: Vec<u8>,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub revoked: bool,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl SeenDelegation {
    pub fn from_wire(
        record: &DelegationWire,
        signature: &[u8],
        at: chrono::DateTime<chrono::Utc>,
    ) -> Self {
        Self {
            owner: record.owner,
            holder: record.holder,
            kind: record.kind.clone(),
            agents: record
                .agents
                .iter()
                .map(|a| a.to_ascii_lowercase())
                .collect(),
            permissions: record.permissions.clone(),
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            id: record.id,
            signature: signature.to_vec(),
            first_seen: at,
            last_seen: at,
            revoked: false,
            revoked_at: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct DelegationState {
    pub id: B256,
    pub kind: String,
    pub owner: Address,
    pub holder: Address,
    pub agents: Vec<String>,
    pub permissions: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub revoked: bool,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub state: String,
}

#[async_trait]
pub trait DelegationRepo: Send + Sync {
    async fn record_seen(
        &self,
        record: &DelegationWire,
        signature: &[u8],
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<RecordInsert>;
    async fn get(&self, owner: Address, id: B256) -> anyhow::Result<Option<SeenDelegation>>;
    async fn list_by_owner(&self, owner: Address) -> anyhow::Result<Vec<SeenDelegation>>;
    async fn by_holder_for_agent(
        &self,
        holder: Address,
        seal_id: B256,
    ) -> anyhow::Result<Vec<SeenDelegation>>;
    async fn revoke(
        &self,
        id: B256,
        owner: Address,
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<RecordInsert>;
    async fn revoke_of_kind(
        &self,
        owner: Address,
        kind: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<()>;
    async fn session_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>>;
    async fn set_session_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()>;
    async fn operator_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>>;
    async fn set_operator_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()>;
    async fn last_revoke_all_request(
        &self,
        owner: Address,
        kind: &str,
    ) -> anyhow::Result<Option<i64>>;
    async fn record_revoke_all_request(&self, owner: Address, kind: &str, ts: i64) -> anyhow::Result<()>;
    async fn stored_count(&self, owner: Address) -> anyhow::Result<usize>;
    async fn remember_envelope_nonce(&self, nonce: &str) -> anyhow::Result<bool>;
    async fn is_revoked(
        &self,
        owner: Address,
        kind: &str,
        issued_at: i64,
        id: B256,
    ) -> anyhow::Result<bool>;
    async fn revocations(
        &self,
        owner: Address,
        since: i64,
    ) -> anyhow::Result<(Vec<B256>, Option<i64>, Option<i64>)>;
    async fn kind_cutoffs(&self, owner: Address) -> anyhow::Result<KindCutoffs>;
}

#[derive(Clone, Copy, Default)]
pub struct KindCutoffs {
    pub session: Option<i64>,
    pub operator: Option<i64>,
}

impl KindCutoffs {
    pub fn of_kind(&self, kind: &str) -> Option<i64> {
        match kind {
            KIND_SESSION => self.session,
            KIND_OPERATOR => self.operator,
            _ => None,
        }
    }
}

fn state_of(row: &SeenDelegation, now: i64, cutoffs: &KindCutoffs) -> String {
    if row.revoked {
        return "revoked".into();
    }
    if cutoffs
        .of_kind(&row.kind)
        .is_some_and(|cutoff| row.issued_at < cutoff)
    {
        return "revoked".into();
    }
    if row.expires_at != 0 && row.expires_at <= now {
        return "expired".into();
    }
    "active".into()
}

pub fn delegation_states(
    rows: Vec<SeenDelegation>,
    now: i64,
    cutoffs: &KindCutoffs,
) -> Vec<DelegationState> {
    rows.into_iter()
        .map(|row| {
            let kind = row.kind.clone();
            let issued_at = row.issued_at;
            let cut_off = !row.revoked
                && cutoffs
                    .of_kind(kind.as_str())
                    .is_some_and(|cutoff| issued_at < cutoff);
            let state = state_of(&row, now, cutoffs);
            DelegationState {
                revoked: row.revoked || cut_off,
                revoked_at: row.revoked_at.or_else(|| {
                    cut_off.then(|| {
                        chrono::DateTime::<chrono::Utc>::from_timestamp(
                            cutoffs.of_kind(kind.as_str()).unwrap_or_default(),
                            0,
                        )
                    })?
                }),
                id: row.id,
                kind,
                owner: row.owner,
                holder: row.holder,
                agents: row.agents,
                permissions: row.permissions,
                issued_at,
                expires_at: row.expires_at,
                first_seen: row.first_seen,
                last_seen: row.last_seen,
                state,
            }
        })
        .collect()
}

pub struct PostgresDelegationRepo {
    pool: PgPool,
}

impl PostgresDelegationRepo {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl DelegationRepo for PostgresDelegationRepo {
    async fn record_seen(
        &self,
        record: &DelegationWire,
        signature: &[u8],
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<RecordInsert> {
        let owner = format!("{:#x}", record.owner);
        let stored_last = sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT last_seen FROM delegation_records WHERE owner = $1 AND id = $2",
        )
        .bind(&owner)
        .bind(record.id.0.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .flatten();
        if stored_last.is_some_and(|last| {
            at.timestamp() - last.timestamp() < LAST_SEEN_MIN_INTERVAL_SECS
        }) {
            return Ok(RecordInsert::Updated);
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM delegation_records
             WHERE owner = $1 AND expires_at <> 0 AND expires_at < $2",
        )
        .bind(&owner)
        .bind(at.timestamp() - RECORD_RETENTION_SECS)
        .execute(&mut *tx)
        .await?;
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM delegation_records WHERE owner = $1",
        )
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await?;
        let exists = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM delegation_records WHERE owner = $1 AND id = $2",
        )
        .bind(&owner)
        .bind(record.id.0.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        if exists == 0 && count >= MAX_STORED_RECORDS as i64 {
            tx.commit().await?;
            return Ok(RecordInsert::Capped);
        }
        let inserted_fresh = sqlx::query_scalar::<_, bool>(
            "INSERT INTO delegation_records
               (id, owner, holder, kind, agents, permissions, issued_at, expires_at,
                signature, first_seen, last_seen, revoked, revoked_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,false,NULL)
             ON CONFLICT (owner, id) DO UPDATE
               SET signature = EXCLUDED.signature,
                   last_seen = EXCLUDED.last_seen
             RETURNING (xmax = 0)",
        )
        .bind(record.id.0.as_slice())
        .bind(&owner)
        .bind(format!("{:#x}", record.holder))
        .bind(&record.kind)
        .bind(
            record
                .agents
                .iter()
                .map(|a| a.to_ascii_lowercase())
                .collect::<Vec<_>>(),
        )
        .bind(&record.permissions)
        .bind(record.issued_at)
        .bind(record.expires_at)
        .bind(signature)
        .bind(at)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(if inserted_fresh {
            RecordInsert::Stored
        } else {
            RecordInsert::Updated
        })
    }

    async fn get(&self, owner: Address, id: B256) -> anyhow::Result<Option<SeenDelegation>> {
        let row = sqlx::query(
            "SELECT id, owner, holder, kind, agents, permissions, issued_at, expires_at,
                    signature, first_seen, last_seen, revoked, revoked_at
             FROM delegation_records WHERE owner = $1 AND id = $2",
        )
        .bind(format!("{:#x}", owner))
        .bind(id.0.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| seen_from_row(&row)).transpose()
    }

    async fn list_by_owner(&self, owner: Address) -> anyhow::Result<Vec<SeenDelegation>> {
        let rows = sqlx::query(
            "SELECT id, owner, holder, kind, agents, permissions, issued_at, expires_at,
                    signature, first_seen, last_seen, revoked, revoked_at
             FROM delegation_records
             WHERE owner = $1 AND kind IN ('session', 'operator')
             ORDER BY first_seen, id",
        )
        .bind(format!("{:#x}", owner))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(seen_from_row).collect()
    }

    async fn by_holder_for_agent(
        &self,
        holder: Address,
        seal_id: B256,
    ) -> anyhow::Result<Vec<SeenDelegation>> {
        let rows = sqlx::query(
            "SELECT id, owner, holder, kind, agents, permissions, issued_at, expires_at,
                    signature, first_seen, last_seen, revoked, revoked_at
             FROM delegation_records
             WHERE holder = $1
               AND ((agents IS NOT NULL AND $2::text = ANY (agents))
                    OR (kind = 'session' AND agents = '{}'))
             ORDER BY last_seen DESC",
        )
        .bind(format!("{:#x}", holder))
        .bind(format!("{:#x}", seal_id))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(seen_from_row).collect()
    }

    async fn revoke(&self, id: B256, owner: Address, at: chrono::DateTime<chrono::Utc>)
        -> anyhow::Result<RecordInsert> {
        let owner = format!("{owner:#x}");
        let zero_holder = format!("{:#x}", Address::ZERO);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM delegation_records
             WHERE owner = $1 AND expires_at <> 0 AND expires_at < $2",
        )
        .bind(&owner)
        .bind(at.timestamp() - RECORD_RETENTION_SECS)
        .execute(&mut *tx)
        .await?;
        let exists = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM delegation_records WHERE owner = $1 AND id = $2",
        )
        .bind(&owner)
        .bind(id.0.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        if exists == 0 {
            let count = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM delegation_records WHERE owner = $1",
            )
            .bind(&owner)
            .fetch_one(&mut *tx)
            .await?;
            if count >= MAX_STORED_RECORDS as i64 {
                tx.commit().await?;
                return Ok(RecordInsert::Capped);
            }
        }
        sqlx::query(
            "INSERT INTO delegation_records
               (id, owner, holder, kind, agents, permissions, issued_at, expires_at,
                signature, first_seen, last_seen, revoked, revoked_at)
             VALUES ($1,$2,$3,'unknown','{}','{}',0,0,'', $4, $4, true, $4)
             ON CONFLICT (owner, id) DO UPDATE
                SET revoked = true, revoked_at = $4",
        )
        .bind(id.0.as_slice())
        .bind(&owner)
        .bind(&zero_holder)
        .bind(at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(if exists > 0 {
            RecordInsert::Updated
        } else {
            RecordInsert::Stored
        })
    }

    async fn revoke_of_kind(
        &self,
        owner: Address,
        kind: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE delegation_records
             SET revoked = true, revoked_at = $2
             WHERE owner = $1 AND kind = $3 AND NOT revoked",
        )
        .bind(format!("{:#x}", owner))
        .bind(at)
        .bind(kind)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn session_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar::<_, Option<i64>>(
            "SELECT cutoff FROM delegation_session_cutoffs WHERE owner = $1",
        )
        .bind(format!("{:#x}", owner))
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    async fn set_session_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO delegation_session_cutoffs (owner, cutoff) VALUES ($1, $2)
             ON CONFLICT (owner) DO UPDATE SET cutoff = EXCLUDED.cutoff",
        )
        .bind(format!("{:#x}", owner))
        .bind(cutoff)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn operator_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar::<_, Option<i64>>(
            "SELECT cutoff FROM delegation_operator_cutoffs WHERE owner = $1",
        )
        .bind(format!("{:#x}", owner))
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    async fn set_operator_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO delegation_operator_cutoffs (owner, cutoff) VALUES ($1, $2)
             ON CONFLICT (owner) DO UPDATE SET cutoff = EXCLUDED.cutoff",
        )
        .bind(format!("{:#x}", owner))
        .bind(cutoff)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn last_revoke_all_request(
        &self,
        owner: Address,
        kind: &str,
    ) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar::<_, Option<i64>>(
            "SELECT request_ts FROM delegation_revoke_sessions_watermarks WHERE owner = $1 AND kind = $2",
        )
        .bind(format!("{:#x}", owner))
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    async fn record_revoke_all_request(&self, owner: Address, kind: &str, ts: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO delegation_revoke_sessions_watermarks (owner, kind, request_ts)
             VALUES ($1, $2, $3)
             ON CONFLICT (owner, kind) DO UPDATE SET request_ts = EXCLUDED.request_ts",
        )
        .bind(format!("{:#x}", owner))
        .bind(kind)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn kind_cutoffs(&self, owner: Address) -> anyhow::Result<KindCutoffs> {
        let row: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
            "SELECT (SELECT cutoff FROM delegation_session_cutoffs WHERE owner = $1), \
             (SELECT cutoff FROM delegation_operator_cutoffs WHERE owner = $1)",
        )
        .bind(format!("{owner:#x}"))
        .fetch_optional(&self.pool)
        .await?;
        let (session, operator) = row.unwrap_or((None, None));
        Ok(KindCutoffs { session, operator })
    }

    async fn stored_count(&self, owner: Address) -> anyhow::Result<usize> {
        let owner = format!("{owner:#x}");
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM delegation_records
             WHERE owner = $1 AND expires_at <> 0 AND expires_at < $2",
        )
        .bind(&owner)
        .bind(chrono::Utc::now().timestamp() - RECORD_RETENTION_SECS)
        .execute(&mut *tx)
        .await?;
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM delegation_records WHERE owner = $1",
        )
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    async fn remember_envelope_nonce(&self, nonce: &str) -> anyhow::Result<bool> {
        sqlx::query(
            "DELETE FROM delegation_envelope_nonces WHERE seen_at < now() - $1::interval",
        )
        .bind(format!("{} seconds", NONCE_RETENTION_SECS))
        .execute(&self.pool)
        .await?;
        let row = sqlx::query(
            "INSERT INTO delegation_envelope_nonces (nonce) VALUES ($1)
             ON CONFLICT (nonce) DO NOTHING",
        )
        .bind(nonce)
        .execute(&self.pool)
        .await?;
        Ok(row.rows_affected() > 0)
    }

    async fn is_revoked(
        &self,
        owner: Address,
        kind: &str,
        issued_at: i64,
        id: B256,
    ) -> anyhow::Result<bool> {
        let revoked_row = sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT revoked_at FROM delegation_records WHERE owner = $1 AND id = $2",
        )
        .bind(format!("{:#x}", owner))
        .bind(id.0.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .flatten();
        if revoked_row.is_some() {
            return Ok(true);
        }
        let cutoff = match kind {
            crate::auth::delegation::KIND_SESSION => self.session_cutoff(owner).await?,
            crate::auth::delegation::KIND_OPERATOR => self.operator_cutoff(owner).await?,
            _ => None,
        };
        Ok(cutoff.is_some_and(|cutoff| issued_at < cutoff))
    }

    async fn revocations(
        &self,
        owner: Address,
        since: i64,
    ) -> anyhow::Result<(Vec<B256>, Option<i64>, Option<i64>)> {
        let ids = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT id FROM delegation_records
             WHERE owner = $1 AND revoked_at IS NOT NULL AND revoked_at >= $2",
        )
        .bind(format!("{:#x}", owner))
        .bind(chrono::DateTime::<chrono::Utc>::from_timestamp(since, 0).unwrap_or_default())
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(ids.len());
        for raw in ids {
            let mut bytes = [0u8; 32];
            if raw.len() == 32 {
                bytes.copy_from_slice(&raw);
                out.push(B256::from(bytes));
            }
        }
        Ok((
            out,
            self.session_cutoff(owner).await?,
            self.operator_cutoff(owner).await?,
        ))
    }
}

fn seen_from_row(row: &sqlx::postgres::PgRow) -> anyhow::Result<SeenDelegation> {
    use sqlx::Row;
    let raw: Vec<u8> = row
        .try_get("id")
        .map_err(|_| anyhow::anyhow!("stored delegation id is not readable"))?;
    let mut id = [0u8; 32];
    anyhow::ensure!(raw.len() == 32, "stored delegation id is not 32 bytes");
    id.copy_from_slice(&raw);
    let owner: String = row.try_get("owner")?;
    let holder: String = row.try_get("holder")?;
    Ok(SeenDelegation {
        owner: owner
            .parse()
            .map_err(|_| anyhow::anyhow!("stored delegation owner is not an address"))?,
        holder: holder
            .parse()
            .map_err(|_| anyhow::anyhow!("stored delegation holder is not an address"))?,
        kind: row.try_get("kind")?,
        agents: row
            .try_get::<Option<Vec<String>>, _>("agents")?
            .unwrap_or_default(),
        permissions: row
            .try_get::<Option<Vec<String>>, _>("permissions")?
            .unwrap_or_default(),
        issued_at: row.try_get("issued_at")?,
        expires_at: row.try_get("expires_at")?,
        id: B256::from(id),
        signature: row
            .try_get::<Option<Vec<u8>>, _>("signature")?
            .unwrap_or_default(),
        first_seen: row.try_get("first_seen")?,
        last_seen: row.try_get("last_seen")?,
        revoked: row.try_get("revoked")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

fn prune_owner_rows(
    rows: &mut HashMap<(Address, B256), SeenDelegation>,
    owner: Address,
    at: chrono::DateTime<chrono::Utc>,
) {
    let cutoff = at.timestamp() - RECORD_RETENTION_SECS;
    rows.retain(|_, row| {
        row.owner != owner || row.expires_at == 0 || row.expires_at >= cutoff
    });
}

pub fn in_memory() -> Arc<dyn DelegationRepo> {
    Arc::new(InMemoryDelegationRepo {
        rows: Mutex::new(HashMap::new()),
        cutoffs: Mutex::new(HashMap::new()),
        operator_cutoffs: Mutex::new(HashMap::new()),
        revoke_all_watermarks: Mutex::new(HashMap::new()),
        envelope_nonces:
            Mutex::new(std::collections::HashMap::<String, chrono::DateTime<chrono::Utc>>::new()),
    })
}

struct InMemoryDelegationRepo {
    rows: Mutex<HashMap<(Address, B256), SeenDelegation>>,
    cutoffs: Mutex<HashMap<Address, i64>>,
    operator_cutoffs: Mutex<HashMap<Address, i64>>,
    revoke_all_watermarks: Mutex<HashMap<(Address, String), i64>>,
    envelope_nonces:
        Mutex<std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>>,
}

#[async_trait]
impl DelegationRepo for InMemoryDelegationRepo {
    async fn record_seen(
        &self,
        record: &DelegationWire,
        signature: &[u8],
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<RecordInsert> {
        let mut rows = self.rows.lock().unwrap();
        prune_owner_rows(&mut rows, record.owner, at);
        if let Some(row) = rows.get(&(record.owner, record.id)) {
            if at.timestamp() - row.last_seen.timestamp() < LAST_SEEN_MIN_INTERVAL_SECS {
                return Ok(RecordInsert::Updated);
            }
        }
        if let Some(row) = rows.get_mut(&(record.owner, record.id)) {
            row.signature = signature.to_vec();
            row.last_seen = at;
            return Ok(RecordInsert::Updated);
        }
        if rows
            .values()
            .filter(|row| row.owner == record.owner)
            .count()
            >= MAX_STORED_RECORDS
        {
            return Ok(RecordInsert::Capped);
        }
        rows.insert(
            (record.owner, record.id),
            SeenDelegation::from_wire(record, signature, at),
        );
        Ok(RecordInsert::Stored)
    }

    async fn get(&self, owner: Address, id: B256) -> anyhow::Result<Option<SeenDelegation>> {
        Ok(self.rows.lock().unwrap().get(&(owner, id)).cloned())
    }

    async fn list_by_owner(&self, owner: Address) -> anyhow::Result<Vec<SeenDelegation>> {
        let mut rows: Vec<SeenDelegation> = self
            .rows
            .lock()
            .unwrap()
            .values()
            .filter(|row| {
                row.owner == owner
                    && (row.kind == KIND_SESSION || row.kind == crate::auth::delegation::KIND_OPERATOR)
            })
            .cloned()
            .collect();
        rows.sort_by(|a, b| (a.first_seen, a.id).cmp(&(b.first_seen, b.id)));
        Ok(rows)
    }

    async fn by_holder_for_agent(
        &self,
        holder: Address,
        seal_id: B256,
    ) -> anyhow::Result<Vec<SeenDelegation>> {
        let mut out: Vec<SeenDelegation> = self
            .rows
            .lock()
            .unwrap()
            .values()
            .filter(|row| {
                row.holder == holder
                    && (row.agents.iter().any(|a| a.parse() == Ok(seal_id))
                        || (row.kind == KIND_SESSION && row.agents.is_empty()))
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        Ok(out)
    }

    async fn revoke(&self, id: B256, owner: Address, at: chrono::DateTime<chrono::Utc>)
        -> anyhow::Result<RecordInsert> {
        let mut rows = self.rows.lock().unwrap();
        prune_owner_rows(&mut rows, owner, at);
        if let Some(row) = rows.get_mut(&(owner, id)) {
            row.revoked = true;
            row.revoked_at = Some(at);
            return Ok(RecordInsert::Updated);
        }
        if rows
            .values()
            .filter(|row| row.owner == owner)
            .count()
            >= MAX_STORED_RECORDS
        {
            return Ok(RecordInsert::Capped);
        }
        rows.insert(
            (owner, id),
            SeenDelegation {
                owner,
                holder: alloy::primitives::Address::ZERO,
                kind: "unknown".into(),
                agents: vec![],
                permissions: vec![],
                issued_at: 0,
                expires_at: 0,
                id,
                signature: vec![],
                first_seen: at,
                last_seen: at,
                revoked: true,
                revoked_at: Some(at),
            },
        );
        Ok(RecordInsert::Stored)
    }

    async fn revoke_of_kind(
        &self,
        owner: Address,
        kind: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<()> {
        let mut rows = self.rows.lock().unwrap();
        for row in rows.values_mut() {
            if row.owner == owner && !row.revoked && row.kind == kind {
                row.revoked = true;
                row.revoked_at = Some(at);
            }
        }
        Ok(())
    }

    async fn session_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>> {
        Ok(self.cutoffs.lock().unwrap().get(&owner).copied())
    }

    async fn set_session_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()> {
        self.cutoffs.lock().unwrap().insert(owner, cutoff);
        Ok(())
    }

    async fn operator_cutoff(&self, owner: Address) -> anyhow::Result<Option<i64>> {
        Ok(self.operator_cutoffs.lock().unwrap().get(&owner).copied())
    }

    async fn set_operator_cutoff(&self, owner: Address, cutoff: i64) -> anyhow::Result<()> {
        self.operator_cutoffs
            .lock()
            .unwrap()
            .insert(owner, cutoff);
        Ok(())
    }

    async fn last_revoke_all_request(
        &self,
        owner: Address,
        kind: &str,
    ) -> anyhow::Result<Option<i64>> {
        Ok(self
            .revoke_all_watermarks
            .lock()
            .unwrap()
            .get(&(owner, kind.to_string()))
            .copied())
    }

    async fn record_revoke_all_request(
        &self,
        owner: Address,
        kind: &str,
        ts: i64,
    ) -> anyhow::Result<()> {
        self.revoke_all_watermarks
            .lock()
            .unwrap()
            .insert((owner, kind.to_string()), ts);
        Ok(())
    }

    async fn kind_cutoffs(&self, owner: Address) -> anyhow::Result<KindCutoffs> {
        Ok(KindCutoffs {
            session: self.cutoffs.lock().unwrap().get(&owner).copied(),
            operator: self.operator_cutoffs.lock().unwrap().get(&owner).copied(),
        })
    }

    async fn stored_count(&self, owner: Address) -> anyhow::Result<usize> {
        let mut rows = self.rows.lock().unwrap();
        let now = chrono::Utc::now();
        prune_owner_rows(&mut rows, owner, now);
        Ok(rows
            .values()
            .filter(|row| row.owner == owner)
            .count())
    }

    async fn remember_envelope_nonce(&self, nonce: &str) -> anyhow::Result<bool> {
        let mut seen = self.envelope_nonces.lock().unwrap();
        let cutoff = chrono::Utc::now() - chrono::Duration::seconds(NONCE_RETENTION_SECS);
        seen.retain(|_, at| *at > cutoff);
        Ok(seen
            .insert(nonce.to_string(), chrono::Utc::now())
            .is_none())
    }

    async fn is_revoked(
        &self,
        owner: Address,
        kind: &str,
        issued_at: i64,
        id: B256,
    ) -> anyhow::Result<bool> {
        if self
            .rows
            .lock()
            .unwrap()
            .get(&(owner, id))
            .is_some_and(|row| row.revoked)
        {
            return Ok(true);
        }
        let cutoff = match kind {
            KIND_SESSION => self.cutoffs.lock().unwrap().get(&owner).copied(),
            crate::auth::delegation::KIND_OPERATOR => {
                self.operator_cutoffs.lock().unwrap().get(&owner).copied()
            }
            _ => None,
        };
        Ok(cutoff.is_some_and(|cutoff| issued_at < cutoff))
    }

    async fn revocations(
        &self,
        owner: Address,
        since: i64,
    ) -> anyhow::Result<(Vec<B256>, Option<i64>, Option<i64>)> {
        let since = chrono::DateTime::from_timestamp(since, 0).unwrap_or_default();
        let ids = self
            .rows
            .lock()
            .unwrap()
            .values()
            .filter(|row| row.owner == owner && row.revoked_at.is_some_and(|at| at >= since))
            .map(|row| row.id)
            .collect();
        let session = self.cutoffs.lock().unwrap().get(&owner).copied();
        let operator = self.operator_cutoffs.lock().unwrap().get(&owner).copied();
        Ok((ids, session, operator))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::delegation::KIND_OPERATOR;
    use alloy::primitives::{Address, B256};
    use chrono::Utc;

    const CHAIN_ID: u64 = 1;

    fn record(id: [u8; 32], kind: &str, agents: Vec<String>) -> DelegationWire {
        DelegationWire {
            owner: Address::repeat_byte(1),
            holder: Address::repeat_byte(2),
            kind: kind.into(),
            agents,
            permissions: vec!["status".into()],
            expires_at: 4_000_000_000,
            issued_at: 1_000_000_000,
            id: B256::from(id),
        }
    }

    async fn fresh() -> Arc<dyn DelegationRepo> {
        let repo = in_memory();
        let session = record([1u8; 32], KIND_SESSION, vec![]);
        repo.record_seen(&session, &[9u8; 65], Utc::now())
            .await
            .unwrap();
        repo.record_seen(
            &record(
                [2u8; 32],
                KIND_OPERATOR,
                vec![format!("{:#x}", B256::repeat_byte(3))],
            ),
            &[8u8; 65],
            Utc::now(),
        )
        .await
        .unwrap();
        repo
    }

    #[tokio::test]
    async fn seen_records_keep_first_and_last_seen() {
        let repo = fresh().await;
        let later = Utc::now() + chrono::Duration::seconds(320);
        let session = record([1u8; 32], KIND_SESSION, vec![]);
        repo.record_seen(&session, &[7u8; 65], later).await.unwrap();
        let row = repo.get(Address::repeat_byte(1), B256::from([1u8; 32])).await.unwrap().unwrap();
        assert!(row.last_seen > row.first_seen);
        assert_eq!(row.signature, vec![7u8; 65]);
        assert_eq!(
            repo.list_by_owner(Address::repeat_byte(1))
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn revocation_by_id_and_holder_scoped_lookup() {
        let repo = fresh().await;
        let seal = B256::repeat_byte(3);
        let session_id = B256::from([1u8; 32]);
        repo.revoke(session_id, Address::repeat_byte(1), Utc::now()).await.unwrap();
        assert!(
            repo.get(Address::repeat_byte(1), session_id).await.unwrap().unwrap().revoked,
            "revoking a seen record marks it"
        );
        let holder_rows = repo
            .by_holder_for_agent(Address::repeat_byte(2), seal)
            .await
            .unwrap();
        assert_eq!(
            holder_rows.len(),
            2,
            "the agent-listed operator record and the all-agents session record both match"
        );
        repo.revoke(B256::from([9u8; 32]), Address::repeat_byte(1), Utc::now())
            .await
            .unwrap();
        assert_eq!(
            repo.list_by_owner(Address::repeat_byte(1))
                .await
                .unwrap()
                .len(),
            2,
            "an unseen id is revoked under the signing owner and still counted, but not listed"
        );
        assert!(
            repo.get(Address::repeat_byte(1), B256::from([9u8; 32]))
                .await
                .unwrap()
                .unwrap()
                .revoked,
            "the unseen id is revoked when it is seen later"
        );
    }

    #[tokio::test]
    async fn the_session_cutoff_refuses_seen_and_unseen_records() {
        let repo = in_memory();
        let owner = Address::repeat_byte(1);
        let old = record([4u8; 32], KIND_SESSION, vec![]);
        repo.record_seen(&old, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        let cutoff = 2_000_000_000i64;
        repo.set_session_cutoff(owner, cutoff).await.unwrap();
        assert!(
            repo.is_revoked(owner, KIND_SESSION, old.issued_at, old.id)
                .await
                .unwrap(),
            "the seen, older session record is refused"
        );
        assert!(
            repo.is_revoked(owner, KIND_SESSION, cutoff - 1, B256::from([5u8; 32]))
                .await
                .unwrap(),
            "an unseen session record issued before the cutoff would be refused"
        );
        let after = DelegationWire {
            issued_at: cutoff + 1,
            ..record([6u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&after, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        assert!(
            !repo
                .is_revoked(owner, KIND_SESSION, after.issued_at, after.id)
                .await
                .unwrap(),
            "a session record issued after the cutoff is accepted"
        );
        assert!(!repo
            .is_revoked(owner, KIND_OPERATOR, 1, B256::from([7u8; 32]))
            .await
            .unwrap());
        let (ids, stored_cutoff, _) = repo.revocations(owner, 0).await.unwrap();
        assert!(
            ids.is_empty(),
            "the cutoff refuses without marking ids revoked"
        );
        assert_eq!(stored_cutoff, Some(cutoff));
    }

    #[tokio::test]
    async fn the_operator_cutoff_refuses_seen_and_unseen_operator_records() {
        let repo = in_memory();
        let owner = Address::repeat_byte(1);
        let old = record(
            [8u8; 32],
            KIND_OPERATOR,
            vec![format!("{:#x}", B256::repeat_byte(3))],
        );
        repo.record_seen(&old, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        let cutoff = 2_000_000_000i64;
        repo.set_operator_cutoff(owner, cutoff).await.unwrap();
        assert!(
            repo.is_revoked(owner, KIND_OPERATOR, old.issued_at, old.id)
                .await
                .unwrap(),
            "the seen, older operator record is refused"
        );
        assert!(
            repo
                .is_revoked(owner, KIND_OPERATOR, cutoff - 1, B256::from([9u8; 32]))
                .await
                .unwrap(),
            "an unseen operator record issued before the cutoff would be refused"
        );
        let after = DelegationWire {
            issued_at: cutoff + 1,
            ..record(
                [10u8; 32],
                KIND_OPERATOR,
                vec![format!("{:#x}", B256::repeat_byte(3))],
            )
        };
        repo.record_seen(&after, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        assert!(
            !repo
                .is_revoked(owner, KIND_OPERATOR, after.issued_at, after.id)
                .await
                .unwrap(),
            "an operator record issued after the cutoff is accepted"
        );
        assert!(
            !repo.is_revoked(owner, KIND_SESSION, 1, B256::from([11u8; 32]))
                .await
                .unwrap(),
            "the operator cutoff does not touch session records"
        );
    }

    #[tokio::test]
    async fn revocations_are_reported_since_a_time() {
        let repo = fresh().await;
        let owner = Address::repeat_byte(1);
        repo.revoke(B256::from([1u8; 32]), Address::repeat_byte(1), Utc::now())
            .await
            .unwrap();
        let (ids, cutoff, _) = repo.revocations(owner, 0).await.unwrap();
        assert_eq!(ids, vec![B256::from([1u8; 32])]);
        assert_eq!(cutoff, None);
        let (later, _, _) = repo
            .revocations(owner, chrono::Utc::now().timestamp() + 100)
            .await
            .unwrap();
        assert!(later.is_empty(), "nothing revoked after a future time");
    }

    #[tokio::test]
    async fn the_same_id_is_scoped_to_its_owner() {
        let repo = in_memory();
        let owner_b = Address::repeat_byte(1);
        let owner_m = Address::repeat_byte(5);
        let squatted = DelegationWire {
            owner: owner_m,
            holder: Address::repeat_byte(2),
            ..record([0x41u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&squatted, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        let real = DelegationWire {
            owner: owner_b,
            holder: Address::repeat_byte(3),
            ..record([0x41u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&real, &[2u8; 65], Utc::now())
            .await
            .unwrap();
        let m_row = repo.get(owner_m, squatted.id).await.unwrap().unwrap();
        let b_row = repo.get(owner_b, real.id).await.unwrap().unwrap();
        assert_eq!(m_row.owner, owner_m);
        assert_eq!(b_row.owner, owner_b);
        assert!(!repo
            .is_revoked(owner_b, KIND_SESSION, real.issued_at, real.id)
            .await
            .unwrap());
        repo.revoke(real.id, owner_b, Utc::now()).await.unwrap();
        assert!(repo
            .is_revoked(owner_b, KIND_SESSION, real.issued_at, real.id)
            .await
            .unwrap());
        assert!(!repo
            .is_revoked(owner_m, KIND_SESSION, squatted.issued_at, squatted.id)
            .await
            .unwrap());
        let (b_ids, _, _) = repo.revocations(owner_b, 0).await.unwrap();
        assert_eq!(b_ids, vec![real.id]);
        let (m_ids, _, _) = repo.revocations(owner_m, 0).await.unwrap();
        assert!(m_ids.is_empty());
    }

    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    #[tokio::test]
    async fn upper_case_agent_ids_are_stored_lower_case() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        let name = format!(
            "agentdna_deleg_upper_{}",
            hex::encode(rand::random::<[u8; 8]>())
        );
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        let db_url = format!(
            "{}/{name}",
            url.trim_end_matches('/')
                .rsplit_once('/')
                .expect("a database in the URL")
                .0
        );
        let pool = crate::repo::connect(&db_url).await.unwrap();
        let repo = PostgresDelegationRepo::new(pool);
        let holder = Address::repeat_byte(2);
        let seal = B256::repeat_byte(0xab);
        let upper = format!("0x{}", hex::encode_upper(seal.0));
        let record = DelegationWire {
            agents: vec![upper],
            ..record([0xabu8; 32], KIND_OPERATOR, vec![])
        };
        repo.record_seen(&record, &[9u8; 65], Utc::now())
            .await
            .unwrap();
        let stored = repo
            .get(Address::repeat_byte(1), B256::from([0xabu8; 32]))
            .await
            .unwrap()
            .expect("the record is stored");
        assert_eq!(
            stored.agents,
            vec![format!("{:#x}", seal)],
            "agent ids are stored lower-case"
        );
        let rows = repo.by_holder_for_agent(holder, seal).await.unwrap();
        assert_eq!(
            rows.len(),
            1,
            "the stored lower-case agent id matches the searched seal byte for byte"
        );
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }

    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    #[tokio::test]
    async fn postgres_delegation_records_key_on_owner_and_id_on_both_shapes() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        let name = format!("agentdna_deleg_{}", hex::encode(rand::random::<[u8; 8]>()));
        let db_base = url
            .trim_end_matches('/')
            .rsplit_once('/')
            .expect("a database in the URL")
            .0
            .to_string();
        for legacy_pk in [true, false] {
            let shape = format!("{name}_{}", if legacy_pk { "id_pk" } else { "fresh" });
            sqlx::query(&format!("CREATE DATABASE {shape}"))
                .execute(&admin)
                .await
                .unwrap();
            let db_url = format!("{db_base}/{shape}");
            let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
            if legacy_pk {
                sqlx::raw_sql(
                    "CREATE TABLE delegation_records (
                        id bytea PRIMARY KEY,
                        owner text NOT NULL,
                        holder text NOT NULL,
                        kind text NOT NULL,
                        agents text[] NOT NULL DEFAULT '{}',
                        permissions text[] NOT NULL DEFAULT '{}',
                        issued_at bigint NOT NULL,
                        expires_at bigint NOT NULL,
                        signature bytea NOT NULL DEFAULT '\\x',
                        first_seen timestamptz NOT NULL,
                        last_seen timestamptz NOT NULL,
                        revoked boolean NOT NULL DEFAULT false,
                        revoked_at timestamptz
                    );",
                )
                .execute(&pool)
                .await
                .unwrap();
                sqlx::query("INSERT INTO delegation_records (id, owner, holder, kind, issued_at, expires_at, first_seen, last_seen) VALUES ($1,$2,$3,'session',1000,2000,now(),now())")
                    .bind(B256::repeat_byte(0x42).as_slice())
                    .bind(format!("{:#x}", Address::repeat_byte(1)))
                    .bind(format!("{:#x}", Address::repeat_byte(2)))
                    .execute(&pool)
                    .await
                    .unwrap();
                sqlx::query("INSERT INTO delegation_records (id, owner, holder, kind, issued_at, expires_at, first_seen, last_seen) VALUES ($1,$2,$3,'session',1000,2000,now(),now())")
                    .bind(B256::repeat_byte(0x43).as_slice())
                    .bind(format!("{:#x}", Address::repeat_byte(6)))
                    .bind("0")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            pool.close().await;
            crate::repo::connect(&db_url).await.unwrap();
            crate::repo::connect(&db_url).await.unwrap();
            let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
            let mut pk: Vec<String> = sqlx::query_scalar(
                "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) WHERE i.indrelid = 'delegation_records'::regclass AND i.indisprimary",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            pk.sort();
            assert_eq!(pk, vec!["id".to_string(), "owner".to_string()]);
            let first_boot_oid: i64 = sqlx::query_scalar(
                "SELECT c.oid::bigint FROM pg_constraint c WHERE c.conrelid = 'delegation_records'::regclass AND c.contype = 'p'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            pool.close().await;
            crate::repo::connect(&db_url).await.unwrap();
            let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
            let second_boot_oid: i64 = sqlx::query_scalar(
                "SELECT c.oid::bigint FROM pg_constraint c WHERE c.conrelid = 'delegation_records'::regclass AND c.contype = 'p'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                first_boot_oid, second_boot_oid,
                "the primary key migration runs only when the key is not already (owner, id)"
            );
            if legacy_pk {
                let kept = sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM delegation_records",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(kept, 2);
                let legacy = PostgresDelegationRepo::new(
                    crate::repo::connect(&db_url).await.unwrap(),
                );
                let old_holder_rows = legacy
                    .list_by_owner(Address::repeat_byte(6))
                    .await
                    .unwrap();
                assert_eq!(
                    old_holder_rows.len(),
                    1,
                    "a row the previous build stored with holder '0' boots and lists"
                );
                assert_eq!(old_holder_rows[0].holder, alloy::primitives::Address::ZERO);
            }
            pool.close().await;
        }
        let repo = PostgresDelegationRepo::new(
            crate::repo::connect(&format!("{db_base}/{name}_fresh"))
                .await
                .unwrap(),
        );
        let owner_b = Address::repeat_byte(1);
        let owner_m = Address::repeat_byte(5);
        let squatted = DelegationWire {
            owner: owner_m,
            holder: Address::repeat_byte(2),
            ..record([0x41u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&squatted, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        let real = DelegationWire {
            owner: owner_b,
            holder: Address::repeat_byte(3),
            ..record([0x41u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&real, &[2u8; 65], Utc::now())
            .await
            .unwrap();
        repo.revoke(real.id, owner_b, Utc::now()).await.unwrap();
        assert!(repo
            .is_revoked(owner_b, KIND_SESSION, real.issued_at, real.id)
            .await
            .unwrap());
        assert!(!repo
            .is_revoked(owner_m, KIND_SESSION, squatted.issued_at, squatted.id)
            .await
            .unwrap());
        let (b_ids, _, _) = repo.revocations(owner_b, 0).await.unwrap();
        assert_eq!(b_ids, vec![real.id]);
        let (m_ids, _, _) = repo.revocations(owner_m, 0).await.unwrap();
        assert!(m_ids.is_empty());
        repo.revoke(B256::repeat_byte(0x77), owner_b, Utc::now())
            .await
            .unwrap();
        let listed = repo.list_by_owner(owner_b).await.unwrap();
        assert_eq!(
            listed.len(),
            1,
            "a tombstone row for an unseen id is not in the listing"
        );
        assert!(
            listed.iter().all(|row| row.id != B256::repeat_byte(0x77)),
            "only the seen record is listed"
        );
        let (b_revoked, _, _) = repo.revocations(owner_b, 0).await.unwrap();
        assert!(
            b_revoked.contains(&B256::repeat_byte(0x77)),
            "the tombstone row is in the revoked feed"
        );
        for shape in [format!("{name}_id_pk"), format!("{name}_fresh")] {
            sqlx::query(&format!("DROP DATABASE {shape} WITH (FORCE)"))
                .execute(&admin)
                .await
                .unwrap();
        }
        admin.close().await;
    }

    #[tokio::test]
    async fn tombstones_are_not_listed_and_stay_in_the_revoked_feed() {
        let repo = fresh().await;
        let owner = Address::repeat_byte(1);
        let unseen = B256::repeat_byte(0x77);
        repo.revoke(unseen, owner, Utc::now()).await.unwrap();
        let listed = repo.list_by_owner(owner).await.unwrap();
        assert!(
            listed.iter().all(|row| row.id != unseen),
            "a tombstone of an unseen id is not in the listing, only seen records are"
        );
        let (ids, _, _) = repo.revocations(owner, 0).await.unwrap();
        assert_eq!(ids, vec![unseen]);
    }

    #[tokio::test]
    async fn rows_expired_over_seven_days_are_pruned_but_never_expiring_revoked_ones_stay() {
        let repo = in_memory();
        let owner = Address::repeat_byte(1);
        let now = Utc::now().timestamp();
        let old = DelegationWire {
            expires_at: now - 8 * 86_400,
            issued_at: now - 9 * 86_400,
            ..record([0x71u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&old, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        let keeper = record(
            [0x72u8; 32],
            KIND_OPERATOR,
            vec![format!("{:#x}", B256::repeat_byte(3))],
        );
        repo.record_seen(&keeper, &[2u8; 65], Utc::now())
            .await
            .unwrap();
        repo.revoke(keeper.id, owner, Utc::now()).await.unwrap();
        let fresh = DelegationWire {
            expires_at: now + 60,
            ..record([0x73u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&fresh, &[3u8; 65], Utc::now())
            .await
            .unwrap();
        assert!(
            repo.get(owner, old.id).await.unwrap().is_none(),
            "a row whose record expired more than seven days ago is pruned"
        );
        assert!(
            repo.get(owner, keeper.id).await.unwrap().is_some(),
            "a revoked record that never expires stays"
        );
        assert!(
            repo.get(owner, fresh.id).await.unwrap().is_some(),
            "a row whose record is still fresh stays"
        );
    }

    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    #[tokio::test]
    async fn old_nonce_rows_are_pruned_and_a_fresh_nonce_still_refuses_a_replay() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let name = format!(
            "agentdna_deleg_nonce_{}",
            hex::encode(rand::random::<[u8; 8]>())
        );
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        let db_url = format!(
            "{}/{name}",
            url.trim_end_matches('/')
                .rsplit_once('/')
                .expect("a database in the URL")
                .0
        );
        let pool = crate::repo::connect(&db_url).await.unwrap();
        let repo = PostgresDelegationRepo::new(pool);
        assert!(repo.remember_envelope_nonce("fresh").await.unwrap());
        sqlx::query(
            "UPDATE delegation_envelope_nonces SET seen_at = now() - interval '11 minutes'",
        )
        .execute(&repo.pool)
        .await
        .unwrap();
        assert!(
            repo.remember_envelope_nonce("fresh").await.unwrap(),
            "the row older than ten minutes is gone, so the nonce is fresh again"
        );
        assert!(repo.remember_envelope_nonce("second").await.unwrap());
        assert!(
            !repo.remember_envelope_nonce("second").await.unwrap(),
            "a fresh nonce still refuses its replay"
        );
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }


    #[tokio::test]
    async fn last_seen_is_not_rewritten_within_five_minutes() {
        let repo = in_memory();
        let owner = Address::repeat_byte(1);
        let rec = record([0x61u8; 32], KIND_SESSION, vec![]);
        let first = Utc::now() - chrono::Duration::seconds(600);
        repo.record_seen(&rec, &[1u8; 65], first)
            .await
            .unwrap();
        let within = first + chrono::Duration::seconds(60);
        repo.record_seen(&rec, &[9u8; 65], within)
            .await
            .unwrap();
        let row = repo.get(owner, rec.id).await.unwrap().unwrap();
        assert_eq!(
            row.last_seen, first,
            "a repeated use within five minutes does not rewrite last_seen"
        );
        assert_eq!(row.signature, vec![1u8; 65]);
        let later = first + chrono::Duration::seconds(301);
        repo.record_seen(&rec, &[2u8; 65], later)
            .await
            .unwrap();
        let row = repo.get(owner, rec.id).await.unwrap().unwrap();
        assert_eq!(row.last_seen, later, "a use past five minutes updates it");
        assert_eq!(row.signature, vec![2u8; 65]);
    }

    const ROW_CAP: usize = 500;

    fn capped_row(n: usize) -> DelegationWire {
        let mut id = [(n % 256) as u8; 32];
        id[0] = (n >> 8) as u8;
        id[1] = (n & 0xff) as u8;
        record(id, KIND_OPERATOR, vec![format!("{:#x}", B256::repeat_byte(3))])
    }

    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    #[tokio::test]
    async fn postgres_cap_prune_and_atomic_check_and_insert() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let name = format!("agentdna_deleg_cap_{}", hex::encode(rand::random::<[u8; 8]>()));
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&pool)
            .await
            .unwrap();
        let db_url = format!(
            "{}/{name}",
            url.trim_end_matches('/')
                .rsplit_once('/')
                .expect("a database in the URL")
                .0
        );
        let boot = crate::repo::connect(&db_url).await.unwrap();
        let repo = PostgresDelegationRepo::new(boot);
        let owner = Address::repeat_byte(1);
        for n in 0..ROW_CAP {
            repo.record_seen(&capped_row(n), &[1u8; 65], Utc::now())
                .await
                .unwrap();
        }
        repo.record_seen(&capped_row(ROW_CAP), &[1u8; 65], Utc::now())
            .await
            .unwrap();
        assert_eq!(
            repo.stored_count(owner).await.unwrap(),
            ROW_CAP,
            "the 501st row is not stored"
        );
        assert!(
            repo.get(owner, capped_row(ROW_CAP).id).await.unwrap().is_none()
        );

        sqlx::query("DELETE FROM delegation_records WHERE owner = $1")
            .bind(format!("{owner:#x}"))
            .execute(&repo.pool)
            .await
            .unwrap();
        for n in 0..ROW_CAP - 1 {
            repo.record_seen(&capped_row(n), &[1u8; 65], Utc::now())
                .await
                .unwrap();
        }
        let a = capped_row(ROW_CAP);
        let b = capped_row(ROW_CAP + 1);
        let (ra, rb) = tokio::join!(
            repo.record_seen(&a, &[1u8; 65], Utc::now()),
            repo.record_seen(&b, &[1u8; 65], Utc::now())
        );
        ra.unwrap();
        rb.unwrap();
        assert_eq!(
            repo.stored_count(owner).await.unwrap(),
            ROW_CAP,
            "two inserts at 499 cannot both pass the cap"
        );

        sqlx::query("DELETE FROM delegation_records WHERE owner = $1")
            .bind(format!("{owner:#x}"))
            .execute(&repo.pool)
            .await
            .unwrap();
        let old = DelegationWire {
            expires_at: Utc::now().timestamp() - 8 * 86_400,
            issued_at: Utc::now().timestamp() - 9 * 86_400,
            ..record([0x71u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&old, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        let fresh = DelegationWire {
            expires_at: Utc::now().timestamp() + 60,
            ..record([0x73u8; 32], KIND_SESSION, vec![])
        };
        repo.record_seen(&fresh, &[1u8; 65], Utc::now())
            .await
            .unwrap();
        assert!(
            repo.get(owner, old.id).await.unwrap().is_none(),
            "a row expired over seven days ago is pruned"
        );
        assert!(repo.get(owner, fresh.id).await.unwrap().is_some());

        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    #[tokio::test]
    async fn the_cap_count_prunes_rows_expired_over_seven_days_before_counting() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let name = format!("agentdna_deleg_cap_prune_{}", hex::encode(rand::random::<[u8; 8]>()));
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&pool)
            .await
            .unwrap();
        let db_url = format!(
            "{}/{name}",
            url.trim_end_matches('/')
                .rsplit_once('/')
                .expect("a database in the URL")
                .0
        );
        let boot = crate::repo::connect(&db_url).await.unwrap();
        let repo = PostgresDelegationRepo::new(boot);
        let owner = Address::repeat_byte(1);
        for n in 0..ROW_CAP {
            repo.record_seen(&capped_row(n), &[1u8; 65], Utc::now())
                .await
                .unwrap();
        }
        sqlx::query(
            "UPDATE delegation_records
                SET expires_at = extract(epoch from now())::bigint - 8 * 86400
              WHERE owner = $1",
        )
        .bind(format!("{owner:#x}"))
        .execute(&repo.pool)
        .await
        .unwrap();
        assert_eq!(
            repo.stored_count(owner).await.unwrap(),
            0,
            "the cap count prunes rows expired over seven days ago before counting"
        );
        assert!(
            matches!(
                repo.record_seen(&capped_row(ROW_CAP + 50), &[1u8; 65], Utc::now())
                    .await
                    .unwrap(),
                RecordInsert::Stored
            ),
            "a registration at 500 backdated rows succeeds"
        );
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    #[tokio::test]
    async fn a_database_with_an_owner_zero_tombstone_boots_without_it() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        let name = format!(
            "agentdna_deleg_zero_{}",
            hex::encode(rand::random::<[u8; 8]>())
        );
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        let db_url = format!(
            "{}/{name}",
            url.trim_end_matches('/')
                .rsplit_once('/')
                .expect("a database in the URL")
                .0
        );
        let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
        sqlx::raw_sql("CREATE TABLE delegation_records (
            id bytea NOT NULL,
            owner text NOT NULL,
            holder text NOT NULL,
            kind text NOT NULL,
            agents text[] NOT NULL DEFAULT '{}',
            permissions text[] NOT NULL DEFAULT '{}',
            issued_at bigint NOT NULL,
            expires_at bigint NOT NULL,
            signature bytea NOT NULL DEFAULT '\\x',
            first_seen timestamptz NOT NULL,
            last_seen timestamptz NOT NULL,
            revoked boolean NOT NULL DEFAULT false,
            revoked_at timestamptz
        );")
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO delegation_records
                (id, owner, holder, kind, issued_at, expires_at, first_seen, last_seen, revoked, revoked_at)
             VALUES ($1,'0','0x0000000000000000000000000000000000000000','unknown',0,0,now(),now(),true,now())",
        )
        .bind(B256::repeat_byte(0x57).as_slice())
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
        let booted = crate::repo::connect(&db_url).await.unwrap();
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM delegation_records WHERE owner = '0'",
        )
        .fetch_one(&booted)
        .await
        .unwrap();
        assert_eq!(left, 0, "a tombstone written with owner '0' is gone at boot");
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }

    #[tokio::test]
    async fn tombstones_at_the_row_cap_are_not_stored() {
        let repo = in_memory();
        let owner = Address::repeat_byte(1);
        for n in 0..ROW_CAP {
            let mut id = [(n % 256) as u8; 32];
            id[0] = (n >> 8) as u8;
            id[1] = (n & 0xff) as u8;
            let id = B256::from(id);
            let row = record(
                id.0,
                KIND_OPERATOR,
                vec![format!("{:#x}", B256::repeat_byte(3))],
            );
            repo.record_seen(&row, &[1u8; 65], Utc::now())
                .await
                .unwrap();
        }
        let tombstone = B256::repeat_byte(0x75);
        repo.revoke(tombstone, owner, Utc::now()).await.unwrap();
        assert!(
            repo.get(owner, tombstone).await.unwrap().is_none(),
            "a tombstone beyond 500 stored rows is not stored"
        );
    }

    #[tokio::test]
    async fn states_are_active_expired_and_revoked() {
        let now = 1_500_000_000i64;
        let base =
            SeenDelegation::from_wire(&record([3u8; 32], KIND_SESSION, vec![]), &[], Utc::now());
        let expired = SeenDelegation {
            expires_at: now - 1,
            ..base.clone()
        };
        let revoked = SeenDelegation {
            revoked: true,
            revoked_at: Some(Utc::now()),
            ..base.clone()
        };
        let none = KindCutoffs::default();
        let states = delegation_states(vec![base.clone()], now, &none);
        assert_eq!(states[0].state, "active");
        let states = delegation_states(vec![expired], now, &none);
        assert_eq!(states[0].state, "expired");
        let states = delegation_states(vec![revoked], now, &none);
        assert_eq!(states[0].state, "revoked");
        let at = base.issued_at + 1;
        let cut = KindCutoffs {
            session: Some(at),
            operator: None,
        };
        let states = delegation_states(vec![base], now, &cut);
        assert_eq!(states[0].state, "revoked");
        assert!(states[0].revoked);
        assert_eq!(
            states[0].revoked_at,
            chrono::DateTime::<Utc>::from_timestamp(at, 0)
        );
    }
}
