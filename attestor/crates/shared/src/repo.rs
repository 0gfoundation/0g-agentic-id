//! Postgres implementation of `DeploymentRepo` + `IdempotencyStore`
//! plus the shared `PgPool` builder.
//!
//! All updates recompute `phase` from the current stage states so callers
//! never have to worry about keeping it consistent.

use crate::traits::{DeploymentRepo, IdempotencyStore, IdentitySettled};
use crate::types::*;
use crate::SCHEMA_SQL;
use alloy::primitives::{Address, TxHash, B256, U256};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::str::FromStr;
use std::sync::Arc;

/// Process-wide advisory lock id for schema bootstrap. Arbitrary i64; only
/// needs to be unique within this app's Postgres instance.
const SCHEMA_BOOTSTRAP_LOCK_ID: i64 = 0x4154_5445_5354_5452; // "ATTESTR"

/// Advisory lock id of the clone lineage backfill (worker `lineage.rs`):
/// one worker process runs it at a time.
pub const LINEAGE_BACKFILL_LOCK_ID: i64 = 0x4154_5445_4c49_4e45; // "ATTELINE"

/// The same for the hourly look at who pays for storage
/// ([`crate::agent_storage::AgentStorage::tend`]).
pub const STORAGE_TEND_LOCK_ID: i64 = 0x4154_5445_5354_4f52; // "ATTESTOR"
pub const CLEAN_UP_LOCK_ID: i64 = 0x4154_5445_434c_4541;

/// A session advisory lock held on a connection of its own, detached from
/// the pool: no transaction stays open while it is held, and no pooled
/// connection is kept from other work. `release` ends it; so does the
/// connection closing (the lock dropped, the process gone).
pub struct SessionLock {
    conn: sqlx::PgConnection,
    id: i64,
}

impl SessionLock {
    pub async fn release(mut self) {
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(self.id)
            .execute(&mut self.conn)
            .await;
        let _ = sqlx::Connection::close(self.conn).await;
    }
}

/// Takes the session advisory lock `id` when no other process holds it
/// (`None` when one does). For work that must run in one process at a time.
pub async fn try_session_lock(pool: &PgPool, id: i64) -> anyhow::Result<Option<SessionLock>> {
    let mut conn = pool.acquire().await?.detach();
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(id)
        .fetch_one(&mut conn)
        .await?;
    if !got {
        let _ = sqlx::Connection::close(conn).await;
        return Ok(None);
    }
    Ok(Some(SessionLock { conn, id }))
}

/// Connect + bootstrap schema.
/// Uses `raw_sql` so multi-statement `schema.sql` isn't prepared as a single
/// statement (Postgres rejects that with "cannot insert multiple commands
/// into a prepared statement").
///
/// api/worker/indexer all call this at startup. Concurrent DDL on the same
/// catalog objects (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... IF NOT
/// EXISTS`) can deadlock when lock orders diverge, so we serialize the
/// bootstrap across processes via a session-scoped advisory lock.
pub async fn connect(url: &str) -> anyhow::Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        // sqlx 0.8 can give a connection back with its transaction open: when
        // a `begin` is dropped before it is answered. Whoever gets it next is
        // told that a row is written which nobody else can see.
        .after_release(|connection, _| {
            Box::pin(async move {
                sqlx::Executor::execute(connection, "BEGIN; ROLLBACK").await?;
                Ok(true)
            })
        })
        .connect(url)
        .await?;

    let mut conn = pool.acquire().await?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SCHEMA_BOOTSTRAP_LOCK_ID)
        .execute(&mut *conn)
        .await?;

    let bootstrap = sqlx::raw_sql(SCHEMA_SQL).execute(&mut *conn).await;

    // Always release, even on error. A dropped connection would release it
    // too, but we may be keeping the conn around; explicit unlock is cheap.
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(SCHEMA_BOOTSTRAP_LOCK_ID)
        .execute(&mut *conn)
        .await;

    bootstrap?;
    Ok(pool)
}

// Take the write-intent table lock before row locks. Otherwise an online
// schema bootstrap can hold a Share lock while waiting for our row lock's
// transaction, and our later UPDATE waits to upgrade its table lock.
pub(crate) async fn deployment_tx(pool: &PgPool) -> anyhow::Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("LOCK TABLE deployments IN ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

// ── DeploymentRepo ───────────────────────────────────────────────────────

/// Ends the present boot. Its container may still hand in one last save for a
/// short time (`commits.rs`), until the next boot is bound.
const CLOSE_THE_BOOT: &str = "UPDATE container_status_bindings SET enabled=FALSE,closed_hash=COALESCE(binding_hash,closed_hash),closed_at=CASE WHEN binding_hash IS NULL THEN closed_at ELSE now() END,closed_ticket=CASE WHEN binding_hash IS NULL THEN closed_ticket ELSE ticket_hash END,binding_hash=NULL,generation=generation+1 WHERE seal_id=$1";

/// Ends the present boot for good: its container may write nothing more.
const END_THE_BOOT: &str = "UPDATE container_status_bindings SET enabled=FALSE,binding_hash=NULL,closed_hash=NULL,generation=generation+1 WHERE seal_id=$1";

pub struct PostgresDeploymentRepo {
    pool: PgPool,
}

impl PostgresDeploymentRepo {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }

    async fn transition_runtime_inner(
        &self,
        seal: SealId,
        expected_sandbox: Option<&str>,
        expected_generation: Option<i64>,
        stage: StageStatus,
        deadline: Option<DateTime<Utc>>,
        deadline_reason: Option<String>,
        stop_completion: bool,
    ) -> anyhow::Result<bool> {
        if stop_completion
            && !matches!(
                stage,
                StageStatus::Stopped { .. } | StageStatus::Failed { .. }
            )
        {
            return Ok(false);
        }
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT sandbox_id,storage_stage,mint_stage,container_stage FROM deployments WHERE seal_id=$1 FOR UPDATE",
        )
        .bind(seal.as_slice()).fetch_optional(&mut *tx).await?;
        let Some(row) = row else { return Ok(false) };
        let sandbox: Option<String> = row.try_get("sandbox_id")?;
        if sandbox.as_deref() != expected_sandbox {
            return Ok(false);
        }
        let boot = sqlx::query(
            "SELECT generation,enabled,ticket_hash,binding_hash FROM container_status_bindings WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let provisioned = boot.as_ref().is_some_and(|b| {
            b.try_get::<Option<Vec<u8>>, _>("binding_hash")
                .ok()
                .flatten()
                .is_some()
        });
        let authorized = match (expected_generation, boot) {
            (None, None) => {
                stop_completion
                    || !sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS(SELECT 1 FROM operator_grants WHERE seal_id=$1)",
                    )
                    .bind(seal.as_slice())
                    .fetch_one(&mut *tx)
                    .await?
            }
            (Some(expected), Some(boot)) => {
                boot.try_get::<i64, _>("generation")? == expected
                    && (stop_completion
                        || (boot.try_get::<bool, _>("enabled")?
                            && boot.try_get::<Option<Vec<u8>>, _>("ticket_hash")?.is_some()))
            }
            _ => false,
        };
        if !authorized {
            return Ok(false);
        }
        let current: StageStatus = serde_json::from_value(row.try_get("container_stage")?)?;
        if provisioned
            && matches!(current, StageStatus::Confirmed { .. })
            && matches!(stage, StageStatus::Submitted { .. })
        {
            tx.commit().await?;
            return Ok(true);
        }
        let stopped = matches!(
            stage,
            StageStatus::Stopped { .. } | StageStatus::Failed { .. }
        );
        let keeps_deadline = provisioned && !stopped;
        let (deadline, deadline_reason) = if stopped {
            (None, None)
        } else {
            (deadline, deadline_reason)
        };
        let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
        let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
        let phase = derive_phase(&storage, &mint, &stage);
        sqlx::query("UPDATE deployments SET container_stage=$2,phase=$3,provision_deadline=CASE WHEN $7 THEN provision_deadline ELSE $4 END,provision_timeout_reason=CASE WHEN $7 THEN provision_timeout_reason ELSE $5 END,start_seen_at=NULL,last_provision_refusal=NULL,container_status=CASE WHEN $6 THEN NULL ELSE container_status END,updated_at=now() WHERE seal_id=$1")
            .bind(seal.as_slice()).bind(serde_json::to_value(stage)?).bind(phase.serde_tag())
            .bind(deadline).bind(deadline_reason).bind(stopped).bind(keeps_deadline).execute(&mut *tx).await?;
        if stopped {
            sqlx::query(CLOSE_THE_BOOT)
                .bind(seal.as_slice()).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn invalidate_transfer(
        &self,
        agent: AgentId,
        previous_owner: Address,
        fence: Option<(u64, i64, Option<crate::auth::operator::OperatorCheckpoint>)>,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query("SELECT seal_id,sandbox_id,storage_stage,mint_stage FROM deployments WHERE agent_id=$1 FOR UPDATE")
            .bind(agent_id_to_text(&agent)).fetch_optional(&mut *tx).await?;
        let Some(row) = row else {
            return Ok(true);
        };
        let seal: Vec<u8> = row.try_get("seal_id")?;
        if let Some((event_block, expected_version, canonical)) = fence {
            let current: Option<i64> =
                sqlx::query_scalar("SELECT version FROM operator_grants WHERE seal_id=$1")
                    .bind(&seal)
                    .fetch_optional(&mut *tx)
                    .await?;
            let Some(current) = current else {
                return Ok(true);
            };
            if current != expected_version {
                return Ok(false);
            }
            // The indexer already verified this proof and canonical checkpoint.
            // A version mismatch retries that decision instead of redoing crypto.
            if canonical.is_some_and(|checkpoint| event_block <= checkpoint.number) {
                tx.commit().await?;
                return Ok(true);
            }
        }
        let invalidated = sqlx::query("UPDATE operator_grants SET version=version+1,transfer_invalidated=TRUE,updated_at=now() WHERE seal_id=$1 AND owner=$2 AND NOT transfer_invalidated")
            .bind(&seal).bind(previous_owner.as_slice()).execute(&mut *tx).await?.rows_affected();
        if invalidated != 0 {
            let delegated: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM container_status_bindings WHERE seal_id=$1 AND authorized_owner=$2 AND authorized_operator IS NOT NULL)")
                .bind(&seal).bind(previous_owner.as_slice()).fetch_one(&mut *tx).await?;
            if delegated {
                retire_runtime(&mut tx, &seal, &row, false).await?;
            }
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn prepare_runtime_boot(
        &self,
        seal: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
        operator: Option<(Address, i64)>,
        expected: Option<(&str, i64)>,
    ) -> anyhow::Result<Option<i64>> {
        let mut tx = deployment_tx(&self.pool).await?;
        let deployment = sqlx::query(
            "SELECT sandbox_id,storage_stage,mint_stage FROM deployments WHERE seal_id=$1 FOR UPDATE",
        )
        .bind(seal.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        if identity_failed(&deployment)? {
            return Err(crate::traits::IdentityFailed.into());
        }
        if let Some((_, version)) = operator {
            let current: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM operator_grants WHERE seal_id=$1 AND version=$2 AND owner=$3 AND NOT transfer_invalidated)")
                .bind(seal.as_slice()).bind(version).bind(owner.as_slice()).fetch_one(&mut *tx).await?;
            if !current {
                return Ok(None);
            }
        }
        if ticket.is_none() {
            let boot = sqlx::query("SELECT generation,authorized_owner,authorized_operator,operator_version,authorized_sandbox_id,ticket_hash FROM container_status_bindings WHERE seal_id=$1")
                .bind(seal.as_slice()).fetch_optional(&mut *tx).await?;
            let Some(boot) = boot else {
                return Ok(None);
            };
            let owner_matches = boot
                .try_get::<Option<Vec<u8>>, _>("authorized_owner")?
                .as_deref()
                == Some(owner.as_slice());
            let expected_actor = operator.map(|(actor, _)| actor.as_slice().to_vec());
            if !owner_matches
                || boot.try_get::<Option<Vec<u8>>, _>("authorized_operator")? != expected_actor
                || boot.try_get::<Option<i64>, _>("operator_version")?
                    != operator.map(|(_, version)| version)
                || boot.try_get::<Option<Vec<u8>>, _>("ticket_hash")?.is_none()
            {
                return Ok(None);
            }
            if let Some((sandbox, generation)) = expected {
                if sandbox.is_empty()
                    || deployment
                        .try_get::<Option<String>, _>("sandbox_id")?
                        .as_deref()
                        != Some(sandbox)
                    || boot
                        .try_get::<Option<String>, _>("authorized_sandbox_id")?
                        .as_deref()
                        != Some(sandbox)
                    || boot.try_get::<i64, _>("generation")? != generation
                {
                    return Ok(None);
                }
            }
        }
        let actor = operator.map(|(actor, _)| actor.as_slice().to_vec());
        let version = operator.map(|(_, version)| version);
        let generation: Option<i64> = if let Some(ticket) = ticket {
            sqlx::query(&format!("UPDATE deployments SET {CLEAR_CONTAINER_RECORD},last_provision_error=NULL,last_provision_error_at=NULL,last_provision_refusal=NULL,updated_at=now() WHERE seal_id=$1"))
                .bind(seal.as_slice()).execute(&mut *tx).await?;
            Some(sqlx::query_scalar("INSERT INTO container_status_bindings(seal_id,binding_hash,generation,ticket_hash,ticket_issued_at,enabled,authorized_owner,authorized_operator,operator_version) VALUES($1,NULL,1,$2,EXTRACT(EPOCH FROM now())::BIGINT,TRUE,$3,$4,$5) ON CONFLICT(seal_id) DO UPDATE SET generation=container_status_bindings.generation+1,ticket_hash=EXCLUDED.ticket_hash,ticket_issued_at=EXCLUDED.ticket_issued_at,enabled=TRUE,closed_hash=CASE WHEN container_status_bindings.authorized_owner IS NOT DISTINCT FROM EXCLUDED.authorized_owner THEN COALESCE(container_status_bindings.binding_hash,container_status_bindings.closed_hash) END,closed_at=CASE WHEN container_status_bindings.binding_hash IS NULL THEN container_status_bindings.closed_at ELSE now() END,closed_ticket=CASE WHEN container_status_bindings.binding_hash IS NULL THEN container_status_bindings.closed_ticket ELSE container_status_bindings.ticket_hash END,ran_hash=CASE WHEN container_status_bindings.authorized_owner IS NOT DISTINCT FROM EXCLUDED.authorized_owner THEN container_status_bindings.ran_hash END,binding_hash=NULL,boot_started_at=0,boot_id=NULL,authorized_owner=EXCLUDED.authorized_owner,authorized_operator=EXCLUDED.authorized_operator,operator_version=EXCLUDED.operator_version,authorized_sandbox_id=NULL,authorized_container_pubkey=NULL RETURNING generation")
                .bind(seal.as_slice()).bind(ticket.as_slice()).bind(owner.as_slice()).bind(actor).bind(version).fetch_one(&mut *tx).await?)
        } else {
            let generation = sqlx::query_scalar("UPDATE container_status_bindings SET generation=generation+1,enabled=TRUE,closed_hash=COALESCE(binding_hash,closed_hash),closed_at=CASE WHEN binding_hash IS NULL THEN closed_at ELSE now() END,closed_ticket=CASE WHEN binding_hash IS NULL THEN closed_ticket ELSE ticket_hash END,binding_hash=NULL,boot_started_at=0,boot_id=NULL,authorized_owner=$2,authorized_operator=$3,operator_version=$4 WHERE seal_id=$1 AND ticket_hash IS NOT NULL RETURNING generation")
                .bind(seal.as_slice()).bind(owner.as_slice()).bind(actor).bind(version).fetch_optional(&mut *tx).await?;
            if generation.is_some() {
                sqlx::query("UPDATE deployments SET container_status=NULL WHERE seal_id=$1")
                    .bind(seal.as_slice())
                    .execute(&mut *tx)
                    .await?;
            }
            generation
        };
        tx.commit().await?;
        Ok(generation)
    }
}

fn agent_id_to_text(id: &AgentId) -> String {
    id.to_string()
}

fn agent_id_from_text(s: &str) -> anyhow::Result<AgentId> {
    U256::from_str(s).map_err(|e| anyhow::anyhow!("invalid agent_id: {e}"))
}

/// The seven container-record columns, cleared together.
/// Clears the current container's record and, with it, the last status it
/// reported.
const CLEAR_CONTAINER_RECORD: &str = "container_pubkey=NULL,container_image_hash=NULL,provider_chain_id=NULL,provider_registry_address=NULL,provider_app_id=NULL,provider_registered_at=NULL,provider_signer=NULL,container_status=NULL";

// The internal caller has already verified the owner's proof. Admission only
// reads its signed anchor for the row-locked indexed-event watermark check.
fn grant_checkpoint_number(grant: &crate::auth::operator::OperatorGrant) -> Option<u64> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&grant.signed_message_b64)
        .ok()?;
    let directive: crate::auth::operator::OperatorDirective =
        crate::sandbox::parse_signed_object(&bytes).ok()?;
    directive
        .operator
        .and(directive.checkpoint)
        .map(|checkpoint| checkpoint.number)
}

fn identity_failed(row: &sqlx::postgres::PgRow) -> anyhow::Result<bool> {
    let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
    let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
    Ok(storage.is_failed() || mint.is_failed())
}

struct Identity {
    storage: StageStatus,
    mint: StageStatus,
    is_changed: bool,
    is_retired: bool,
}

async fn settle_identity(
    tx: &mut Transaction<'_, Postgres>,
    seal: &[u8],
) -> anyhow::Result<Identity> {
    let row = sqlx::query(
        "SELECT sandbox_id,storage_stage,mint_stage,container_stage,agent_id IS NOT NULL AS has_agent_id,
                last_heartbeat IS NOT NULL AS has_reported
         FROM deployments WHERE seal_id=$1 FOR UPDATE",
    )
    .bind(seal)
    .fetch_one(&mut **tx)
    .await?;
    let before: [StageStatus; 2] = [
        serde_json::from_value(row.try_get("storage_stage")?)?,
        serde_json::from_value(row.try_get("mint_stage")?)?,
    ];
    let container: StageStatus = serde_json::from_value(row.try_get("container_stage")?)?;
    let evidence = IdentityEvidence {
        has_agent_id: row.try_get("has_agent_id")?,
        has_reported: row.try_get("has_reported")?,
    };
    let [storage, mint] = before.clone();
    let (storage, mint) = proven_identity(storage, mint, &container, evidence, Utc::now());
    let is_changed = storage.state_tag() != before[0].state_tag()
        || mint.state_tag() != before[1].state_tag();
    let phase = derive_phase(&storage, &mint, &container);
    sqlx::query("UPDATE deployments SET storage_stage=$2,mint_stage=$3,phase=$4 WHERE seal_id=$1")
        .bind(seal)
        .bind(serde_json::to_value(&storage)?)
        .bind(serde_json::to_value(&mint)?)
        .bind(phase.serde_tag())
        .execute(&mut **tx)
        .await?;
    let has_failed = storage.is_failed() || mint.is_failed();
    let is_retired =
        has_failed && !evidence.has_reported && !matches!(container, StageStatus::Confirmed { .. });
    if is_retired {
        let row = sqlx::query(
            "SELECT sandbox_id,storage_stage,mint_stage FROM deployments WHERE seal_id=$1",
        )
        .bind(seal)
        .fetch_one(&mut **tx)
        .await?;
        retire_runtime(tx, seal, &row, false).await?;
    }
    Ok(Identity {
        storage,
        mint,
        is_changed,
        is_retired,
    })
}

/// Commit the exact cleanup target and all runtime retirement state together.
/// Callers hold the deployment row before touching grants, boots or the outbox.
async fn retire_runtime(
    tx: &mut Transaction<'_, Postgres>,
    seal: &[u8],
    row: &sqlx::postgres::PgRow,
    saves_once_more: bool,
) -> anyhow::Result<()> {
    if let Some(sandbox) = row
        .try_get::<Option<String>, _>("sandbox_id")?
        .filter(|s| !s.is_empty())
    {
        sqlx::query("INSERT INTO operator_teardowns(seal_id,sandbox_id,stop_first) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(seal).bind(sandbox).bind(saves_once_more).execute(&mut **tx).await?;
    }
    let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
    let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
    let phase = derive_phase(&storage, &mint, &StageStatus::NotStarted);
    sqlx::query(&format!("UPDATE deployments SET sandbox_id=NULL,{CLEAR_CONTAINER_RECORD},provisioned_at=NULL,provision_deadline=NULL,provision_timeout_reason=NULL,start_seen_at=NULL,last_heartbeat=NULL,container_stage=$2,phase=$3,updated_at=now() WHERE seal_id=$1"))
        .bind(seal).bind(serde_json::to_value(StageStatus::NotStarted)?).bind(phase.serde_tag()).execute(&mut **tx).await?;
    let boot = if saves_once_more { CLOSE_THE_BOOT } else { END_THE_BOOT };
    sqlx::query(boot).bind(seal).execute(&mut **tx).await?;
    sqlx::query("UPDATE container_status_bindings SET authorized_sandbox_id=NULL,authorized_container_pubkey=NULL WHERE seal_id=$1")
        .bind(seal).execute(&mut **tx).await?;
    Ok(())
}

fn record_column<'r, T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>>(
    row: &'r sqlx::postgres::PgRow,
    column: &str,
) -> anyhow::Result<T> {
    row.try_get::<Option<T>, _>(column)?
        .ok_or_else(|| anyhow::anyhow!("incomplete container record: {column} is NULL"))
}

fn row_to_container_record(row: &sqlx::postgres::PgRow) -> anyhow::Result<Option<ContainerRecord>> {
    let Some(pubkey) = row.try_get::<Option<Vec<u8>>, _>("container_pubkey")? else {
        return Ok(None);
    };
    Ok(Some(ContainerRecord {
        pubkey: pubkey.into(),
        image_hash: B256::try_from(
            record_column::<Vec<u8>>(row, "container_image_hash")?.as_slice(),
        )?,
        provider: ProviderInstance {
            chain_id: u64::try_from(record_column::<i64>(row, "provider_chain_id")?)?,
            registry_address: Address::try_from(
                record_column::<Vec<u8>>(row, "provider_registry_address")?.as_slice(),
            )?,
            app_id: record_column(row, "provider_app_id")?,
            registered_at: u64::try_from(record_column::<i64>(row, "provider_registered_at")?)?,
            signer: Address::try_from(
                record_column::<Vec<u8>>(row, "provider_signer")?.as_slice(),
            )?,
        },
    }))
}

fn row_to_deployment(row: &sqlx::postgres::PgRow) -> anyhow::Result<Deployment> {
    let seal_id_bytes: &[u8] = row.try_get("seal_id")?;
    let agent_seal_addr_bytes: &[u8] = row.try_get("agent_seal_addr")?;
    let owner_bytes: &[u8] = row.try_get("owner")?;
    let agent_id_text: Option<String> = row.try_get("agent_id")?;
    let agent_uri: String = row.try_get("agent_uri")?;
    let agent_card: serde_json::Value = row.try_get("agent_card")?;
    let i_data_json: serde_json::Value = row.try_get("i_data")?;
    let storage_stage: serde_json::Value = row.try_get("storage_stage")?;
    let mint_stage: serde_json::Value = row.try_get("mint_stage")?;
    let container_stage: serde_json::Value = row.try_get("container_stage")?;
    let sandbox_id: Option<String> = row.try_get("sandbox_id")?;
    let provisioned_at: Option<DateTime<Utc>> = row.try_get("provisioned_at")?;
    let container_record = row_to_container_record(row)?;
    let provision_deadline: Option<DateTime<Utc>> = row.try_get("provision_deadline")?;
    let provision_timeout_reason: Option<String> = row.try_get("provision_timeout_reason")?;
    let start_seen_at: Option<DateTime<Utc>> = row.try_get("start_seen_at")?;
    let last_provision_error: Option<String> = row.try_get("last_provision_error")?;
    let last_provision_error_at: Option<DateTime<Utc>> = row.try_get("last_provision_error_at")?;
    let last_provision_refusal: Option<String> = row.try_get("last_provision_refusal")?;
    let container_status: Option<serde_json::Value> = row.try_get("container_status")?;
    let clone_params_json: Option<serde_json::Value> = row.try_get("clone_params")?;
    let settings: Option<serde_json::Value> = row.try_get("settings")?;
    let settings_last_good: Option<serde_json::Value> = row.try_get("settings_last_good")?;
    let settings_version: i64 = row.try_get("settings_version")?;
    let settings_confirmed_version: i64 = row.try_get("settings_confirmed_version")?;
    let settings_attempts: i32 = row.try_get("settings_attempts")?;
    let created_at: DateTime<Utc> = row.try_get("created_at")?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at")?;

    let seal_id = B256::from_slice(seal_id_bytes);
    let agent_seal_addr = Address::from_slice(agent_seal_addr_bytes);
    let owner = Address::from_slice(owner_bytes);

    let agent_id = match agent_id_text {
        Some(t) => Some(agent_id_from_text(&t)?),
        None => None,
    };

    let i_data: Vec<IDataArtifact> = serde_json::from_value(i_data_json)?;
    let clone_params = clone_params_json.map(serde_json::from_value).transpose()?;
    let container_status = container_status.map(serde_json::from_value).transpose()?;
    let storage_stage: StageStatus = serde_json::from_value(storage_stage)?;
    let mint_stage: StageStatus = serde_json::from_value(mint_stage)?;
    let container_stage: StageStatus = serde_json::from_value(container_stage)?;
    let phase = derive_phase(&storage_stage, &mint_stage, &container_stage);

    Ok(Deployment {
        seal_id,
        agent_seal_addr,
        owner,
        agent_id,
        agent_uri,
        agent_card,
        i_data,
        clone_params,
        framework: row.try_get::<Option<String>, _>("framework")?,
        phase,
        storage_stage,
        mint_stage,
        container_stage,
        sandbox_id,
        provisioned_at,
        container_record,
        provision_deadline,
        provision_timeout_reason,
        start_seen_at,
        last_provision_error,
        last_provision_error_at,
        last_provision_refusal,
        container_status,
        settings,
        settings_last_good,
        settings_version,
        settings_confirmed_version,
        settings_attempts,
        created_at,
        updated_at,
    })
}

#[async_trait]
impl DeploymentRepo for PostgresDeploymentRepo {
    async fn operator_grant(
        &self,
        seal: SealId,
    ) -> anyhow::Result<Option<crate::auth::operator::OperatorGrant>> {
        let row = sqlx::query(
            "SELECT version,owner,signed_message_b64,signature,checkpoint_acceptance FROM operator_grants WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            let owner: Vec<u8> = row.try_get("owner")?;
            anyhow::ensure!(owner.len() == 20, "invalid operator grant owner");
            Ok(crate::auth::operator::OperatorGrant {
                version: row.try_get("version")?,
                owner: Address::from_slice(&owner),
                signed_message_b64: row.try_get("signed_message_b64")?,
                signature: row.try_get::<Vec<u8>, _>("signature")?.into(),
                checkpoint_acceptance: row
                    .try_get::<Option<Vec<u8>>, _>("checkpoint_acceptance")?
                    .map(|bytes| B256::try_from(bytes.as_slice()))
                    .transpose()?,
            })
        })
        .transpose()
    }

    async fn observe_operator_transfer(&self, agent: AgentId, block: u64) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("UPDATE deployments SET operator_transfer_block=GREATEST(operator_transfer_block,$2) WHERE agent_id=$1")
            .bind(agent_id_to_text(&agent)).bind(i64::try_from(block)?).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn invalidate_operator_for_transfer(
        &self,
        agent: AgentId,
        previous_owner: Address,
    ) -> anyhow::Result<()> {
        self.invalidate_transfer(agent, previous_owner, None)
            .await
            .map(|_| ())
    }

    async fn invalidate_operator_for_transfer_at(
        &self,
        agent: AgentId,
        previous_owner: Address,
        event_block: u64,
        expected_version: i64,
        canonical_checkpoint: Option<crate::auth::operator::OperatorCheckpoint>,
    ) -> anyhow::Result<bool> {
        self.invalidate_transfer(
            agent,
            previous_owner,
            Some((event_block, expected_version, canonical_checkpoint)),
        )
        .await
    }

    async fn runtime_generation(&self, seal: SealId) -> anyhow::Result<Option<i64>> {
        Ok(
            sqlx::query_scalar("SELECT generation FROM container_status_bindings WHERE seal_id=$1")
                .bind(seal.as_slice())
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn compare_and_swap_operator(
        &self,
        seal: SealId,
        base_version: i64,
        grant: crate::auth::operator::OperatorGrant,
    ) -> anyhow::Result<Option<crate::auth::operator::OperatorUpdate>> {
        anyhow::ensure!(
            base_version >= 0,
            "operator base version must be nonnegative"
        );
        let version = base_version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("operator version exhausted"))?;
        anyhow::ensure!(grant.version == version, "operator grant version mismatch");
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT sandbox_id,storage_stage,mint_stage,operator_transfer_block FROM deployments WHERE seal_id=$1 FOR UPDATE",
        )
        .bind(seal.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        let current: Option<i64> =
            sqlx::query_scalar("SELECT version FROM operator_grants WHERE seal_id=$1")
                .bind(seal.as_slice())
                .fetch_optional(&mut *tx)
                .await?;
        if current.unwrap_or(0) != base_version {
            return Ok(None);
        }
        let minimum_block = u64::try_from(row.try_get::<i64, _>("operator_transfer_block")?)?;
        if grant_checkpoint_number(&grant).is_some_and(|checkpoint| checkpoint < minimum_block) {
            return Err(crate::traits::OperatorCheckpointSuperseded { minimum_block }.into());
        }
        let retired_sandbox_id = row
            .try_get::<Option<String>, _>("sandbox_id")?
            .filter(|id| !id.is_empty());
        sqlx::query(
            "INSERT INTO operator_grants(seal_id,version,owner,signed_message_b64,signature,checkpoint_acceptance) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(seal_id) DO UPDATE SET version=EXCLUDED.version,owner=EXCLUDED.owner,signed_message_b64=EXCLUDED.signed_message_b64,signature=EXCLUDED.signature,checkpoint_acceptance=EXCLUDED.checkpoint_acceptance,transfer_invalidated=FALSE,updated_at=now()",
        )
        .bind(seal.as_slice()).bind(version).bind(grant.owner.as_slice())
        .bind(grant.signed_message_b64).bind(grant.signature.as_ref()).bind(grant.checkpoint_acceptance.map(|hash| hash.to_vec()))
        .execute(&mut *tx).await?;
        retire_runtime(&mut tx, seal.as_slice(), &row, true).await?;
        tx.commit().await?;
        Ok(Some(crate::auth::operator::OperatorUpdate {
            version,
            retired_sandbox_id,
        }))
    }

    async fn pending_operator_teardowns(&self) -> anyhow::Result<Vec<(SealId, String)>> {
        let rows = sqlx::query(
            "SELECT seal_id,sandbox_id FROM operator_teardowns ORDER BY created_at,seal_id,sandbox_id",
        )
        .fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|row| {
                let seal: Vec<u8> = row.try_get("seal_id")?;
                anyhow::ensure!(seal.len() == 32, "invalid operator teardown seal");
                Ok((B256::from_slice(&seal), row.try_get("sandbox_id")?))
            })
            .collect()
    }

    async fn teardown_is_to_stop_first(
        &self,
        seal: SealId,
        sandbox: &str,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM operator_teardowns WHERE seal_id=$1 AND sandbox_id=$2 AND stop_first)",
        )
        .bind(seal.as_slice())
        .bind(sandbox)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn teardown_was_told_within(
        &self,
        seal: SealId,
        sandbox: &str,
        secs: i64,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM operator_teardowns WHERE seal_id=$1 AND sandbox_id=$2 AND told_at > now() - make_interval(secs => $3))",
        )
        .bind(seal.as_slice())
        .bind(sandbox)
        .bind(secs as f64)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn teardown_was_told_to_stop(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE operator_teardowns SET stop_first=FALSE,told_at=COALESCE(told_at,now()) WHERE seal_id=$1 AND sandbox_id=$2")
            .bind(seal.as_slice())
            .bind(sandbox)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn complete_operator_teardown(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM operator_teardowns WHERE seal_id=$1 AND sandbox_id=$2")
            .bind(seal.as_slice())
            .bind(sandbox)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn enqueue_operator_teardown(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        anyhow::ensure!(!sandbox.is_empty(), "operator teardown ID must be nonempty");
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO operator_teardowns(seal_id,sandbox_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(seal.as_slice()).bind(sandbox).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn enqueue_teardown_of_a_stopping(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        anyhow::ensure!(!sandbox.is_empty(), "operator teardown ID must be nonempty");
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO operator_teardowns(seal_id,sandbox_id,told_at) VALUES($1,$2,now()) ON CONFLICT(seal_id,sandbox_id) DO UPDATE SET stop_first=FALSE,told_at=COALESCE(operator_teardowns.told_at,now())")
            .bind(seal.as_slice()).bind(sandbox).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn prepare_operator_boot(
        &self,
        seal: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
        operator: Address,
        operator_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(
            seal,
            ticket,
            owner,
            Some((operator, operator_version)),
            None,
        )
        .await
    }

    async fn prepare_status_resume(
        &self,
        seal: SealId,
        expected_sandbox: &str,
        expected_generation: i64,
        owner: Address,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(
            seal,
            None,
            owner,
            None,
            Some((expected_sandbox, expected_generation)),
        )
        .await
    }

    async fn prepare_operator_resume(
        &self,
        seal: SealId,
        expected_sandbox: &str,
        expected_generation: i64,
        owner: Address,
        operator: Address,
        operator_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(
            seal,
            None,
            owner,
            Some((operator, operator_version)),
            Some((expected_sandbox, expected_generation)),
        )
        .await
    }

    async fn bind_runtime_sandbox(
        &self,
        seal: SealId,
        sandbox: String,
        generation: i64,
        pin: Option<Vec<u8>>,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(!sandbox.is_empty(), "sandbox ID must be nonempty");
        if let Some(pin) = &pin {
            anyhow::ensure!(
                pin.len() == 33 && k256::PublicKey::from_sec1_bytes(pin).is_ok(),
                "invalid certified container public key"
            );
        }
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        let changed = sqlx::query("UPDATE container_status_bindings SET authorized_sandbox_id=$2,authorized_container_pubkey=$3 WHERE seal_id=$1 AND enabled=TRUE AND generation=$4 AND ticket_hash IS NOT NULL")
            .bind(seal.as_slice()).bind(&sandbox).bind(pin).bind(generation).execute(&mut *tx).await?.rows_affected();
        if changed == 0 {
            return Ok(false);
        }
        sqlx::query("UPDATE deployments SET sandbox_id=$2,updated_at=now() WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(sandbox)
            .execute(&mut *tx)
            .await?;
        let is_over = sqlx::query(
            "UPDATE deployments SET container_stage=$2,provision_deadline=now()+make_interval(secs=>$3),provision_timeout_reason=NULL,start_seen_at=NULL,last_provision_refusal=NULL
             WHERE seal_id=$1 AND container_stage->>'state' IN ('failed','stopped')",
        )
        .bind(seal.as_slice())
        .bind(serde_json::to_value(StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        })?)
        .bind(crate::traits::PROVISION_SECS as f64)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if is_over {
            settle_identity(&mut tx, seal.as_slice()).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn transition_runtime(
        &self,
        seal: SealId,
        sandbox: Option<&str>,
        generation: Option<i64>,
        stage: StageStatus,
        deadline: Option<DateTime<Utc>>,
        deadline_reason: Option<String>,
    ) -> anyhow::Result<bool> {
        self.transition_runtime_inner(
            seal,
            sandbox,
            generation,
            stage,
            deadline,
            deadline_reason,
            false,
        )
        .await
    }

    async fn complete_runtime_stop(
        &self,
        seal_id: SealId,
        sandbox: Option<&str>,
        generation: Option<i64>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        self.transition_runtime_inner(seal_id, sandbox, generation, stage, None, None, true)
            .await
    }

    async fn give_back_boot(
        &self,
        seal: SealId,
        failed_generation: i64,
        old: &crate::auth::status::BootAuthorization,
        reason: &str,
    ) -> anyhow::Result<bool> {
        let now = Utc::now();
        let mut tx = deployment_tx(&self.pool).await?;
        // The agent's row first, its boot second: the order of every writer
        // of both.
        let stages = sqlx::query(
            "SELECT storage_stage,mint_stage FROM deployments WHERE seal_id=$1 FOR UPDATE",
        )
        .bind(seal.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(stages) = stages else {
            return Ok(false);
        };
        let restored = sqlx::query(
            r#"UPDATE container_status_bindings
                  SET ticket_hash            = $3,
                      ticket_issued_at      = $4,
                      authorized_sandbox_id = $5,
                      authorized_container_pubkey = $6,
                      authorized_owner      = $7,
                      authorized_operator   = $8,
                      operator_version      = $9,
                      generation            = generation + 1,
                      enabled               = FALSE,
                      binding_hash          = NULL,
                      boot_started_at       = 0,
                      boot_id               = NULL
                WHERE seal_id = $1 AND generation = $2"#,
        )
        .bind(seal.as_slice())
        .bind(failed_generation)
        .bind(old.ticket_hash.as_slice())
        .bind(old.ticket_issued_at)
        .bind(old.sandbox_id.as_deref())
        .bind(old.container_pubkey.as_deref())
        .bind(old.owner.map(|owner| owner.as_slice().to_vec()))
        .bind(old.operator.map(|operator| operator.as_slice().to_vec()))
        .bind(old.operator_version)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if restored == 0 {
            return Ok(false);
        }
        let storage: StageStatus = serde_json::from_value(stages.try_get("storage_stage")?)?;
        let mint: StageStatus = serde_json::from_value(stages.try_get("mint_stage")?)?;
        let stopped = serde_json::to_value(StageStatus::Stopped {
            at: now,
            reason: reason.to_string(),
        })?;
        let phase = derive_phase(&storage, &mint, &StageStatus::Stopped { at: now, reason: String::new() });
        sqlx::query(
            r#"UPDATE deployments
                  SET container_stage         = $2,
                      phase                   = $3,
                      last_provision_error    = $4,
                      last_provision_error_at = $5,
                      last_provision_refusal  = NULL,
                      provision_deadline      = NULL,
                      provision_timeout_reason = NULL,
                      start_seen_at           = NULL,
                      container_status        = NULL,
                      updated_at              = $5
                WHERE seal_id = $1"#,
        )
        .bind(seal.as_slice())
        .bind(stopped)
        .bind(phase.serde_tag())
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn insert(&self, d: &Deployment) -> anyhow::Result<()> {
        sqlx::query(
            r#"
            INSERT INTO deployments (
                seal_id, agent_seal_addr, owner, agent_id,
                agent_uri, agent_card, i_data, clone_params,
                phase, storage_stage, mint_stage, container_stage,
                sandbox_id, provisioned_at,
                created_at, updated_at, framework
            ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8,
                $9, $10, $11, $12,
                $13, $14,
                $15, $16, $17
            )
            "#,
        )
        .bind(d.seal_id.as_slice())
        .bind(d.agent_seal_addr.as_slice())
        .bind(d.owner.as_slice())
        .bind(d.agent_id.as_ref().map(agent_id_to_text))
        .bind(&d.agent_uri)
        .bind(&d.agent_card)
        .bind(serde_json::to_value(&d.i_data)?)
        .bind(
            d.clone_params
                .as_ref()
                .map(serde_json::to_value)
                .transpose()?,
        )
        .bind(d.phase.serde_tag())
        .bind(serde_json::to_value(&d.storage_stage)?)
        .bind(serde_json::to_value(&d.mint_stage)?)
        .bind(serde_json::to_value(&d.container_stage)?)
        .bind(d.sandbox_id.as_deref())
        .bind(d.provisioned_at)
        .bind(d.created_at)
        .bind(d.updated_at)
        .bind(d.framework.as_deref())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get(&self, seal_id: SealId) -> anyhow::Result<Option<Deployment>> {
        let row = sqlx::query("SELECT * FROM deployments WHERE seal_id = $1")
            .bind(seal_id.as_slice())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(row_to_deployment).transpose()?)
    }

    async fn get_by_agent_id(&self, agent_id: AgentId) -> anyhow::Result<Option<Deployment>> {
        let row = sqlx::query("SELECT * FROM deployments WHERE agent_id = $1")
            .bind(agent_id_to_text(&agent_id))
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(row_to_deployment).transpose()?)
    }

    async fn note_source_version(&self, clone: SealId, version: B256) -> anyhow::Result<()> {
        let noted = sqlx::query(
            r#"UPDATE deployments SET source_versions =
                      CASE WHEN $2 = ANY(source_versions) THEN source_versions ELSE source_versions || $2 END
                WHERE seal_id = $1"#,
        )
        .bind(clone.as_slice())
        .bind(version.as_slice())
        .execute(&self.pool)
        .await?;
        anyhow::ensure!(noted.rows_affected() == 1, "no such clone");
        Ok(())
    }

    async fn versions_used_by_clones(&self, source: SealId) -> anyhow::Result<Vec<B256>> {
        let versions: Vec<Vec<u8>> = sqlx::query_scalar(
            r#"SELECT DISTINCT version FROM agent_commits
                WHERE seal_id = $1 AND state = 'done'
                  AND version IN (SELECT unnest(source_versions) FROM deployments
                                   WHERE source_versions <> '{}' AND seal_id <> $1)
                ORDER BY version"#,
        )
        .bind(source.as_slice())
        .fetch_all(&self.pool)
        .await?;
        versions.iter().map(|v| Ok(B256::try_from(v.as_slice())?)).collect()
    }

    async fn list_by_owner(&self, owner: Address) -> anyhow::Result<Vec<Deployment>> {
        let rows =
            sqlx::query("SELECT * FROM deployments WHERE owner = $1 ORDER BY created_at DESC")
                .bind(owner.as_slice())
                .fetch_all(&self.pool)
                .await?;
        rows.iter().map(row_to_deployment).collect()
    }

    async fn list_all(&self) -> anyhow::Result<Vec<Deployment>> {
        let rows = sqlx::query("SELECT * FROM deployments ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(row_to_deployment).collect()
    }

    async fn owners(&self) -> anyhow::Result<Vec<Address>> {
        let owners: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT DISTINCT owner FROM deployments ORDER BY owner")
                .fetch_all(&self.pool)
                .await?;
        owners
            .iter()
            .map(|owner| Address::try_from(owner.as_slice()).map_err(anyhow::Error::from))
            .collect()
    }

    async fn set_storage_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()> {
        self.update_stage(seal_id, "storage_stage", stage).await
    }

    async fn set_mint_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()> {
        self.update_stage(seal_id, "mint_stage", stage).await
    }

    async fn settle_identities(&self) -> anyhow::Result<Vec<(SealId, IdentitySettled)>> {
        let seals: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT seal_id FROM deployments
             WHERE (agent_id IS NOT NULL AND mint_stage->>'state' <> 'confirmed')
                OR (container_stage->>'state' = 'confirmed'
                    AND (storage_stage->>'state' <> 'confirmed' OR mint_stage->>'state' IN ('not_started','failed')))
                OR ((storage_stage->>'state' = 'failed' OR mint_stage->>'state' = 'failed')
                    AND (COALESCE(sandbox_id, '') <> '' OR container_stage->>'state' = 'submitted'))",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut settled = Vec::new();
        for seal in &seals {
            let outcome: anyhow::Result<Identity> = async {
                let mut tx = deployment_tx(&self.pool).await?;
                let identity = settle_identity(&mut tx, seal).await?;
                tx.commit().await?;
                Ok(identity)
            }
            .await;
            let seal_id = B256::from_slice(seal);
            match outcome {
                Ok(identity) if identity.is_retired => {
                    settled.push((seal_id, IdentitySettled::Retired));
                }
                Ok(identity) if identity.is_changed => {
                    settled.push((seal_id, IdentitySettled::Proven));
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(?seal_id, error = %e, "a row's identity could not be settled"),
            }
        }
        Ok(settled)
    }

    async fn unresolved_mints(
        &self,
        before: DateTime<Utc>,
    ) -> anyhow::Result<Vec<(SealId, Option<TxHash>)>> {
        let rows = sqlx::query(
            "SELECT seal_id,mint_stage FROM deployments
             WHERE agent_id IS NULL AND mint_stage->>'state' = 'submitted'",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut open = Vec::new();
        for row in rows {
            let seal: Vec<u8> = row.try_get("seal_id")?;
            match serde_json::from_value(row.try_get("mint_stage")?) {
                Ok(StageStatus::Submitted { tx_hash, at }) if at < before => {
                    open.push((at, B256::from_slice(&seal), tx_hash));
                }
                _ => {}
            }
        }
        open.sort();
        open.truncate(50);
        Ok(open.into_iter().map(|(_, seal, tx)| (seal, tx)).collect())
    }

    async fn close_mint(
        &self,
        seal_id: SealId,
        tx_hash: Option<TxHash>,
        failed: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let closed = sqlx::query(
            "UPDATE deployments SET mint_stage=$3,updated_at=now()
             WHERE seal_id=$1 AND agent_id IS NULL AND mint_stage->>'state'='submitted'
               AND mint_stage->>'tx_hash' IS NOT DISTINCT FROM $2",
        )
        .bind(seal_id.as_slice())
        .bind(tx_hash.map(|h| format!("{h:#x}")))
        .bind(serde_json::to_value(&failed)?)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if closed == 0 {
            return Ok(false);
        }
        settle_identity(&mut tx, seal_id.as_slice()).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn await_from_owner(
        &self,
        seal_id: SealId,
        awaited: crate::AwaitedFromOwner,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE deployments SET credentials_awaited_until = $2, storage_card_awaited_until = $3 \
             WHERE seal_id = $1",
        )
        .bind(seal_id.as_slice())
        .bind(awaited.credentials_until)
        .bind(awaited.storage_card_until)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn awaited_from_owner(
        &self,
        seal_id: SealId,
    ) -> anyhow::Result<crate::AwaitedFromOwner> {
        let row: Option<(Option<DateTime<Utc>>, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT credentials_awaited_until, storage_card_awaited_until \
             FROM deployments WHERE seal_id = $1",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let (credentials_until, storage_card_until) = row.unwrap_or_default();
        Ok(crate::AwaitedFromOwner {
            credentials_until,
            storage_card_until,
        })
    }

    async fn unpublished_cards(&self, before: DateTime<Utc>) -> anyhow::Result<Vec<SealId>> {
        let rows = sqlx::query(
            "SELECT seal_id,storage_stage,mint_stage FROM deployments
             WHERE agent_uri = '' AND agent_id IS NOT NULL
               AND (container_stage->>'state' = 'confirmed' OR (mint_stage->>'at')::timestamptz > $1)
               AND storage_stage->>'state' = 'confirmed' AND mint_stage->>'state' = 'confirmed'
             ORDER BY random()",
        )
        .bind(before - chrono::Duration::days(1))
        .fetch_all(&self.pool)
        .await?;
        let long_confirmed = |stage: serde_json::Value| {
            matches!(serde_json::from_value(stage), Ok(StageStatus::Confirmed { at }) if at < before)
        };
        let mut due = Vec::new();
        for row in rows {
            if long_confirmed(row.try_get("storage_stage")?)
                && long_confirmed(row.try_get("mint_stage")?)
            {
                due.push(B256::from_slice(row.try_get("seal_id")?));
            }
        }
        due.truncate(3);
        Ok(due)
    }

    async fn arm_missing_deadlines(&self, now: DateTime<Utc>) -> anyhow::Result<Vec<SealId>> {
        let seals: Vec<Vec<u8>> = sqlx::query_scalar(
            "UPDATE deployments d
             SET provision_deadline = $1::timestamptz + make_interval(secs => CASE
                     WHEN EXISTS(SELECT 1 FROM container_status_bindings b
                                 WHERE b.seal_id = d.seal_id AND b.enabled AND b.binding_hash IS NOT NULL)
                     THEN $2 ELSE $3 END),
                 provision_timeout_reason = CASE
                     WHEN last_heartbeat IS NOT NULL THEN $4 ELSE provision_timeout_reason END,
                 updated_at = now()
             WHERE container_stage->>'state' = 'submitted' AND provision_deadline IS NULL
               AND (COALESCE(sandbox_id, '') = ''
                    OR EXISTS(SELECT 1 FROM container_status_bindings b
                              WHERE b.seal_id = d.seal_id AND b.ticket_issued_at IS NOT NULL))
             RETURNING seal_id",
        )
        .bind(now)
        .bind(crate::traits::FIRST_REPORT_SECS as f64)
        .bind(crate::traits::PROVISION_SECS as f64)
        .bind(crate::traits::RESUME_NOT_STARTED)
        .fetch_all(&self.pool)
        .await?;
        Ok(seals.iter().map(|s| B256::from_slice(s)).collect())
    }

    async fn sandboxes_at_rest(&self) -> anyhow::Result<Vec<crate::traits::SandboxAtRest>> {
        let rows = sqlx::query(
            "SELECT d.seal_id, d.sandbox_id, d.container_stage->>'state' AS stage, d.updated_at,
                    COALESCE(b.enabled, FALSE) AS is_boot_on, b.ticket_issued_at IS NOT NULL AS has_ticket
             FROM deployments d LEFT JOIN container_status_bindings b USING (seal_id)
             WHERE COALESCE(d.sandbox_id, '') <> ''
               AND (d.container_stage->>'state' IN ('failed', 'not_started')
                    OR (d.container_stage->>'state' = 'confirmed' AND b.enabled = FALSE))
             ORDER BY d.updated_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(crate::traits::SandboxAtRest {
                    seal_id: B256::from_slice(row.try_get("seal_id")?),
                    sandbox_id: row.try_get("sandbox_id")?,
                    stage: row.try_get("stage")?,
                    changed_at: row.try_get("updated_at")?,
                    is_boot_on: row.try_get("is_boot_on")?,
                    has_ticket: row.try_get("has_ticket")?,
                })
            })
            .collect()
    }

    async fn end_start_without_sandbox(
        &self,
        seal_id: SealId,
        deadline: DateTime<Utc>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let Some(row) = sqlx::query(
            "SELECT storage_stage,mint_stage FROM deployments
             WHERE seal_id=$1 AND container_stage->>'state'='submitted'
               AND COALESCE(sandbox_id,'')='' AND provision_deadline=$2
             FOR UPDATE",
        )
        .bind(seal_id.as_slice())
        .bind(deadline)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(false);
        };
        let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
        let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
        let phase = derive_phase(&storage, &mint, &stage);
        sqlx::query("UPDATE deployments SET container_stage=$2,phase=$3,provision_deadline=NULL,provision_timeout_reason=NULL,start_seen_at=NULL,last_provision_refusal=NULL,container_status=NULL,updated_at=now() WHERE seal_id=$1")
            .bind(seal_id.as_slice()).bind(serde_json::to_value(stage)?).bind(phase.serde_tag()).execute(&mut *tx).await?;
        sqlx::query(CLOSE_THE_BOOT)
            .bind(seal_id.as_slice()).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn set_container_stage(&self, seal_id: SealId, stage: StageStatus) -> anyhow::Result<()> {
        if matches!(
            stage,
            StageStatus::Stopped { .. } | StageStatus::Failed { .. }
        ) {
            let mut tx = deployment_tx(&self.pool).await?;
            let row = sqlx::query(
                "SELECT storage_stage,mint_stage FROM deployments WHERE seal_id=$1 FOR UPDATE",
            )
            .bind(seal_id.as_slice())
            .fetch_one(&mut *tx)
            .await?;
            let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
            let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
            let phase = derive_phase(&storage, &mint, &stage);
            sqlx::query("UPDATE deployments SET container_stage=$2,phase=$3,provision_deadline=NULL,provision_timeout_reason=NULL,start_seen_at=NULL,last_provision_refusal=NULL,container_status=NULL,updated_at=now() WHERE seal_id=$1").bind(seal_id.as_slice()).bind(serde_json::to_value(stage)?).bind(phase.serde_tag()).execute(&mut *tx).await?;
            sqlx::query(CLOSE_THE_BOOT).bind(seal_id.as_slice()).execute(&mut *tx).await?;
            tx.commit().await?;
            Ok(())
        } else {
            self.update_stage(seal_id, "container_stage", stage).await
        }
    }

    async fn set_container_stage_if(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        expected_state: &str,
        stale_before: Option<DateTime<Utc>>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        // The row lock re-checks the predicate against the latest version,
        // so a lifecycle write that committed first makes this a no-op.
        let row = sqlx::query(
            "SELECT storage_stage,mint_stage FROM deployments
              WHERE seal_id=$1 AND sandbox_id=$2 AND container_stage->>'state'=$3
                AND ($4::timestamptz IS NULL OR last_heartbeat < $4)
              FOR UPDATE",
        )
        .bind(seal_id.as_slice())
        .bind(sandbox_id)
        .bind(expected_state)
        .bind(stale_before)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
        let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
        let phase = derive_phase(&storage, &mint, &stage);
        let revoke = matches!(
            stage,
            StageStatus::Stopped { .. } | StageStatus::Failed { .. }
        );
        sqlx::query("UPDATE deployments SET container_stage=$2,phase=$3,container_status=CASE WHEN $4 THEN NULL ELSE container_status END,provision_deadline=CASE WHEN $4 THEN NULL ELSE provision_deadline END,provision_timeout_reason=CASE WHEN $4 THEN NULL ELSE provision_timeout_reason END,start_seen_at=CASE WHEN $4 THEN NULL ELSE start_seen_at END,last_provision_refusal=CASE WHEN $4 THEN NULL ELSE last_provision_refusal END,updated_at=now() WHERE seal_id=$1")
            .bind(seal_id.as_slice())
            .bind(serde_json::to_value(stage)?)
            .bind(phase.serde_tag())
            .bind(revoke)
            .execute(&mut *tx)
            .await?;
        if revoke {
            sqlx::query(CLOSE_THE_BOOT).bind(seal_id.as_slice()).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn reset_container_track(
        &self,
        seal_id: SealId,
        expected_sandbox: Option<&str>,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let sandbox: Option<String> =
            sqlx::query_scalar("SELECT sandbox_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
                .bind(seal_id.as_slice())
                .fetch_one(&mut *tx)
                .await?;
        if let Some(expected) = expected_sandbox {
            if sandbox.as_deref() != Some(expected) {
                return Ok(false);
            }
            let pending:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM container_status_bindings WHERE seal_id=$1 AND enabled=TRUE AND authorized_sandbox_id IS DISTINCT FROM $2)").bind(seal_id.as_slice()).bind(expected).fetch_one(&mut *tx).await?;
            if pending {
                return Ok(false);
            }
        }
        sqlx::query(&format!(
            "UPDATE deployments
             SET container_stage = $1, sandbox_id = NULL, provisioned_at = NULL, provision_deadline = NULL, provision_timeout_reason = NULL, start_seen_at = NULL, last_provision_refusal = NULL, {CLEAR_CONTAINER_RECORD}, updated_at = now()
             WHERE seal_id = $2"
        ))
        .bind(serde_json::to_value(StageStatus::NotStarted)?)
        .bind(seal_id.as_slice())
        .execute(&mut *tx)
        .await?;

        sqlx::query(END_THE_BOOT).bind(seal_id.as_slice()).execute(&mut *tx).await?;

        // Recompute phase from all stages (container now NotStarted → Ready
        // when storage + mint are Confirmed).
        let row = sqlx::query(
            "SELECT storage_stage, mint_stage, container_stage FROM deployments WHERE seal_id = $1",
        )
        .bind(seal_id.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        let s: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
        let m: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
        let c: StageStatus = serde_json::from_value(row.try_get("container_stage")?)?;
        let phase = derive_phase(&s, &m, &c);

        sqlx::query("UPDATE deployments SET phase = $1 WHERE seal_id = $2")
            .bind(phase.serde_tag())
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(true)
    }

    async fn set_agent_id(&self, seal_id: SealId, agent_id: AgentId) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("UPDATE deployments SET agent_id = $1, updated_at = now() WHERE seal_id = $2")
            .bind(agent_id_to_text(&agent_id))
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;
        settle_identity(&mut tx, seal_id.as_slice()).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_framework(&self, seal_id: SealId, framework: String) -> anyhow::Result<()> {
        sqlx::query("UPDATE deployments SET framework = $2, updated_at = now() WHERE seal_id = $1")
            .bind(seal_id.as_slice())
            .bind(&framework)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn set_sandbox_id(
        &self,
        seal: SealId,
        sandbox: String,
        container_pubkey: Option<Vec<u8>>,
    ) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("UPDATE deployments SET sandbox_id=$2,updated_at=now() WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(&sandbox)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE container_status_bindings SET authorized_sandbox_id=$2,authorized_container_pubkey=$3 WHERE seal_id=$1 AND enabled=TRUE").bind(seal.as_slice()).bind(sandbox).bind(container_pubkey).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn clear_container_binding(
        &self,
        agent: AgentId,
        live_owner: Address,
    ) -> anyhow::Result<Option<String>> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query("SELECT seal_id,sandbox_id,storage_stage,mint_stage FROM deployments WHERE agent_id=$1 FOR UPDATE")
            .bind(agent_id_to_text(&agent)).fetch_optional(&mut *tx).await?;
        let Some(row) = row else { return Ok(None) };
        let seal: Vec<u8> = row.try_get("seal_id")?;
        let sandbox: Option<String> = row.try_get("sandbox_id")?;
        sqlx::query("UPDATE operator_grants SET version=version+1,transfer_invalidated=TRUE,updated_at=now() WHERE seal_id=$1 AND owner<>$2 AND NOT transfer_invalidated")
            .bind(&seal).bind(live_owner.as_slice()).execute(&mut *tx).await?;
        let auth = sqlx::query("SELECT authorized_owner,authorized_sandbox_id,enabled FROM container_status_bindings WHERE seal_id=$1")
            .bind(&seal).fetch_optional(&mut *tx).await?;
        if let Some(auth) = auth {
            let owner: Option<Vec<u8>> = auth.try_get("authorized_owner")?;
            let authorized: Option<String> = auth.try_get("authorized_sandbox_id")?;
            let holds_theirs = authorized.is_some() && authorized == sandbox;
            if owner.as_deref() == Some(live_owner.as_slice())
                && (holds_theirs || auth.try_get::<bool, _>("enabled")?)
            {
                tx.commit().await?;
                return Ok(if holds_theirs { None } else { sandbox });
            }
        }
        retire_runtime(&mut tx, &seal, &row, false).await?;
        tx.commit().await?;
        Ok(sandbox)
    }

    async fn set_owner(&self, agent_id: AgentId, new_owner: Address) -> anyhow::Result<()> {
        sqlx::query("UPDATE deployments SET owner = $1, updated_at = now() WHERE agent_id = $2")
            .bind(new_owner.as_slice())
            .bind(agent_id_to_text(&agent_id))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn set_i_data_artifacts(
        &self,
        seal_id: SealId,
        artifacts: Vec<IDataArtifact>,
        agent_uri: String,
    ) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE deployments
               SET i_data = $1, agent_uri = $2, updated_at = now()
               WHERE seal_id = $3"#,
        )
        .bind(serde_json::to_value(&artifacts)?)
        .bind(&agent_uri)
        .bind(seal_id.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_i_data_artifacts(
        &self,
        seal_id: SealId,
        artifacts: Vec<IDataArtifact>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE deployments
               SET i_data = $1, updated_at = now()
               WHERE seal_id = $2"#,
        )
        .bind(serde_json::to_value(&artifacts)?)
        .bind(seal_id.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn sync_chain_i_data(
        &self,
        seal_id: SealId,
        artifacts: Vec<ChainIDataArtifact>,
    ) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row =
            sqlx::query("SELECT storage_stage,i_data FROM deployments WHERE seal_id=$1 FOR UPDATE")
                .bind(seal_id.as_slice())
                .fetch_optional(&mut *tx)
                .await?;
        let Some(row) = row else { return Ok(()) };
        let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
        let current: Vec<IDataArtifact> = serde_json::from_value(row.try_get("i_data")?)?;
        if let Some(merged) = crate::types::merge_chain_i_data(&storage, &current, artifacts) {
            sqlx::query("UPDATE deployments SET i_data=$2,updated_at=now() WHERE seal_id=$1")
                .bind(seal_id.as_slice())
                .bind(serde_json::to_value(merged)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn set_agent_uri_and_card(
        &self,
        seal_id: SealId,
        agent_uri: String,
        agent_card: serde_json::Value,
    ) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE deployments
               SET agent_uri = $1, agent_card = $2, updated_at = now()
               WHERE seal_id = $3"#,
        )
        .bind(&agent_uri)
        .bind(&agent_card)
        .bind(seal_id.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn set_sealed_keys(
        &self,
        agent_id: AgentId,
        keys: Vec<alloy::primitives::Bytes>,
    ) -> anyhow::Result<usize> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row =
            sqlx::query("SELECT seal_id, i_data FROM deployments WHERE agent_id = $1 FOR UPDATE")
                .bind(agent_id_to_text(&agent_id))
                .fetch_optional(&mut *tx)
                .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(0);
        };
        let seal_id_bytes: &[u8] = row.try_get("seal_id")?;
        let seal_id = B256::from_slice(seal_id_bytes);
        let i_data_json: serde_json::Value = row.try_get("i_data")?;
        let mut artifacts: Vec<IDataArtifact> = serde_json::from_value(i_data_json)?;

        let n = std::cmp::min(keys.len(), artifacts.len());
        for i in 0..n {
            artifacts[i].sealed_key = keys[i].clone();
        }

        if n > 0 {
            sqlx::query(
                "UPDATE deployments SET i_data = $1, updated_at = now() WHERE seal_id = $2",
            )
            .bind(serde_json::to_value(&artifacts)?)
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(n)
    }

    async fn update_i_data_entry_at(
        &self,
        agent_id: AgentId,
        index: usize,
        description: String,
        data_hash: DataHash,
    ) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row =
            sqlx::query("SELECT seal_id, i_data FROM deployments WHERE agent_id = $1 FOR UPDATE")
                .bind(agent_id_to_text(&agent_id))
                .fetch_optional(&mut *tx)
                .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(());
        };
        let seal_id_bytes: &[u8] = row.try_get("seal_id")?;
        let seal_id = B256::from_slice(seal_id_bytes);
        let i_data_json: serde_json::Value = row.try_get("i_data")?;
        let mut artifacts: Vec<IDataArtifact> = serde_json::from_value(i_data_json)?;
        if index >= artifacts.len() {
            tx.commit().await?;
            anyhow::bail!(
                "update_i_data_entry_at: index {index} out of range (len {})",
                artifacts.len()
            );
        }
        artifacts[index].description = description;
        artifacts[index].data_hash = data_hash;

        sqlx::query("UPDATE deployments SET i_data = $1, updated_at = now() WHERE seal_id = $2")
            .bind(serde_json::to_value(&artifacts)?)
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_provision_deadline(
        &self,
        seal_id: SealId,
        deadline: Option<DateTime<Utc>>,
        reason: Option<String>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE deployments
             SET provision_deadline = $1, provision_timeout_reason = $3, last_provision_refusal = NULL, updated_at = now()
             WHERE seal_id = $2 AND ($1 IS NULL OR NOT EXISTS(SELECT 1 FROM container_status_bindings WHERE seal_id=$2 AND enabled=TRUE AND binding_hash IS NOT NULL))",
        )
        .bind(deadline)
        .bind(seal_id.as_slice())
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn set_provision_deadline_if(
        &self,
        seal_id: SealId,
        expected_deadline: DateTime<Utc>,
        expected_reason: Option<String>,
        new_deadline: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let written = sqlx::query(
            "UPDATE deployments
             SET provision_deadline = $2
             WHERE seal_id = $1
               AND container_stage->>'state' = 'submitted'
               AND provision_deadline = $3
               AND provision_timeout_reason IS NOT DISTINCT FROM $4",
        )
        .bind(seal_id.as_slice())
        .bind(new_deadline)
        .bind(expected_deadline)
        .bind(expected_reason)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(written == 1)
    }

    async fn set_provision_timeout_reason(
        &self,
        seal_id: SealId,
        reason: Option<String>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE deployments
             SET provision_timeout_reason = $1, updated_at = now()
             WHERE seal_id = $2",
        )
        .bind(reason)
        .bind(seal_id.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_provision_error(
        &self,
        seal_id: SealId,
        reason: String,
        mark_failed: bool,
        generation: Option<i64>,
    ) -> anyhow::Result<bool> {
        let now = Utc::now();
        // Only while the rejected boot's generation is still the enabled
        // one: a reset or stop since then owns the row.
        const CURRENT_GENERATION: &str = "($GEN::BIGINT IS NULL OR EXISTS (
                 SELECT 1 FROM container_status_bindings b
                  WHERE b.seal_id = deployments.seal_id
                    AND b.enabled AND b.generation = $GEN))";
        let written = if mark_failed {
            // Atomic update: visibility fields + container_stage flip +
            // recompute phase. Keeping it in one statement guarantees
            // the UI never sees the error message without the Failed
            // stage (or vice-versa).
            let stage = serde_json::to_value(StageStatus::Failed {
                at: now,
                reason: reason.clone(),
            })?;
            sqlx::query(&format!(
                "UPDATE deployments
                 SET last_provision_error    = $1,
                     last_provision_error_at = $2,
                     last_provision_refusal  = NULL,
                     container_stage         = $3,
                     phase                   = 'offline',
                     provision_deadline      = NULL,
                     provision_timeout_reason = NULL, start_seen_at = NULL,
                     updated_at              = $2
                 WHERE seal_id = $4 AND {}",
                CURRENT_GENERATION.replace("$GEN", "$5")
            ))
            .bind(&reason)
            .bind(now)
            .bind(stage)
            .bind(seal_id.as_slice())
            .bind(generation)
            .execute(&self.pool)
            .await?
            .rows_affected()
        } else {
            sqlx::query(&format!(
                "UPDATE deployments
                 SET last_provision_error    = $1,
                     last_provision_error_at = $2,
                     updated_at              = $2
                 WHERE seal_id = $3 AND {}",
                CURRENT_GENERATION.replace("$GEN", "$4")
            ))
            .bind(&reason)
            .bind(now)
            .bind(seal_id.as_slice())
            .bind(generation)
            .execute(&self.pool)
            .await?
            .rows_affected()
        };
        Ok(written == 1)
    }

    async fn record_provision_refusal(
        &self,
        seal_id: SealId,
        reason: String,
        generation: Option<i64>,
    ) -> anyhow::Result<bool> {
        let now = Utc::now();
        const CURRENT_GENERATION: &str = "($GEN::BIGINT IS NULL OR EXISTS (
                 SELECT 1 FROM container_status_bindings b
                  WHERE b.seal_id = deployments.seal_id
                    AND b.enabled AND b.generation = $GEN))";
        let written = sqlx::query(&format!(
            "UPDATE deployments
             SET last_provision_error    = $1,
                 last_provision_error_at = $2,
                 last_provision_refusal  = $1,
                 updated_at              = $2
             WHERE seal_id = $3 AND {}",
            CURRENT_GENERATION.replace("$GEN", "$4")
        ))
        .bind(&reason)
        .bind(now)
        .bind(seal_id.as_slice())
        .bind(generation)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(written == 1)
    }

    async fn expired_provision_candidates(
        &self,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<crate::traits::ExpiredProvision>> {
        let rows = sqlx::query(
            "SELECT seal_id, sandbox_id, provision_timeout_reason, start_seen_at, provision_deadline, last_heartbeat,
                    EXISTS(SELECT 1 FROM container_status_bindings b
                           WHERE b.seal_id = deployments.seal_id AND b.enabled AND b.binding_hash IS NOT NULL) AS provisioned
             FROM deployments
             WHERE provision_deadline IS NOT NULL
               AND provision_deadline < $1
               AND container_stage->>'state' = 'submitted'",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: &[u8] = row.try_get("seal_id")?;
            out.push(crate::traits::ExpiredProvision {
                seal_id: B256::from_slice(bytes),
                sandbox_id: row.try_get("sandbox_id")?,
                timeout_reason: row.try_get("provision_timeout_reason")?,
                start_seen_at: row.try_get("start_seen_at")?,
                deadline: row.try_get("provision_deadline")?,
                provisioned: row.try_get("provisioned")?,
                last_heartbeat: row.try_get("last_heartbeat")?,
            });
        }
        Ok(out)
    }

    async fn set_provision_stage_if(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        expired_before: DateTime<Utc>,
        stage: StageStatus,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let Some(row) = sqlx::query(
            "SELECT storage_stage, mint_stage FROM deployments
             WHERE seal_id = $1
               AND sandbox_id = $2
               AND container_stage->>'state' = 'submitted'
               AND provision_deadline IS NOT NULL
               AND provision_deadline < $3
             FOR UPDATE",
        )
        .bind(seal_id.as_slice())
        .bind(sandbox_id)
        .bind(expired_before)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(false);
        };
        let storage: StageStatus = serde_json::from_value(row.try_get("storage_stage")?)?;
        let mint: StageStatus = serde_json::from_value(row.try_get("mint_stage")?)?;
        let phase = derive_phase(&storage, &mint, &stage);
        sqlx::query(
            "UPDATE deployments
             SET container_stage = $2, phase = $3,
                 provision_deadline = NULL, provision_timeout_reason = NULL,
                 start_seen_at = NULL, last_provision_refusal = NULL,
                 container_status = NULL, updated_at = now()
             WHERE seal_id = $1",
        )
        .bind(seal_id.as_slice())
        .bind(serde_json::to_value(stage)?)
        .bind(phase.serde_tag())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn resolve_abandoned_stages(
        &self,
        seal_id: SealId,
        completes_identity: bool,
        reason: String,
        now: DateTime<Utc>,
        container_deadline: DateTime<Utc>,
    ) -> anyhow::Result<AbandonedStages> {
        let mut tx = deployment_tx(&self.pool).await?;
        let is_there: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM deployments WHERE seal_id = $1 FOR UPDATE")
                .bind(seal_id.as_slice())
                .fetch_optional(&mut *tx)
                .await?;
        if is_there.is_none() {
            return Ok(AbandonedStages::default());
        }
        let Identity {
            mut storage,
            mut mint,
            ..
        } = settle_identity(&mut tx, seal_id.as_slice()).await?;
        let was_open = completes_identity
            && matches!(
                storage,
                StageStatus::NotStarted | StageStatus::Submitted { .. }
            );
        let was_unminted = completes_identity && matches!(mint, StageStatus::NotStarted);
        let failed = StageStatus::Failed { at: now, reason };
        if was_open {
            storage = failed.clone();
        }
        if was_unminted {
            mint = failed;
        }
        let mut out = AbandonedStages::default();
        if was_open || was_unminted {
            sqlx::query(
                "UPDATE deployments SET storage_stage = $2, mint_stage = $3, updated_at = now() WHERE seal_id = $1",
            )
            .bind(seal_id.as_slice())
            .bind(serde_json::to_value(&storage)?)
            .bind(serde_json::to_value(&mint)?)
            .execute(&mut *tx)
            .await?;
            let identity = settle_identity(&mut tx, seal_id.as_slice()).await?;
            storage = identity.storage;
            mint = identity.mint;
            out.storage_failed = was_open && storage.is_failed();
            out.mint_failed = was_unminted && mint.is_failed();
        }
        if !storage.is_failed() && !mint.is_failed() {
            out.container_deadline_set = sqlx::query(
                "UPDATE deployments SET provision_deadline = $2, updated_at = now()
                 WHERE seal_id = $1 AND container_stage->>'state' = 'submitted' AND provision_deadline IS NULL
                   AND NOT EXISTS(SELECT 1 FROM container_status_bindings
                                  WHERE seal_id=$1 AND enabled=TRUE AND binding_hash IS NOT NULL)",
            )
            .bind(seal_id.as_slice())
            .bind(container_deadline)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0;
        }
        tx.commit().await?;
        Ok(out)
    }

    async fn mark_heartbeat(&self, seal_id: SealId, now: DateTime<Utc>) -> anyhow::Result<()> {
        // Touch updated_at too — heartbeats are themselves a form of
        // mutation, and keeping the two timestamps coherent simplifies
        // consumer queries (they can sort by updated_at).
        sqlx::query(
            "UPDATE deployments
             SET last_heartbeat = $1, updated_at = $1
             WHERE seal_id = $2",
        )
        .bind(now)
        .bind(seal_id.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn flip_stale_heartbeats(
        &self,
        now: DateTime<Utc>,
        threshold_secs: i64,
        reason: String,
    ) -> anyhow::Result<Vec<SealId>> {
        // Atomic select-and-flip mirroring flip_provision_timeouts. The
        // container went silent on its own (sandbox killed it, sealed
        // crashed, network partition past tolerance) — that's a runtime
        // failure of a *minted* agent, not a user-initiated stop, so we write
        // StageStatus::Failed (carries the reason) + phase='offline'. Offline
        // drives the user to bring it back online (create); Stopped would
        // incorrectly offer Resume against a sandbox that is no longer
        // reachable, and Failed would mislabel a minted agent as a dead deploy.
        let stage = serde_json::to_value(StageStatus::Failed {
            at: now,
            reason: reason.clone(),
        })?;
        let cutoff = now - chrono::Duration::seconds(threshold_secs);
        let rows = sqlx::query(
            "UPDATE deployments
             SET container_stage = $1,
                 phase           = 'offline',
                 updated_at      = $2
             WHERE last_heartbeat IS NOT NULL
               AND last_heartbeat < $3
               AND phase = 'running'
             RETURNING seal_id",
        )
        .bind(stage)
        .bind(now)
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: &[u8] = row.try_get("seal_id")?;
            out.push(B256::from_slice(bytes));
        }
        let _ = reason;
        Ok(out)
    }

    async fn set_settings(
        &self,
        seal_id: SealId,
        settings: serde_json::Value,
        base_version: i64,
    ) -> anyhow::Result<Option<i64>> {
        // The document goes in verbatim — no shape check, no key rewrite.
        // `settings_version = $3` is the compare-and-swap: a write whose
        // base is stale matches no row, so the statement is the whole race
        // window. RETURNING hands the caller the version to echo back.
        // settings_attempts goes back to 0 — a new document is owed its own
        // first boot regardless of what the previous one spent.
        let row = sqlx::query(
            "UPDATE deployments
             SET settings          = $1,
                 settings_version  = settings_version + 1,
                 settings_attempts = 0,
                 updated_at        = now()
             WHERE seal_id = $2
               AND settings_version = $3
             RETURNING settings_version",
        )
        .bind(&settings)
        .bind(seal_id.as_slice())
        .bind(base_version)
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            Some(r) => Some(r.try_get("settings_version")?),
            None => None,
        })
    }

    async fn retry_settings(&self, seal_id: SealId, version: i64) -> anyhow::Result<bool> {
        let result = sqlx::query(
            "UPDATE deployments SET settings_attempts = 0, updated_at = now()
             WHERE seal_id = $1 AND settings_version = $2
               AND settings_version > settings_confirmed_version",
        )
        .bind(seal_id.as_slice())
        .bind(version)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn prepare_status_boot(
        &self,
        seal: SealId,
        ticket: Option<[u8; 32]>,
        owner: Address,
    ) -> anyhow::Result<Option<i64>> {
        self.prepare_runtime_boot(seal, ticket, owner, None, None)
            .await
    }

    async fn boot_authorization(
        &self,
        seal_id: SealId,
    ) -> anyhow::Result<Option<crate::auth::status::BootAuthorization>> {
        let row=sqlx::query("SELECT generation,ticket_hash,ticket_issued_at,enabled,boot_started_at,authorized_owner,authorized_sandbox_id,authorized_container_pubkey,authorized_operator,operator_version FROM container_status_bindings WHERE seal_id=$1 AND ticket_hash IS NOT NULL").bind(seal_id.as_slice()).fetch_optional(&self.pool).await?;
        row.map(|r| {
            Ok(crate::auth::status::BootAuthorization {
                generation: r.try_get("generation")?,
                ticket_hash: r
                    .try_get::<Vec<u8>, _>("ticket_hash")?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid ticket hash"))?,
                ticket_issued_at: r.try_get("ticket_issued_at")?,
                enabled: r.try_get("enabled")?,
                started_at: r.try_get("boot_started_at")?,
                owner: r
                    .try_get::<Option<Vec<u8>>, _>("authorized_owner")?
                    .map(|v| Address::from_slice(&v)),
                sandbox_id: r.try_get("authorized_sandbox_id")?,
                container_pubkey: r.try_get("authorized_container_pubkey")?,
                operator: r
                    .try_get::<Option<Vec<u8>>, _>("authorized_operator")?
                    .map(|v| Address::from_slice(&v)),
                operator_version: r.try_get("operator_version")?,
            })
        })
        .transpose()
    }

    async fn bind_status_boot(
        &self,
        seal_id: SealId,
        record: &ContainerRecord,
        token_hash: [u8; 32],
        served: Option<crate::auth::status::ServedSettings>,
        claim: &crate::auth::status::BootClaim,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT sandbox_id,container_stage FROM deployments WHERE seal_id=$1 FOR UPDATE",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let sandbox: Option<String> = row.try_get("sandbox_id")?;
        let stage: StageStatus = serde_json::from_value(row.try_get("container_stage")?)?;
        if sandbox.as_deref().unwrap_or("").is_empty()
            || matches!(stage, StageStatus::Stopped { .. })
        {
            return Ok(false);
        }
        let is_first: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM container_status_bindings WHERE seal_id=$1 AND binding_hash IS NULL)",
        )
        .bind(seal_id.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        let n=sqlx::query("UPDATE container_status_bindings SET binding_hash=$2,own_closed_at=CASE WHEN closed_hash IS NOT NULL AND saving_hash IS DISTINCT FROM closed_hash AND closed_ticket IS DISTINCT FROM ticket_hash THEN closed_at ELSE own_closed_at END,closed_hash=NULL,boot_id=$3,boot_started_at=$4,served_settings_version=$8,served_settings_digest=$9 WHERE seal_id=$1 AND enabled=TRUE AND generation=$5 AND ticket_hash=$6 AND boot_started_at<$4 AND authorized_sandbox_id=$7")
            .bind(seal_id.as_slice()).bind(token_hash.as_slice()).bind(claim.boot_id.as_slice()).bind(claim.started_at).bind(claim.generation).bind(claim.ticket_hash.as_slice()).bind(sandbox.as_deref())
            .bind(served.map(|s| s.version)).bind(served.map(|s| s.digest.to_vec()))
            .execute(&mut *tx).await?.rows_affected();
        if n != 1 {
            return Ok(false);
        }
        // First boot writes the record; a later boot must match it exactly.
        // An accepted boot also clears the last rejection and the last
        // status report: neither describes this boot.
        let provider = &record.provider;
        let n = sqlx::query("UPDATE deployments SET container_pubkey=$2,container_image_hash=$3,provider_chain_id=$4,provider_registry_address=$5,provider_app_id=$6,provider_registered_at=$7,provider_signer=$8,provisioned_at=COALESCE(provisioned_at,now()),provision_deadline=CASE WHEN container_stage->>'state'<>'submitted' THEN NULL WHEN $10 OR provision_deadline IS NULL THEN now()+make_interval(secs=>$9) ELSE provision_deadline END,provision_timeout_reason=CASE WHEN container_stage->>'state'='submitted' THEN provision_timeout_reason END,start_seen_at=NULL,last_provision_error=CASE WHEN last_provision_error ~ '^(start|stop|reset) refused: ' AND last_provision_error_at IS NOT NULL AND container_stage->>'at' IS NOT NULL AND last_provision_error_at>=(container_stage->>'at')::timestamptz THEN last_provision_error ELSE NULL END,last_provision_error_at=CASE WHEN last_provision_error ~ '^(start|stop|reset) refused: ' AND last_provision_error_at IS NOT NULL AND container_stage->>'at' IS NOT NULL AND last_provision_error_at>=(container_stage->>'at')::timestamptz THEN last_provision_error_at ELSE NULL END,last_provision_refusal=NULL,container_status=NULL WHERE seal_id=$1 AND (container_pubkey IS NULL OR (container_pubkey=$2 AND container_image_hash=$3 AND provider_chain_id=$4 AND provider_registry_address=$5 AND provider_app_id=$6 AND provider_registered_at=$7 AND provider_signer=$8))")
            .bind(seal_id.as_slice())
            .bind(record.pubkey.as_ref())
            .bind(record.image_hash.as_slice())
            .bind(i64::try_from(provider.chain_id)?)
            .bind(provider.registry_address.as_slice())
            .bind(&provider.app_id)
            .bind(i64::try_from(provider.registered_at)?)
            .bind(provider.signer.as_slice())
            .bind(crate::traits::FIRST_REPORT_SECS as f64)
            .bind(is_first)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n != 1 {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn status_token_is_current(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
    ) -> anyhow::Result<bool> {
        let hash: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT binding_hash FROM container_status_bindings WHERE seal_id=$1 AND enabled=TRUE",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .flatten();
        Ok(hash.as_deref() == Some(token_hash.as_slice()))
    }

    async fn apply_status_report(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
        stage: StageStatus,
        applied_digest: Option<B256>,
        status: &ContainerStatus,
    ) -> anyhow::Result<bool> {
        let mut tx = deployment_tx(&self.pool).await?;
        // Lock the deployment before reading the token hash in a fresh
        // statement. bind_status_boot uses the same lock order, preventing a
        // stale report from passing validation while another boot replaces it.
        let row = sqlx::query("SELECT * FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal_id.as_slice())
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let d = row_to_deployment(&row)?;
        if d.sandbox_id.as_deref().unwrap_or("").is_empty()
            || matches!(d.container_stage, StageStatus::Stopped { .. })
        {
            return Ok(false);
        }
        let active = sqlx::query(
            "SELECT binding_hash,served_settings_version,served_settings_digest FROM container_status_bindings WHERE seal_id=$1 AND enabled=TRUE",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(active) = active else {
            return Ok(false);
        };
        if active
            .try_get::<Option<Vec<u8>>, _>("binding_hash")?
            .as_deref()
            != Some(token_hash.as_slice())
        {
            return Ok(false);
        }
        let served_version: Option<i64> = active.try_get("served_settings_version")?;
        let served_digest: Option<Vec<u8>> = active.try_get("served_settings_digest")?;
        let confirm = applied_digest
            .is_some_and(|applied| served_digest.as_deref() == Some(applied.as_slice()))
            && served_version == Some(d.settings_version)
            && d.settings_confirmed_version < d.settings_version
            && d.settings.is_some();
        let phase = derive_phase(&d.storage_stage, &d.mint_stage, &stage);
        let runs = matches!(stage, StageStatus::Confirmed { .. });
        let starts = matches!(stage, StageStatus::Submitted { .. });
        sqlx::query("UPDATE deployments SET container_stage=$2,phase=$3,last_heartbeat=CASE WHEN $6 THEN now() ELSE last_heartbeat END,updated_at=now(),provision_deadline=CASE WHEN $7 THEN provision_deadline END,provision_timeout_reason=CASE WHEN $7 THEN provision_timeout_reason END, settings_last_good=CASE WHEN $4 THEN settings ELSE settings_last_good END,settings_confirmed_version=CASE WHEN $4 THEN settings_version ELSE settings_confirmed_version END,settings_attempts=CASE WHEN $4 OR $7 THEN 0 ELSE settings_attempts END,container_status=$5 WHERE seal_id=$1")
            .bind(seal_id.as_slice()).bind(serde_json::to_value(stage)?).bind(phase.serde_tag()).bind(confirm).bind(serde_json::to_value(status)?).bind(runs).bind(starts).execute(&mut *tx).await?;
        if runs {
            settle_identity(&mut tx, seal_id.as_slice()).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn seed_settings(
        &self,
        seal_id: SealId,
        settings: serde_json::Value,
    ) -> anyhow::Result<Option<i64>> {
        // `settings_version = 0` in the predicate is what makes this
        // seed-only AND single-use: a row that has ever held a document
        // matches nothing, forever, so a captured seed request cannot be
        // replayed onto it later.
        let row = sqlx::query(
            "UPDATE deployments
             SET settings          = $1,
                 settings_version  = settings_version + 1,
                 settings_attempts = 0,
                 updated_at        = now()
             WHERE seal_id = $2
               AND settings_version = 0
               AND settings IS NULL
             RETURNING settings_version",
        )
        .bind(&settings)
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            Some(r) => Some(r.try_get("settings_version")?),
            None => None,
        })
    }

    async fn promote_settings_last_good(&self, seal_id: SealId) -> anyhow::Result<Option<i64>> {
        let row = sqlx::query(
            "UPDATE deployments
             SET settings_last_good         = settings,
                 settings_confirmed_version = settings_version,
                 settings_attempts          = 0,
                 updated_at                 = now()
             WHERE seal_id = $1
               AND settings_confirmed_version < settings_version
               AND settings_attempts >= 1
               AND (settings_attempts = 1 OR settings_last_good IS NULL)
             RETURNING settings_version",
        )
        .bind(seal_id.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            Some(r) => Some(r.try_get("settings_version")?),
            None => None,
        })
    }

    async fn note_settings_attempt(
        &self,
        seal: SealId,
        version: i64,
        generation: Option<i64>,
        boot: Option<SettingsBoot>,
    ) -> anyhow::Result<Option<i32>> {
        let mut tx = deployment_tx(&self.pool).await?;
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        let auth = sqlx::query(
            "SELECT generation,enabled FROM container_status_bindings WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let allowed = match auth {
            Some(row) => {
                row.try_get::<bool, _>("enabled")?
                    && generation == Some(row.try_get::<i64, _>("generation")?)
            }
            None => generation.is_none(),
        };
        if !allowed {
            return Ok(None);
        }
        // Every write that resets the count to 0 also ends the dedupe: a
        // count of 0 is always bumped, whichever boot asks.
        let attempts: Option<i32> = sqlx::query_scalar(
            "UPDATE deployments
             SET settings_attempts = CASE
                     WHEN settings_attempts > 0 AND settings_attempt_boot = $3
                          AND (settings_attempt_generation IS NULL OR settings_attempt_generation = $4)
                     THEN settings_attempts
                     WHEN settings_attempts = 1 AND settings_attempt_generation = $4
                          AND settings_handover_to = $5 THEN 1
                     ELSE settings_attempts + 1
                 END,
                 settings_attempt_boot = $3,
                 settings_attempt_generation = $4,
                 settings_handover_to = $6,
                 updated_at = now()
             WHERE seal_id = $1
               AND settings_version = $2
               AND settings_version > settings_confirmed_version
             RETURNING settings_attempts",
        )
        .bind(seal.as_slice())
        .bind(version)
        .bind(boot.map(|b| b.id.to_vec()))
        .bind(generation)
        .bind(boot.and_then(|b| b.sealed).map(|h| h.to_vec()))
        .bind(boot.and_then(|b| b.handover_to).map(|h| h.to_vec()))
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(attempts)
    }

    async fn confirmed_sandboxes(&self) -> anyhow::Result<Vec<(SealId, String)>> {
        let rows = sqlx::query(
            "SELECT seal_id, sandbox_id FROM deployments \
             WHERE container_stage->>'state' = 'confirmed' \
               AND sandbox_id IS NOT NULL AND sandbox_id <> ''",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: &[u8] = row.try_get("seal_id")?;
            out.push((
                B256::from_slice(bytes),
                row.try_get::<String, _>("sandbox_id")?,
            ));
        }
        Ok(out)
    }

    async fn stale_running_candidates(
        &self,
        now: DateTime<Utc>,
        threshold_secs: i64,
    ) -> anyhow::Result<Vec<crate::traits::StaleRunner>> {
        // Read-only counterpart to flip_stale_heartbeats: same predicate
        // (running + heartbeat older than the window), but we hand the
        // candidates back so the worker can reconcile each against its
        // sandbox before deciding Stopped vs Failed vs reap. A container
        // record exists only once the current container completed a 0.4
        // provision (the schema clears records from earlier releases).
        let cutoff = now - chrono::Duration::seconds(threshold_secs);
        let rows = sqlx::query(
            "SELECT seal_id, sandbox_id, container_pubkey IS NOT NULL AS can_report, start_seen_at
             FROM deployments
             WHERE last_heartbeat IS NOT NULL
               AND last_heartbeat < $1
               AND phase = 'running'",
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: &[u8] = row.try_get("seal_id")?;
            out.push(crate::traits::StaleRunner {
                seal_id: B256::from_slice(bytes),
                sandbox_id: row.try_get("sandbox_id")?,
                can_report: row.try_get("can_report")?,
                start_seen_at: row.try_get("start_seen_at")?,
            });
        }
        Ok(out)
    }

    async fn set_start_seen_at(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        at: Option<DateTime<Utc>>,
    ) -> anyhow::Result<bool> {
        let written = sqlx::query(
            "UPDATE deployments
             SET start_seen_at = $1, updated_at = now()
             WHERE seal_id = $2
               AND sandbox_id = $3
               AND ($1::TIMESTAMPTZ IS NULL OR start_seen_at IS NULL)",
        )
        .bind(at)
        .bind(seal_id.as_slice())
        .bind(sandbox_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(written == 1)
    }

    async fn clear_start_seen_at(&self, seal_id: SealId) -> anyhow::Result<()> {
        sqlx::query("UPDATE deployments SET start_seen_at = NULL, updated_at = now() WHERE seal_id = $1")
            .bind(seal_id.as_slice())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn set_container_warning(
        &self,
        seal_id: SealId,
        reason: String,
        at: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let status = serde_json::json!({
            "level": "warning",
            "reason": reason,
            "at": at,
        });
        let written = sqlx::query(
            "UPDATE deployments
             SET container_status = $2, updated_at = now()
             WHERE seal_id = $1
               AND (container_status IS NULL
                    OR container_status->>'level' <> 'warning'
                    OR container_status->>'reason' IS DISTINCT FROM $3)",
        )
        .bind(seal_id.as_slice())
        .bind(status)
        .bind(&reason)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(written == 1)
    }

    async fn set_container_warning_for_boot(
        &self,
        seal_id: SealId,
        token_hash: [u8; 32],
        expected_stage_tag: &'static str,
        reason: String,
        at: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let status = serde_json::json!({
            "level": "warning",
            "reason": reason,
            "at": at,
        });
        let written = sqlx::query(
            "UPDATE deployments
             SET container_status = $2, updated_at = now()
             WHERE seal_id = $1
               AND container_stage->>'state' = $4
               AND EXISTS(SELECT 1 FROM container_status_bindings b
                          WHERE b.seal_id = $1 AND b.enabled = TRUE AND b.binding_hash = $3)
               AND (container_status IS NULL
                    OR container_status->>'level' <> 'warning'
                    OR container_status->>'reason' IS DISTINCT FROM $5)",
        )
        .bind(seal_id.as_slice())
        .bind(status)
        .bind(token_hash.to_vec())
        .bind(expected_stage_tag)
        .bind(&reason)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(written == 1)
    }
}

impl PostgresDeploymentRepo {
    async fn update_stage(
        &self,
        seal_id: SealId,
        column: &str,
        stage: StageStatus,
    ) -> anyhow::Result<()> {
        let mut tx = deployment_tx(&self.pool).await?;

        // A container that is started or created again begins without a
        // deadline: one still on the row belongs to an earlier boot (or was
        // left by an earlier release), and the timeout sweep would fail the
        // new boot by it. The new deadline is armed once the sandbox call
        // returns.
        let clear_deadline =
            column == "container_stage" && matches!(stage, StageStatus::Submitted { .. });
        let sql = format!(
            "UPDATE deployments SET {column} = $1, {}updated_at = now() WHERE seal_id = $2",
            if clear_deadline {
                "provision_deadline = NULL, provision_timeout_reason = NULL, start_seen_at = NULL, last_provision_refusal = NULL, "
            } else {
                ""
            }
        );
        sqlx::query(&sql)
            .bind(serde_json::to_value(&stage)?)
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;

        settle_identity(&mut tx, seal_id.as_slice()).await?;
        tx.commit().await?;
        Ok(())
    }
}

// ── IdempotencyStore ────────────────────────────────────────────────────

pub struct PostgresIdempotencyStore {
    pool: PgPool,
}

impl PostgresIdempotencyStore {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl IdempotencyStore for PostgresIdempotencyStore {
    async fn get(&self, key: &str) -> anyhow::Result<Option<SealId>> {
        let seal_id: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT seal_id FROM idempotency WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        Ok(seal_id.map(|bytes| B256::from_slice(&bytes)))
    }

    async fn try_reserve(&self, key: &str, seal_id: SealId) -> anyhow::Result<Option<SealId>> {
        // Try to insert; if a row for `key` exists, return its seal_id.
        let row = sqlx::query(
            r#"
            INSERT INTO idempotency (key, seal_id)
            VALUES ($1, $2)
            ON CONFLICT (key) DO UPDATE SET key = EXCLUDED.key
            RETURNING seal_id, (xmax = 0) AS inserted
            "#,
        )
        .bind(key)
        .bind(seal_id.as_slice())
        .fetch_one(&self.pool)
        .await?;

        let inserted: bool = row.try_get("inserted")?;
        if inserted {
            Ok(None)
        } else {
            let existing_bytes: &[u8] = row.try_get("seal_id")?;
            Ok(Some(B256::from_slice(existing_bytes)))
        }
    }
}

// ── Indexer checkpoint helpers ──────────────────────────────────────────
pub async fn load_checkpoint(pool: &PgPool, name: &str) -> anyhow::Result<Option<i64>> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT last_block FROM indexer_checkpoints WHERE name = $1")
            .bind(name)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|r| r.0))
}

pub async fn save_checkpoint(pool: &PgPool, name: &str, block: i64) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO indexer_checkpoints (name, last_block)
         VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE
           SET last_block = EXCLUDED.last_block,
               updated_at = now()",
    )
    .bind(name)
    .bind(block)
    .execute(pool)
    .await?;
    Ok(())
}

// ── DeploymentPhase serde tag helper ────────────────────────────────────
// Saves us from pulling in a per-variant string mapper.
impl DeploymentPhase {
    pub fn serde_tag(&self) -> &'static str {
        match self {
            Self::Deploying => "deploying",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Offline => "offline",
            Self::Failed => "failed",
        }
    }
}

#[cfg(test)]
mod settings_retry_tests {
    use super::*;
    use crate::auth::status::ServedSettings;

    fn record(key: u8) -> ContainerRecord {
        ContainerRecord {
            pubkey: alloy::primitives::Bytes::from(vec![key; 33]),
            image_hash: B256::repeat_byte(0x11),
            provider: ProviderInstance {
                chain_id: 16602,
                registry_address: Address::repeat_byte(0x22),
                app_id: "sandbox".into(),
                registered_at: 100,
                signer: Address::repeat_byte(0x33),
            },
        }
    }

    fn served(version: i64, digest: u8) -> Option<ServedSettings> {
        Some(ServedSettings {
            version,
            digest: B256::repeat_byte(digest),
        })
    }

    fn running_report() -> ContainerStatus {
        ContainerStatus {
            level: ContainerReportStatus::Running,
            reason: None,
            at: Utc::now(),
        }
    }
    fn test_database_url() -> String {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        format!(
            "{}{}application_name=agentdna_{}",
            url,
            if url.contains('?') { '&' } else { '?' },
            hex::encode(rand::random::<[u8; 8]>())
        )
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_try_session_lock_lets_one_process_in_at_a_time() {
        // Two pools stand for two worker processes.
        let a = connect(&test_database_url()).await.unwrap();
        let b = connect(&test_database_url()).await.unwrap();
        let held = try_session_lock(&a, LINEAGE_BACKFILL_LOCK_ID)
            .await
            .unwrap()
            .expect("the first takes it");
        assert!(
            try_session_lock(&b, LINEAGE_BACKFILL_LOCK_ID)
                .await
                .unwrap()
                .is_none(),
            "the second does not while the first holds it"
        );
        held.release().await;
        let again = try_session_lock(&b, LINEAGE_BACKFILL_LOCK_ID)
            .await
            .unwrap();
        assert!(again.is_some(), "free again once released");
        // A holder that goes away without releasing (its connection closes)
        // frees it too.
        drop(again);
        let mut after_drop = None;
        for _ in 0..50 {
            after_drop = try_session_lock(&a, LINEAGE_BACKFILL_LOCK_ID)
                .await
                .unwrap();
            if after_drop.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            after_drop.is_some(),
            "free again once the holder's connection closed"
        );
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_abandoned_job_stages_never_touch_a_submitted_mint() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let deadline = now + chrono::Duration::minutes(5);
        let submitted =
            |tx_hash| serde_json::to_value(StageStatus::Submitted { tx_hash, at: now }).unwrap();

        // Died mid-deploy: upload in flight, mint broadcast, create in flight.
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage) VALUES($1,$2,$2,$3,$4,$5)")
            .bind(seal.as_slice()).bind(Address::ZERO.as_slice())
            .bind(submitted(None)).bind(submitted(Some(B256::repeat_byte(1)))).bind(submitted(None))
            .execute(&pool).await.unwrap();
        assert_eq!(
            repo.resolve_abandoned_stages(seal, true, "abandoned".into(), now, deadline)
                .await
                .unwrap(),
            AbandonedStages {
                storage_failed: true,
                mint_failed: false,
                container_deadline_set: false
            }
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.storage_stage.is_failed());
        assert!(matches!(
            d.mint_stage,
            StageStatus::Submitted {
                tx_hash: Some(_),
                ..
            }
        ));
        assert!(matches!(d.container_stage, StageStatus::NotStarted));
        assert_eq!(d.provision_deadline, None);
        assert_eq!(d.phase, DeploymentPhase::Failed);
        assert_eq!(
            repo.resolve_abandoned_stages(seal, true, "again".into(), now, deadline)
                .await
                .unwrap(),
            AbandonedStages::default()
        );

        let minted = B256::from(rand::random::<[u8; 32]>());
        let done = serde_json::to_value(StageStatus::Confirmed { at: now }).unwrap();
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage) VALUES($1,$2,$2,$3,$3,$4)")
            .bind(minted.as_slice()).bind(Address::ZERO.as_slice())
            .bind(done).bind(submitted(None))
            .execute(&pool).await.unwrap();
        assert_eq!(
            repo.resolve_abandoned_stages(minted, true, "abandoned".into(), now, deadline)
                .await
                .unwrap(),
            AbandonedStages {
                storage_failed: false,
                mint_failed: false,
                container_deadline_set: true
            }
        );
        let d = repo.get(minted).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
        assert_eq!(
            d.provision_deadline.map(|t| t.timestamp()),
            Some(deadline.timestamp())
        );

        // Never started: only a job that starts the identity tracks fails them.
        let fresh = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner) VALUES($1,$2,$2)")
            .bind(fresh.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            repo.resolve_abandoned_stages(fresh, false, "abandoned".into(), now, deadline)
                .await
                .unwrap(),
            AbandonedStages::default()
        );
        assert_eq!(
            repo.resolve_abandoned_stages(fresh, true, "abandoned".into(), now, deadline)
                .await
                .unwrap(),
            AbandonedStages {
                storage_failed: true,
                mint_failed: true,
                container_deadline_set: false
            }
        );
        let d = repo.get(fresh).await.unwrap().unwrap();
        assert!(d.storage_stage.is_failed() && d.mint_stage.is_failed());
        assert!(matches!(d.container_stage, StageStatus::NotStarted));

        sqlx::query("DELETE FROM deployments WHERE seal_id = ANY($1)")
            .bind(vec![seal.to_vec(), minted.to_vec(), fresh.to_vec()])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_stale_candidates_say_whether_the_container_can_report() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let now = Utc::now();
        let stale = now - chrono::Duration::hours(1);
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: stale }).unwrap();
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage,phase,sandbox_id,last_heartbeat) VALUES($1,$2,$2,$3,$3,$3,'running','sb-1',$4)")
            .bind(seal.as_slice()).bind(Address::ZERO.as_slice()).bind(&confirmed).bind(stale).execute(&pool).await.unwrap();
        let find =
            |all: Vec<crate::traits::StaleRunner>| all.into_iter().find(|c| c.seal_id == seal);
        // A container from before 0.4: no container record.
        let candidate = find(repo.stale_running_candidates(now, 900).await.unwrap()).unwrap();
        assert_eq!(candidate.sandbox_id.as_deref(), Some("sb-1"));
        assert!(!candidate.can_report);
        // Its first 0.4 provision recorded the container.
        sqlx::query("UPDATE deployments SET container_pubkey=$2,container_image_hash=$3,provider_chain_id=1,provider_registry_address=$4,provider_app_id='sandbox',provider_registered_at=1,provider_signer=$4 WHERE seal_id=$1")
            .bind(seal.as_slice()).bind([2u8; 33].as_slice()).bind([0x11u8; 32].as_slice()).bind(Address::ZERO.as_slice()).execute(&pool).await.unwrap();
        assert!(
            find(repo.stale_running_candidates(now, 900).await.unwrap())
                .unwrap()
                .can_report
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_reconciler_writes_only_the_row_it_inspected() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let now = Utc::now();
        let stale = now - chrono::Duration::hours(1);
        let cutoff = now - chrono::Duration::minutes(15);
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: stale }).unwrap();
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage,phase,sandbox_id,last_heartbeat) VALUES($1,$2,$2,$3,$3,$3,'running','sb-2',$4)")
            .bind(seal.as_slice()).bind(Address::ZERO.as_slice()).bind(&confirmed).bind(stale).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO container_status_bindings(seal_id,binding_hash,generation,enabled) VALUES($1,$2,4,TRUE)")
            .bind(seal.as_slice()).bind([7u8; 32].as_slice()).execute(&pool).await.unwrap();
        let failed = StageStatus::Failed {
            at: now,
            reason: "container missing (sandbox deleted)".into(),
        };

        // A reset moved the row onto another sandbox.
        assert!(!repo
            .set_container_stage_if(seal, "sb-1", "confirmed", Some(cutoff), failed.clone())
            .await
            .unwrap());
        // A resume moved the stage on.
        assert!(!repo
            .set_container_stage_if(seal, "sb-2", "submitted", Some(cutoff), failed.clone())
            .await
            .unwrap());
        // The container reported in since the candidate was read.
        repo.mark_heartbeat(seal, now).await.unwrap();
        assert!(!repo
            .set_container_stage_if(seal, "sb-2", "confirmed", Some(cutoff), failed.clone())
            .await
            .unwrap());
        let enabled: bool =
            sqlx::query_scalar("SELECT enabled FROM container_status_bindings WHERE seal_id=$1")
                .bind(seal.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(enabled, "a refused verdict revokes nothing");
        assert!(matches!(
            repo.get(seal).await.unwrap().unwrap().container_stage,
            StageStatus::Confirmed { .. }
        ));

        // Still the row that was inspected: the verdict lands and revokes
        // the boot, as set_container_stage does.
        sqlx::query("UPDATE deployments SET last_heartbeat=$2 WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(stale)
            .execute(&pool)
            .await
            .unwrap();
        assert!(repo
            .set_container_stage_if(seal, "sb-2", "confirmed", Some(cutoff), failed)
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Failed { .. }));
        assert_ne!(d.phase, DeploymentPhase::Running);
        let (enabled, generation): (bool, i64) = sqlx::query_as(
            "SELECT enabled,generation FROM container_status_bindings WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!enabled);
        assert_eq!(generation, 5);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_owner_recreate_retries_only_the_expected_unconfirmed_settings() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated test DB URL");
        let pool = connect(&url).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let previous = serde_json::json!({"provider":"0g-compute","model":"old"});
        let current = serde_json::json!({"provider":"partner","model":"new"});
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,settings,settings_version,settings_last_good,settings_confirmed_version,settings_attempts) VALUES($1,$2,$2,$3,2,$4,1,3)")
            .bind(seal.as_slice()).bind(Address::ZERO.as_slice()).bind(&current).bind(&previous).execute(&pool).await.unwrap();

        assert!(!repo.retry_settings(seal, 1).await.unwrap());
        assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 3);
        assert!(repo.retry_settings(seal, 2).await.unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.settings.as_ref(), Some(&current));
        assert_eq!(d.settings_last_good.as_ref(), Some(&previous));
        assert_eq!(d.settings_version, 2);
        assert_eq!(d.settings_confirmed_version, 1);
        assert_eq!(d.settings_attempts, 0);
        assert_eq!(
            repo.note_settings_attempt(
                seal,
                repo.get(seal).await.unwrap().unwrap().settings_version,
                repo.boot_authorization(seal)
                    .await
                    .unwrap()
                    .map(|a| a.generation),
                None,
            )
            .await
            .unwrap(),
            Some(1)
        );
        assert_eq!(
            repo.promote_settings_last_good(seal).await.unwrap(),
            Some(2)
        );
        assert!(!repo.retry_settings(seal, 2).await.unwrap());
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_status_token_guards_are_atomic_and_confirm_only_the_served_version() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = std::sync::Arc::new(PostgresDeploymentRepo::new(pool.clone()));
        let seal = B256::from(rand::random::<[u8; 32]>());
        let current = serde_json::json!({"model":"new"});
        let previous = serde_json::json!({"model":"old"});
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id,settings,settings_version,settings_last_good,settings_confirmed_version,settings_attempts) VALUES($1,$2,$2,'sandbox',$3,2,$4,1,1)")
            .bind(seal.as_slice()).bind(Address::ZERO.as_slice()).bind(&current).bind(&previous).execute(&pool).await.unwrap();
        let stage = StageStatus::Confirmed { at: Utc::now() };
        // No boot has been bound yet: nothing may report.
        assert!(!repo
            .apply_status_report(seal, [1; 32], stage.clone(), None, &running_report())
            .await
            .unwrap());
        let generation = repo
            .prepare_status_boot(seal, Some([9; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        repo.set_sandbox_id(seal, "sandbox".into(), Some(vec![2; 33]))
            .await
            .unwrap();
        // The created container's key is bound to this ticket, kept by a
        // resume and cleared by the next ticket.
        assert_eq!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .container_pubkey,
            Some(vec![2; 33])
        );
        let resumed = repo
            .prepare_status_boot(seal, None, Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .container_pubkey,
            Some(vec![2; 33])
        );
        repo.prepare_status_boot(seal, Some([8; 32]), Address::ZERO)
            .await
            .unwrap();
        assert_eq!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .container_pubkey,
            None
        );
        assert!(resumed > generation);
        let generation = repo
            .prepare_status_boot(seal, Some([9; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        repo.set_sandbox_id(seal, "sandbox".into(), None)
            .await
            .unwrap();
        let mut claim = crate::auth::status::BootClaim {
            generation,
            ticket_hash: [9; 32],
            boot_id: B256::repeat_byte(1),
            started_at: 1,
        };
        assert!(repo
            .bind_status_boot(seal, &record(2), [1; 32], served(2, 0xa2), &claim)
            .await
            .unwrap());
        assert!(repo.get(seal).await.unwrap().unwrap().is_provisioned());
        claim.started_at = 2;
        claim.boot_id = B256::repeat_byte(2);
        assert!(
            !repo
                .bind_status_boot(seal, &record(3), [2; 32], served(1, 0xa1), &claim)
                .await
                .unwrap(),
            "another container key cannot replace the record"
        );
        assert!(repo
            .bind_status_boot(seal, &record(2), [2; 32], served(1, 0xa1), &claim)
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().container_record,
            Some(record(2))
        );
        assert!(!repo
            .apply_status_report(
                seal,
                [1; 32],
                stage.clone(),
                Some(B256::repeat_byte(0xa1)),
                &running_report()
            )
            .await
            .unwrap());
        // The boot was served the last-known-good (version 1): no promotion.
        assert!(repo
            .apply_status_report(
                seal,
                [2; 32],
                stage.clone(),
                Some(B256::repeat_byte(0xa1)),
                &running_report()
            )
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().settings_last_good,
            Some(previous)
        );
        for (stage, attempts) in [
            (stage.clone(), 1),
            (
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now(),
                },
                0,
            ),
        ] {
            assert!(repo
                .apply_status_report(seal, [2; 32], stage, None, &running_report())
                .await
                .unwrap());
            let d = repo.get(seal).await.unwrap().unwrap();
            assert_eq!(d.settings_attempts, attempts, "a start that ends for a reason outside it");
        }

        // Force a report to wait behind a boot rotation. Its SELECT FOR UPDATE
        // began before commit; the token hash must be read again after the lock.
        let mut tx = deployment_tx(&pool).await.unwrap();
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let task_repo = repo.clone();
        let task_stage = stage.clone();
        let task = tokio::spawn(async move {
            task_repo
                .apply_status_report(
                    seal,
                    [2; 32],
                    task_stage,
                    Some(B256::repeat_byte(0xa1)),
                    &running_report(),
                )
                .await
                .unwrap()
        });
        tokio::time::timeout(std::time::Duration::from_secs(5),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND wait_event_type='Lock' AND (query LIKE 'SELECT * FROM deployments WHERE seal_id=%FOR UPDATE%' OR query='LOCK TABLE deployments IN ROW EXCLUSIVE MODE'))").fetch_one(&pool).await.unwrap();
                if waiting {break;}tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.expect("status report must be waiting on deployment lock");
        sqlx::query("UPDATE container_status_bindings SET binding_hash=$2,served_settings_version=2,served_settings_digest=$3 WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind([3u8; 32].as_slice())
            .bind([0xa2u8; 32].as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(
            !task.await.unwrap(),
            "report validated a superseded status token"
        );
        assert_eq!(
            repo.get(seal)
                .await
                .unwrap()
                .unwrap()
                .settings_confirmed_version,
            1
        );
        // A digest other than the served one confirms nothing.
        assert!(repo
            .apply_status_report(
                seal,
                [3; 32],
                stage.clone(),
                Some(B256::repeat_byte(0xa1)),
                &running_report()
            )
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal)
                .await
                .unwrap()
                .unwrap()
                .settings_confirmed_version,
            1
        );
        assert!(repo
            .apply_status_report(
                seal,
                [3; 32],
                stage.clone(),
                Some(B256::repeat_byte(0xa2)),
                &running_report()
            )
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.settings_confirmed_version, 2);
        assert_eq!(d.settings_last_good, Some(current));
        assert_eq!(d.settings_attempts, 0);
        sqlx::query("UPDATE deployments SET sandbox_id=NULL WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert!(!repo
            .apply_status_report(
                seal,
                [3; 32],
                stage,
                Some(B256::repeat_byte(0xa2)),
                &running_report()
            )
            .await
            .unwrap());
        // A new ticket is a new container: the record goes, the issue time is set.
        repo.prepare_status_boot(seal, Some([8; 32]), Address::ZERO)
            .await
            .unwrap();
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_none());
        let issued = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .unwrap()
            .ticket_issued_at
            .unwrap();
        assert!((issued - Utc::now().timestamp()).abs() < 60);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            repo.boot_authorization(seal).await.unwrap().is_none(),
            "binding must cascade on delete"
        );
    }
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_boot_lifecycle_fences_stop_reset_transfer_and_waiting_provision() {
        use crate::auth::status::BootClaim;
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id,agent_id) VALUES($1,$2,$2,'sandbox',$3)").bind(seal.as_slice()).bind(Address::ZERO.as_slice()).bind(seal.to_string()).execute(&pool).await.unwrap();
        let generation = repo
            .prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        repo.set_sandbox_id(seal, "sandbox".into(), None)
            .await
            .unwrap();
        let first = BootClaim {
            generation,
            ticket_hash: [1; 32],
            boot_id: B256::repeat_byte(1),
            started_at: 100,
        };
        assert!(repo
            .bind_status_boot(seal, &record(2), [1; 32], None, &first)
            .await
            .unwrap());
        assert!(
            !repo
                .bind_status_boot(seal, &record(2), [2; 32], None, &first)
                .await
                .unwrap(),
            "duplicate boot must not rotate the receipt"
        );
        repo.set_provision_deadline(seal, Some(Utc::now()), None)
            .await
            .unwrap();
        assert!(
            repo.get(seal)
                .await
                .unwrap()
                .unwrap()
                .provision_deadline
                .is_none(),
            "late create completion rearmed a completed boot's deadline"
        );
        let running = StageStatus::Confirmed { at: Utc::now() };
        repo.set_container_stage(
            seal,
            StageStatus::Stopped {
                at: Utc::now(),
                reason: "user_stop".into(),
            },
        )
        .await
        .unwrap();
        assert!(!repo
            .apply_status_report(seal, [1; 32], running.clone(), None, &running_report())
            .await
            .unwrap());
        assert!(
            !repo
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        let resumed = repo
            .prepare_status_boot(seal, None, Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        assert!(resumed > generation);
        assert!(!repo
            .bind_status_boot(seal, &record(2), [2; 32], None, &first)
            .await
            .unwrap());
        repo.set_container_stage(
            seal,
            StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
        let second = BootClaim {
            generation: resumed,
            started_at: 200,
            ..first.clone()
        };
        assert!(repo
            .bind_status_boot(seal, &record(2), [2; 32], None, &second)
            .await
            .unwrap());
        // Force a pending provision to cross a reset under the same row lock.
        let mut tx = deployment_tx(&pool).await.unwrap();
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let stale = BootClaim {
            started_at: 300,
            ..second.clone()
        };
        let task_repo = repo.clone();
        let task = tokio::spawn(async move {
            task_repo
                .bind_status_boot(seal, &record(2), [3; 32], None, &stale)
                .await
                .unwrap()
        });
        tokio::time::timeout(std::time::Duration::from_secs(5),async {loop {let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND wait_event_type='Lock' AND (query LIKE 'SELECT sandbox_id,container_stage FROM deployments%FOR UPDATE%' OR query='LOCK TABLE deployments IN ROW EXCLUSIVE MODE'))").fetch_one(&pool).await.unwrap();if waiting {break;}tokio::time::sleep(std::time::Duration::from_millis(10)).await;}}).await.unwrap();
        sqlx::query("UPDATE container_status_bindings SET generation=generation+1,ticket_hash=$2,binding_hash=NULL,boot_started_at=0 WHERE seal_id=$1").bind(seal.as_slice()).bind([9u8;32].as_slice()).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        assert!(!task.await.unwrap(), "stale provision won after reset");
        let reset = repo.boot_authorization(seal).await.unwrap().unwrap();
        let current = BootClaim {
            generation: reset.generation,
            ticket_hash: [9; 32],
            started_at: 400,
            ..first.clone()
        };
        assert!(!repo
            .bind_status_boot(seal, &record(2), [4; 32], None, &second)
            .await
            .unwrap());
        assert!(repo
            .bind_status_boot(seal, &record(2), [4; 32], None, &current)
            .await
            .unwrap());
        // Transfer revokes the record and the ticket authorization atomically.
        let agent = U256::from_be_slice(seal.as_slice());
        repo.set_agent_id(seal, agent).await.unwrap();
        repo.clear_container_binding(agent, Address::repeat_byte(0x99))
            .await
            .unwrap();
        assert!(
            !repo
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_none());
        assert!(!repo
            .apply_status_report(seal, [4; 32], running, None, &running_report())
            .await
            .unwrap());
        assert!(!repo
            .bind_status_boot(seal, &record(2), [5; 32], None, &current)
            .await
            .unwrap());
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_give_back_boot_restores_the_old_ticket_only_at_its_generation() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id) VALUES($1,$2,$2,'sb-old')")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let old_generation = repo
            .prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        repo.set_sandbox_id(seal, "sb-old".into(), None)
            .await
            .unwrap();
        let old = repo.boot_authorization(seal).await.unwrap().unwrap();
        // The failed reset minted its own ticket.
        let failed_generation = repo
            .prepare_status_boot(seal, Some([2; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        sqlx::query("UPDATE deployments SET provision_deadline=now() WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();

        // A newer generation owns the row: nothing is written.
        assert!(!repo
            .give_back_boot(seal, failed_generation + 5, &old, "reset refused: late")
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.provision_deadline.is_some(), "nothing was written");
        assert!(matches!(d.container_stage, StageStatus::NotStarted));

        // At its generation the old ticket counts again, disabled, one
        // generation later, like a boot its owner stopped.
        assert!(repo
            .give_back_boot(seal, failed_generation, &old, "reset refused: no taker")
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        let StageStatus::Stopped { reason, .. } = &d.container_stage else {
            panic!("{:?}", d.container_stage);
        };
        assert_eq!(reason, "reset refused: no taker");
        assert_eq!(
            d.last_provision_error.as_deref(),
            Some("reset refused: no taker")
        );
        assert!(d.last_provision_error_at.is_some());
        assert!(d.provision_deadline.is_none());
        let boot = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert_eq!(boot.generation, failed_generation + 1);
        assert!(!boot.enabled);
        assert!(boot.holds_current_ticket(Some("sb-old")));
        assert_eq!(boot.ticket_hash, old.ticket_hash);
        assert_eq!(boot.sandbox_id.as_deref(), Some("sb-old"));
        assert_eq!(boot.owner, old.owner);

        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_giving_a_boot_back_waits_for_whoever_holds_the_agent() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id) VALUES($1,$2,$2,'sb-old')")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        repo.prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap();
        repo.set_sandbox_id(seal, "sb-old".into(), None)
            .await
            .unwrap();
        let old = repo.boot_authorization(seal).await.unwrap().unwrap();
        let failed_generation = repo
            .prepare_status_boot(seal, Some([2; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();

        // Somebody else is at work on this agent: the row of the agent first,
        // its boot second, as every writer of the two does.
        let mut sale = deployment_tx(&pool).await.unwrap();
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *sale)
            .await
            .unwrap();
        let giver = repo.clone();
        let giving = tokio::spawn(async move {
            giver
                .give_back_boot(seal, failed_generation, &old, "reset refused: no taker")
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                      WHERE application_name=current_setting('application_name')
                        AND wait_event_type='Lock' AND query LIKE '%deployments%')",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiting {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the boot is given back only after the other writer");
        sqlx::query(
            "UPDATE container_status_bindings SET enabled=FALSE,generation=generation+1 WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .execute(&mut *sale)
        .await
        .expect("nobody may hold the boot while it waits for the agent's row");
        sale.commit().await.unwrap();

        let given = giving.await.unwrap().unwrap();
        assert!(!given, "the other writer was first and owns the boot now");
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.last_provision_error.is_none(), "{:?}", d.last_provision_error);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_a_replaced_sandbox_is_waited_for_from_the_first_time_it_is_told_to_stop() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner) VALUES($1,$2,$2)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        repo.enqueue_operator_teardown(seal, "old").await.unwrap();
        repo.enqueue_operator_teardown(seal, "other").await.unwrap();
        let told = |id: &'static str| async { repo.teardown_was_told_within(seal, id, 20).await.unwrap() };
        assert!(!told("old").await, "nobody has told it to stop");
        repo.teardown_was_told_to_stop(seal, "old").await.unwrap();
        assert!(told("old").await && !told("other").await);
        sqlx::query("UPDATE operator_teardowns SET told_at = told_at - interval '21 seconds' WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert!(!told("old").await);
        repo.teardown_was_told_to_stop(seal, "old").await.unwrap();
        assert!(!told("old").await, "telling it again gives it no more time");
        repo.enqueue_teardown_of_a_stopping(seal, "old").await.unwrap();
        assert!(!told("old").await, "nor does queueing it again");
        repo.enqueue_teardown_of_a_stopping(seal, "third").await.unwrap();
        assert!(told("third").await, "one statement queues it and says that it stops");
        repo.enqueue_teardown_of_a_stopping(seal, "other").await.unwrap();
        assert!(told("other").await);
        repo.complete_operator_teardown(seal, "third").await.unwrap();
        repo.complete_operator_teardown(seal, "old").await.unwrap();
        repo.complete_operator_teardown(seal, "other").await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_an_accepted_boot_or_a_new_container_clears_the_provision_error() {
        use crate::auth::status::BootClaim;
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id) VALUES($1,$2,$2,'sandbox')").bind(seal.as_slice()).bind(Address::ZERO.as_slice()).execute(&pool).await.unwrap();
        let generation = repo
            .prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        repo.set_sandbox_id(seal, "sandbox".into(), None)
            .await
            .unwrap();
        let cleared =
            |d: Deployment| d.last_provision_error.is_none() && d.last_provision_error_at.is_none();

        // A refused boot of this container records its reason; the next
        // accepted boot clears it.
        assert!(repo
            .record_provision_error(
                seal,
                "image_hash not in validFrameworkHashes".into(),
                true,
                Some(generation)
            )
            .await
            .unwrap());
        assert!(!cleared(repo.get(seal).await.unwrap().unwrap()));
        let claim = BootClaim {
            generation,
            ticket_hash: [1; 32],
            boot_id: B256::repeat_byte(1),
            started_at: 100,
        };
        assert!(repo
            .bind_status_boot(seal, &record(2), [1; 32], None, &claim)
            .await
            .unwrap());
        assert!(cleared(repo.get(seal).await.unwrap().unwrap()));

        // A new container (a new ticket) clears a rejection of the old one.
        assert!(repo
            .record_provision_error(
                seal,
                "container key differs from record".into(),
                true,
                Some(generation)
            )
            .await
            .unwrap());
        assert!(!cleared(repo.get(seal).await.unwrap().unwrap()));
        repo.prepare_status_boot(seal, Some([2; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        assert!(cleared(repo.get(seal).await.unwrap().unwrap()));
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_attempts_and_late_transfer_preserve_the_current_authorization() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id) VALUES($1,$2,$2,'old')").bind(seal.as_slice()).bind(Address::ZERO.as_slice()).execute(&pool).await.unwrap();
        let agent = U256::from_be_slice(seal.as_slice());
        repo.set_agent_id(seal, agent).await.unwrap();
        repo.set_settings(seal, serde_json::json!({"model":"v1"}), 0)
            .await
            .unwrap();
        let first = repo
            .prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            repo.note_settings_attempt(seal, 1, Some(first), None)
                .await
                .unwrap(),
            Some(1)
        );
        repo.set_settings(seal, serde_json::json!({"model":"v2"}), 1)
            .await
            .unwrap();
        assert_eq!(
            repo.note_settings_attempt(seal, 1, Some(first), None)
                .await
                .unwrap(),
            None,
            "old snapshot burned the new version's first attempt"
        );
        let buyer = Address::repeat_byte(0x99);
        let current = repo
            .prepare_status_boot(seal, Some([2; 32]), buyer)
            .await
            .unwrap()
            .unwrap();
        repo.retry_settings(seal, 2).await.unwrap();
        assert_eq!(
            repo.note_settings_attempt(seal, 2, Some(first), None)
                .await
                .unwrap(),
            None,
            "old generation burned reset's fresh attempt"
        );
        assert_eq!(
            repo.note_settings_attempt(seal, 2, None, None)
                .await
                .unwrap(),
            None,
            "legacy request burned a managed boot's attempt"
        );
        assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 0);
        assert_eq!(
            repo.clear_container_binding(agent, Address::repeat_byte(0x99))
                .await
                .unwrap()
                .as_deref(),
            Some("old")
        );
        assert!(
            !repo.reset_container_track(seal, Some("old")).await.unwrap(),
            "late cleanup revoked a pending new-owner create"
        );
        assert!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        repo.set_sandbox_id(seal, "buyer-new".into(), None)
            .await
            .unwrap();
        assert_eq!(
            repo.clear_container_binding(agent, Address::repeat_byte(0x99))
                .await
                .unwrap(),
            None
        );
        assert!(!repo.reset_container_track(seal, Some("old")).await.unwrap());
        let auth = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert_eq!(auth.generation, current);
        assert!(auth.enabled);
        assert_eq!(auth.sandbox_id.as_deref(), Some("buyer-new"));
        assert_eq!(
            repo.note_settings_attempt(seal, 2, Some(current), None)
                .await
                .unwrap(),
            Some(1)
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_sealed_handoff_counts_once_for_the_selected_target_and_generation() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner) VALUES($1,$2,$2)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let target = B256::repeat_byte(0xb0);
        let doc = serde_json::json!({"model":"new","versions":{"sealed":target}});
        repo.set_settings(seal, doc.clone(), 0).await.unwrap();
        let first = repo
            .prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        let note = |generation, version, boot_id, running| {
            let boot = SettingsBoot::new(B256::repeat_byte(boot_id), running, Some(target));
            repo.note_settings_attempt(seal, version, Some(generation), Some(boot))
        };
        let bootstrap = Some(B256::repeat_byte(0xa0));
        let selected = Some(target);
        assert_eq!(note(first, 1, 1, bootstrap).await.unwrap(), Some(1));
        let (accepted, retried) =
            tokio::join!(note(first, 1, 2, selected), note(first, 1, 2, selected));
        assert_eq!(accepted.unwrap(), Some(1));
        assert_eq!(retried.unwrap(), Some(1));
        assert_eq!(note(first, 1, 3, selected).await.unwrap(), Some(2));

        // A different binary, or an image without a signed sealed hash,
        // cannot continue the planned handoff.
        for other in [Some(B256::repeat_byte(0xc0)), None] {
            assert!(repo.retry_settings(seal, 1).await.unwrap());
            assert_eq!(note(first, 1, 4, bootstrap).await.unwrap(), Some(1));
            assert_eq!(note(first, 1, 5, other).await.unwrap(), Some(2));
        }
        assert!(repo.retry_settings(seal, 1).await.unwrap());
        assert_eq!(note(first, 1, 6, bootstrap).await.unwrap(), Some(1));
        let next = repo
            .prepare_status_boot(seal, Some([2; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(note(first, 1, 7, selected).await.unwrap(), None);
        assert_eq!(note(next, 1, 7, selected).await.unwrap(), Some(2));

        // A late request for the old settings cannot spend the new version's first attempt.
        repo.set_settings(seal, doc, 1).await.unwrap();
        assert_eq!(note(next, 1, 8, selected).await.unwrap(), None);
        assert_eq!(note(next, 2, 8, selected).await.unwrap(), Some(1));
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_start_seen_at_survives_a_new_repo_handle() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id) VALUES($1,$2,$2,'sb')")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let now = Utc::now();
        assert!(repo.set_start_seen_at(seal, "sb", Some(now)).await.unwrap());
        assert!(
            !repo
                .set_start_seen_at(seal, "sb", Some(now + chrono::Duration::minutes(1)))
                .await
                .unwrap(),
            "a later pass never restarts the clock"
        );
        assert!(
            !repo.set_start_seen_at(seal, "sb2", None).await.unwrap(),
            "another sandbox id never clears the mark"
        );
        let restarted = PostgresDeploymentRepo::new(pool.clone());
        let d = restarted.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.start_seen_at.map(|t| t.timestamp_micros()),
            Some(now.timestamp_micros()),
            "the mark survives a new repo handle"
        );
        assert!(repo.set_start_seen_at(seal, "sb", None).await.unwrap());
        let d = restarted.get(seal).await.unwrap().unwrap();
        assert_eq!(d.start_seen_at, None);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_attempts_per_boot_spent_deadlines_and_guarded_rejections() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id) VALUES($1,$2,$2,'sb')").bind(seal.as_slice()).bind(Address::ZERO.as_slice()).execute(&pool).await.unwrap();
        repo.set_settings(seal, serde_json::json!({"model":"v1"}), 0)
            .await
            .unwrap();
        let generation = repo
            .prepare_status_boot(seal, Some([1; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        let (a, b) = (B256::repeat_byte(0x0a), B256::repeat_byte(0x0b));
        // A retry by the same boot is the same attempt; a new boot is the next.
        let legacy = |id| Some(SettingsBoot::new(id, None, None));
        for (boot, want) in [(a, 1), (a, 1), (b, 2), (b, 2)] {
            assert_eq!(
                repo.note_settings_attempt(seal, 1, Some(generation), legacy(boot))
                    .await
                    .unwrap(),
                Some(want)
            );
        }
        // A count reset to 0 ends the dedupe.
        assert!(repo.retry_settings(seal, 1).await.unwrap());
        assert_eq!(
            repo.note_settings_attempt(seal, 1, Some(generation), legacy(b))
                .await
                .unwrap(),
            Some(1)
        );

        // A rejection under a generation that is no longer enabled writes
        // nothing; under the current one it records and fails the stage.
        let submitted = || StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        };
        repo.set_container_stage(seal, submitted()).await.unwrap();
        repo.set_provision_deadline(seal, Some(Utc::now() + chrono::Duration::minutes(5)), None)
            .await
            .unwrap();
        repo.record_provision_error(seal, "late".into(), true, Some(generation - 1))
            .await
            .unwrap();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.last_provision_error.is_none());
        assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
        repo.record_provision_error(seal, "refused".into(), true, Some(generation))
            .await
            .unwrap();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.last_provision_error.as_deref(), Some("refused"));
        assert!(matches!(d.container_stage, StageStatus::Failed { .. }));
        assert!(d.provision_deadline.is_none());

        // The timeout sweep clears the deadline it spends, so a later move
        // back to Submitted is not flipped again.
        repo.set_container_stage(seal, submitted()).await.unwrap();
        repo.set_provision_deadline(seal, Some(Utc::now() - chrono::Duration::minutes(1)), None)
            .await
            .unwrap();
        assert!(repo
            .expired_provision_candidates(Utc::now())
            .await
            .unwrap()
            .iter()
            .any(|c| c.seal_id == seal));
        assert!(repo
            .set_provision_stage_if(
                seal,
                "sb",
                Utc::now(),
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "provision timeout".into(),
                },
            )
            .await
            .unwrap());
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .provision_deadline
            .is_none());
        repo.set_container_stage(seal, submitted()).await.unwrap();
        assert!(!repo
            .expired_provision_candidates(Utc::now())
            .await
            .unwrap()
            .iter()
            .any(|c| c.seal_id == seal));

        // An expired deadline an earlier release left beside a Failed stage
        // is cleared at startup, and a new start or create clears any
        // deadline left on the row, so the new boot is not flipped by it.
        let failed = serde_json::to_value(StageStatus::Failed {
            at: Utc::now(),
            reason: "provision timeout".into(),
        })
        .unwrap();
        let expired = Utc::now() - chrono::Duration::minutes(30);
        sqlx::query(
            "UPDATE deployments SET container_stage=$2,provision_deadline=$3 WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .bind(&failed)
        .bind(expired)
        .execute(&pool)
        .await
        .unwrap();
        connect(&test_database_url()).await.unwrap();
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .provision_deadline
            .is_none());
        sqlx::query(
            "UPDATE deployments SET container_stage=$2,provision_deadline=$3 WHERE seal_id=$1",
        )
        .bind(seal.as_slice())
        .bind(&failed)
        .bind(expired)
        .execute(&pool)
        .await
        .unwrap();
        repo.set_container_stage(seal, submitted()).await.unwrap();
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .provision_deadline
            .is_none());
        assert!(!repo
            .expired_provision_candidates(Utc::now())
            .await
            .unwrap()
            .iter()
            .any(|c| c.seal_id == seal));
        repo.set_provision_deadline(seal, Some(expired), None)
            .await
            .unwrap();
        repo.reset_container_track(seal, None).await.unwrap();
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .provision_deadline
            .is_none());
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_deadline_conditional_writes() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let submitted = serde_json::to_value(StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        })
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments(seal_id,agent_seal_addr,owner,sandbox_id,provision_deadline,container_stage,container_pubkey) VALUES($1,$2,$2,'sb-1',$3,$4,NULL)",
        )
        .bind(seal.as_slice())
        .bind(Address::ZERO.as_slice())
        .bind(Utc::now() - chrono::Duration::minutes(1))
        .bind(&submitted)
        .execute(&pool)
        .await
        .unwrap();
        let fail = StageStatus::Failed {
            at: Utc::now(),
            reason: "provision timeout".into(),
        };
        assert!(
            !repo
                .set_provision_stage_if(seal, "sb-9", Utc::now(), fail.clone())
                .await
                .unwrap(),
            "another sandbox's id never spends this row's deadline"
        );
        sqlx::query("UPDATE deployments SET provision_deadline=NULL WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !repo
                .set_provision_stage_if(seal, "sb-1", Utc::now(), fail.clone())
                .await
                .unwrap(),
            "no deadline means no conditional write"
        );
        assert!(
            repo.expired_provision_candidates(Utc::now())
                .await
                .unwrap()
                .is_empty()
        );
        sqlx::query("UPDATE deployments SET provision_deadline=$2 WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(Utc::now() - chrono::Duration::minutes(1))
            .execute(&pool)
            .await
            .unwrap();
        let expired = repo.expired_provision_candidates(Utc::now()).await.unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].seal_id, seal);
        assert_eq!(expired[0].sandbox_id.as_deref(), Some("sb-1"));
        assert!(
            repo.set_provision_stage_if(
                seal,
                "sb-1",
                Utc::now() - chrono::Duration::minutes(1),
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "resume_not_started".into(),
                },
            )
            .await
            .unwrap()
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Stopped { .. }));
        assert!(d.provision_deadline.is_none());
        assert!(
            repo.expired_provision_candidates(Utc::now())
                .await
                .unwrap()
                .is_empty(),
            "the spent deadline is not a candidate again"
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_a_resume_fallback_spends_the_deadline_as_stopped() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let confirmed = serde_json::to_value(StageStatus::Confirmed {
            at: Utc::now(),
        })
        .unwrap();
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage,phase,sandbox_id) VALUES($1,$2,$2,$3,$3,$4,'deploying','sb-1')")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&confirmed)
            .bind(serde_json::to_value(StageStatus::Submitted { tx_hash: None, at: Utc::now() }).unwrap())
            .execute(&pool).await.unwrap();
        repo.set_provision_deadline(
            seal,
            Some(Utc::now() - chrono::Duration::minutes(1)),
            Some("resume_not_started".into()),
        )
        .await
        .unwrap();
        let expired = repo.expired_provision_candidates(Utc::now()).await.unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].seal_id, seal);
        assert_eq!(expired[0].sandbox_id.as_deref(), Some("sb-1"));
        assert_eq!(expired[0].timeout_reason.as_deref(), Some("resume_not_started"));
        assert!(repo
            .set_provision_stage_if(
                seal,
                "sb-1",
                Utc::now(),
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "resume_not_started".into(),
                },
            )
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        match d.container_stage {
            StageStatus::Stopped { reason, .. } => assert_eq!(reason, "resume_not_started"),
            other => panic!("expected Stopped resume_not_started, got {other:?}"),
        }
        assert!(d.provision_deadline.is_none());
        assert!(d.provision_timeout_reason.is_none());
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_online_bootstrap_cannot_deadlock_runtime_lock_upgrades() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").unwrap();
        let pool = connect(&url).await.unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        let app = format!("agentdna_bootstrap_{}", hex::encode(&seal[..8]));
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner) VALUES($1,$2,$2)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = deployment_tx(&pool).await.unwrap();
        sqlx::query("SELECT seal_id FROM deployments WHERE seal_id=$1 FOR UPDATE")
            .bind(seal.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let bootstrap_url = format!(
            "{}{}application_name={}",
            url,
            if url.contains('?') { '&' } else { '?' },
            app
        );
        let bootstrap = async { connect(&bootstrap_url).await.unwrap() };
        let mutate = async {
            tokio::time::timeout(std::time::Duration::from_secs(5),async {loop {let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock')").bind(&app).fetch_one(&pool).await.unwrap();if waiting {break;}tokio::time::sleep(std::time::Duration::from_millis(10)).await;}}).await.unwrap();
            // An UPDATE after the row read must not need a table-lock upgrade
            // behind the waiting migration. This used to form the deadlock cycle.
            sqlx::query("UPDATE deployments SET updated_at=now() WHERE seal_id=$1")
                .bind(seal.as_slice())
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        };
        let _ = tokio::join!(bootstrap, mutate);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod operator_storage_tests {
    use super::*;
    use crate::auth::operator::OperatorGrant;
    use crate::auth::status::{BootClaim, ServedSettings};
    use crate::mocks::InMemoryDeploymentRepo;

    fn grant(owner: Address, version: i64) -> OperatorGrant {
        OperatorGrant {
            owner,
            version,
            signed_message_b64: "storage-test-proof".into(),
            signature: alloy::primitives::Bytes::from(vec![version as u8; 65]),
            checkpoint_acceptance: None,
        }
    }

    fn pin() -> Vec<u8> {
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap()
    }

    fn record() -> ContainerRecord {
        ContainerRecord {
            pubkey: pin().into(),
            image_hash: B256::repeat_byte(0x11),
            provider: ProviderInstance {
                chain_id: 16602,
                registry_address: Address::repeat_byte(0x22),
                app_id: "operator-storage-fixture".into(),
                registered_at: 100,
                signer: Address::repeat_byte(0x33),
            },
        }
    }

    fn deployment(seal: SealId, agent: AgentId, owner: Address) -> Deployment {
        let now = Utc::now();
        Deployment {
            seal_id: seal,
            agent_seal_addr: Address::repeat_byte(0x10),
            owner,
            agent_id: Some(agent),
            agent_uri: "ipfs://operator-storage-fixture".into(),
            agent_card: serde_json::json!({"name":"fixture"}),
            i_data: vec![],
            clone_params: None,
            framework: Some("openclaw".into()),
            phase: DeploymentPhase::Running,
            storage_stage: StageStatus::Confirmed { at: now },
            mint_stage: StageStatus::Confirmed { at: now },
            container_stage: StageStatus::Confirmed { at: now },
            sandbox_id: Some("old-runtime".into()),
            provisioned_at: Some(now),
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        }
    }

    // Run the same contract against the mock and Postgres. The latter exercises
    // real row locking and the complete certified-container record, rather than
    // approximating database behavior with a second independent fake.
    async fn exercise_operator_storage(repo: &dyn DeploymentRepo, seal: SealId, agent: AgentId) {
        let owner = Address::repeat_byte(0xa1);
        let actor = Address::repeat_byte(0xb1);
        let buyer = Address::repeat_byte(0xc1);
        repo.insert(&deployment(seal, agent, owner)).await.unwrap();
        repo.set_settings(seal, serde_json::json!({"model":"last-good"}), 0)
            .await
            .unwrap()
            .unwrap();
        repo.note_settings_attempt(seal, 1, None, None)
            .await
            .unwrap()
            .unwrap();
        repo.promote_settings_last_good(seal)
            .await
            .unwrap()
            .unwrap();
        repo.set_settings(seal, serde_json::json!({"model":"owner-config"}), 1)
            .await
            .unwrap()
            .unwrap();
        repo.note_settings_attempt(seal, 2, None, None)
            .await
            .unwrap()
            .unwrap();
        let old_generation = repo
            .prepare_status_boot(seal, Some([0; 32]), owner)
            .await
            .unwrap()
            .unwrap();
        assert!(repo
            .bind_runtime_sandbox(seal, "old-runtime".into(), old_generation, Some(pin()))
            .await
            .unwrap());
        let old_claim = BootClaim {
            generation: old_generation,
            ticket_hash: [0; 32],
            boot_id: B256::repeat_byte(0x40),
            started_at: Utc::now().timestamp(),
        };
        assert!(repo
            .bind_status_boot(seal, &record(), [3; 32], None, &old_claim)
            .await
            .unwrap());
        let old_report = ContainerStatus {
            level: ContainerReportStatus::Running,
            reason: None,
            at: Utc::now(),
        };
        assert!(repo
            .apply_status_report(
                seal,
                [3; 32],
                StageStatus::Confirmed { at: Utc::now() },
                None,
                &old_report
            )
            .await
            .unwrap());
        repo.mark_heartbeat(seal, Utc::now()).await.unwrap();
        assert!(repo
            .record_provision_refusal(seal, "provision refused: bad image".into(), None)
            .await
            .unwrap());
        let (left, right) = tokio::join!(
            repo.compare_and_swap_operator(seal, 0, grant(owner, 1)),
            repo.compare_and_swap_operator(seal, 0, grant(owner, 1))
        );
        assert_eq!(
            usize::from(left.unwrap().is_some()) + usize::from(right.unwrap().is_some()),
            1
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(
            d.sandbox_id.is_none() && d.container_record.is_none() && d.container_status.is_none()
        );
        assert!(d.provisioned_at.is_none() && d.provision_deadline.is_none());
        assert!(matches!(d.container_stage, StageStatus::NotStarted));
        assert_eq!(
            d.last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "a transfer retirement keeps the recorded refusal"
        );
        let retired_boot = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert!(!retired_boot.enabled);
        assert!(retired_boot.sandbox_id.is_none() && retired_boot.container_pubkey.is_none());
        assert_eq!(d.settings_version, 2);
        assert_eq!(d.settings_confirmed_version, 1);
        assert_eq!(d.settings_attempts, 1);
        assert_eq!(
            d.settings,
            Some(serde_json::json!({"model":"owner-config"}))
        );
        assert_eq!(d.agent_uri, "ipfs://operator-storage-fixture");
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "old-runtime".into())));
        assert!(repo
            .prepare_operator_boot(seal, Some([1; 32]), buyer, actor, 1)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_boot(seal, Some([1; 32]), owner, actor, 0)
            .await
            .unwrap()
            .is_none());
        let generation = repo
            .prepare_operator_boot(seal, Some([1; 32]), owner, actor, 1)
            .await
            .unwrap()
            .unwrap();
        let submitted = StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        };
        let deadline = Utc::now() + chrono::Duration::minutes(5);
        assert!(repo
            .transition_runtime(
                seal,
                None,
                Some(generation),
                submitted.clone(),
                Some(deadline),
                None,
            )
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal,
            None,
            "a new boot attempt clears the recorded refusal"
        );
        assert!(repo
            .bind_runtime_sandbox(seal, "alpha".into(), generation, Some(pin()))
            .await
            .unwrap());
        let auth = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert_eq!(auth.owner, Some(owner));
        assert_eq!(auth.operator, Some(actor));
        assert_eq!(auth.operator_version, Some(1));
        assert_eq!(auth.container_pubkey, Some(pin()));
        assert!(auth.ticket_issued_at.is_some());
        let claim = BootClaim {
            generation,
            ticket_hash: [1; 32],
            boot_id: B256::repeat_byte(0x41),
            started_at: Utc::now().timestamp(),
        };
        assert!(repo
            .bind_status_boot(
                seal,
                &record(),
                [4; 32],
                Some(ServedSettings {
                    version: 2,
                    digest: B256::repeat_byte(0x52)
                }),
                &claim
            )
            .await
            .unwrap());
        // The provider callback may arrive after /provision and before /status.
        assert!(repo
            .transition_runtime(
                seal,
                Some("alpha"),
                Some(generation),
                submitted.clone(),
                Some(deadline),
                None,
            )
            .await
            .unwrap());
        let first_report = repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .provision_deadline
            .expect("a provisioned container has a deadline for its first report");
        assert!(
            (first_report - Utc::now()).num_seconds() > crate::traits::FIRST_REPORT_SECS - 60,
            "the callback does not shorten it"
        );
        assert!(repo
            .prepare_status_boot(seal, None, owner)
            .await
            .unwrap()
            .is_none());
        let resumed_generation = repo
            .prepare_operator_resume(seal, "alpha", generation, owner, actor, 1)
            .await
            .unwrap()
            .unwrap();
        let resumed = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert!(resumed_generation > generation);
        assert_eq!(resumed.ticket_issued_at, auth.ticket_issued_at);
        assert_eq!(resumed.container_pubkey, Some(pin()));
        assert_eq!(resumed.operator, Some(actor));
        assert_eq!(resumed.operator_version, Some(1));
        let generation = resumed_generation;
        assert!(repo
            .compare_and_swap_operator(seal, 1, grant(owner, 2))
            .await
            .unwrap()
            .is_some());
        assert!(!repo
            .bind_runtime_sandbox(seal, "stale-create".into(), generation, Some(pin()))
            .await
            .unwrap());
        assert!(!repo
            .transition_runtime(
                seal,
                Some("alpha"),
                Some(generation),
                submitted.clone(),
                Some(deadline),
                None,
            )
            .await
            .unwrap());
        let report = ContainerStatus {
            level: ContainerReportStatus::Running,
            reason: None,
            at: Utc::now(),
        };
        assert!(!repo
            .apply_status_report(
                seal,
                [4; 32],
                StageStatus::Confirmed { at: Utc::now() },
                None,
                &report
            )
            .await
            .unwrap());
        assert!(repo
            .prepare_operator_boot(seal, Some([2; 32]), owner, actor, 1)
            .await
            .unwrap()
            .is_none());
        let generation = repo
            .prepare_operator_boot(seal, Some([2; 32]), owner, actor, 2)
            .await
            .unwrap()
            .unwrap();
        assert!(repo
            .bind_runtime_sandbox(seal, "beta".into(), generation, Some(pin()))
            .await
            .unwrap());
        repo.complete_operator_teardown(seal, "alpha")
            .await
            .unwrap();
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().sandbox_id.as_deref(),
            Some("beta")
        );
        repo.enqueue_operator_teardown(seal, "orphan")
            .await
            .unwrap();
        repo.enqueue_operator_teardown(seal, "orphan")
            .await
            .unwrap();
        assert_eq!(
            repo.pending_operator_teardowns()
                .await
                .unwrap()
                .iter()
                .filter(|(s, id)| *s == seal && id == "orphan")
                .count(),
            1
        );
        // Chain has already returned to A while the first A -> B transfer is
        // still being indexed. Transfer.from must revoke A's previous grant.
        repo.set_owner(agent, buyer).await.unwrap();
        repo.set_owner(agent, owner).await.unwrap();
        repo.invalidate_operator_for_transfer(agent, owner)
            .await
            .unwrap();
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 3);
        assert!(repo.get(seal).await.unwrap().unwrap().sandbox_id.is_none());
        assert!(
            !repo
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "beta".into())));
        repo.invalidate_operator_for_transfer(agent, owner)
            .await
            .unwrap();
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 3);
        // Revoking an owner's grant never revokes a new owner-direct boot.
        repo.compare_and_swap_operator(seal, 3, grant(owner, 4))
            .await
            .unwrap()
            .unwrap();
        let generation = repo
            .prepare_status_boot(seal, Some([3; 32]), owner)
            .await
            .unwrap()
            .unwrap();
        assert!(repo
            .bind_runtime_sandbox(seal, "owner-direct".into(), generation, Some(pin()))
            .await
            .unwrap());
        repo.invalidate_operator_for_transfer(agent, owner)
            .await
            .unwrap();
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 5);
        assert!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        assert!(repo
            .clear_container_binding(agent, owner)
            .await
            .unwrap()
            .is_none());
        // A buyer already acting under live ownership survives a late old
        // seller event; its grant and boot are distinct from the seller's.
        repo.set_owner(agent, buyer).await.unwrap();
        repo.compare_and_swap_operator(seal, 5, grant(buyer, 6))
            .await
            .unwrap()
            .unwrap();
        let generation = repo
            .prepare_operator_boot(seal, Some([4; 32]), buyer, actor, 6)
            .await
            .unwrap()
            .unwrap();
        assert!(repo
            .bind_runtime_sandbox(seal, "buyer-runtime".into(), generation, Some(pin()))
            .await
            .unwrap());
        repo.invalidate_operator_for_transfer(agent, owner)
            .await
            .unwrap();
        assert!(repo
            .clear_container_binding(agent, buyer)
            .await
            .unwrap()
            .is_none());
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 6);
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().sandbox_id.as_deref(),
            Some("buyer-runtime")
        );
        assert!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
    }

    async fn install_test_runtime(
        repo: &dyn DeploymentRepo,
        seal: SealId,
        owner: Address,
        actor: Option<(Address, i64)>,
        ticket: u8,
        sandbox: &str,
    ) -> (crate::auth::status::BootAuthorization, ContainerStatus) {
        let generation = match actor {
            Some((actor, version)) => repo
                .prepare_operator_boot(seal, Some([ticket; 32]), owner, actor, version)
                .await
                .unwrap()
                .unwrap(),
            None => repo
                .prepare_status_boot(seal, Some([ticket; 32]), owner)
                .await
                .unwrap()
                .unwrap(),
        };
        assert!(repo
            .bind_runtime_sandbox(seal, sandbox.into(), generation, Some(pin()))
            .await
            .unwrap());
        let claim = BootClaim {
            generation,
            ticket_hash: [ticket; 32],
            boot_id: B256::repeat_byte(ticket),
            started_at: Utc::now().timestamp(),
        };
        assert!(repo
            .bind_status_boot(seal, &record(), [ticket; 32], None, &claim)
            .await
            .unwrap());
        let report = ContainerStatus {
            level: ContainerReportStatus::Running,
            reason: None,
            at: Utc::now(),
        };
        assert!(repo
            .apply_status_report(
                seal,
                [ticket; 32],
                StageStatus::Confirmed { at: Utc::now() },
                None,
                &report
            )
            .await
            .unwrap());
        (
            repo.boot_authorization(seal).await.unwrap().unwrap(),
            report,
        )
    }

    async fn assert_runtime_untouched(
        repo: &dyn DeploymentRepo,
        seal: SealId,
        expected: &crate::auth::status::BootAuthorization,
        ticket: u8,
        report: &ContainerStatus,
    ) {
        assert_eq!(
            &repo.boot_authorization(seal).await.unwrap().unwrap(),
            expected
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id, expected.sandbox_id);
        assert_eq!(d.container_record, Some(record()));
        assert_eq!(
            serde_json::to_value(d.container_status).unwrap(),
            serde_json::to_value(Some(report)).unwrap()
        );
        assert!(
            repo.apply_status_report(
                seal,
                [ticket; 32],
                StageStatus::Confirmed { at: Utc::now() },
                None,
                report
            )
            .await
            .unwrap(),
            "a rejected resume must retain the new boot's opaque token"
        );
    }

    async fn exercise_stale_resume(repo: &dyn DeploymentRepo, seal: SealId, agent: AgentId) {
        let owner = Address::repeat_byte(0xa2);
        let actor = Address::repeat_byte(0xb2);
        let stranger = Address::repeat_byte(0xc2);
        repo.insert(&deployment(seal, agent, owner)).await.unwrap();
        let (old, _) = install_test_runtime(repo, seal, owner, None, 10, "old-owner-runtime").await;
        let (new, report) =
            install_test_runtime(repo, seal, owner, None, 11, "new-owner-runtime").await;
        assert!(repo
            .prepare_status_resume(seal, "old-owner-runtime", old.generation, owner)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_status_resume(seal, "new-owner-runtime", old.generation, owner)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_status_resume(seal, "old-owner-runtime", new.generation, owner)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_status_resume(seal, "new-owner-runtime", new.generation, stranger)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_status_boot(seal, None, stranger)
            .await
            .unwrap()
            .is_none());
        assert_runtime_untouched(repo, seal, &new, 11, &report).await;
        let resumed = repo
            .prepare_status_resume(seal, "new-owner-runtime", new.generation, owner)
            .await
            .unwrap()
            .unwrap();
        assert!(resumed > new.generation);
        assert_eq!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .container_pubkey,
            Some(pin())
        );

        repo.compare_and_swap_operator(seal, 0, grant(owner, 1))
            .await
            .unwrap()
            .unwrap();
        let (old, _) = install_test_runtime(
            repo,
            seal,
            owner,
            Some((actor, 1)),
            12,
            "old-operator-runtime",
        )
        .await;
        let (new, report) = install_test_runtime(
            repo,
            seal,
            owner,
            Some((actor, 1)),
            13,
            "new-operator-runtime",
        )
        .await;
        // A stale owner-direct start cannot strip delegation from a new
        // operator-funded boot even if it guesses the current revision.
        assert!(repo
            .prepare_status_resume(seal, "new-operator-runtime", new.generation, owner)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_status_boot(seal, None, owner)
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_resume(
                seal,
                "old-operator-runtime",
                old.generation,
                owner,
                actor,
                1
            )
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_resume(
                seal,
                "new-operator-runtime",
                old.generation,
                owner,
                actor,
                1
            )
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_resume(
                seal,
                "new-operator-runtime",
                new.generation,
                owner,
                stranger,
                1
            )
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_resume(
                seal,
                "new-operator-runtime",
                new.generation,
                stranger,
                actor,
                1
            )
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_resume(
                seal,
                "new-operator-runtime",
                new.generation,
                owner,
                actor,
                0
            )
            .await
            .unwrap()
            .is_none());
        assert!(repo
            .prepare_operator_boot(seal, None, owner, stranger, 1)
            .await
            .unwrap()
            .is_none());
        assert_runtime_untouched(repo, seal, &new, 13, &report).await;
        // A legitimate stop disables the old boot. A subsequent fenced resume
        // still works and retains the certified key and ticket issuance time.
        assert!(repo
            .transition_runtime(
                seal,
                Some("new-operator-runtime"),
                Some(new.generation),
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "operator_stop".into()
                },
                None,
                None,
            )
            .await
            .unwrap());
        let stopped = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert!(!stopped.enabled);
        let resumed = repo
            .prepare_operator_resume(
                seal,
                "new-operator-runtime",
                stopped.generation,
                owner,
                actor,
                1,
            )
            .await
            .unwrap()
            .unwrap();
        let current = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert_eq!(current.generation, resumed);
        assert!(current.enabled);
        assert_eq!(current.container_pubkey, new.container_pubkey);
        assert_eq!(current.ticket_issued_at, new.ticket_issued_at);
        assert_eq!(current.operator, Some(actor));
        assert_eq!(current.operator_version, Some(1));
        assert!(repo
            .prepare_operator_resume(
                seal,
                "new-operator-runtime",
                stopped.generation,
                owner,
                actor,
                1
            )
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            repo.boot_authorization(seal).await.unwrap().unwrap(),
            current
        );
    }

    async fn exercise_early_transfer_cleanup(
        repo: &dyn DeploymentRepo,
        seal: SealId,
        agent: AgentId,
    ) {
        let old_owner = Address::repeat_byte(0xa3);
        let live_owner = Address::repeat_byte(0xb3);
        let actor = Address::repeat_byte(0xc3);
        let mut d = deployment(seal, agent, old_owner);
        d.sandbox_id = None;
        repo.insert(&d).await.unwrap();
        repo.compare_and_swap_operator(seal, 0, grant(old_owner, 1))
            .await
            .unwrap()
            .unwrap();
        install_test_runtime(
            repo,
            seal,
            old_owner,
            Some((actor, 1)),
            21,
            "early-old-operator",
        )
        .await;
        repo.set_owner(agent, live_owner).await.unwrap();
        // The older X -> A event sees live owner B before A -> B is indexed.
        repo.invalidate_operator_for_transfer(agent, Address::repeat_byte(0xd3))
            .await
            .unwrap();
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 1);
        assert_eq!(
            repo.clear_container_binding(agent, live_owner)
                .await
                .unwrap()
                .as_deref(),
            Some("early-old-operator")
        );
        // Model failure to submit the legacy queue teardown: no job is added.
        // The exact deletion target must already be durable in the same commit.
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "early-old-operator".into())));
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(
            d.sandbox_id.is_none() && d.container_record.is_none() && d.container_status.is_none()
        );
        assert!(d.provisioned_at.is_none() && d.provision_deadline.is_none());
        assert!(matches!(d.container_stage, StageStatus::NotStarted));
        let old_boot = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert!(
            !old_boot.enabled
                && old_boot.sandbox_id.is_none()
                && old_boot.container_pubkey.is_none()
        );
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 2);
        // Its real outgoing event is idempotent and cannot lose the target.
        repo.invalidate_operator_for_transfer(agent, old_owner)
            .await
            .unwrap();
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 2);
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "early-old-operator".into())));
        repo.compare_and_swap_operator(seal, 2, grant(live_owner, 3))
            .await
            .unwrap()
            .unwrap();
        let (replacement, _) = install_test_runtime(
            repo,
            seal,
            live_owner,
            Some((actor, 3)),
            22,
            "early-replacement",
        )
        .await;
        repo.invalidate_operator_for_transfer(agent, old_owner)
            .await
            .unwrap();
        assert!(repo
            .clear_container_binding(agent, live_owner)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            repo.boot_authorization(seal).await.unwrap().unwrap(),
            replacement
        );
        repo.complete_operator_teardown(seal, "early-old-operator")
            .await
            .unwrap();
        assert!(!repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "early-old-operator".into())));
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().sandbox_id.as_deref(),
            Some("early-replacement")
        );
        assert_eq!(
            repo.boot_authorization(seal).await.unwrap().unwrap(),
            replacement
        );
    }

    #[tokio::test]
    async fn mock_early_transfer_clear_persists_delegated_cleanup() {
        exercise_early_transfer_cleanup(
            &InMemoryDeploymentRepo::new(),
            B256::repeat_byte(0x73),
            U256::from(73),
        )
        .await;
    }

    fn checkpoint_grant(
        seal: SealId,
        version: i64,
        checkpoint: Option<crate::auth::operator::OperatorCheckpoint>,
    ) -> OperatorGrant {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        use base64::Engine as _;
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x15)).unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "domain":"AgenticID.Operator.v1", "chain_id":16602, "contract":Address::ZERO,
            "seal_id":seal, "owner":signer.address(), "base_version":version-1,
            "operator":Address::repeat_byte(0x25), "allow_recreate":false, "expires_at":0,
            "issued_at":Utc::now().timestamp(), "checkpoint":checkpoint,
        }))
        .unwrap();
        let sig: Vec<u8> = signer
            .sign_hash_sync(&B256::from(crate::sandbox::eip191_digest(&bytes)))
            .unwrap()
            .into();
        let mut grant = OperatorGrant {
            owner: signer.address(),
            version,
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            signature: sig.into(),
            checkpoint_acceptance: None,
        };
        if checkpoint.is_some() {
            grant.checkpoint_acceptance =
                Some(crate::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
        }
        grant
    }

    async fn exercise_checkpoint_transfers(
        repo: &dyn DeploymentRepo,
        seal: SealId,
        agent: AgentId,
    ) {
        use crate::auth::operator::OperatorCheckpoint;
        let first = OperatorCheckpoint {
            number: 100,
            hash: B256::repeat_byte(0xa0),
        };
        let returned = OperatorCheckpoint {
            number: 102,
            hash: B256::repeat_byte(0xa2),
        };
        let owner = checkpoint_grant(seal, 1, Some(first)).owner;
        let actor = Address::repeat_byte(0x25);
        let mut d = deployment(seal, agent, owner);
        d.sandbox_id = None;
        repo.insert(&d).await.unwrap();
        repo.compare_and_swap_operator(seal, 0, checkpoint_grant(seal, 1, Some(first)))
            .await
            .unwrap()
            .unwrap();
        install_test_runtime(repo, seal, owner, Some((actor, 1)), 31, "before-aba").await;
        // Live ownership has returned to A. Its old checkpoint still precedes
        // A's outgoing transfer, so the old delegation must remain revocable.
        assert!(repo
            .invalidate_operator_for_transfer_at(agent, owner, 101, 1, Some(first))
            .await
            .unwrap());
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 2);
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "before-aba".into())));
        repo.compare_and_swap_operator(seal, 2, checkpoint_grant(seal, 3, Some(returned)))
            .await
            .unwrap()
            .unwrap();
        let (replacement, report) =
            install_test_runtime(repo, seal, owner, Some((actor, 3)), 32, "after-aba").await;
        // Both a previous block's outgoing event and every Transfer within
        // H itself precede the new owner-signed block-end view.
        for event in [101, 102] {
            assert!(repo
                .invalidate_operator_for_transfer_at(agent, owner, event, 3, Some(returned))
                .await
                .unwrap());
            assert!(repo
                .clear_container_binding(agent, owner)
                .await
                .unwrap()
                .is_none());
            assert_runtime_untouched(repo, seal, &replacement, 32, &report).await;
        }
        assert!(!repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "after-aba".into())));
        // A canonicality decision made for a superseded grant cannot retire
        // the replacement; the indexer has to re-read and re-check its proof.
        assert!(!repo
            .invalidate_operator_for_transfer_at(agent, owner, 103, 1, None)
            .await
            .unwrap());
        assert_eq!(
            repo.boot_authorization(seal).await.unwrap().unwrap(),
            replacement
        );
        // A reorged checkpoint receives no exemption from an outgoing event.
        assert!(repo
            .invalidate_operator_for_transfer_at(agent, owner, 101, 3, None)
            .await
            .unwrap());
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 4);
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "after-aba".into())));
        // Legacy signed grants without a checkpoint retain conservative ABA
        // invalidation. They cannot be server-upgraded to a fresh anchor.
        repo.compare_and_swap_operator(seal, 4, checkpoint_grant(seal, 5, None))
            .await
            .unwrap()
            .unwrap();
        install_test_runtime(repo, seal, owner, Some((actor, 5)), 33, "legacy-aba").await;
        assert!(repo
            .invalidate_operator_for_transfer_at(agent, owner, 1, 5, None)
            .await
            .unwrap());
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 6);
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "legacy-aba".into())));
    }

    async fn exercise_admission_transfer_floor(
        repo: &dyn DeploymentRepo,
        seal: SealId,
        agent: AgentId,
    ) {
        use crate::auth::operator::OperatorCheckpoint;
        let old = OperatorCheckpoint {
            number: 100,
            hash: B256::repeat_byte(0x90),
        };
        let current = OperatorCheckpoint {
            number: 101,
            hash: B256::repeat_byte(0x91),
        };
        let owner = checkpoint_grant(seal, 1, Some(old)).owner;
        let actor = Address::repeat_byte(0x25);
        let mut d = deployment(seal, agent, owner);
        d.sandbox_id = None;
        repo.insert(&d).await.unwrap();
        // The outgoing event can arrive while the initial API request is in
        // its historical RPC and before any grant row exists.
        repo.observe_operator_transfer(agent, 101).await.unwrap();
        let superseded = repo
            .compare_and_swap_operator(seal, 0, checkpoint_grant(seal, 1, Some(old)))
            .await
            .expect_err("an indexed transfer must distinguish a stale checkpoint");
        assert_eq!(
            superseded
                .downcast_ref::<crate::traits::OperatorCheckpointSuperseded>()
                .unwrap()
                .minimum_block,
            101
        );
        assert!(repo.operator_grant(seal).await.unwrap().is_none());
        // A new block-end consent at the watermark is allowed, including
        // an ownership round trip wholly contained in this same block.
        repo.compare_and_swap_operator(seal, 0, checkpoint_grant(seal, 1, Some(current)))
            .await
            .unwrap()
            .unwrap();
        let (boot, _) =
            install_test_runtime(repo, seal, owner, Some((actor, 1)), 41, "floor-current").await;
        assert!(repo
            .invalidate_operator_for_transfer_at(agent, owner, 101, 1, Some(current))
            .await
            .unwrap());
        assert_eq!(repo.boot_authorization(seal).await.unwrap().unwrap(), boot);
        // The other order is fenced too: a grant admitted before a later
        // outgoing event is invalidated when that event gets the same lock.
        repo.observe_operator_transfer(agent, 102).await.unwrap();
        assert!(repo
            .invalidate_operator_for_transfer_at(agent, owner, 102, 1, Some(current))
            .await
            .unwrap());
        assert_eq!(repo.operator_grant(seal).await.unwrap().unwrap().version, 2);
        assert!(repo
            .pending_operator_teardowns()
            .await
            .unwrap()
            .contains(&(seal, "floor-current".into())));
        // Replaying an older event never lowers the admission watermark.
        repo.observe_operator_transfer(agent, 100).await.unwrap();
        let superseded = repo
            .compare_and_swap_operator(seal, 2, checkpoint_grant(seal, 3, Some(current)))
            .await
            .expect_err("replayed events cannot lower the checkpoint floor");
        assert_eq!(
            superseded
                .downcast_ref::<crate::traits::OperatorCheckpointSuperseded>()
                .unwrap()
                .minimum_block,
            102
        );
        let latest = OperatorCheckpoint {
            number: 102,
            hash: B256::repeat_byte(0x92),
        };
        repo.compare_and_swap_operator(seal, 2, checkpoint_grant(seal, 3, Some(latest)))
            .await
            .unwrap()
            .unwrap();
        let (replacement, _) =
            install_test_runtime(repo, seal, owner, Some((actor, 3)), 42, "floor-replacement")
                .await;
        assert!(repo
            .invalidate_operator_for_transfer_at(agent, owner, 102, 3, Some(latest))
            .await
            .unwrap());
        assert_eq!(
            repo.boot_authorization(seal).await.unwrap().unwrap(),
            replacement
        );
        // Version races are still the existing None outcome, even when the
        // stale write also carries an old checkpoint.
        assert!(repo
            .compare_and_swap_operator(seal, 0, checkpoint_grant(seal, 1, Some(old)))
            .await
            .unwrap()
            .is_none());
        // Removing authority never requires a newer checkpoint. The caller's
        // live owner signature/version still controls the revocation.
        repo.observe_operator_transfer(agent, 103).await.unwrap();
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        use base64::Engine as _;
        let mut revoke = checkpoint_grant(seal, 4, Some(old));
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&revoke.signed_message_b64)
            .unwrap();
        let mut directive: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        directive["operator"] = serde_json::Value::Null;
        let raw = serde_json::to_vec(&directive).unwrap();
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x15)).unwrap();
        let signature: Vec<u8> = signer
            .sign_hash_sync(&B256::from(crate::sandbox::eip191_digest(&raw)))
            .unwrap()
            .into();
        revoke.signed_message_b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        revoke.signature = signature.into();
        revoke.checkpoint_acceptance = None;
        assert!(repo
            .compare_and_swap_operator(seal, 3, revoke)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn mock_grant_admission_is_fenced_by_indexed_transfers() {
        exercise_admission_transfer_floor(
            &InMemoryDeploymentRepo::new(),
            B256::repeat_byte(0x77),
            U256::from(77),
        )
        .await;
    }

    #[tokio::test]
    async fn mock_transfer_checkpoint_preserves_new_aba_grant() {
        exercise_checkpoint_transfers(
            &InMemoryDeploymentRepo::new(),
            B256::repeat_byte(0x74),
            U256::from(74),
        )
        .await;
    }

    #[tokio::test]
    async fn stopped_bookkeeping_accepts_only_unchanged_disabled_or_legacy_revision() {
        let repo = InMemoryDeploymentRepo::new();
        let seal = B256::repeat_byte(0x75);
        let owner = Address::repeat_byte(0xa5);
        repo.seed(deployment(seal, U256::from(75), owner));
        let (boot, _) = install_test_runtime(&repo, seal, owner, None, 35, "stopped-runtime").await;
        repo.set_container_stage(
            seal,
            StageStatus::Stopped {
                at: Utc::now(),
                reason: "container_report".into(),
            },
        )
        .await
        .unwrap();
        let revision = repo.runtime_generation(seal).await.unwrap().unwrap();
        assert!(revision > boot.generation);
        assert!(!repo
            .transition_runtime(
                seal,
                Some("stopped-runtime"),
                Some(revision),
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now()
                },
                None,
                None,
            )
            .await
            .unwrap());
        assert!(!repo
            .transition_runtime(
                seal,
                Some("stopped-runtime"),
                Some(revision),
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "failure".into()
                },
                None,
                None,
            )
            .await
            .unwrap());
        let stopped = StageStatus::Stopped {
            at: Utc::now(),
            reason: "user_stop".into(),
        };
        assert!(!repo
            .transition_runtime(
                seal,
                Some("different"),
                Some(revision),
                stopped.clone(),
                None,
                None,
            )
            .await
            .unwrap());
        assert!(!repo
            .transition_runtime(
                seal,
                Some("stopped-runtime"),
                Some(boot.generation),
                stopped.clone(),
                None,
                None,
            )
            .await
            .unwrap());
        assert!(!repo
            .transition_runtime(
                seal,
                Some("stopped-runtime"),
                Some(revision),
                stopped.clone(),
                None,
                None,
            )
            .await
            .unwrap());
        assert!(repo
            .complete_runtime_stop(
                seal,
                Some("stopped-runtime"),
                Some(revision),
                stopped.clone()
            )
            .await
            .unwrap());
        let legacy = B256::repeat_byte(0x76);
        repo.seed(deployment(legacy, U256::from(76), owner));
        repo.status_bindings.lock().unwrap().insert(legacy, [6; 32]);
        assert_eq!(repo.runtime_generation(legacy).await.unwrap(), Some(0));
        assert!(repo
            .complete_runtime_stop(legacy, Some("old-runtime"), Some(0), stopped)
            .await
            .unwrap());
        assert!(!repo.status_bindings.lock().unwrap().contains_key(&legacy));
    }

    #[tokio::test]
    async fn mock_stale_resume_cannot_mutate_replacement_boot() {
        exercise_stale_resume(
            &InMemoryDeploymentRepo::new(),
            B256::repeat_byte(0x72),
            U256::from(72),
        )
        .await;
    }

    #[tokio::test]
    async fn mock_passive_writes_keep_a_recorded_refusal() {
        let repo = InMemoryDeploymentRepo::new();
        let seal = B256::repeat_byte(0x73);
        let agent = U256::from(73);
        repo.seed(deployment(seal, agent, Address::repeat_byte(0xa2)));
        {
            let mut rows = repo.by_seal.lock().unwrap();
            let d = rows.get_mut(&seal).unwrap();
            d.storage_stage = StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            };
            d.container_stage = StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            };
            d.provision_deadline = Some(Utc::now() - chrono::Duration::minutes(1));
            d.provision_timeout_reason = Some("resume_not_started".into());
            d.last_provision_refusal = Some("provision refused: bad image".into());
        }
        let later = Utc::now() + chrono::Duration::minutes(5);
        assert!(repo
            .set_provision_deadline_if(
                seal,
                repo.get(seal).await.unwrap().unwrap().provision_deadline.unwrap(),
                Some("resume_not_started".into()),
                later
            )
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "the five-minute extension keeps the refusal"
        );
        let out = repo
            .resolve_abandoned_stages(seal, true, "abandoned".into(), Utc::now(), later)
            .await
            .unwrap();
        assert!(out.storage_failed, "the settle actually wrote");
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "settling an abandoned stage keeps the refusal"
        );
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_stale_resume_cannot_mutate_replacement_boot() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let pool = connect(&url).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let agent = U256::from_be_bytes(rand::random::<[u8; 32]>());
        exercise_stale_resume(repo.as_ref(), seal, agent).await;
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn mock_operator_storage_revocation_and_generation_fences() {
        exercise_operator_storage(
            &InMemoryDeploymentRepo::new(),
            B256::repeat_byte(0x71),
            U256::from(71),
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_operator_storage_revocation_and_generation_fences() {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        let pool = connect(&url).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let seal = B256::from(rand::random::<[u8; 32]>());
        let agent = U256::from_be_bytes(rand::random::<[u8; 32]>());
        exercise_operator_storage(repo.as_ref(), seal, agent).await;
        let early_seal = B256::from(rand::random::<[u8; 32]>());
        let early_agent = U256::from_be_bytes(rand::random::<[u8; 32]>());
        exercise_early_transfer_cleanup(repo.as_ref(), early_seal, early_agent).await;
        let checkpoint_seal = B256::from(rand::random::<[u8; 32]>());
        let checkpoint_agent = U256::from_be_bytes(rand::random::<[u8; 32]>());
        exercise_checkpoint_transfers(repo.as_ref(), checkpoint_seal, checkpoint_agent).await;
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(checkpoint_seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let floor_seal = B256::from(rand::random::<[u8; 32]>());
        exercise_admission_transfer_floor(
            repo.as_ref(),
            floor_seal,
            U256::from_be_bytes(rand::random::<[u8; 32]>()),
        )
        .await;
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(floor_seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let legacy_seal = B256::from(rand::random::<[u8; 32]>());
        repo.insert(&deployment(
            legacy_seal,
            U256::from_be_bytes(rand::random::<[u8; 32]>()),
            Address::ZERO,
        ))
        .await
        .unwrap();
        sqlx::query("INSERT INTO container_status_bindings(seal_id,binding_hash,generation,enabled) VALUES($1,$2,77,FALSE)").bind(legacy_seal.as_slice()).bind([9u8;32].as_slice()).execute(&pool).await.unwrap();
        assert_eq!(
            repo.runtime_generation(legacy_seal).await.unwrap(),
            Some(77)
        );
        assert!(repo
            .complete_runtime_stop(
                legacy_seal,
                Some("old-runtime"),
                Some(77),
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user_stop".into()
                },
            )
            .await
            .unwrap());
        assert_eq!(
            repo.runtime_generation(legacy_seal).await.unwrap(),
            Some(78)
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(legacy_seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(early_seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod r18_postgres_tests {
    use super::*;

    fn test_database_url() -> String {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        format!(
            "{}{}application_name=agentdna_{}",
            url,
            if url.contains('?') { '&' } else { '?' },
            hex::encode(rand::random::<[u8; 8]>())
        )
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_set_provision_deadline_if_extends_only_a_matching_row() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let submitted = serde_json::to_value(StageStatus::Submitted {
            tx_hash: None,
            at: now,
        })
        .unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        let deadline = now + chrono::Duration::minutes(10);
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage,provision_deadline,provision_timeout_reason) VALUES($1,$2,$2,$3,$3,$3,$4,$5)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&submitted)
            .bind(deadline)
            .bind("resume_not_started")
            .execute(&pool)
            .await
            .unwrap();
        let later = deadline + chrono::Duration::minutes(5);
        assert!(repo
            .set_provision_deadline_if(seal, deadline, Some("resume_not_started".into()), later)
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.provision_deadline.map(|t| t.timestamp_micros()),
            Some(later.timestamp_micros())
        );
        assert_eq!(d.provision_timeout_reason.as_deref(), Some("resume_not_started"));
        assert!(!repo
            .set_provision_deadline_if(seal, deadline, Some("resume_not_started".into()), later)
            .await
            .unwrap());
        assert!(!repo
            .set_provision_deadline_if(seal, later, Some("other".into()), later)
            .await
            .unwrap());
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_reads_an_idempotency_key_as_it_was_reserved() {
        let pool = connect(&test_database_url()).await.unwrap();
        let store = PostgresIdempotencyStore::new(pool.clone());
        let key = format!("key-{:x}", rand::random::<u128>());
        let (first, second) = (B256::repeat_byte(1), B256::repeat_byte(2));
        assert_eq!(store.get(&key).await.unwrap(), None);
        assert_eq!(store.try_reserve(&key, first).await.unwrap(), None);
        assert_eq!(store.get(&key).await.unwrap(), Some(first));
        assert_eq!(store.try_reserve(&key, second).await.unwrap(), Some(first));
        assert_eq!(store.get(&key).await.unwrap(), Some(first));
        sqlx::query("DELETE FROM idempotency WHERE key=$1")
            .bind(&key)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_set_container_warning_writes_only_a_changed_sentence() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: now }).unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage) VALUES($1,$2,$2,$3,$3,$3)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&confirmed)
            .execute(&pool)
            .await
            .unwrap();
        assert!(repo.set_container_warning(seal, "one sentence".into(), now).await.unwrap());
        assert!(!repo.set_container_warning(seal, "one sentence".into(), now).await.unwrap());
        assert!(repo.set_container_warning(seal, "another sentence".into(), now).await.unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.container_status.and_then(|cs| cs.reason), Some("another sentence".into()));
        sqlx::query("UPDATE deployments SET container_status=jsonb_build_object('level','warning','at',to_jsonb($2)) WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            repo.set_container_warning(seal, "written over an absent reason".into(), now)
                .await
                .unwrap(),
            "a NULL reason compares IS DISTINCT FROM a new sentence"
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.container_status.and_then(|cs| cs.reason),
            Some("written over an absent reason".into())
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_clear_start_seen_at_clears_the_mark() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: now }).unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage,start_seen_at) VALUES($1,$2,$2,$3,$3,$3,$4)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&confirmed)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        repo.clear_start_seen_at(seal).await.unwrap();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.start_seen_at, None);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_provision_refusal_is_written_once_and_cleared_by_every_deadline_write() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: now }).unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage) VALUES($1,$2,$2,$3,$3,$3)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&confirmed)
            .execute(&pool)
            .await
            .unwrap();
        assert!(repo
            .record_provision_refusal(seal, "provision refused: bad image".into(), None)
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_refusal.as_deref(),
            Some("provision refused: bad image")
        );
        assert_eq!(
            d.last_provision_error.as_deref(),
            Some("provision refused: bad image")
        );
        repo.set_provision_deadline(seal, Some(now + chrono::Duration::minutes(5)), None)
            .await
            .unwrap();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.last_provision_refusal, None);
        assert!(repo
            .record_provision_refusal(seal, "provision refused: again".into(), None)
            .await
            .unwrap());
        let submitted = serde_json::to_value(StageStatus::Submitted {
            tx_hash: None,
            at: now,
        })
        .unwrap();
        sqlx::query("UPDATE deployments SET container_stage=$2,provision_deadline=$3 WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(&submitted)
            .bind(now - chrono::Duration::minutes(1))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE deployments SET container_stage=$2,sandbox_id='sb-x' WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(&submitted)
            .execute(&pool)
            .await
            .unwrap();
        assert!(repo
            .set_provision_stage_if(
                seal,
                "sb-x",
                now,
                StageStatus::Failed {
                    at: now,
                    reason: "provision timeout".into()
                }
            )
            .await
            .unwrap());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.last_provision_refusal, None);
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
}


#[cfg(test)]
mod r19_postgres_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_a_boot_bound_warning_writes_only_the_checked_boot_and_stage() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: now }).unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage) VALUES($1,$2,$2,$3,$3,$3)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&confirmed)
            .execute(&pool)
            .await
            .unwrap();
        let token = [7u8; 32];
        sqlx::query("INSERT INTO container_status_bindings(seal_id,binding_hash,generation,enabled) VALUES($1,$2,1,TRUE)")
            .bind(seal.as_slice())
            .bind(token.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert!(!repo
            .set_container_warning_for_boot(seal, [8u8; 32], "confirmed", "a detail".into(), now)
            .await
            .unwrap());
        assert!(!repo
            .set_container_warning_for_boot(seal, token, "submitted", "a detail".into(), now)
            .await
            .unwrap());
        assert!(repo
            .set_container_warning_for_boot(seal, token, "confirmed", "a detail".into(), now)
            .await
            .unwrap());
        assert!(!repo
            .set_container_warning_for_boot(seal, token, "confirmed", "a detail".into(), now)
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().container_status.and_then(|cs| cs.reason),
            Some("a detail".to_string())
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    fn test_database_url() -> String {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
        format!(
            "{}{}application_name=agentdna_{}",
            url,
            if url.contains('?') { '&' } else { '?' },
            hex::encode(rand::random::<[u8; 8]>())
        )
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_passive_writes_keep_a_recorded_refusal() {
        let pool = connect(&test_database_url()).await.unwrap();
        let repo = PostgresDeploymentRepo::new(pool.clone());
        let now = Utc::now();
        let submitted = serde_json::to_value(StageStatus::Submitted {
            tx_hash: None,
            at: now,
        })
        .unwrap();
        let confirmed = serde_json::to_value(StageStatus::Confirmed { at: now }).unwrap();
        let seal = B256::from(rand::random::<[u8; 32]>());
        let expired = now - chrono::Duration::minutes(1);
        let start_seen = now - chrono::Duration::minutes(31);
        sqlx::query("INSERT INTO deployments(seal_id,agent_seal_addr,owner,storage_stage,mint_stage,container_stage,sandbox_id,provision_deadline,provision_timeout_reason,start_seen_at) VALUES($1,$2,$2,$3,$4,$5,'sb-x',$6,$7,$8)")
            .bind(seal.as_slice())
            .bind(Address::ZERO.as_slice())
            .bind(&submitted)
            .bind(&confirmed)
            .bind(&submitted)
            .bind(expired)
            .bind("resume_not_started")
            .bind(start_seen)
            .execute(&pool)
            .await
            .unwrap();
        repo.prepare_status_boot(seal, Some([7u8; 32]), Address::ZERO)
            .await
            .unwrap();
        repo.set_sandbox_id(seal, "sb-x".into(), Some(vec![0x02; 33]))
            .await
            .unwrap();
        sqlx::query("UPDATE deployments SET container_stage=$2,provision_deadline=$3,provision_timeout_reason='resume_not_started',start_seen_at=$4 WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(&submitted)
            .bind(expired)
            .bind(start_seen)
            .execute(&pool)
            .await
            .unwrap();
        assert!(repo
            .record_provision_refusal(seal, "provision refused: bad image".into(), None)
            .await
            .unwrap());
        let later = now + chrono::Duration::minutes(5);
        assert!(repo
            .set_provision_deadline_if(seal, expired, Some("resume_not_started".into()), later)
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "the five-minute extension keeps the refusal"
        );
        sqlx::query("UPDATE deployments SET storage_stage=$2,provision_deadline=NULL WHERE seal_id=$1")
            .bind(seal.as_slice())
            .bind(&confirmed)
            .execute(&pool)
            .await
            .unwrap();
        let out = repo
            .resolve_abandoned_stages(seal, true, "abandoned".into(), now, later)
            .await
            .unwrap();
        assert!(out.container_deadline_set, "the settle actually wrote");
        let settled = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(
            settled.last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "settling an abandoned stage keeps the refusal"
        );
        assert_eq!(
            settled.provision_timeout_reason.as_deref(),
            Some("resume_not_started"),
            "settling an abandoned stage keeps the timeout reason"
        );
        assert_eq!(
            settled.start_seen_at.map(|t| t.timestamp()),
            Some(start_seen.timestamp()),
            "settling an abandoned stage keeps the start mark"
        );
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "the refusal is still recorded before the start"
        );
        let boot = repo.boot_authorization(seal).await.unwrap().expect("the boot binding");
        assert!(boot.holds_current_ticket(Some("sb-x")));
        let generation = repo
            .prepare_status_resume(seal, "sb-x", boot.generation, Address::ZERO)
            .await
            .unwrap()
            .expect("the start job's resume generation");
        assert!(repo
            .transition_runtime(
                seal,
                Some("sb-x"),
                Some(generation),
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now(),
                },
                Some(later),
                Some("resume_not_started".into()),
            )
            .await
            .unwrap());
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal,
            None,
            "the owner start's own runtime write clears the refusal"
        );
        let refused_again = "provision refused: still bad";
        assert!(repo
            .record_provision_refusal(seal, refused_again.into(), None)
            .await
            .unwrap());
        assert!(repo
            .set_provision_deadline_if(seal, later, Some("resume_not_started".into()), later + chrono::Duration::minutes(5))
            .await
            .unwrap());
        assert!(repo
            .set_provision_stage_if(
                seal,
                "sb-x",
                later + chrono::Duration::minutes(6),
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: refused_again.into()
                }
            )
            .await
            .unwrap());
        match &repo.get(seal).await.unwrap().unwrap().container_stage {
            StageStatus::Failed { reason, .. } => assert_eq!(reason, refused_again),
            other => panic!("the deadline's final write recorded the refusal: {other:?}"),
        }
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().last_provision_refusal,
            None,
            "the deadline's final write clears the refusal"
        );
        sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
            .bind(seal.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
}