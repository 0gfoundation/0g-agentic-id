//! Postgres-backed `JobQueue`. Uses `FOR UPDATE SKIP LOCKED` for contention
//! resistance across worker replicas.
//!
//! `payload` is the plain `JobPayload` JSON; at-rest protection is the tapp
//! FDE volume the database lives on. Only pending rows hold a payload: a
//! claimed job is never re-run, so the claim clears it, and so does every
//! path that fails a job before it runs. `kind` and `seal_id` stay on the row
//! so the reaper can still tell what a running job was doing.
//!
//! Only a running job changes status through `complete`/`fail`: once the
//! reaper has failed a job, its worker (if it was only stalled) cannot turn
//! it back into `done`, and its next heartbeat tells it to stop.

use crate::traits::JobQueue;
use crate::types::{JobId, JobPayload, ReapCause, ReapedJob};
use alloy::primitives::B256;
use async_trait::async_trait;
use sqlx::{PgPool, Row};
use std::sync::Arc;

/// A relay job is not started this close to its owner envelope's expiry:
/// the worker re-checks the on-chain owner before relaying, and the provider
/// judges expiry on its own clock.
const EXPIRY_MARGIN_SECS: i64 = 30;

const CLAIM_SQL: &str = r#"
                WITH next AS (
                    SELECT j.id, j.payload FROM jobs j
                     WHERE j.status = 'pending'
                       AND CASE WHEN $3::text = 'stops'
                                THEN j.kind = 'sandbox_stop'
                                ELSE j.kind IS NULL OR j.kind <> 'sandbox_stop'
                           END
                       AND (j.expires_at IS NULL
                            OR j.expires_at > now() + ($2::bigint * interval '1 second'))
                       AND NOT EXISTS (
                           SELECT 1 FROM jobs o
                            WHERE o.seal_id IS NOT NULL
                              AND o.seal_id = j.seal_id
                              AND o.id <> j.id
                              AND (
                                  (o.status = 'pending'
                                   AND (o.created_at, o.id) < (j.created_at, j.id)
                                   AND (o.expires_at IS NULL
                                        OR o.expires_at > now()
                                            + ($2::bigint * interval '1 second')))
                                  OR (o.status = 'running'
                                      AND COALESCE(o.heartbeat_at, o.picked_at, o.created_at)
                                          > now()
                                            - interval '60 seconds')
                              )
                       )
                     ORDER BY j.created_at
                     LIMIT 1
                     FOR UPDATE SKIP LOCKED
                )
                UPDATE jobs
                   SET status       = 'running',
                       picked_by    = $1,
                       picked_at    = now(),
                       heartbeat_at = now(),
                       payload      = NULL
                  FROM next
                 WHERE jobs.id = next.id
                RETURNING jobs.id, next.payload
                "#;

pub struct PostgresJobQueue {
    pool: PgPool,
}

impl PostgresJobQueue {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl JobQueue for PostgresJobQueue {
    async fn submit(&self, payload: JobPayload) -> anyhow::Result<JobId> {
        let expires_at = payload
            .expires_at()?
            .map(|t| {
                chrono::DateTime::from_timestamp(t, 0)
                    .ok_or_else(|| anyhow::anyhow!("job expiry out of range: {t}"))
            })
            .transpose()?;
        let mut tx = self.pool.begin().await?;
        if payload.kind() == "sandbox_stop" {
            let (seal_id, late_copy) = match &payload {
                JobPayload::SandboxStop {
                    seal_id,
                    sandbox_envelope,
                    ..
                } => (seal_id, sandbox_envelope),
                _ => unreachable!("checked the kind above"),
            };
            sqlx::query(
                "SELECT pg_advisory_xact_lock(hashtextextended(encode($1,'hex') || '/stop', 0))",
            )
            .bind(seal_id.as_slice())
            .execute(&mut *tx)
            .await?;
            let waiting = sqlx::query(
                r#"SELECT id, payload FROM jobs
                   WHERE seal_id=$1 AND kind='sandbox_stop' AND status='pending'
                   ORDER BY created_at"#,
            )
            .bind(seal_id.as_slice())
            .fetch_all(&mut *tx)
            .await?;
            for row in waiting {
                let same_message = serde_json::from_value::<JobPayload>(
                    row.try_get::<serde_json::Value, _>("payload")?,
                )
                .ok()
                .and_then(|waiting| match waiting {
                    JobPayload::SandboxStop {
                        sandbox_envelope: waiting,
                        ..
                    } => Some(waiting),
                    _ => None,
                })
                .is_some_and(|waiting| {
                    waiting.signed_message_b64 == late_copy.signed_message_b64
                        && waiting.wallet_address == late_copy.wallet_address
                });
                if same_message {
                    let id: JobId = row.try_get("id")?;
                    tx.commit().await?;
                    return Ok(id);
                }
            }
        }
        let row = sqlx::query(
            r#"INSERT INTO jobs (payload, kind, seal_id, expires_at)
               VALUES ($1, $2, $3, $4) RETURNING id, created_at"#,
        )
        .bind(serde_json::to_value(&payload)?)
        .bind(payload.kind())
        .bind(payload.seal_id().as_slice())
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await?;
        let id: JobId = row.try_get("id")?;
        if payload.kind() == "sandbox_stop" {
            // Only what was asked for before it: a start that arrived while
            // this transaction was open is later than the stop.
            sqlx::query(
                r#"UPDATE jobs
                   SET status='failed', error='superseded by a later stop',
                       payload=NULL, completed_at=now()
                 WHERE seal_id=$1 AND status='pending'
                   AND kind IN ('sandbox_start', 'sandbox_recreate', 'resume_deploy')
                   AND created_at <= $2"#,
            )
            .bind(payload.seal_id().as_slice())
            .bind(row.try_get::<chrono::DateTime<chrono::Utc>, _>("created_at")?)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        lane: crate::traits::Lane,
    ) -> anyhow::Result<Option<(JobId, JobPayload)>> {
        let lane = match lane {
            crate::traits::Lane::Stops => "stops",
            crate::traits::Lane::Others => "others",
        };
        loop {
            // Atomically grab the oldest runnable job of the lane, mark it
            // running and clear its payload; `next.payload` is the value
            // read before the update. A job is skipped while an older one of
            // the same agent is still waiting and runnable, or while any
            // other of that agent runs with a sign of life in the last
            // minute. "Any", because the younger of two requests sent in the
            // same instant can become visible first and be running already.
            //
            // One claim at a time, over all lanes and workers: the statement
            // sees the queue as it was at its start, so two in the same moment
            // could take two jobs of one agent. The server ends the
            // transaction, and with it the lock, should the machine of a
            // claiming worker vanish.
            let mut tx = self.pool.begin().await?;
            sqlx::query("SELECT set_config('idle_in_transaction_session_timeout', '10s', true), pg_advisory_xact_lock(hashtextextended('jobs/claim', 0))")
                .execute(&mut *tx)
                .await?;
            let row = sqlx::query(CLAIM_SQL)
                .bind(worker_id)
                .bind(EXPIRY_MARGIN_SECS)
                .bind(lane)
                .fetch_optional(&mut *tx)
                .await?;
            tx.commit().await?;

            let Some(row) = row else {
                return Ok(None);
            };
            let id: JobId = row.try_get("id")?;
            let payload: Option<serde_json::Value> = row.try_get("payload")?;
            match payload.map(serde_json::from_value::<JobPayload>) {
                Some(Ok(payload)) => return Ok(Some((id, payload))),
                // The decode error can quote payload values; keep it out of
                // the row and the log.
                _ => {
                    tracing::warn!(job_id = %id, "undecodable job payload; job failed");
                    self.fail(id, "undecodable job payload").await?;
                }
            }
        }
    }

    async fn complete(&self, job_id: JobId) -> anyhow::Result<()> {
        let done = sqlx::query(
            r#"UPDATE jobs SET status='done', completed_at=now()
               WHERE id=$1 AND status='running'"#,
        )
        .bind(job_id)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            tracing::warn!(%job_id, "job finished after it was reaped; status kept");
        }
        Ok(())
    }

    async fn fail(&self, job_id: JobId, error: &str) -> anyhow::Result<()> {
        let failed = sqlx::query(
            r#"UPDATE jobs
               SET status='failed', error=$1, completed_at=now()
               WHERE id=$2 AND status='running'"#,
        )
        .bind(error)
        .bind(job_id)
        .execute(&self.pool)
        .await?;
        if failed.rows_affected() == 0 {
            tracing::warn!(%job_id, "job failed after it was reaped; status kept");
        }
        Ok(())
    }

    async fn sweep_expired(&self, older_than_secs: i64) -> anyhow::Result<u64> {
        // A reaped job whose follow-up has not run yet stays for the reaper.
        let result = sqlx::query(
            r#"DELETE FROM jobs
               WHERE status IN ('done', 'failed')
                 AND completed_at IS NOT NULL
                 AND completed_at < now() - ($1::bigint * interval '1 second')
                 AND (reap_cause IS NULL OR reap_settled_at IS NOT NULL)"#,
        )
        .bind(older_than_secs)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn heartbeat(&self, job_id: JobId) -> anyhow::Result<bool> {
        let beat =
            sqlx::query(r#"UPDATE jobs SET heartbeat_at=now() WHERE id=$1 AND status='running'"#)
                .bind(job_id)
                .execute(&self.pool)
                .await?;
        Ok(beat.rows_affected() == 1)
    }

    async fn reap(&self, abandoned_after_secs: i64) -> anyhow::Result<Vec<ReapedJob>> {
        // One statement, one snapshot: the final SELECT does not see the
        // rows `reaped` updates, so each job is returned once — newly
        // reaped, or reaped by an earlier sweep and still unsettled.
        let rows = sqlx::query(
            r#"
            WITH stale AS (
                SELECT id, status FROM jobs
                 WHERE (status = 'running'
                        AND COALESCE(heartbeat_at, picked_at, created_at)
                            < now() - ($1::bigint * interval '1 second'))
                    OR (status = 'pending'
                        AND expires_at <= now() + ($2::bigint * interval '1 second'))
                 FOR UPDATE SKIP LOCKED
            ),
            reaped AS (
                UPDATE jobs
                   SET status       = 'failed',
                       error        = CASE stale.status
                                          WHEN 'running' THEN 'abandoned: worker stopped heartbeating'
                                          ELSE 'expired: owner envelope expired before the job ran'
                                      END,
                       reap_cause   = CASE stale.status
                                          WHEN 'running' THEN 'abandoned'
                                          ELSE 'expired'
                                      END,
                       completed_at = now(),
                       payload      = NULL
                  FROM stale
                 WHERE jobs.id = stale.id
                RETURNING jobs.id, jobs.kind, jobs.seal_id, jobs.reap_cause, jobs.picked_at,
                          EXISTS (
                              SELECT 1 FROM jobs later
                               WHERE later.seal_id IS NOT NULL
                                 AND later.seal_id = jobs.seal_id
                                 AND (later.created_at, later.id) > (jobs.created_at, jobs.id)
                                 AND later.status IN ('pending', 'running', 'done')
                          ) AS followed
            )
            SELECT id, kind, seal_id, reap_cause, picked_at, followed FROM reaped
            UNION ALL
            SELECT id, kind, seal_id, reap_cause, picked_at,
                   EXISTS (
                       SELECT 1 FROM jobs later
                        WHERE later.seal_id IS NOT NULL
                          AND later.seal_id = jobs.seal_id
                          AND (later.created_at, later.id) > (jobs.created_at, jobs.id)
                          AND later.status IN ('pending', 'running', 'done')
                   ) AS followed
              FROM jobs
             WHERE reap_cause IS NOT NULL AND reap_settled_at IS NULL
            "#,
        )
        .bind(abandoned_after_secs)
        .bind(EXPIRY_MARGIN_SECS)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let seal_id: Option<Vec<u8>> = row.try_get("seal_id")?;
                let seal_id = seal_id
                    .filter(|bytes| bytes.len() == 32)
                    .map(|bytes| B256::from_slice(&bytes));
                Ok(ReapedJob {
                    id: row.try_get("id")?,
                    kind: row.try_get("kind")?,
                    followed: row.try_get("followed")?,
                    taken_at: row.try_get("picked_at")?,
                    seal_id,
                    cause: match row.try_get::<String, _>("reap_cause")?.as_str() {
                        "abandoned" => ReapCause::Abandoned,
                        _ => ReapCause::Expired,
                    },
                })
            })
            .collect()
    }

    async fn mark_reap_settled(&self, job_id: JobId) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE jobs SET reap_settled_at=now()
               WHERE id=$1 AND reap_cause IS NOT NULL AND reap_settled_at IS NULL"#,
        )
        .bind(job_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::Lane;
    use crate::types::SandboxEnvelope;
    use alloy::primitives::{Address, Bytes};
    use base64::Engine as _;

    mod last_word;

    async fn queue() -> (Arc<PostgresJobQueue>, PgPool) {
        let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated test DB URL");
        let pool = crate::repo::connect(&url).await.unwrap();
        sqlx::query("DELETE FROM jobs")
            .execute(&pool)
            .await
            .unwrap();
        (PostgresJobQueue::new(pool.clone()), pool)
    }

    fn envelope(signed: &str) -> SandboxEnvelope {
        SandboxEnvelope {
            wallet_address: Address::ZERO,
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(signed),
            wallet_signature: Bytes::new(),
        }
    }

    fn stop(seal: B256, expires_at: i64) -> JobPayload {
        let signed = format!(
            r#"{{"action":"stop","expires_at":{expires_at},"nonce":"00","payload":{{}},"resource_id":"sb"}}"#
        );
        JobPayload::SandboxStop {
            seal_id: seal,
            sandbox_envelope: envelope(&signed),
            delegation: None,
        }
    }

    fn start(seal: B256, expires_at: i64) -> JobPayload {
        let signed = format!(
            r#"{{"action":"start","expires_at":{expires_at},"nonce":"01","payload":{{}},"resource_id":"sb"}}"#
        );
        JobPayload::SandboxStart {
            seal_id: seal,
            sandbox_envelope: envelope(&signed),
            delegation: None,
        }
    }

    fn recreate(seal: B256, expires_at: i64) -> JobPayload {
        let signed = format!(
            r#"{{"action":"create","expires_at":{expires_at},"nonce":"02","payload":{{}},"resource_id":""}}"#
        );
        JobPayload::SandboxRecreate {
            seal_id: seal,
            sandbox_envelope: envelope(&signed),
        }
    }

    fn minty_seal(n: u8) -> B256 {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        B256::from(bytes)
    }

    async fn age(pool: &PgPool, id: JobId, seconds: i64) {
        sqlx::query(
            "UPDATE jobs SET created_at = now() - ($1::bigint * interval '1 second') WHERE id=$2",
        )
        .bind(seconds)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn row(pool: &PgPool, id: JobId) -> (String, Option<serde_json::Value>, Option<String>) {
        let r = sqlx::query("SELECT status, payload, error FROM jobs WHERE id=$1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
        (r.get("status"), r.get("payload"), r.get("error"))
    }

    // Claims take the oldest runnable row, so each test drains the queue it
    // filled; the cases share one test to keep them from racing each other.
    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_keeps_payloads_only_while_pending_and_reaps_without_requeue() {
        let (queue, pool) = queue().await;
        let seal = B256::from(rand::random::<[u8; 32]>());
        let now = chrono::Utc::now().timestamp();

        // A runnable job: plain JSON at rest until the claim, which clears it.
        let job = queue.submit(stop(seal, now + 180)).await.unwrap();
        let (status, payload, _) = row(&pool, job).await;
        assert_eq!(status, "pending");
        assert_eq!(payload.unwrap()["kind"], "sandbox_stop");
        let (kind, stored_seal): (String, Vec<u8>) =
            sqlx::query_as("SELECT kind, seal_id FROM jobs WHERE id=$1")
                .bind(job)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            (kind.as_str(), stored_seal.as_slice()),
            ("sandbox_stop", seal.as_slice())
        );

        // An undecodable payload ahead of it is failed, never run, and the
        // claim moves on to the next job.
        let junk: JobId = sqlx::query_scalar(
            "INSERT INTO jobs (payload, kind, created_at) VALUES ($1, 'sandbox_stop', now() - interval '1 hour') RETURNING id",
        )
        .bind(serde_json::json!({"v": 1, "ct": "AAAA"}))
        .fetch_one(&pool)
        .await
        .unwrap();
        // An expired relay job is skipped by the claim and left to the reaper.
        let expired = queue.submit(stop(seal, now + 10)).await.unwrap();
        sqlx::query("UPDATE jobs SET created_at = now() - interval '2 hours' WHERE id=$1")
            .bind(expired)
            .execute(&pool)
            .await
            .unwrap();

        let (claimed, payload) = queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed, job);
        assert_eq!(payload.kind(), "sandbox_stop");
        let (status, payload, _) = row(&pool, job).await;
        assert_eq!((status.as_str(), payload), ("running", None));
        let (status, payload, error) = row(&pool, junk).await;
        assert_eq!((status.as_str(), payload), ("failed", None));
        assert_eq!(error.as_deref(), Some("undecodable job payload"));
        assert_eq!(row(&pool, expired).await.0, "pending");

        // Abandoned: no heartbeat for longer than the threshold.
        sqlx::query("UPDATE jobs SET heartbeat_at = now() - interval '10 minutes' WHERE id=$1")
            .bind(job)
            .execute(&pool)
            .await
            .unwrap();
        let reaped = queue.reap(300).await.unwrap();
        let mine: Vec<_> = reaped
            .iter()
            .filter(|r| r.id == job || r.id == expired)
            .collect();
        assert_eq!(mine.len(), 2, "{reaped:?}");
        for r in mine {
            assert_eq!(r.kind.as_deref(), Some("sandbox_stop"));
            assert_eq!(r.seal_id, Some(seal));
            let cause = if r.id == job {
                ReapCause::Abandoned
            } else {
                ReapCause::Expired
            };
            assert_eq!(r.cause, cause);
            assert_eq!(
                r.taken_at.is_some(),
                r.id == job,
                "only a job that was taken has a time"
            );
        }
        for id in [job, expired] {
            let (status, payload, _) = row(&pool, id).await;
            assert_eq!((status.as_str(), payload), ("failed", None));
        }

        // A stalled worker learns from its next heartbeat that its job was
        // reaped, and its late completion or failure keeps the reaped row.
        assert!(!queue.heartbeat(job).await.unwrap());
        queue.complete(job).await.unwrap();
        queue.fail(expired, "late").await.unwrap();
        assert_eq!(
            row(&pool, job).await,
            (
                "failed".into(),
                None,
                Some("abandoned: worker stopped heartbeating".into())
            )
        );
        assert_eq!(
            row(&pool, expired).await.2.as_deref(),
            Some("expired: owner envelope expired before the job ran")
        );

        // Settlement is durable: a reaped job comes back, once per sweep,
        // and outlives retention until its follow-up is recorded.
        let again = queue.reap(300).await.unwrap();
        for (id, cause) in [(job, ReapCause::Abandoned), (expired, ReapCause::Expired)] {
            let mine: Vec<_> = again.iter().filter(|r| r.id == id).collect();
            assert_eq!(mine.len(), 1, "{again:?}");
            assert_eq!((mine[0].cause, mine[0].seal_id), (cause, Some(seal)));
            assert_eq!(
                mine[0].taken_at.is_some(),
                id == job,
                "a later sweep knows it too"
            );
        }
        sqlx::query("UPDATE jobs SET completed_at = now() - interval '2 days' WHERE id = ANY($1)")
            .bind(vec![job, expired])
            .execute(&pool)
            .await
            .unwrap();
        queue.sweep_expired(3600).await.unwrap();
        assert_eq!(row(&pool, job).await.0, "failed");
        queue.mark_reap_settled(job).await.unwrap();
        queue.mark_reap_settled(expired).await.unwrap();
        assert!(queue
            .reap(300)
            .await
            .unwrap()
            .iter()
            .all(|r| r.id != job && r.id != expired));
        queue.sweep_expired(3600).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE id = ANY($1)")
            .bind(vec![job, expired])
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);

        // A live job keeps heartbeating and is never reaped; failed jobs are
        // not requeued.
        let live = queue.submit(stop(seal, now + 180)).await.unwrap();
        assert_eq!(
            queue
                .claim_next("worker-test", Lane::Stops)
                .await
                .unwrap()
                .unwrap()
                .0,
            live
        );
        sqlx::query("UPDATE jobs SET heartbeat_at = now() - interval '10 minutes' WHERE id=$1")
            .bind(live)
            .execute(&pool)
            .await
            .unwrap();
        assert!(queue.heartbeat(live).await.unwrap());
        assert!(queue.reap(300).await.unwrap().iter().all(|r| r.id != live));
        assert_eq!(row(&pool, live).await.0, "running");
        queue.complete(live).await.unwrap();
        assert!(queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .is_none());

        sqlx::query("DELETE FROM jobs WHERE id = ANY($1)")
            .bind(vec![job, junk, expired, live])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_each_lane_sees_only_its_kinds() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let seals: Vec<_> = (1u8..=4).map(minty_seal).collect();

        let teardown = queue
            .submit(JobPayload::SandboxTeardown {
                seal_id: seals[0],
                expected_sandbox_id: None,
            })
            .await
            .unwrap();
        let stop = queue.submit(stop(seals[1], now + 180)).await.unwrap();
        let start = queue.submit(start(seals[2], now + 180)).await.unwrap();
        let recreate = queue.submit(recreate(seals[3], now + 180)).await.unwrap();
        for (i, id) in [teardown, stop, start, recreate].iter().enumerate() {
            age(&pool, *id, 40 - i as i64).await;
        }

        assert_eq!(
            queue
                .claim_next("worker-test", Lane::Stops)
                .await
                .unwrap()
                .unwrap()
                .0,
            stop
        );
        let others: Vec<_> = [
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
        ]
        .to_vec();
        assert_eq!(others, vec![teardown, start, recreate]);
        assert!(queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .is_none());
        assert!(queue
            .claim_next("worker-test", Lane::Others)
            .await
            .unwrap()
            .is_none());

        sqlx::query("DELETE FROM jobs WHERE id = ANY($1)")
            .bind(vec![teardown, stop, start, recreate])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_a_stop_passes_a_running_create_of_another_agent() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let craig = minty_seal(11);
        let steve = minty_seal(12);

        let create = queue.submit(recreate(craig, now + 180)).await.unwrap();
        age(&pool, create, 60).await;
        assert_eq!(
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            create
        );
        let stop = queue.submit(stop(steve, now + 180)).await.unwrap();
        let (claimed, payload) = queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed, stop);
        assert_eq!(payload.kind(), "sandbox_stop");
        assert_eq!(
            row(&pool, create).await.0,
            "running",
            "the stop must not touch another agent's running job"
        );

        sqlx::query("DELETE FROM jobs WHERE id = ANY($1)")
            .bind(vec![create, stop])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_one_agent_order_and_superseded_starts() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();

        // A stop voids the waiting start, reset and retry of the same
        // agent, and touches no other kind.
        let a = minty_seal(21);
        let start_a = queue.submit(start(a, now + 180)).await.unwrap();
        let resume = queue.submit(recreate(a, now + 180)).await.unwrap();
        age(&pool, start_a, 30).await;
        age(&pool, resume, 20).await;
        let deploy = queue
            .submit(JobPayload::ResumeDeploy {
                seal_id: a,
                artifacts: vec![],
                sandbox_envelope: None,
            })
            .await
            .unwrap();
        let teardown = queue
            .submit(JobPayload::SandboxTeardown {
                seal_id: a,
                expected_sandbox_id: None,
            })
            .await
            .unwrap();
        let clone = queue
            .submit(JobPayload::Clone {
                new_seal_id: a,
                source_seal_id: a,
                target_owner: Address::ZERO,
                name: "n".into(),
                description: "d".into(),
                image: None,
                authorization: crate::types::JobCloneAuth::Owner,
                owner_signer: None,
            })
            .await
            .unwrap();
        let deploy_kind = queue
            .submit(JobPayload::Deploy {
                seal_id: a,
                owner: Address::ZERO,
                i_data: vec![],
                name: "n".into(),
                description: "d".into(),
                image: None,
                sandbox_envelope: None,
                await_credentials: false,
            })
            .await
            .unwrap();
        let stop_a = queue.submit(stop(a, now + 180)).await.unwrap();
        for (i, id) in [deploy, teardown, clone, deploy_kind, stop_a]
            .iter()
            .enumerate()
        {
            age(&pool, *id, 10 - i as i64).await;
        }

        for voided in [start_a, resume, deploy] {
            let (state, payload, error) = row(&pool, voided).await;
            assert_eq!(
                state, "failed",
                "a later stop keeps the older request from running"
            );
            assert_eq!(payload, None, "the payload leaves with it");
            assert_eq!(error.as_deref(), Some("superseded by a later stop"));
            let cause: Option<String> =
                sqlx::query_scalar("SELECT reap_cause FROM jobs WHERE id=$1")
                    .bind(voided)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(cause, None);
        }
        for kept in [teardown, clone, deploy_kind] {
            assert_eq!(row(&pool, kept).await.0, "pending");
        }
        for _ in 0..3 {
            let (id, _) = queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap();
            queue.complete(id).await.unwrap();
        }
        let (id, _) = queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(id, stop_a);
        queue.complete(id).await.unwrap();

        // A start waits behind the stop of the same agent: the stop runs
        // first with a fresh heartbeat, then the start goes.
        let b = minty_seal(22);
        let stop_b = queue.submit(stop(b, now + 180)).await.unwrap();
        age(&pool, stop_b, 10).await;
        let claimed_stop = queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .unwrap()
            .0;
        let start_b = queue.submit(start(b, now + 180)).await.unwrap();
        assert!(
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .is_none(),
            "a start of the same agent waits until the stop is done"
        );
        queue.complete(claimed_stop).await.unwrap();
        assert_eq!(
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            start_b
        );

        // A running job without a sign of life for 61 s no longer blocks;
        // 59 s still does.
        let c = minty_seal(23);
        let stop_c = queue.submit(stop(c, now + 180)).await.unwrap();
        age(&pool, stop_c, 10).await;
        let claimed_c = queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .unwrap()
            .0;
        sqlx::query("UPDATE jobs SET heartbeat_at = now() - interval '61 seconds' WHERE id=$1")
            .bind(claimed_c)
            .execute(&pool)
            .await
            .unwrap();
        let start_c = queue.submit(start(c, now + 180)).await.unwrap();
        assert_eq!(
            queue
                .claim_next("worker-test", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            start_c
        );
        let d = minty_seal(24);
        let stop_d = queue.submit(stop(d, now + 180)).await.unwrap();
        age(&pool, stop_d, 10).await;
        let claimed_d = queue
            .claim_next("worker-test", Lane::Stops)
            .await
            .unwrap()
            .unwrap()
            .0;
        sqlx::query("UPDATE jobs SET heartbeat_at = now() - interval '59 seconds' WHERE id=$1")
            .bind(claimed_d)
            .execute(&pool)
            .await
            .unwrap();
        let start_d = queue.submit(start(d, now + 180)).await.unwrap();
        assert!(queue
            .claim_next("worker-test", Lane::Others)
            .await
            .unwrap()
            .is_none());

        // A waiting job that has run out blocks nothing.
        let e = minty_seal(25);
        let spent_start = queue.submit(start(e, now + 10)).await.unwrap();
        age(&pool, spent_start, 50).await;
        let stop_e = queue.submit(stop(e, now + 180)).await.unwrap();
        age(&pool, stop_e, 5).await;
        assert_eq!(
            queue
                .claim_next("worker-test", Lane::Stops)
                .await
                .unwrap()
                .unwrap()
                .0,
            stop_e
        );

        let all: Vec<JobId> = [
            start_a,
            resume,
            deploy,
            teardown,
            clone,
            deploy_kind,
            stop_a,
            start_b,
        ]
        .into_iter()
        .chain([
            claimed_stop,
            start_c,
            claimed_c,
            start_d,
            claimed_d,
            spent_start,
            stop_e,
        ])
        .collect();
        sqlx::query("DELETE FROM jobs WHERE id = ANY($1)")
            .bind(all)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_a_claim_sees_what_the_claim_before_it_took() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let seal = minty_seal(80);
        let older = queue.submit(start(seal, now + 180)).await.unwrap();
        age(&pool, older, 5).await;
        let younger = queue.submit(recreate(seal, now + 180)).await.unwrap();
        // Another worker is in the middle of taking the younger one, which it
        // saw first.
        let mut other = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('jobs/claim', 0))")
            .execute(&mut *other)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE jobs SET status='running', picked_at=now(), heartbeat_at=now() WHERE id=$1",
        )
        .bind(younger)
        .execute(&mut *other)
        .await
        .unwrap();
        let mine = tokio::spawn({
            let queue = queue.clone();
            async move { queue.claim_next("worker-b", Lane::Others).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !mine.is_finished(),
            "a claim did not wait for the one before it"
        );
        other.commit().await.unwrap();
        assert!(
            mine.await.unwrap().unwrap().is_none(),
            "two jobs of one agent at once"
        );
        sqlx::query("DELETE FROM jobs")
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_a_stop_leaves_a_start_that_was_asked_for_after_it() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let seal = minty_seal(81);
        let before = queue.submit(start(seal, now + 180)).await.unwrap();
        let after = queue.submit(recreate(seal, now + 180)).await.unwrap();
        // It became visible while the stop's transaction was open already.
        age(&pool, after, -5).await;
        let stopping = queue.submit(stop(seal, now + 180)).await.unwrap();
        assert_eq!(row(&pool, before).await.0, "failed");
        assert_eq!(row(&pool, after).await.0, "pending");
        assert_eq!(
            queue
                .claim_next("worker-a", Lane::Stops)
                .await
                .unwrap()
                .unwrap()
                .0,
            stopping
        );
        sqlx::query("DELETE FROM jobs")
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_a_stop_leaves_what_runs_and_is_taken_by_its_lane_alone() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let seal = minty_seal(78);
        let running = queue.submit(start(seal, now + 180)).await.unwrap();
        assert_eq!(
            queue
                .claim_next("worker-a", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            running
        );
        let waiting = queue.submit(stop(seal, now + 180)).await.unwrap();
        assert_eq!(
            row(&pool, running).await.0,
            "running",
            "a stop voids what waits, not what runs"
        );
        queue.complete(running).await.unwrap();
        assert!(queue
            .claim_next("worker-a", Lane::Others)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            queue
                .claim_next("worker-a", Lane::Stops)
                .await
                .unwrap()
                .unwrap()
                .0,
            waiting
        );
        // A row written before the column `kind` existed is not lost.
        let old = queue
            .submit(start(minty_seal(79), now + 180))
            .await
            .unwrap();
        sqlx::query("UPDATE jobs SET kind = NULL, seal_id = NULL WHERE id=$1")
            .bind(old)
            .execute(&pool)
            .await
            .unwrap();
        assert!(queue
            .claim_next("worker-a", Lane::Stops)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            queue
                .claim_next("worker-a", Lane::Others)
                .await
                .unwrap()
                .unwrap()
                .0,
            old
        );
        sqlx::query("DELETE FROM jobs")
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_an_older_job_waits_for_a_younger_one_that_runs() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let seal = minty_seal(77);
        for (older, lane, younger, its_lane) in [
            (
                start(seal, now + 180),
                Lane::Others,
                stop(seal, now + 180),
                Lane::Stops,
            ),
            (
                stop(seal, now + 180),
                Lane::Stops,
                start(seal, now + 180),
                Lane::Others,
            ),
            (
                recreate(seal, now + 180),
                Lane::Others,
                start(seal, now + 180),
                Lane::Others,
            ),
        ] {
            sqlx::query("DELETE FROM jobs")
                .execute(&pool)
                .await
                .unwrap();
            // The younger one is visible first and taken.
            let running = queue.submit(younger).await.unwrap();
            let (taken, _) = queue
                .claim_next("worker-a", its_lane)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(taken, running);
            let waiting = queue.submit(older).await.unwrap();
            age(&pool, waiting, 5).await;
            assert!(
                queue.claim_next("worker-b", lane).await.unwrap().is_none(),
                "two jobs of one agent at once"
            );
            // Without a sign of life for a minute it no longer holds anybody up.
            sqlx::query("UPDATE jobs SET heartbeat_at = now() - interval '61 seconds', picked_at = now() - interval '61 seconds' WHERE id=$1")
                .bind(running)
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(
                queue.claim_next("worker-b", lane).await.unwrap().unwrap().0,
                waiting
            );
        }
        sqlx::query("DELETE FROM jobs")
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_concurrent_claims_never_take_two_jobs_of_one_agent() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();
        let mut submitted = Vec::new();
        for i in 0..10u8 {
            let seal = minty_seal(40 + i);
            let older = queue.submit(start(seal, now + 180)).await.unwrap();
            let newer = queue.submit(stop(seal, now + 180)).await.unwrap();
            age(&pool, older, 20).await;
            age(&pool, newer, 10).await;
            submitted.push((seal, older, newer));
        }

        let mut claims = Vec::new();
        for _ in 0..10 {
            let stops = queue.clone();
            claims.push(tokio::spawn(async move {
                stops.claim_next("worker-bust", Lane::Stops).await
            }));
            let others = queue.clone();
            claims.push(tokio::spawn(async move {
                others.claim_next("worker-bust", Lane::Others).await
            }));
        }
        let mut seen: std::collections::HashMap<B256, usize> = std::collections::HashMap::new();
        for claimed in claims {
            if let Some((_, payload)) = claimed.await.unwrap().unwrap() {
                *seen.entry(payload.seal_id()).or_insert(0) += 1;
            }
        }
        assert!(
            seen.values().all(|n| *n == 1),
            "one agent must never be run twice at once: {seen:?}"
        );

        sqlx::query("DELETE FROM jobs WHERE seal_id = ANY($1)")
            .bind(
                submitted
                    .iter()
                    .map(|(seal, _, _)| seal.as_slice().to_vec())
                    .collect::<Vec<_>>(),
            )
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_reap_knows_when_a_later_job_of_the_agent_takes_over() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();

        let a = minty_seal(70);
        let spent = queue.submit(stop(a, now + 10)).await.unwrap();
        age(&pool, spent, 100).await;
        let later_pending = queue
            .submit(JobPayload::SandboxTeardown {
                seal_id: a,
                expected_sandbox_id: None,
            })
            .await
            .unwrap();
        let reaped = queue.reap(300).await.unwrap();
        let mine: Vec<_> = reaped.iter().filter(|r| r.id == spent).collect();
        assert_eq!(mine.len(), 1);
        assert!(
            mine[0].followed,
            "a later waiting job of the same agent tells, so the dropped one stays silent"
        );

        let b = minty_seal(71);
        let spent_b = queue.submit(stop(b, now + 10)).await.unwrap();
        age(&pool, spent_b, 100).await;
        let later_done = queue
            .submit(JobPayload::SandboxTeardown {
                seal_id: b,
                expected_sandbox_id: None,
            })
            .await
            .unwrap();
        sqlx::query("UPDATE jobs SET status='done', completed_at=now(), payload=NULL WHERE id=$1")
            .bind(later_done)
            .execute(&pool)
            .await
            .unwrap();
        let reaped = queue.reap(300).await.unwrap();
        let mine: Vec<_> = reaped.iter().filter(|r| r.id == spent_b).collect();
        assert_eq!(mine.len(), 1);
        assert!(mine[0].followed, "a later done job tells as well");

        let c = minty_seal(72);
        let spent_c = queue.submit(stop(c, now + 10)).await.unwrap();
        age(&pool, spent_c, 100).await;
        let later_failed = queue
            .submit(JobPayload::SandboxTeardown {
                seal_id: c,
                expected_sandbox_id: None,
            })
            .await
            .unwrap();
        sqlx::query(
            "UPDATE jobs SET status='failed', completed_at=now(), payload=NULL WHERE id=$1",
        )
        .bind(later_failed)
        .execute(&pool)
        .await
        .unwrap();
        let reaped = queue.reap(300).await.unwrap();
        let mine: Vec<_> = reaped.iter().filter(|r| r.id == spent_c).collect();
        assert_eq!(mine.len(), 1);
        assert!(
            !mine[0].followed,
            "a later failed job told nobody; the dropped one must speak"
        );

        sqlx::query("DELETE FROM jobs WHERE seal_id = ANY($1)")
            .bind(
                [a, b, c]
                    .iter()
                    .map(|seal| seal.as_slice().to_vec())
                    .collect::<Vec<_>>(),
            )
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
    async fn postgres_job_queue_claims_a_thousand_open_jobs_quickly() {
        let (queue, pool) = queue().await;
        let now = chrono::Utc::now().timestamp();

        let mut ids = Vec::new();
        for i in 0..1000 {
            let seal = minty_seal(1 + (i % 40) as u8);
            let payload = if i % 2 == 0 {
                stop(seal, now + 180)
            } else {
                start(seal, now + 180)
            };
            ids.push(queue.submit(payload).await.unwrap());
            age(&pool, ids[i], 1000 - (i as i64) / 2).await;
        }
        for i in 0..200 {
            let id = queue.submit(stop(minty_seal(0), now + 180)).await.unwrap();
            sqlx::query(
                "UPDATE jobs SET status='done', completed_at=now(), payload=NULL WHERE id=$1",
            )
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
            ids.push(id);
        }

        for lane in [Lane::Stops, Lane::Others] {
            let mut fastest = std::time::Duration::MAX;
            for _ in 0..5 {
                let before = std::time::Instant::now();
                let claimed = queue.claim_next("worker-speed", lane).await.unwrap();
                fastest = fastest.min(before.elapsed());
                assert!(claimed.is_some());
            }
            assert!(
                fastest < std::time::Duration::from_millis(20),
                "the fastest of five claims took {fastest:?} over an open queue"
            );
            let lane = match lane {
                Lane::Stops => "stops",
                Lane::Others => "others",
            };
            let plan: Vec<String> = sqlx::query_scalar(&format!("EXPLAIN (COSTS OFF) {CLAIM_SQL}"))
                .bind("worker-speed")
                .bind(EXPIRY_MARGIN_SECS)
                .bind(lane)
                .fetch_all(&pool)
                .await
                .unwrap();
            let plan = plan.join("\n");
            assert!(
                plan.contains("idx_jobs_open_agents"),
                "the claim must probe one agent's open jobs, not the queue: {plan}"
            );
        }

        sqlx::query("DELETE FROM jobs WHERE id = ANY($1)")
            .bind(ids)
            .execute(&pool)
            .await
            .unwrap();
    }
}
