//! Once an hour one worker looks at who pays for the agents' storage
//! (`AgentStorage::tend`).

use attestor_shared::agent_storage::AgentStorage;
use attestor_shared::repo;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

pub fn spawn(storage: Arc<dyn AgentStorage>, pool: PgPool) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(3600));
        loop {
            every.tick().await;
            let lock = match repo::try_session_lock(&pool, repo::STORAGE_TEND_LOCK_ID).await {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    tracing::debug!("storage: another worker looks at the cards");
                    continue;
                }
                Err(error) => {
                    tracing::warn!(%error, "storage: lock not taken; the cards are read next time");
                    continue;
                }
            };
            let run = storage.tend().await;
            lock.release().await;
            match run {
                Ok(tended) if tended.failed > 0 => tracing::warn!(
                    agents = tended.agents,
                    failed = tended.failed,
                    "storage: not every card could be read"
                ),
                Ok(tended) => {
                    tracing::debug!(agents = tended.agents, "storage: the cards are read")
                }
                Err(error) => tracing::error!(%error, "storage: the cards could not be read"),
            }
        }
    });
}
