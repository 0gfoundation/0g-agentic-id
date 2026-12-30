//! Who pays for an agent's storage ([`crate::agent_storage`]): the rules over
//! the account service, with two tables of their own.

use crate::account_service::AccountService;
use crate::agent_storage::{AgentFiles, AgentOwners, AgentStorage};
use crate::config::Config;
use crate::kms::KmsClient;
use crate::storage_accounts::rows::StorageStore;
use alloy::primitives::Address;
use sqlx::PgPool;
use std::sync::Arc;

mod ahead;
mod checks;
mod clean;
mod rows;
mod settle;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod ahead_tests;
#[cfg(test)]
mod clean_tests;
#[cfg(test)]
mod owner_tests;
#[cfg(test)]
mod rule_tests;
#[cfg(test)]
mod review_tests;
#[cfg(test)]
mod edge_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod saves_tests;

pub use checks::AccountStorage;

/// Every limit in one place, so a test can shorten each. The work under a
/// turn ends before the turn does.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Reading a page for `look` or a start: 5 s.
    pub page: std::time::Duration,
    /// Making something: the whole request, 30 s.
    pub request: std::time::Duration,
    /// A turn, 45 s. The request under it ends first.
    pub turn: std::time::Duration,
    pub start: std::time::Duration,
    /// A key that the storage service does not serve is asked again for this
    /// long, 3 s: a card taken, an amount raised or money paid in shows there
    /// a moment later.
    pub not_served: std::time::Duration,
    pub card_again: std::time::Duration,
    pub card_again_after_ms: i64,
    /// An agent whose card is not `active` is looked at again after this.
    pub not_active_after: i64,
    /// An agent whose card is `active` is looked at again after this.
    pub seen_after: i64,
    /// How many agents one pass of `tend` takes, at most.
    pub batch: usize,
    /// How many agents one pass of `tend` has in hand at once.
    pub chunk: usize,
    /// After this many agents in a row without an answer the pass ends.
    pub away_after: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            page: std::time::Duration::from_secs(5),
            request: std::time::Duration::from_secs(30),
            turn: std::time::Duration::from_secs(45),
            start: std::time::Duration::from_secs(10),
            not_served: std::time::Duration::from_secs(3),
            card_again: std::time::Duration::from_secs(3),
            card_again_after_ms: 60_000,
            not_active_after: 50 * 60,
            seen_after: 23 * 3600,
            batch: 1000,
            chunk: 4,
            away_after: 20,
        }
    }
}

/// What both programs ask. Without the settings of
/// `Config::storage_accounts` every agent stores as before, except those whose
/// data is on the new storage already: they do not start until the settings
/// are back.
pub async fn from_config(
    cfg: &Config,
    kms: Arc<dyn KmsClient>,
    pool: &PgPool,
    files: Arc<dyn AgentFiles>,
    owners: Arc<dyn AgentOwners>,
) -> anyhow::Result<Arc<dyn AgentStorage>> {
    let service = match crate::account_service_http::from_config(cfg, kms.as_ref()).await {
        Ok(service) => service,
        Err(_) if cfg.storage_accounts.is_none() => None,
        Err(error) => return Err(error),
    };
    if let Some(service) = service.clone() {
        tokio::spawn(async move { service.keep_ready().await });
    }
    build(
        cfg.storage_accounts.clone(),
        cfg.chain_id,
        cfg.agentic_id_addr,
        service,
        kms,
        rows::PostgresStorageStore::new(pool.clone()),
        files,
        owners,
    )
    .await
}

/// The one store for every process, with or without the settings: without
/// them every owner-facing answer is off, and a start or a boot goes by where
/// the agent's files lie.
pub(crate) async fn build(
    settings: Option<crate::config::StorageAccounts>,
    chain_id: u64,
    contract: Address,
    service: Option<Arc<dyn AccountService>>,
    kms: Arc<dyn KmsClient>,
    store: Arc<dyn StorageStore>,
    files: Arc<dyn AgentFiles>,
    owners: Arc<dyn AgentOwners>,
) -> anyhow::Result<Arc<dyn AgentStorage>> {
    Ok(AccountStorage::over(
        settings, chain_id, contract, store, service, kms, files, owners,
    ))
}
