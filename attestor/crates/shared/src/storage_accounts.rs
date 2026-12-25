//! Who pays for an agent's storage ([`crate::agent_storage`]): the rules over
//! the account service, with two tables of their own.

use crate::agent_storage::{AgentFiles, AgentStorage, NoStorage};
use crate::config::Config;
use crate::kms::KmsClient;
use sqlx::PgPool;
use std::sync::Arc;

mod checks;
mod rows;
mod settle;
#[cfg(test)]
mod tests;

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
    _kms: Arc<dyn KmsClient>,
    _pool: &PgPool,
    _files: Arc<dyn AgentFiles>,
) -> anyhow::Result<Arc<dyn AgentStorage>> {
    anyhow::ensure!(
        cfg.storage_accounts.is_none(),
        "this build cannot buy storage from 0G accounts"
    );
    Ok(Arc::new(NoStorage))
}
