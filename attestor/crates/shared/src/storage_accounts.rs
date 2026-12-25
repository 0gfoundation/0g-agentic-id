//! Who pays for an agent's storage ([`crate::agent_storage`]): the rules over
//! the account service, with two tables of their own.

use crate::agent_storage::{AgentFiles, AgentStorage, NoStorage};
use crate::config::Config;
use crate::kms::KmsClient;
use sqlx::PgPool;
use std::sync::Arc;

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
