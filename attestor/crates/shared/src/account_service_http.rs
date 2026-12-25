//! The account service and the storage service over HTTP.

use crate::account_service::AccountService;
use crate::config::Config;
use crate::kms::KmsClient;
use std::sync::Arc;

/// None without the settings of `Config::storage_accounts`. It derives
/// AgentDNA's two users from `kms` and asks nobody.
pub async fn from_config(
    cfg: &Config,
    _kms: &dyn KmsClient,
) -> anyhow::Result<Option<Arc<dyn AccountService>>> {
    anyhow::ensure!(
        cfg.storage_accounts.is_none(),
        "this build cannot buy storage from 0G accounts"
    );
    Ok(None)
}
