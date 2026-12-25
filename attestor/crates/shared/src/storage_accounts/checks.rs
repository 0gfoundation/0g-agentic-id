//! What the routes, a boot and a merge ask for, against the store.

use super::rows::{StorageRow, StorageStore};
use super::settle;
use super::Limits;
use crate::account_service::AccountService;
use crate::agent_storage::{AgentFiles, AgentStorage};
use crate::config::StorageAccounts;
use crate::kms::KmsClient;
use crate::agent_storage::{
    CardStanding, ListedStorage, OwnAccount, StorageAccess, StorageError, StorageView, Tended,
};
use crate::types::SealId;
use alloy::primitives::Address;
use std::collections::HashMap;
use std::sync::Arc;

/// The rules over the account service, with their two tables. Without a
/// service every owner-facing answer is off; a start still decides from the
/// row alone.
pub struct AccountStorage {
    pub(crate) settings: Option<StorageAccounts>,
    pub(crate) store: Arc<dyn StorageStore>,
    pub(crate) service: Option<Arc<dyn AccountService>>,
    pub(crate) kms: Arc<dyn KmsClient>,
    pub(crate) files: Arc<dyn AgentFiles>,
    pub(crate) limits: Limits,
    pub(crate) chain_id: u64,
    pub(crate) contract: Address,
    pub(crate) now: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl AccountStorage {
    pub fn over(
        settings: Option<StorageAccounts>,
        chain_id: u64,
        contract: Address,
        store: Arc<dyn StorageStore>,
        service: Option<Arc<dyn AccountService>>,
        kms: Arc<dyn KmsClient>,
        files: Arc<dyn AgentFiles>,
    ) -> Arc<Self> {
        Arc::new(Self {
            settings,
            store,
            service,
            kms,
            files,
            limits: Limits::default(),
            chain_id,
            contract,
            now: Box::new(|| chrono::Utc::now().timestamp()),
        })
    }

    /// The clock the money window and the guest keys go by.
    pub fn with_limits(mut self: Arc<Self>, limits: Limits) -> Arc<Self> {
        Arc::get_mut(&mut self).expect("one holder").limits = limits;
        self
    }

    pub fn with_clock(mut self: Arc<Self>, now: impl Fn() -> i64 + Send + Sync + 'static) -> Arc<Self> {
        Arc::get_mut(&mut self).expect("one holder").now = Box::new(now);
        self
    }
}

#[async_trait::async_trait]
impl AgentStorage for AccountStorage {
    async fn own_account(&self, _agent: SealId) -> Result<Option<OwnAccount>, StorageError> {
        Ok(None)
    }

    async fn look(&self, _agent: SealId, _owner: Address) -> Result<StorageView, StorageError> {
        Ok(StorageView {
            account: None,
            state: CardStanding::None,
            cap_micros: None,
            used_micros: None,
            held_bytes: None,
            max_bytes: None,
            paid_until: None,
            kept_until: None,
            offers: None,
            needed: None,
        })
    }

    async fn open(&self, _agent: SealId, _owner: Address) -> Result<StorageView, StorageError> {
        Err(StorageError::Off)
    }

    async fn accept(
        &self,
        _agent: SealId,
        _owner: Address,
        _offer: &str,
        _wallet_signed: bool,
    ) -> Result<StorageView, StorageError> {
        Err(StorageError::Off)
    }

    async fn ready(&self, _agent: SealId, _owner: Address) -> Result<(), StorageError> {
        Ok(())
    }

    async fn for_boot(
        &self,
        _agent: SealId,
        _owner: Address,
    ) -> Result<Option<StorageAccess>, StorageError> {
        Ok(None)
    }

    async fn for_merge(
        &self,
        _source: SealId,
        _reader: SealId,
    ) -> Result<Option<StorageAccess>, StorageError> {
        Ok(None)
    }

    async fn listed(
        &self,
        _agents: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError> {
        Ok(HashMap::new())
    }

    async fn send_notices_code(&self, _address: &str) -> Result<(), StorageError> {
        Err(StorageError::Off)
    }

    async fn bind_notices(&self, _address: &str, _code: &str) -> Result<(), StorageError> {
        Err(StorageError::Off)
    }

    async fn tend(&self) -> Result<Tended, StorageError> {
        Ok(Tended::default())
    }
}
