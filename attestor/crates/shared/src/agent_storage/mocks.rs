//! For tests of what asks [`AgentStorage`]: it answers what it was told to and
//! remembers who asked.

use super::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageCall {
    Look(SealId, Address),
    Open(SealId, String, Address),
    Accept(SealId, Address, String),
    Ready(SealId, Address),
    BootKeys(SealId),
    ReadKeys { source: SealId, reader: SealId },
    Listed(Vec<(SealId, Address)>),
}

pub struct MockAgentStorage {
    pub view: Mutex<StorageView>,
    pub boot: Mutex<Option<StorageKeys>>,
    pub read: Mutex<Vec<AccountKey>>,
    pub list: Mutex<HashMap<SealId, ListedStorage>>,
    refusals: Mutex<HashMap<&'static str, StorageError>>,
    takes: Mutex<HashMap<&'static str, Duration>>,
    calls: Mutex<Vec<StorageCall>>,
}

impl MockAgentStorage {
    /// Agents that store as before.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            view: Mutex::new(StorageView {
                account: None,
                state: CardStanding::None,
                cap_micros: None,
                used_micros: None,
                bytes: None,
                paid_until: None,
                kept_until: None,
                offers: Some(Vec::new()),
                needed: false,
            }),
            boot: Default::default(),
            read: Default::default(),
            list: Default::default(),
            refusals: Default::default(),
            takes: Default::default(),
            calls: Default::default(),
        })
    }

    /// Answers every `op` (`look`, `open`, `accept`, `ready`, `boot_keys`,
    /// `read_keys`, `listed`) with this.
    pub fn refuse(&self, op: &'static str, error: StorageError) {
        self.refusals.lock().unwrap().insert(op, error);
    }

    pub fn slow_down(&self, op: &'static str, takes: Duration) {
        self.takes.lock().unwrap().insert(op, takes);
    }

    pub fn calls(&self) -> Vec<StorageCall> {
        self.calls.lock().unwrap().clone()
    }

    async fn take(&self, op: &'static str, call: StorageCall) -> Result<(), StorageError> {
        self.calls.lock().unwrap().push(call);
        let takes = self.takes.lock().unwrap().get(op).copied();
        if let Some(takes) = takes {
            tokio::time::sleep(takes).await;
        }
        match self.refusals.lock().unwrap().get(op) {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl AgentStorage for MockAgentStorage {
    async fn look(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError> {
        self.take("look", StorageCall::Look(agent, owner)).await?;
        Ok(self.view.lock().unwrap().clone())
    }

    async fn open(
        &self,
        agent: SealId,
        name: &str,
        owner: Address,
    ) -> Result<StorageView, StorageError> {
        self.take("open", StorageCall::Open(agent, name.into(), owner))
            .await?;
        Ok(self.view.lock().unwrap().clone())
    }

    async fn accept(
        &self,
        agent: SealId,
        owner: Address,
        offer: &str,
    ) -> Result<StorageView, StorageError> {
        self.take("accept", StorageCall::Accept(agent, owner, offer.into()))
            .await?;
        Ok(self.view.lock().unwrap().clone())
    }

    async fn ready(&self, agent: SealId, owner: Address) -> Result<(), StorageError> {
        self.take("ready", StorageCall::Ready(agent, owner)).await
    }

    async fn boot_keys(&self, agent: SealId) -> Result<Option<StorageKeys>, StorageError> {
        self.take("boot_keys", StorageCall::BootKeys(agent)).await?;
        Ok(self.boot.lock().unwrap().clone())
    }

    async fn read_keys(
        &self,
        source: SealId,
        reader: SealId,
    ) -> Result<Vec<AccountKey>, StorageError> {
        self.take("read_keys", StorageCall::ReadKeys { source, reader })
            .await?;
        Ok(self.read.lock().unwrap().clone())
    }

    async fn listed(
        &self,
        agents: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError> {
        self.take("listed", StorageCall::Listed(agents.to_vec()))
            .await?;
        Ok(self.list.lock().unwrap().clone())
    }
}
