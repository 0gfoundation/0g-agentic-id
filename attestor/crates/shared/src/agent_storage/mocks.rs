//! For tests of what asks [`AgentStorage`]: it answers what it was told to and
//! remembers who asked.

use super::*;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageCall {
    OwnAccount(SealId),
    ReadTheCardAgain(SealId),
    Look(SealId, Address),
    Open(SealId, Address),
    Accept {
        agent: SealId,
        owner: Address,
        offer: String,
        wallet_signed: bool,
    },
    Ready(SealId, Address),
    ReadyToResume(SealId, Address),
    ForBoot(SealId, Address),
    ReadAhead(SealId, Vec<B256>),
    OfferFiles(SealId, Vec<B256>),
    ForMerge {
        source: SealId,
        reader: SealId,
    },
    Listed(Vec<(SealId, Address)>),
    CleanUpKey(SealId),
    DeleteFile(String, B256),
    SendNoticesCode(String),
    BindNotices(String, String),
    Tend,
}

pub struct MockAgentStorage {
    pub own: Mutex<Option<OwnAccount>>,
    pub raised_to: Mutex<Option<u64>>,
    pub view: Mutex<StorageView>,
    pub boot: Mutex<Option<StorageAccess>>,
    pub merge: Mutex<Option<StorageAccess>>,
    pub list: Mutex<HashMap<SealId, ListedStorage>>,
    /// The agents that have something to delete with, and in which account.
    pub cleaners: Mutex<HashMap<SealId, CleanUpKey>>,
    /// The word with which the storage service serves an account no more.
    pub not_served: Mutex<HashMap<String, String>>,
    /// The files whose deletion is never answered.
    pub silent: Mutex<HashSet<B256>>,
    pub ahead: Mutex<HashMap<SealId, Vec<FileAhead>>>,
    refusals: Mutex<HashMap<&'static str, StorageError>>,
    takes: Mutex<HashMap<&'static str, Duration>>,
    calls: Mutex<Vec<StorageCall>>,
}

impl MockAgentStorage {
    /// Agents that store as before.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            own: Default::default(),
            raised_to: Default::default(),
            view: Mutex::new(StorageView {
                account: None,
                state: CardStanding::None,
                cap_micros: None,
                used_micros: None,
                held_bytes: None,
                max_bytes: None,
                paid_until: None,
                kept_until: None,
                offers: Some(Vec::new()),
                needed: Some(false),
            }),
            boot: Default::default(),
            merge: Default::default(),
            list: Default::default(),
            cleaners: Default::default(),
            not_served: Default::default(),
            silent: Default::default(),
            ahead: Default::default(),
            refusals: Default::default(),
            takes: Default::default(),
            calls: Default::default(),
        })
    }

    /// Answers every `op` with this. An op is called like the method.
    pub fn refuse(&self, op: &'static str, error: StorageError) {
        self.refusals.lock().unwrap().insert(op, error);
    }

    pub fn allow(&self, op: &'static str) {
        self.refusals.lock().unwrap().remove(op);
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
    async fn own_account(&self, agent: SealId) -> Result<Option<OwnAccount>, StorageError> {
        self.take("own_account", StorageCall::OwnAccount(agent))
            .await?;
        Ok(self.own.lock().unwrap().clone())
    }

    async fn read_the_card_again(&self, agent: SealId) {
        let _ = self
            .take("read_the_card_again", StorageCall::ReadTheCardAgain(agent))
            .await;
        let most = *self.raised_to.lock().unwrap();
        if let (Some(own), Some(most)) = (self.own.lock().unwrap().as_mut(), most) {
            own.max_bytes = most;
        }
    }

    async fn look(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError> {
        self.take("look", StorageCall::Look(agent, owner)).await?;
        Ok(self.view.lock().unwrap().clone())
    }

    async fn open(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError> {
        self.take("open", StorageCall::Open(agent, owner)).await?;
        Ok(self.view.lock().unwrap().clone())
    }

    async fn accept(
        &self,
        agent: SealId,
        owner: Address,
        offer: &str,
        wallet_signed: bool,
    ) -> Result<StorageView, StorageError> {
        let call = StorageCall::Accept {
            agent,
            owner,
            offer: offer.into(),
            wallet_signed,
        };
        self.take("accept", call).await?;
        Ok(self.view.lock().unwrap().clone())
    }

    async fn ready(&self, agent: SealId, owner: Address) -> Result<(), StorageError> {
        self.take("ready", StorageCall::Ready(agent, owner)).await
    }

    async fn ready_to_resume(&self, agent: SealId, owner: Address) -> Result<(), StorageError> {
        self.take("ready_to_resume", StorageCall::ReadyToResume(agent, owner))
            .await
    }

    fn read_ahead(&self, agent: SealId, access: &StorageAccess) -> bool {
        let hashes: Vec<B256> = access.files.iter().map(|f| f.hash).collect();
        let any = !hashes.is_empty();
        self.calls
            .lock()
            .unwrap()
            .push(StorageCall::ReadAhead(agent, hashes));
        any
    }

    fn offer_files(&self, agent: SealId, access: &StorageAccess) -> bool {
        let hashes: Vec<B256> = access.files.iter().map(|f| f.hash).collect();
        let any = !hashes.is_empty();
        self.calls
            .lock()
            .unwrap()
            .push(StorageCall::OfferFiles(agent, hashes));
        any
    }

    fn files_ahead(&self, agent: SealId) -> Option<BoxStream<'static, FileAhead>> {
        let files = self.ahead.lock().unwrap().remove(&agent)?;
        Some(Box::pin(futures::stream::iter(files)))
    }

    async fn for_boot(
        &self,
        agent: SealId,
        owner: Address,
    ) -> Result<Option<StorageAccess>, StorageError> {
        self.take("for_boot", StorageCall::ForBoot(agent, owner))
            .await?;
        Ok(self.boot.lock().unwrap().clone())
    }

    async fn for_merge(
        &self,
        source: SealId,
        reader: SealId,
    ) -> Result<Option<StorageAccess>, StorageError> {
        self.take("for_merge", StorageCall::ForMerge { source, reader })
            .await?;
        Ok(self.merge.lock().unwrap().clone())
    }

    async fn listed(
        &self,
        agents: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError> {
        self.take("listed", StorageCall::Listed(agents.to_vec()))
            .await?;
        let mut list = self.list.lock().unwrap().clone();
        list.retain(|agent, _| agents.iter().any(|(asked, _)| asked == agent));
        Ok(list)
    }

    async fn clean_up_key(&self, agent: SealId) -> Result<Option<CleanUpKey>, StorageError> {
        self.take("clean_up_key", StorageCall::CleanUpKey(agent))
            .await?;
        Ok(self.cleaners.lock().unwrap().get(&agent).cloned())
    }

    async fn delete_file(&self, key: &CleanUpKey, hash: B256) -> Result<Deletion, StorageError> {
        let call = StorageCall::DeleteFile(key.account.clone(), hash);
        self.take("delete_file", call).await?;
        if self.silent.lock().unwrap().contains(&hash) {
            return Err(StorageError::Unavailable("no answer".into()));
        }
        let word = self.not_served.lock().unwrap().get(&key.account).cloned();
        Ok(word.map_or(Deletion::Gone, Deletion::NotServed))
    }

    async fn send_notices_code(&self, address: &str) -> Result<(), StorageError> {
        self.take(
            "send_notices_code",
            StorageCall::SendNoticesCode(address.into()),
        )
        .await
    }

    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), StorageError> {
        let call = StorageCall::BindNotices(address.into(), code.into());
        self.take("bind_notices", call).await
    }

    async fn tend(&self) -> Result<Tended, StorageError> {
        self.take("tend", StorageCall::Tend).await?;
        Ok(Tended::default())
    }
}

/// What the commits say, as a test puts it.
#[derive(Default)]
pub struct MockAgentFiles {
    pub files: Mutex<HashMap<SealId, Vec<AgentFile>>>,
    pub held: Mutex<HashMap<String, u64>>,
    /// It cannot say.
    pub broken: Mutex<bool>,
    pub takes: Mutex<Duration>,
}

impl MockAgentFiles {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// The agent's newest commit names one file in each of these accounts.
    pub fn stores_in(&self, agent: SealId, accounts: &[&str]) {
        let files = accounts
            .iter()
            .enumerate()
            .map(|(i, account)| AgentFile {
                account: account.to_string(),
                hash: B256::with_last_byte(i as u8 + 1),
                size: 5_000_000,
            })
            .collect();
        self.files.lock().unwrap().insert(agent, files);
    }

    fn say(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!*self.broken.lock().unwrap(), "the list is not the chain's");
        Ok(())
    }
}

#[async_trait]
impl AgentFiles for MockAgentFiles {
    async fn current_files(&self, agent: SealId) -> anyhow::Result<Vec<AgentFile>> {
        let takes = *self.takes.lock().unwrap();
        if !takes.is_zero() {
            tokio::time::sleep(takes).await;
        }
        self.say()?;
        let files = self.files.lock().unwrap();
        Ok(files.get(&agent).cloned().unwrap_or_default())
    }

    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64> {
        self.say()?;
        Ok(self
            .held
            .lock()
            .unwrap()
            .get(account)
            .copied()
            .unwrap_or_default())
    }
}

/// Whom each agent belongs to, as the test says.
#[derive(Default)]
pub struct MockAgentOwners {
    /// Whoever is not named in `owners` belongs to this one.
    pub anyone: Option<Address>,
    pub owners: Mutex<HashMap<SealId, Address>>,
    /// While it is set nobody can say whom an agent belongs to.
    pub down: std::sync::atomic::AtomicBool,
    pub asked: Mutex<Vec<SealId>>,
}

impl MockAgentOwners {
    pub fn new(owners: impl IntoIterator<Item = (SealId, Address)>) -> Arc<Self> {
        let mock = Self::default();
        *mock.owners.lock().unwrap() = owners.into_iter().collect();
        Arc::new(mock)
    }

    pub fn all(owner: Address) -> Arc<Self> {
        Arc::new(Self {
            anyone: Some(owner),
            ..Self::default()
        })
    }

    pub fn sold(&self, agent: SealId, to: Address) {
        self.owners.lock().unwrap().insert(agent, to);
    }
}

#[async_trait]
impl AgentOwners for MockAgentOwners {
    async fn owner_now(&self, agent: SealId) -> anyhow::Result<Option<Address>> {
        self.asked.lock().unwrap().push(agent);
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            anyhow::bail!("the chain cannot be read");
        }
        let named = self.owners.lock().unwrap().get(&agent).copied();
        Ok(named.or(self.anyone))
    }
}
