//! An agent's storage, paid with a card from somebody's 0G account: what the
//! routes, a boot and a merge ask for.
//!
//! An agent has a storage account of its own ([`crate::account_service`]).
//! Its data decides where it stands: once its entries on chain name a file on
//! the new storage it is there for good, and from then on every start needs a
//! live card that its present owner brought. A card alone only
//! invites the agent to move at its next boot. Whoever has neither is asked
//! for nothing.

pub use crate::account_service::{Deletion, StoredFile};
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use async_trait::async_trait;
use futures::stream::BoxStream;
use serde::Serialize;
use std::collections::HashMap;

/// Where an agent stands with whoever pays for its storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CardStanding {
    /// No card and no offer.
    None,
    /// Somebody offers one, the owner has not taken it.
    Waiting,
    Active,
    /// A card pays, but a former owner brought it. It starts nothing.
    Other,
    /// Its giver ended it, or has run out of money. It pays for what is stored
    /// until `paid_until` and for nothing else: nothing can be read or
    /// written.
    Ending,
    /// Nobody pays. What is stored is kept until `kept_until`.
    Unpaid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub id: String,
    /// The 0G account that offers it.
    pub sponsor_id: String,
    pub cap_micros: i64,
    pub expires_at: i64,
}

/// What the owner sees (`GET /storage/account`). What could not be read in
/// time is null.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StorageView {
    pub account: Option<String>,
    pub state: CardStanding,
    /// After this much in a month the card pays for nothing new.
    pub cap_micros: Option<i64>,
    /// This month (UTC), whoever paid.
    pub used_micros: Option<i64>,
    /// What lies in the agent's storage account, former versions included.
    pub held_bytes: Option<u64>,
    /// The most that may lie there: what the card pays for a whole month.
    pub max_bytes: Option<u64>,
    pub paid_until: Option<i64>,
    pub kept_until: Option<i64>,
    pub offers: Option<Vec<Offer>>,
    /// The agent's data is on the new storage: without a card of its present
    /// owner it cannot start.
    pub needed: Option<bool>,
}

/// What the list of an owner's agents says of each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ListedStorage {
    pub state: CardStanding,
    pub cap_micros: Option<i64>,
    pub ends_at: Option<i64>,
}

/// The agent's own storage account and the key it works with there.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct OwnStorage {
    pub account: String,
    pub key: B256,
    pub max_bytes: u64,
    pub held_bytes: u64,
}

/// A key to read with in another agent's storage account.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ReadKey {
    pub account: String,
    pub key: B256,
}

/// What a container works with. A boot gets it as `encrypted_storage`, a merge
/// without `write` as `encrypted_read`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StorageAccess {
    pub version: u8,
    pub relayer: String,
    pub chain_id: u64,
    /// `0x` and 40 hex digits.
    pub payouts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write: Option<OwnStorage>,
    pub read: Vec<ReadKey>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileToRead>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FileToRead {
    pub account: String,
    pub hash: B256,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileAhead {
    pub account: String,
    pub hash: B256,
    pub file: StoredFile,
}

const MOST_FILES_NAMED: usize = 512;
const MOST_BYTES_NAMED: u64 = 16 << 20;

pub fn files_to_read(files: &[AgentFile]) -> Vec<FileToRead> {
    let mut named: Vec<_> = files
        .iter()
        .map(|f| FileToRead {
            account: f.account.clone(),
            hash: f.hash,
            size: f.size,
        })
        .collect();
    named.sort_by_key(|f| (f.size, f.hash));
    named.dedup_by_key(|f| f.hash);
    named.truncate(MOST_FILES_NAMED);
    let mut room = MOST_BYTES_NAMED;
    named.retain(|f| {
        let fits = f.size <= room;
        room -= if fits { f.size } else { 0 };
        fits
    });
    named
}

impl std::fmt::Debug for OwnStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnStorage")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ReadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadKey")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Whose storage account a refusal is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    Own,
    /// Of another agent that this one has to read from.
    Agent(SealId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    /// The present owner has to bring a card first.
    CardMissing(CardStanding),
    /// The storage service does not serve a key this agent needs. The word is
    /// the account service's.
    Refused {
        whose: Whose,
        reason: String,
        resets_at: Option<i64>,
    },
    /// Nobody offers this agent such a card.
    NoSuchOffer,
    /// A live card of the present owner is replaced with their wallet's own
    /// signature only.
    WalletNeeded,
    /// The account service does not take the card; how things stand now.
    CardRefused {
        reason: String,
        now: Box<StorageView>,
    },
    /// The account service does not take the address or the code for notices.
    NoticesRefused(String),
    /// Another request about this agent's storage is under way.
    Busy,
    /// The attestor's operator has not set it up yet.
    NotReady,
    /// This attestor has no storage from 0G accounts.
    Off,
    /// Not at the moment: a sentence for the owner, without any address.
    Unavailable(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CardMissing(_) => {
                f.write_str("this agent's storage needs a card from its owner's 0G account")
            }
            Self::Refused { whose, reason, .. } => match whose {
                Whose::Own => write!(f, "this agent's storage is refused: {reason}"),
                Whose::Agent(_) => write!(
                    f,
                    "the storage of the agent this one was cloned from is refused: {reason}"
                ),
            },
            Self::NoSuchOffer => f.write_str("nobody offers this agent such a card"),
            Self::WalletNeeded => f.write_str(
                "a card of yours pays for this agent already: replacing it takes your wallet's signature, not a login",
            ),
            Self::CardRefused { reason, .. } => {
                write!(f, "the 0G account service does not take this card: {reason}")
            }
            Self::NoticesRefused(reason) => {
                write!(f, "the 0G account service does not take it: {reason}")
            }
            Self::Busy => f.write_str("another request about this agent's storage is under way"),
            Self::NotReady => f.write_str("storage from 0G accounts is not set up here yet"),
            Self::Off => f.write_str("this attestor has no storage from 0G accounts"),
            Self::Unavailable(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for StorageError {}

/// The agent's own storage account and the most that may lie there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnAccount {
    pub account: String,
    pub max_bytes: u64,
}

/// What deletes in one agent's storage account.
#[derive(Clone, PartialEq, Eq)]
pub struct CleanUpKey {
    pub account: String,
    pub private_key: [u8; 32],
}

impl std::fmt::Debug for CleanUpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CleanUpKey")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// What one pass of [`AgentStorage::tend`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tended {
    pub agents: usize,
    pub failed: usize,
}

/// `owner` is always who owns the agent now, read from the chain.
#[async_trait]
pub trait AgentStorage: Send + Sync {
    /// From the table alone. None: it has none.
    async fn own_account(&self, agent: SealId) -> Result<Option<OwnAccount>, StorageError>;

    async fn read_the_card_again(&self, agent: SealId);

    async fn look(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError>;

    /// Makes the agent's storage account when there is none.
    async fn open(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError>;

    /// Takes an offer in the owner's name. It takes the place of a card that
    /// is live. `wallet_signed`: the owner's wallet itself asked for it, not a
    /// login or somebody the owner lets act.
    async fn accept(
        &self,
        agent: SealId,
        owner: Address,
        offer: &str,
        wallet_signed: bool,
    ) -> Result<StorageView, StorageError>;

    /// Asked before a sandbox is made or started. Ok for an agent whose data
    /// is not on the new storage.
    async fn ready(&self, agent: SealId, owner: Address) -> Result<(), StorageError>;

    /// The same before a container is started that is there already. What its
    /// disk has it does not read again, so an account the agent was cloned from
    /// refuses nothing here.
    async fn ready_to_resume(&self, agent: SealId, owner: Address) -> Result<(), StorageError>;

    /// For a boot. It does not ask the storage service, and the account service
    /// only for a guest key that has come to be missing since [`Self::ready`]:
    /// whether an agent that is not on the new storage yet may move there is
    /// what that last read. None: this agent stores as before.
    async fn for_boot(
        &self,
        agent: SealId,
        owner: Address,
    ) -> Result<Option<StorageAccess>, StorageError>;

    fn read_ahead(&self, _agent: SealId, _access: &StorageAccess) -> bool {
        false
    }

    fn offer_files(&self, _agent: SealId, _access: &StorageAccess) -> bool {
        false
    }

    fn files_ahead(&self, _agent: SealId) -> Option<BoxStream<'static, FileAhead>> {
        None
    }

    /// What `reader` needs to read everything that `source` has stored, with
    /// keys made for the owner that `reader` has now. None when nothing of it
    /// is on the new storage.
    async fn for_merge(
        &self,
        source: SealId,
        reader: SealId,
    ) -> Result<Option<StorageAccess>, StorageError>;

    /// Agents with their owners, answered from the table with one query. An
    /// agent without a storage account is left out.
    async fn listed(
        &self,
        agents: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError>;

    /// The key to delete with in the agent's own storage account, made when it
    /// is asked for the first time. None: it has no storage account.
    async fn clean_up_key(&self, agent: SealId) -> Result<Option<CleanUpKey>, StorageError>;

    /// Deletes one file there, at once and for everybody who reads it.
    /// [`Deletion::NotServed`] is the same for every other file of the account.
    async fn delete_file(&self, key: &CleanUpKey, hash: B256) -> Result<Deletion, StorageError>;

    /// The operator's own two steps, once for a network: the e-mail address
    /// without which the storage service takes no upload.
    async fn send_notices_code(&self, address: &str) -> Result<(), StorageError>;
    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), StorageError>;

    /// Once an hour, by one process at a time: finishes what an accept left
    /// open, reads the cards anew, and looks whether the storage service can
    /// still take uploads.
    async fn tend(&self) -> Result<Tended, StorageError>;
}

/// A file on the new storage that belongs to an agent's data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentFile {
    /// The storage account it lies in.
    pub account: String,
    pub hash: B256,
    pub size: u64,
}

/// What is known of the files of an agent. An error means that it cannot be
/// said.
#[async_trait]
pub trait AgentFiles: Send + Sync {
    /// Every file of the version on chain, the children of manifests included,
    /// each once. A clone's are its source's until its own first commit.
    /// Empty: the entries on chain name nothing on the new storage. An error
    /// when there is no list for exactly that version.
    async fn current_files(&self, agent: SealId) -> anyhow::Result<Vec<AgentFile>>;

    /// The size of all files that any commit has put into this storage account
    /// and nobody has deleted since, each file once.
    async fn held_bytes(&self, account: &str) -> anyhow::Result<u64>;
}

/// Whom an agent belongs to at the moment.
#[async_trait]
pub trait AgentOwners: Send + Sync {
    /// What the chain says, before the mint the one it is made for. None:
    /// there is no such agent. An error means that it cannot be said now.
    async fn owner_now(&self, agent: SealId) -> anyhow::Result<Option<Address>>;
}

/// [`AgentOwners`] over the attestor's records and the chain.
pub struct OwnersOnChain {
    pub chain: std::sync::Arc<dyn crate::traits::ChainClient>,
    pub deployments: std::sync::Arc<dyn crate::traits::DeploymentRepo>,
}

#[async_trait]
impl AgentOwners for OwnersOnChain {
    async fn owner_now(&self, agent: SealId) -> anyhow::Result<Option<Address>> {
        match self.deployments.get(agent).await? {
            None => Ok(None),
            Some(known) => crate::auth::operator::live_owner(self.chain.as_ref(), &known)
                .await
                .map(Some),
        }
    }
}

/// Nobody has anything on the new storage.
pub struct NoFiles;

#[async_trait]
impl AgentFiles for NoFiles {
    async fn current_files(&self, _agent: SealId) -> anyhow::Result<Vec<AgentFile>> {
        Ok(Vec::new())
    }

    async fn held_bytes(&self, _account: &str) -> anyhow::Result<u64> {
        Ok(0)
    }
}

/// Every agent stores as before.
pub struct NoStorage;

#[async_trait]
impl AgentStorage for NoStorage {
    async fn own_account(&self, _: SealId) -> Result<Option<OwnAccount>, StorageError> {
        Ok(None)
    }

    async fn read_the_card_again(&self, _: SealId) {}

    async fn look(&self, _: SealId, _: Address) -> Result<StorageView, StorageError> {
        Err(StorageError::Off)
    }

    async fn open(&self, _: SealId, _: Address) -> Result<StorageView, StorageError> {
        Err(StorageError::Off)
    }

    async fn accept(
        &self,
        _: SealId,
        _: Address,
        _: &str,
        _: bool,
    ) -> Result<StorageView, StorageError> {
        Err(StorageError::Off)
    }

    async fn ready(&self, _: SealId, _: Address) -> Result<(), StorageError> {
        Ok(())
    }

    async fn ready_to_resume(&self, _: SealId, _: Address) -> Result<(), StorageError> {
        Ok(())
    }

    async fn for_boot(&self, _: SealId, _: Address) -> Result<Option<StorageAccess>, StorageError> {
        Ok(None)
    }

    async fn for_merge(&self, _: SealId, _: SealId) -> Result<Option<StorageAccess>, StorageError> {
        Ok(None)
    }

    async fn listed(
        &self,
        _: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError> {
        Ok(HashMap::new())
    }

    async fn clean_up_key(&self, _: SealId) -> Result<Option<CleanUpKey>, StorageError> {
        Ok(None)
    }

    async fn delete_file(&self, _: &CleanUpKey, _: B256) -> Result<Deletion, StorageError> {
        Err(StorageError::Off)
    }

    async fn send_notices_code(&self, _: &str) -> Result<(), StorageError> {
        Err(StorageError::Off)
    }

    async fn bind_notices(&self, _: &str, _: &str) -> Result<(), StorageError> {
        Err(StorageError::Off)
    }

    async fn tend(&self) -> Result<Tended, StorageError> {
        Ok(Tended::default())
    }
}

pub mod mocks;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_is_told_where_and_with_what() {
        let mut access = StorageAccess {
            version: 1,
            relayer: "https://storage.test".into(),
            chain_id: 16602,
            payouts: "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b".into(),
            write: Some(OwnStorage {
                account: "01a2aca3-507e-7766-93af-0bffe322d384".into(),
                key: B256::repeat_byte(1),
                max_bytes: 21_474_836_480,
                held_bytes: 5_000_000,
            }),
            read: vec![ReadKey {
                account: "01a2aca3-507e-7766-93af-0bffe322d385".into(),
                key: B256::repeat_byte(2),
            }],
            files: vec![FileToRead {
                account: "01a2aca3-507e-7766-93af-0bffe322d384".into(),
                hash: B256::repeat_byte(3),
                size: 700,
            }],
        };
        assert!(!format!("{access:?}").contains("0101"));
        assert!(!format!("{access:?}").contains("0202"));
        let mut told = serde_json::json!({
            "version": 1,
            "relayer": "https://storage.test",
            "chain_id": 16602,
            "payouts": "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b",
            "write": {
                "account": "01a2aca3-507e-7766-93af-0bffe322d384",
                "key": format!("0x{}", "01".repeat(32)),
                "max_bytes": 21_474_836_480u64,
                "held_bytes": 5_000_000,
            },
            "read": [{
                "account": "01a2aca3-507e-7766-93af-0bffe322d385",
                "key": format!("0x{}", "02".repeat(32)),
            }],
            "files": [{
                "account": "01a2aca3-507e-7766-93af-0bffe322d384",
                "hash": format!("0x{}", "03".repeat(32)),
                "size": 700,
            }],
        });
        assert_eq!(serde_json::to_value(&access).unwrap(), told);
        access.write = None;
        told.as_object_mut().unwrap().remove("write");
        assert_eq!(serde_json::to_value(&access).unwrap(), told);
    }

    #[test]
    fn a_boot_is_told_of_its_small_files_first_and_of_each_once() {
        let file = |n: u8, size: u64| AgentFile {
            account: "a".into(),
            hash: B256::repeat_byte(n),
            size,
        };
        let told = |files: &[AgentFile]| -> Vec<u8> {
            files_to_read(files).iter().map(|f| f.hash[0]).collect()
        };
        let files = [file(3, 20 << 20), file(2, 900), file(1, 900), file(2, 900), file(4, 7)];
        assert_eq!(told(&files), [4, 1, 2], "what is too large is read in its turn");
        assert_eq!(told(&[]), Vec::<u8>::new());
        let many: Vec<_> = (0..3u8)
            .flat_map(|high| (0..=255u8).map(move |low| (high, low)))
            .map(|(high, low)| {
                let mut hash = [0u8; 32];
                (hash[0], hash[1]) = (high, low);
                AgentFile { account: "a".into(), hash: hash.into(), size: 100 }
            })
            .collect();
        assert_eq!(files_to_read(&many).len(), 512);
        let large: Vec<_> = (0..40u8).map(|n| file(n, 1 << 20)).collect();
        assert_eq!(files_to_read(&large).len(), 16);
    }

    #[test]
    fn the_states_have_their_names() {
        let names: Vec<_> = [
            CardStanding::None,
            CardStanding::Waiting,
            CardStanding::Active,
            CardStanding::Other,
            CardStanding::Ending,
            CardStanding::Unpaid,
        ]
        .iter()
        .map(|state| serde_json::to_value(state).unwrap())
        .collect();
        assert_eq!(
            serde_json::Value::from(names),
            serde_json::json!(["none", "waiting", "active", "other", "ending", "unpaid"])
        );
    }
}
