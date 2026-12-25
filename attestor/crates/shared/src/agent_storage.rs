//! An agent's storage, paid with a card from somebody's 0G account: what the
//! routes, a boot and a merge ask for.
//!
//! An agent has a storage account of its own ([`crate::account_service`]).
//! With its first card it moves there and never back. From then on every start
//! needs a live card that its present owner brought. An agent that never had
//! one, and whose data is not on the new storage, is asked for nothing.

use crate::config::StorageAccounts;
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use async_trait::async_trait;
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
    /// Its giver ended it. It pays for what is stored until `paid_until` and
    /// for nothing else: nothing can be read or written.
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
    /// What the card pays at most in a month.
    pub cap_micros: Option<i64>,
    /// This month (UTC), whoever paid.
    pub used_micros: Option<i64>,
    pub bytes: Option<u64>,
    pub paid_until: Option<i64>,
    pub kept_until: Option<i64>,
    pub offers: Option<Vec<Offer>>,
    /// Without a card of its present owner this agent cannot start.
    pub needed: bool,
}

/// What the list of an owner's agents says of each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ListedStorage {
    pub state: CardStanding,
    pub cap_micros: Option<i64>,
    pub ends_at: Option<i64>,
}

/// A private key and the storage account it works in.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct AccountKey {
    pub account: String,
    pub key: B256,
}

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountKey")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// What a container works with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageKeys {
    pub write: AccountKey,
    /// Accounts of other agents that hold files of this one: a clone's before
    /// its first commit, else none.
    pub read: Vec<AccountKey>,
}

impl StorageKeys {
    /// What `/provision` seals to the container as `encrypted_storage`.
    pub fn boot_document(&self, settings: &StorageAccounts, chain_id: u64) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "relayer": settings.relayer,
            "chain_id": chain_id,
            "payouts": settings.payouts.to_checksum(None),
            "write": self.write,
            "read": self.read,
        })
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
    /// The account service does not take the card; how things stand now.
    CardRefused {
        reason: String,
        now: Box<StorageView>,
    },
    /// Another request about this agent's storage is under way.
    Busy,
    /// The attestor's operator has not set it up yet.
    NotReady,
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
            Self::CardRefused { reason, .. } => {
                write!(
                    f,
                    "the 0G account service does not take this card: {reason}"
                )
            }
            Self::Busy => f.write_str("another request about this agent's storage is under way"),
            Self::NotReady => f.write_str("storage from 0G accounts is not set up here yet"),
            Self::Unavailable(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for StorageError {}

/// `owner` is always who owns the agent now, read from the chain.
#[async_trait]
pub trait AgentStorage: Send + Sync {
    async fn look(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError>;

    /// Makes the agent's storage account when there is none.
    async fn open(
        &self,
        agent: SealId,
        name: &str,
        owner: Address,
    ) -> Result<StorageView, StorageError>;

    /// Takes an offer in the owner's name. It takes the place of a card that
    /// is live.
    async fn accept(
        &self,
        agent: SealId,
        owner: Address,
        offer: &str,
    ) -> Result<StorageView, StorageError>;

    /// Asked before a sandbox is made or started. Ok for an agent that stores
    /// as before.
    async fn ready(&self, agent: SealId, owner: Address) -> Result<(), StorageError>;

    /// For a boot. It asks nobody. None: this agent stores as before.
    async fn boot_keys(&self, agent: SealId) -> Result<Option<StorageKeys>, StorageError>;

    /// What `reader` needs to read everything that `source` has stored. Empty
    /// when nothing of it is on the new storage.
    async fn read_keys(
        &self,
        source: SealId,
        reader: SealId,
    ) -> Result<Vec<AccountKey>, StorageError>;

    /// Agents with their owners, answered from the table with one query. An
    /// agent without a storage account is left out.
    async fn listed(
        &self,
        agents: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError>;
}

/// A file on the new storage that belongs to an agent's data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentFile {
    /// The storage account it lies in.
    pub account: String,
    pub hash: B256,
    pub size: u64,
}

#[async_trait]
pub trait AgentFiles: Send + Sync {
    /// Every file that the agent's newest confirmed commit names, the children
    /// of manifests included, each once. A clone's are its source's from the
    /// moment it is made.
    async fn current_files(&self, agent: SealId) -> anyhow::Result<Vec<AgentFile>>;
}

/// Nobody has anything on the new storage.
pub struct NoFiles;

#[async_trait]
impl AgentFiles for NoFiles {
    async fn current_files(&self, _agent: SealId) -> anyhow::Result<Vec<AgentFile>> {
        Ok(Vec::new())
    }
}

pub mod mocks;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boot_is_told_where_and_with_what() {
        let key = |account: &str, byte: u8| AccountKey {
            account: account.into(),
            key: B256::repeat_byte(byte),
        };
        let keys = StorageKeys {
            write: key("01a2aca3-507e-7766-93af-0bffe322d384", 1),
            read: vec![key("01a2aca3-507e-7766-93af-0bffe322d385", 2)],
        };
        let settings = StorageAccounts {
            account_url: "https://account.test".into(),
            signin_domain: "console.account.test".into(),
            relayer: "https://storage.test".into(),
            payouts: "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b"
                .parse()
                .unwrap(),
            card_micros: 1_000_000,
        };
        assert_eq!(
            keys.boot_document(&settings, 16602),
            serde_json::json!({
                "version": 1,
                "relayer": "https://storage.test",
                "chain_id": 16602,
                "payouts": "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b",
                "write": {
                    "account": "01a2aca3-507e-7766-93af-0bffe322d384",
                    "key": format!("0x{}", "01".repeat(32)),
                },
                "read": [{
                    "account": "01a2aca3-507e-7766-93af-0bffe322d385",
                    "key": format!("0x{}", "02".repeat(32)),
                }],
            })
        );
        assert!(!format!("{keys:?}").contains("0101"));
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
