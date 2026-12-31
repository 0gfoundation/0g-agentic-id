//! The 0G account service, as far as an agent's storage needs it.
//!
//! The data of an agent whose storage is paid from a 0G account lies in one
//! organisation of its own there, its storage account. AgentDNA owns it and
//! puts no money in: somebody gives it a card, a sponsorship of the product
//! `storage` with an amount a month, and that is what pays. A container works
//! in the storage account with a key of its own, which can neither publish
//! nor delete.
//!
//! [`AccountService`] is what the rest of the attestor sees: whole steps, each
//! of which can be asked for again after a crash or by two processes at the
//! same time. `account_service_http` does them at the account service and at
//! the storage service; [`mocks::MockAccountService`] is the one for tests.

use crate::types::SealId;
use alloy::primitives::{Address, B256};
use async_trait::async_trait;

/// Who gets a key in a storage account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    /// The agent whose storage account it is. It stores and reads.
    Own,
    /// Another agent that has to read what lies there. It stores nothing, its
    /// key ends by itself, and it may cost its host this much a month.
    Guest { expires_at: i64, month_micros: i64 },
    /// The attestor's own, for the files nobody needs any more. It deletes and
    /// does nothing else. `holder` is the agent whose storage account it is.
    Cleaner,
}

/// A key to be registered. Whoever asks for it derived it and keeps nothing
/// but the number it was derived with.
#[derive(Clone)]
pub struct NewKey {
    pub account_id: String,
    /// The agent that gets it. An agent has one principal in an account, found
    /// by its seal id, whatever number of keys it has had there. The clean-up
    /// has one too, which is no agent's.
    pub holder: SealId,
    pub role: KeyRole,
    pub private_key: [u8; 32],
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey")
            .field("account_id", &self.account_id)
            .field("holder", &self.holder)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedKey {
    pub key_id: String,
    pub principal_id: String,
    pub address: Address,
    pub expires_at: Option<i64>,
}

/// Where a card stands. The names are the account service's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    Offered,
    Active,
    /// Its giver ended it, or owes money. It pays for what is stored until
    /// `ends_at` and for nothing else, reading included.
    HandingBack,
    /// Ended, declined, withdrawn or expired.
    Over,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub id: String,
    /// The 0G account that gives it.
    pub sponsor_id: String,
    pub state: CardState,
    pub cap_micros: i64,
    /// Of a card handing back: until when it pays for what is stored.
    pub ends_at: Option<i64>,
    /// Of an offer: until when it can be taken.
    pub expires_at: Option<i64>,
}

/// What a storage account has cost, and since when nobody pays for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageMoney {
    pub used_micros: i64,
    pub unpaid_since: Option<i64>,
    /// From then on the storage service may erase what lies there.
    pub kept_until: Option<i64>,
}

/// What the storage service says about a key now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    pub serves: bool,
    /// The account service's word when it does not serve (`sponsor_cap`,
    /// `no_funds`, `sponsor_ending`, …), empty when it does.
    pub reason: String,
    pub resets_at: Option<i64>,
}

/// What came of asking for a file to be deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deletion {
    /// It is not there any more: deleted now, deleted before, or never there.
    Gone,
    /// The storage service does nothing for this account now, and nothing was
    /// deleted. Its word: `no_funds`, `sponsor_cap`, `sponsor_ending`, … when
    /// nobody pays, `key_unknown`, `limit_delete`, … about the key.
    NotServed(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub bytes: bytes::Bytes,
    pub chunk_size: u64,
}

impl std::fmt::Debug for StoredFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StoredFile({} bytes)", self.bytes.len())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// The address belongs to a key already, of this account or of another
    /// one, live or revoked. Take another number.
    KeyTaken,
    /// The storage account has another live card, or one handing back.
    OtherCard,
    /// The account service does not do it, for good or until somebody does
    /// something. The word is its own (`sponsor_unfunded`, `sponsorship_state`,
    /// `bad_code`, `not_found`, …).
    Refused { op: &'static str, code: String },
    /// No answer, or none that says anything: it may have been done.
    Unavailable { op: &'static str, why: String },
}

impl AccountError {
    pub fn refused_with(&self, word: &str) -> bool {
        matches!(self, Self::Refused { code, .. } if code == word)
    }
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyTaken => f.write_str("account service: the address is a key already"),
            Self::OtherCard => f.write_str("account service: another card is live"),
            Self::Refused { op, code } => write!(f, "account service refused {op}: {code}"),
            Self::Unavailable { op, why } => {
                write!(f, "account service cannot {op} at the moment: {why}")
            }
        }
    }
}

impl std::error::Error for AccountError {}

/// Every call ends within ten seconds, [`AccountService::open`] and
/// [`AccountService::add_key`] within thirty.
#[async_trait]
pub trait AccountService: Send + Sync {
    async fn keep_ready(&self) {}

    /// The storage account of an agent: an organisation named after it, with
    /// the notices user in it as billing manager. Asked for again it is the
    /// same one, however much later. Refused with `storage_not_ready` until
    /// the notices user has an e-mail address: the storage service would take
    /// no upload.
    async fn open(&self, agent: SealId) -> Result<String, AccountError>;

    /// Registers a key, its principal and what it may not do first. A key that
    /// is there already in this account, live and with this address, is the
    /// answer too; what it may cost is then set anew. An agent has one key of
    /// its own: when a [`KeyRole::Own`] one is the answer, every other live key
    /// of its principal in this account is revoked.
    async fn add_key(&self, key: &NewKey) -> Result<AddedKey, AccountError>;

    async fn extend_key(&self, key_id: &str, expires_at: i64) -> Result<(), AccountError>;

    /// Every card this storage account ever had or is offered, newest first.
    /// An offer whose time is over is [`CardState::Over`], whatever it is
    /// called.
    async fn cards(&self, account_id: &str) -> Result<Vec<Card>, AccountError>;

    /// Takes an offer made to this storage account. Ok when it is taken
    /// already.
    async fn take_card(&self, account_id: &str, card_id: &str) -> Result<Card, AccountError>;

    /// Ends a card this storage account has, at once. Ok when it is over.
    async fn leave_card(&self, account_id: &str, card_id: &str) -> Result<(), AccountError>;

    /// What was used between two midnights (UTC), `to` left out, whoever paid.
    async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<StorageMoney, AccountError>;

    /// Asks the storage service with the key itself.
    async fn standing(&self, private_key: &[u8; 32]) -> Result<Standing, AccountError>;

    /// Deletes the file with these bytes from the account of a
    /// [`KeyRole::Cleaner`] key, at once and for everybody who reads there.
    /// Asked for again it is gone too.
    async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: B256,
    ) -> Result<Deletion, AccountError>;

    async fn read_file(
        &self,
        _private_key: &[u8; 32],
        _hash: B256,
        _most_bytes: u64,
    ) -> Result<Option<StoredFile>, AccountError> {
        Err(AccountError::Unavailable {
            op: "read_file",
            why: "it hands out no files".into(),
        })
    }

    /// Whether the notices user has its e-mail address now. Without one no
    /// agent can store anything.
    async fn notices_ready(&self) -> Result<bool, AccountError>;

    /// Has a code mailed to the address the notices user shall have.
    async fn send_notices_code(&self, address: &str) -> Result<(), AccountError>;
    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), AccountError>;
}

/// What a storage account is found by. The account service takes 1 to 100
/// printable characters; the name is shown to AgentDNA's own two users only.
pub fn storage_account_name(agent: SealId) -> String {
    format!("AgentDNA {agent:#x}")
}

/// What a storage key is derived from: `kms(material)`. Longer than a seal's
/// material and led by its own name, so that no agentSeal is ever one of them.
/// `owner`: whom the agent belonged to when the key was made. The next owner's
/// keys are others, whatever their numbers.
pub fn storage_key_material(
    chain_id: u64,
    contract: Address,
    account_id: &str,
    holder: SealId,
    owner: Address,
    number: u32,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(14 + 8 + 20 + 36 + 32 + 20 + 4);
    m.extend_from_slice(b"0g-storage-key");
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(contract.as_slice());
    m.extend_from_slice(account_id.as_bytes());
    m.extend_from_slice(holder.as_slice());
    m.extend_from_slice(owner.as_slice());
    m.extend_from_slice(&number.to_be_bytes());
    m
}

/// What the clean-up's key in a storage account is derived from. It belongs to
/// nobody's agent and never leaves the attestor, so it is the same one
/// whoever owns the agent.
pub fn cleaner_key_material(
    chain_id: u64,
    contract: Address,
    account_id: &str,
    number: u32,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 8 + 20 + 36 + 4);
    m.extend_from_slice(b"0g-storage-clean");
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(contract.as_slice());
    m.extend_from_slice(account_id.as_bytes());
    m.extend_from_slice(&number.to_be_bytes());
    m
}

/// The address of a private key.
pub fn address_of(private_key: &[u8; 32]) -> Address {
    let key =
        k256::ecdsa::SigningKey::from_bytes(private_key.into()).expect("a usable private key");
    let point = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&alloy::primitives::keccak256(&point.as_bytes()[1..])[12..])
}

/// Which of the two users of AgentDNA at the account service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountUser {
    /// Owns every storage account. It never has an e-mail address.
    Owner,
    /// Billing manager in every storage account, with the team's address.
    Notices,
}

pub fn account_user_material(user: AccountUser, chain_id: u64, contract: Address) -> Vec<u8> {
    let name: &[u8] = match user {
        AccountUser::Owner => b"0g-account-login",
        AccountUser::Notices => b"0g-account-notices",
    };
    let mut m = Vec::with_capacity(name.len() + 28);
    m.extend_from_slice(name);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(contract.as_slice());
    m
}

pub mod mocks;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::seal_material;

    #[test]
    fn a_storage_account_is_named_after_its_agent() {
        let name = storage_account_name(SealId::repeat_byte(0xab));
        assert_eq!(name, format!("AgentDNA 0x{}", "ab".repeat(32)));
        assert!(name.len() <= 100);
    }

    #[test]
    fn no_two_uses_share_a_material() {
        let contract = Address::repeat_byte(0x5b);
        let (a, b) = (
            "01a2ac8f-287b-7c44-b6fa-a0d04c6bd7ec",
            "01a2ac8f-287b-7c44-b6fa-a0d04c6bd7ed",
        );
        let seal = SealId::repeat_byte(0x11);
        let (wang, li) = (Address::repeat_byte(0x21), Address::repeat_byte(0x22));
        let all = [
            storage_key_material(16602, contract, a, seal, wang, 1),
            storage_key_material(16602, contract, a, seal, wang, 2),
            storage_key_material(16602, contract, a, seal, li, 1),
            storage_key_material(16602, contract, b, seal, wang, 1),
            storage_key_material(16602, contract, a, SealId::repeat_byte(0x12), wang, 1),
            storage_key_material(16661, contract, a, seal, wang, 1),
            storage_key_material(16602, Address::repeat_byte(0x5c), a, seal, wang, 1),
            account_user_material(AccountUser::Owner, 16602, contract),
            account_user_material(AccountUser::Notices, 16602, contract),
            cleaner_key_material(16602, contract, a, 1),
            cleaner_key_material(16602, contract, a, 2),
            cleaner_key_material(16602, contract, b, 1),
            cleaner_key_material(16661, contract, a, 1),
            cleaner_key_material(16602, Address::repeat_byte(0x5c), a, 1),
            seal_material(16602, contract, seal),
        ];
        for (i, one) in all.iter().enumerate() {
            for other in &all[i + 1..] {
                assert_ne!(one, other);
            }
        }
        assert_eq!(all[0].len(), 134);
        assert_eq!(&all[0][..14], b"0g-storage-key");
        assert_eq!(&all[0][110..130], wang.as_slice());
        assert_eq!(&all[0][130..], [0, 0, 0, 1]);
        assert_eq!(all[9].len(), 84);
        assert_eq!(&all[9][..16], b"0g-storage-clean");
        assert_eq!(&all[9][44..80], a.as_bytes());
        assert_eq!(&all[9][80..], [0, 0, 0, 1]);
        assert!(all[..14].iter().all(|m| m.len() != all[14].len()));
    }

    #[test]
    fn a_key_is_not_printed() {
        let key = NewKey {
            account_id: "a".into(),
            holder: SealId::repeat_byte(0x11),
            role: KeyRole::Own,
            private_key: [0x42; 32],
        };
        assert!(!format!("{key:?}").contains("66"));
    }
}
