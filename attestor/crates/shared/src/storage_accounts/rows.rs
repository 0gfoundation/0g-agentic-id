//! The two tables of [`super`]: every agent's own storage account, and the
//! guest keys that read in another one's. A row is changed by one writer at a
//! time, under a turn; what was seen can be noted by whoever reads the cards,
//! and a guest row belongs to nobody.

use crate::types::SealId;
use alloy::primitives::Address;
use async_trait::async_trait;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// What was seen of an agent's cards last: the word that goes into the row's
/// `state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeenState {
    None,
    Waiting,
    Active,
    Ending,
    Unpaid,
}

impl SeenState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Waiting => "waiting",
            Self::Active => "active",
            Self::Ending => "ending",
            Self::Unpaid => "unpaid",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "none" => Self::None,
            "waiting" => Self::Waiting,
            "active" => Self::Active,
            "ending" => Self::Ending,
            "unpaid" => Self::Unpaid,
            _ => return None,
        })
    }
}

/// One row of `storage_accounts`: an agent's own storage account, its key and
/// its cards, as they were last written or seen. Addresses and ids are the
/// account service's words for them; the key itself is never here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRow {
    pub agent: SealId,
    pub account_id: Option<String>,
    pub key_number: u32,
    pub key_id: Option<String>,
    pub key_address: Option<Address>,
    pub key_principal: Option<String>,
    /// The owner the key was made for.
    pub key_owner: Option<Address>,
    /// The card in force, the last one that was taken, and who brought it.
    pub card_id: Option<String>,
    pub card_owner: Option<Address>,
    pub cap_micros: Option<i64>,
    /// A card that somebody asked for and that is not settled yet.
    pub wanted_card: Option<String>,
    pub wanted_owner: Option<Address>,
    pub state: SeenState,
    pub ends_at: Option<i64>,
    pub read_at: i64,
}

impl StorageRow {
    pub(crate) fn fresh(agent: SealId) -> Self {
        Self {
            agent,
            account_id: None,
            key_number: 0,
            key_id: None,
            key_address: None,
            key_principal: None,
            key_owner: None,
            card_id: None,
            card_owner: None,
            cap_micros: None,
            wanted_card: None,
            wanted_owner: None,
            state: SeenState::None,
            ends_at: None,
            read_at: 0,
        }
    }
}

/// One row of `storage_guests`: another agent's key that reads in a storage
/// account and stores nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestRow {
    pub account_id: String,
    pub guest: SealId,
    pub key_number: u32,
    pub key_id: String,
    pub key_address: Address,
    pub key_principal: String,
    pub expires_at: i64,
    pub month_micros: i64,
}

/// What a writer may change in a row, under its turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowWrite {
    /// The storage account, while the row has none yet.
    Account(String),
    /// The card that was asked for, and by whom.
    Wanted { card: String, owner: Address },
    NothingWanted,
    /// The card that was taken, by whom, and what it pays a month.
    Card {
        id: String,
        owner: Address,
        cap_micros: i64,
    },
    /// A key that was made, and the owner it was made for.
    Key {
        number: u32,
        id: String,
        address: Address,
        principal: String,
        owner: Address,
    },
    /// The number that was reached, so the next request goes on from there.
    NumberReached(u32),
}

/// What one reading of the cards says, for the row's `state`, `ends_at` and
/// `read_at`. It needs no turn: it lands while `card_id` is still the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub agent: SealId,
    /// The card the reading is about: the row's as it was read.
    pub card_id: Option<String>,
    pub state: SeenState,
    pub ends_at: Option<i64>,
    pub read_at: i64,
}

/// A turn to change one agent's row: a text of its own, until its time is
/// over. Whoever changes something for an agent holds its turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Turn {
    pub id: String,
}

#[async_trait]
pub trait StorageStore: Send + Sync {
    async fn get(&self, agent: SealId) -> anyhow::Result<Option<StorageRow>>;

    /// Many agents in one query.
    async fn get_many(
        &self,
        agents: &[SealId],
    ) -> anyhow::Result<HashMap<SealId, StorageRow>>;

    /// The agents that own these storage accounts.
    async fn agents_of_accounts(
        &self,
        accounts: &[String],
    ) -> anyhow::Result<HashMap<String, SealId>>;

    /// Whether no agent has a storage account here.
    async fn is_empty(&self) -> anyhow::Result<bool>;

    /// Makes the agent's row when there is none.
    async fn make(&self, agent: SealId) -> anyhow::Result<()>;

    /// Takes the agent's turn, if nobody holds a live one.
    async fn take_turn(&self, agent: SealId, secs: i64) -> anyhow::Result<Option<Turn>>;

    async fn end_turn(&self, agent: SealId, turn: &str) -> anyhow::Result<()>;

    /// Writes under the turn. False: another writer's turn is there by now.
    async fn write(&self, agent: SealId, turn: &str, what: &RowWrite) -> anyhow::Result<bool>;

    /// Notes what was seen. It lands while `card_id` is still the same and
    /// `read_at` is older.
    async fn seen(&self, seen: &Seen) -> anyhow::Result<()>;

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>>;

    /// Puts a guest row. Of the same guest the better one stays: the higher
    /// number, then the later expiry, then the higher budget.
    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()>;

    /// The agents that are due for a pass: something is wanted, or their card
    /// is not `active` and was read before `not_active_after`, or they were
    /// read before `seen_after`. The oldest first.
    async fn due(
        &self,
        not_active_after: i64,
        seen_after: i64,
        at_most: usize,
    ) -> anyhow::Result<Vec<SealId>>;
}

struct Kept {
    row: StorageRow,
    turn: Option<String>,
    turn_until: i64,
}

pub struct MemoryStorageStore {
    rows: Mutex<HashMap<SealId, Kept>>,
    guests: Mutex<HashMap<(String, SealId), GuestRow>>,
    now: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl MemoryStorageStore {
    pub fn new() -> Arc<Self> {
        Self::with_now(|| chrono::Utc::now().timestamp())
    }

    /// The clock the turn and the dues go by, so a test can move it.
    pub fn with_now(now: impl Fn() -> i64 + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(HashMap::new()),
            guests: Mutex::new(HashMap::new()),
            now: Box::new(now),
        })
    }
}

#[async_trait]
impl StorageStore for MemoryStorageStore {
    async fn get(&self, agent: SealId) -> anyhow::Result<Option<StorageRow>> {
        let _ = agent;
        unimplemented!()
    }

    async fn get_many(
        &self,
        agents: &[SealId],
    ) -> anyhow::Result<HashMap<SealId, StorageRow>> {
        let _ = agents;
        unimplemented!()
    }

    async fn agents_of_accounts(
        &self,
        accounts: &[String],
    ) -> anyhow::Result<HashMap<String, SealId>> {
        let _ = accounts;
        unimplemented!()
    }

    async fn is_empty(&self) -> anyhow::Result<bool> {
        unimplemented!()
    }

    async fn make(&self, agent: SealId) -> anyhow::Result<()> {
        let _ = agent;
        unimplemented!()
    }

    async fn take_turn(&self, agent: SealId, secs: i64) -> anyhow::Result<Option<Turn>> {
        let _ = (agent, secs);
        unimplemented!()
    }

    async fn end_turn(&self, agent: SealId, turn: &str) -> anyhow::Result<()> {
        let _ = (agent, turn);
        unimplemented!()
    }

    async fn write(&self, agent: SealId, turn: &str, what: &RowWrite) -> anyhow::Result<bool> {
        let _ = (agent, turn, what);
        unimplemented!()
    }

    async fn seen(&self, seen: &Seen) -> anyhow::Result<()> {
        let _ = seen;
        unimplemented!()
    }

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>> {
        let _ = (account_id, guest);
        unimplemented!()
    }

    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()> {
        let _ = row;
        unimplemented!()
    }

    async fn due(
        &self,
        not_active_after: i64,
        seen_after: i64,
        at_most: usize,
    ) -> anyhow::Result<Vec<SealId>> {
        let _ = (not_active_after, seen_after, at_most);
        unimplemented!()
    }
}

pub struct PostgresStorageStore {
    pool: PgPool,
}

impl PostgresStorageStore {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl StorageStore for PostgresStorageStore {
    async fn get(&self, agent: SealId) -> anyhow::Result<Option<StorageRow>> {
        let _ = agent;
        unimplemented!()
    }

    async fn get_many(
        &self,
        agents: &[SealId],
    ) -> anyhow::Result<HashMap<SealId, StorageRow>> {
        let _ = agents;
        unimplemented!()
    }

    async fn agents_of_accounts(
        &self,
        accounts: &[String],
    ) -> anyhow::Result<HashMap<String, SealId>> {
        let _ = accounts;
        unimplemented!()
    }

    async fn is_empty(&self) -> anyhow::Result<bool> {
        unimplemented!()
    }

    async fn make(&self, agent: SealId) -> anyhow::Result<()> {
        let _ = agent;
        unimplemented!()
    }

    async fn take_turn(&self, agent: SealId, secs: i64) -> anyhow::Result<Option<Turn>> {
        let _ = (agent, secs);
        unimplemented!()
    }

    async fn end_turn(&self, agent: SealId, turn: &str) -> anyhow::Result<()> {
        let _ = (agent, turn);
        unimplemented!()
    }

    async fn write(&self, agent: SealId, turn: &str, what: &RowWrite) -> anyhow::Result<bool> {
        let _ = (agent, turn, what);
        unimplemented!()
    }

    async fn seen(&self, seen: &Seen) -> anyhow::Result<()> {
        let _ = seen;
        unimplemented!()
    }

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>> {
        let _ = (account_id, guest);
        unimplemented!()
    }

    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()> {
        let _ = row;
        unimplemented!()
    }

    async fn due(
        &self,
        not_active_after: i64,
        seen_after: i64,
        at_most: usize,
    ) -> anyhow::Result<Vec<SealId>> {
        let _ = (not_active_after, seen_after, at_most);
        unimplemented!()
    }
}
