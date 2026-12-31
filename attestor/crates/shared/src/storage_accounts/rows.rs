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
    /// When the reading began that `state`, `ends_at` and `cap_micros` are
    /// from, in unix milliseconds: a network answers several times a second.
    pub read_ms: i64,
    /// When it was last attempted, successful or not. The pass reads the rows
    /// that were attempted last first.
    pub tried_at: i64,
    /// The clean-up's key in this account: the number it was derived with, 0
    /// while there is none, and its address.
    pub cleaner_number: u32,
    pub cleaner_address: Option<Address>,
}

impl StorageRow {
    pub(crate) fn pays_and_opens(&self) -> impl PartialEq + '_ {
        (
            &self.account_id,
            &self.key_id,
            self.key_number,
            self.key_owner,
            &self.card_id,
            self.card_owner,
        )
    }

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
            read_ms: 0,
            tried_at: 0,
            cleaner_number: 0,
            cleaner_address: None,
        }
    }
}

/// One row of `storage_guests`: another agent's key that reads in a storage
/// account and stores nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestRow {
    pub account_id: String,
    pub guest: SealId,
    /// Whom the guest belonged to when its key was made.
    pub owner: Address,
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
    Wanted {
        card: String,
        owner: Address,
    },
    NothingWanted,
    /// The card in force, in one write: by whom it was brought, what it pays a
    /// month, its state and end, the millisecond it was taken or read, and the
    /// wish over.
    Card {
        id: String,
        owner: Address,
        cap_micros: i64,
        state: SeenState,
        ends_at: Option<i64>,
        read_ms: i64,
    },
    /// The key of the row is nobody's: the owner it was made for lost the
    /// agent. Number, id, address and principal stay.
    KeyOfNobody,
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
    /// The clean-up's key that was made.
    Cleaner {
        number: u32,
        address: Address,
    },
}

/// What one reading of the cards says, for the row's `state`, `ends_at`,
/// `cap_micros` and `read_ms`. It needs no turn: it lands while `card_id` is
/// still the same. `cap_micros`: the amount of the row's own card; `None`
/// leaves the amount as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub agent: SealId,
    /// The card the reading is about: the row's as it was read.
    pub card_id: Option<String>,
    pub state: SeenState,
    pub ends_at: Option<i64>,
    pub cap_micros: Option<i64>,
    pub read_ms: i64,
}

/// A turn to change one agent's row: a text of its own, until its time is
/// over. Whoever changes something for an agent holds its turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Turn {
    pub id: String,
}

fn a_turn() -> Turn {
    Turn {
        id: hex::encode(rand::random::<[u8; 16]>()),
    }
}

#[async_trait]
pub trait StorageStore: Send + Sync {
    async fn get(&self, agent: SealId) -> anyhow::Result<Option<StorageRow>>;

    /// Many agents in one query.
    async fn get_many(&self, agents: &[SealId]) -> anyhow::Result<HashMap<SealId, StorageRow>>;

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

    /// Notes what was seen. It lands while `card_id` is still the same and no
    /// reading that began later is there.
    async fn seen(&self, seen: &Seen) -> anyhow::Result<()>;

    /// Notes that the agent was attempted, successful or not.
    async fn tried(&self, agent: SealId, at: i64) -> anyhow::Result<()>;

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>>;

    /// Puts a guest row. Of the same guest the better one stays: the higher
    /// number, then the later expiry, then the higher budget.
    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()>;

    /// The agents that are due for a pass: something is open (a wish, or a card
    /// in force whose owner has no key of their own), or their card is not
    /// `active` and was read before `not_active_after`, or they were read
    /// before `seen_after`. What is open first, then the oldest.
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

fn apply_write(kept: &mut Kept, what: &RowWrite) -> bool {
    match what {
        RowWrite::Account(account) => {
            if kept.row.account_id.is_some() {
                return false;
            }
            kept.row.account_id = Some(account.clone());
        }
        RowWrite::Wanted { card, owner } => {
            kept.row.wanted_card = Some(card.clone());
            kept.row.wanted_owner = Some(*owner);
        }
        RowWrite::NothingWanted => {
            kept.row.wanted_card = None;
            kept.row.wanted_owner = None;
        }
        RowWrite::Card {
            id,
            owner,
            cap_micros,
            state,
            ends_at,
            read_ms,
        } => {
            kept.row.card_id = Some(id.clone());
            kept.row.card_owner = Some(*owner);
            kept.row.cap_micros = Some(*cap_micros);
            kept.row.state = *state;
            kept.row.ends_at = *ends_at;
            kept.row.read_ms = *read_ms;
            kept.row.wanted_card = None;
            kept.row.wanted_owner = None;
        }
        RowWrite::KeyOfNobody => {
            kept.row.key_owner = None;
        }
        RowWrite::Key {
            number,
            id,
            address,
            principal,
            owner,
        } => {
            kept.row.key_number = *number;
            kept.row.key_id = Some(id.clone());
            kept.row.key_address = Some(*address);
            kept.row.key_principal = Some(principal.clone());
            kept.row.key_owner = Some(*owner);
        }
        RowWrite::NumberReached(number) => kept.row.key_number = *number,
        RowWrite::Cleaner { number, address } => {
            kept.row.cleaner_number = *number;
            kept.row.cleaner_address = Some(*address);
        }
    }
    true
}

#[async_trait]
impl StorageStore for MemoryStorageStore {
    async fn get(&self, agent: SealId) -> anyhow::Result<Option<StorageRow>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .get(&agent)
            .map(|kept| kept.row.clone()))
    }

    async fn get_many(&self, agents: &[SealId]) -> anyhow::Result<HashMap<SealId, StorageRow>> {
        let rows = self.rows.lock().unwrap();
        Ok(agents
            .iter()
            .filter_map(|agent| rows.get(agent).map(|kept| (*agent, kept.row.clone())))
            .collect())
    }

    async fn agents_of_accounts(
        &self,
        accounts: &[String],
    ) -> anyhow::Result<HashMap<String, SealId>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .filter_map(|(agent, kept)| {
                kept.row
                    .account_id
                    .as_ref()
                    .filter(|account| accounts.contains(account))
                    .map(|account| (account.clone(), *agent))
            })
            .collect())
    }

    async fn is_empty(&self) -> anyhow::Result<bool> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .values()
            .all(|kept| kept.row.account_id.is_none()))
    }

    async fn make(&self, agent: SealId) -> anyhow::Result<()> {
        let mut rows = self.rows.lock().unwrap();
        rows.entry(agent).or_insert_with(|| Kept {
            row: StorageRow::fresh(agent),
            turn: None,
            turn_until: 0,
        });
        Ok(())
    }

    async fn take_turn(&self, agent: SealId, secs: i64) -> anyhow::Result<Option<Turn>> {
        let now = (self.now)();
        let mut rows = self.rows.lock().unwrap();
        let Some(kept) = rows.get_mut(&agent) else {
            return Ok(None);
        };
        if kept.turn.is_some() && kept.turn_until >= now {
            return Ok(None);
        }
        let turn = a_turn();
        kept.turn = Some(turn.id.clone());
        kept.turn_until = now + secs;
        Ok(Some(turn))
    }

    async fn end_turn(&self, agent: SealId, turn: &str) -> anyhow::Result<()> {
        if let Some(kept) = self.rows.lock().unwrap().get_mut(&agent) {
            if kept.turn.as_deref() == Some(turn) {
                kept.turn = None;
                kept.turn_until = 0;
            }
        }
        Ok(())
    }

    async fn write(&self, agent: SealId, turn: &str, what: &RowWrite) -> anyhow::Result<bool> {
        let mut rows = self.rows.lock().unwrap();
        let Some(kept) = rows.get_mut(&agent) else {
            return Ok(false);
        };
        if kept.turn.as_deref() != Some(turn) {
            return Ok(false);
        }
        Ok(apply_write(kept, what))
    }

    async fn seen(&self, seen: &Seen) -> anyhow::Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let Some(kept) = rows.get_mut(&seen.agent) else {
            return Ok(());
        };
        if kept.row.card_id == seen.card_id && kept.row.read_ms <= seen.read_ms {
            kept.row.state = seen.state;
            kept.row.ends_at = seen.ends_at;
            kept.row.read_ms = seen.read_ms;
            if let Some(cap_micros) = seen.cap_micros {
                kept.row.cap_micros = Some(cap_micros);
            }
        }
        Ok(())
    }

    async fn tried(&self, agent: SealId, at: i64) -> anyhow::Result<()> {
        if let Some(kept) = self.rows.lock().unwrap().get_mut(&agent) {
            kept.row.tried_at = at;
        }
        Ok(())
    }

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>> {
        Ok(self
            .guests
            .lock()
            .unwrap()
            .get(&(account_id.to_string(), guest))
            .cloned())
    }

    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()> {
        let mut guests = self.guests.lock().unwrap();
        let at = (row.account_id.clone(), row.guest);
        let better = |new: &GuestRow, old: &GuestRow| {
            (new.key_number, new.expires_at, new.month_micros)
                > (old.key_number, old.expires_at, old.month_micros)
        };
        match guests.get(&at) {
            Some(old) if !better(row, old) => {}
            _ => {
                guests.insert(at, row.clone());
            }
        }
        Ok(())
    }

    async fn due(
        &self,
        not_active_after: i64,
        seen_after: i64,
        at_most: usize,
    ) -> anyhow::Result<Vec<SealId>> {
        let now = (self.now)() * 1000;
        let rows = self.rows.lock().unwrap();
        let open = |row: &StorageRow| {
            row.wanted_card.is_some()
                || (row.state == SeenState::Active
                    && row.card_owner.is_some()
                    && row.key_owner != row.card_owner)
        };
        let mut due: Vec<(bool, i64, i64, SealId)> = rows
            .iter()
            .filter(|(_, kept)| {
                let row = &kept.row;
                row.account_id.is_some()
                    && (open(row)
                        || (row.state != SeenState::Active
                            && row.read_ms + not_active_after * 1000 <= now)
                        || row.read_ms + seen_after * 1000 <= now)
            })
            .map(|(agent, kept)| {
                let row = &kept.row;
                (!open(row), row.tried_at, row.read_ms, *agent)
            })
            .collect();
        due.sort();
        Ok(due
            .into_iter()
            .take(at_most)
            .map(|(_, _, _, agent)| agent)
            .collect())
    }
}

#[derive(sqlx::FromRow)]
struct RawAccount {
    seal_id: Vec<u8>,
    account_id: Option<String>,
    key_number: i32,
    key_id: Option<String>,
    key_address: Option<String>,
    key_principal: Option<String>,
    key_owner: Option<String>,
    card_id: Option<String>,
    card_owner: Option<String>,
    cap_micros: Option<i64>,
    wanted_card: Option<String>,
    wanted_owner: Option<String>,
    state: String,
    ends_at: Option<i64>,
    read_ms: i64,
    tried_at: i64,
    cleaner_number: i32,
    cleaner_address: Option<String>,
}

const ACCOUNT_COLUMNS: &str = "seal_id,account_id,key_number,key_id,key_address,key_principal,key_owner,card_id,card_owner,cap_micros,wanted_card,wanted_owner,state,ends_at,read_ms,tried_at,cleaner_number,cleaner_address";

impl TryFrom<RawAccount> for StorageRow {
    type Error = anyhow::Error;

    fn try_from(raw: RawAccount) -> anyhow::Result<Self> {
        Ok(Self {
            agent: SealId::try_from(raw.seal_id.as_slice())?,
            account_id: raw.account_id,
            key_number: raw.key_number.max(0) as u32,
            key_id: raw.key_id,
            key_address: raw.key_address.and_then(|a| a.parse().ok()),
            key_principal: raw.key_principal,
            key_owner: raw.key_owner.and_then(|a| a.parse().ok()),
            card_id: raw.card_id,
            card_owner: raw.card_owner.and_then(|a| a.parse().ok()),
            cap_micros: raw.cap_micros,
            wanted_card: raw.wanted_card,
            wanted_owner: raw.wanted_owner.and_then(|a| a.parse().ok()),
            state: SeenState::parse(&raw.state)
                .ok_or_else(|| anyhow::anyhow!("an unknown storage state {}", raw.state))?,
            ends_at: raw.ends_at,
            read_ms: raw.read_ms,
            tried_at: raw.tried_at,
            cleaner_number: raw.cleaner_number.max(0) as u32,
            cleaner_address: raw.cleaner_address.and_then(|a| a.parse().ok()),
        })
    }
}

#[derive(sqlx::FromRow)]
struct RawGuest {
    account_id: String,
    seal_id: Vec<u8>,
    owner: String,
    key_number: i32,
    key_id: String,
    key_address: String,
    key_principal: String,
    expires_at: i64,
    month_micros: i64,
}

impl TryFrom<RawGuest> for GuestRow {
    type Error = anyhow::Error;

    fn try_from(raw: RawGuest) -> anyhow::Result<Self> {
        Ok(Self {
            account_id: raw.account_id,
            guest: SealId::try_from(raw.seal_id.as_slice())?,
            owner: raw.owner.parse()?,
            key_number: raw.key_number.max(0) as u32,
            key_id: raw.key_id,
            key_address: raw.key_address.parse()?,
            key_principal: raw.key_principal,
            expires_at: raw.expires_at,
            month_micros: raw.month_micros,
        })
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
        Ok(sqlx::query_as::<_, RawAccount>(&format!(
            "SELECT {ACCOUNT_COLUMNS} FROM storage_accounts WHERE seal_id=$1"
        ))
        .bind(agent.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .map(TryInto::try_into)
        .transpose()?)
    }

    async fn get_many(&self, agents: &[SealId]) -> anyhow::Result<HashMap<SealId, StorageRow>> {
        let rows = sqlx::query_as::<_, RawAccount>(&format!(
            "SELECT {ACCOUNT_COLUMNS} FROM storage_accounts WHERE seal_id = ANY($1)"
        ))
        .bind(agents.iter().map(SealId::as_slice).collect::<Vec<_>>())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|raw| {
                let row = StorageRow::try_from(raw)?;
                Ok((row.agent, row))
            })
            .collect()
    }

    async fn agents_of_accounts(
        &self,
        accounts: &[String],
    ) -> anyhow::Result<HashMap<String, SealId>> {
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT account_id, seal_id FROM storage_accounts WHERE account_id = ANY($1)",
        )
        .bind(accounts)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(account, seal)| Ok((account, SealId::try_from(seal.as_slice())?)))
            .collect()
    }

    async fn is_empty(&self) -> anyhow::Result<bool> {
        let empty: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS(SELECT 1 FROM storage_accounts WHERE account_id IS NOT NULL)",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(empty)
    }

    async fn make(&self, agent: SealId) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO storage_accounts(seal_id) VALUES($1) ON CONFLICT (seal_id) DO NOTHING",
        )
        .bind(agent.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn take_turn(&self, agent: SealId, secs: i64) -> anyhow::Result<Option<Turn>> {
        let id: Option<String> = sqlx::query_scalar(
            "UPDATE storage_accounts SET turn=$2, turn_until=now()+make_interval(secs => $3::double precision) \
             WHERE seal_id=$1 AND (turn IS NULL OR turn_until < now()) RETURNING turn",
        )
        .bind(agent.as_slice())
        .bind(a_turn().id)
        .bind(secs as f64)
        .fetch_optional(&self.pool)
        .await?;
        Ok(id.map(|id| Turn { id }))
    }

    async fn end_turn(&self, agent: SealId, turn: &str) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE storage_accounts SET turn=NULL, turn_until=NULL WHERE seal_id=$1 AND turn=$2",
        )
        .bind(agent.as_slice())
        .bind(turn)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn write(&self, agent: SealId, turn: &str, what: &RowWrite) -> anyhow::Result<bool> {
        let written = match what {
            RowWrite::Account(account) => sqlx::query(
                "UPDATE storage_accounts SET account_id=$3 \
                 WHERE seal_id=$1 AND turn=$2 AND account_id IS NULL",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .bind(account)
            .execute(&self.pool)
            .await?
            .rows_affected(),
            RowWrite::Wanted { card, owner } => sqlx::query(
                "UPDATE storage_accounts SET wanted_card=$3, wanted_owner=$4 \
                 WHERE seal_id=$1 AND turn=$2",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .bind(card)
            .bind(format!("{owner:#x}"))
            .execute(&self.pool)
            .await?
            .rows_affected(),
            RowWrite::NothingWanted => {
                sqlx::query(
                    "UPDATE storage_accounts SET wanted_card=NULL, wanted_owner=NULL \
                     WHERE seal_id=$1 AND turn=$2",
                )
                .bind(agent.as_slice())
                .bind(turn)
                .execute(&self.pool)
                .await?
                .rows_affected()
            }
            RowWrite::Card { id, owner, cap_micros, state, ends_at, read_ms } => sqlx::query(
                "UPDATE storage_accounts SET card_id=$3, card_owner=$4, cap_micros=$5, state=$6, ends_at=$7, read_ms=$8, wanted_card=NULL, wanted_owner=NULL \
                 WHERE seal_id=$1 AND turn=$2",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .bind(id)
            .bind(format!("{owner:#x}"))
            .bind(cap_micros)
            .bind(state.as_str())
            .bind(ends_at)
            .bind(read_ms)
            .execute(&self.pool)
            .await?
            .rows_affected(),
            RowWrite::KeyOfNobody => sqlx::query(
                "UPDATE storage_accounts SET key_owner=NULL WHERE seal_id=$1 AND turn=$2",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .execute(&self.pool)
            .await?
            .rows_affected(),
            RowWrite::Key {
                number,
                id,
                address,
                principal,
                owner,
            } => sqlx::query(
                "UPDATE storage_accounts SET key_number=$3, key_id=$4, key_address=$5, key_principal=$6, key_owner=$7 \
                 WHERE seal_id=$1 AND turn=$2",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .bind(*number as i32)
            .bind(id)
            .bind(format!("{address:#x}"))
            .bind(principal)
            .bind(format!("{owner:#x}"))
            .execute(&self.pool)
            .await?
            .rows_affected(),
            RowWrite::NumberReached(number) => sqlx::query(
                "UPDATE storage_accounts SET key_number=$3 WHERE seal_id=$1 AND turn=$2",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .bind(*number as i32)
            .execute(&self.pool)
            .await?
            .rows_affected(),
            RowWrite::Cleaner { number, address } => sqlx::query(
                "UPDATE storage_accounts SET cleaner_number=$3, cleaner_address=$4 \
                 WHERE seal_id=$1 AND turn=$2",
            )
            .bind(agent.as_slice())
            .bind(turn)
            .bind(*number as i32)
            .bind(format!("{address:#x}"))
            .execute(&self.pool)
            .await?
            .rows_affected(),
        };
        Ok(written > 0)
    }

    async fn seen(&self, seen: &Seen) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE storage_accounts SET state=$2, ends_at=$3, read_ms=$4, cap_micros=COALESCE($6, cap_micros) \
             WHERE seal_id=$1 AND card_id IS NOT DISTINCT FROM $5 AND read_ms <= $4",
        )
        .bind(seen.agent.as_slice())
        .bind(seen.state.as_str())
        .bind(seen.ends_at)
        .bind(seen.read_ms)
        .bind(seen.card_id.as_deref())
        .bind(seen.cap_micros)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn tried(&self, agent: SealId, at: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE storage_accounts SET tried_at=$2 WHERE seal_id=$1")
            .bind(agent.as_slice())
            .bind(at)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>> {
        Ok(sqlx::query_as::<_, RawGuest>(
            "SELECT account_id,seal_id,owner,key_number,key_id,key_address,key_principal,expires_at,month_micros \
             FROM storage_guests WHERE account_id=$1 AND seal_id=$2",
        )
        .bind(account_id)
        .bind(guest.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .map(TryInto::try_into)
        .transpose()?)
    }

    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO storage_guests(account_id,seal_id,owner,key_number,key_id,key_address,key_principal,expires_at,month_micros) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
             ON CONFLICT (account_id,seal_id) DO UPDATE SET \
               owner=EXCLUDED.owner, key_number=EXCLUDED.key_number, key_id=EXCLUDED.key_id, key_address=EXCLUDED.key_address, \
               key_principal=EXCLUDED.key_principal, expires_at=EXCLUDED.expires_at, month_micros=EXCLUDED.month_micros \
             WHERE (EXCLUDED.key_number, EXCLUDED.expires_at, EXCLUDED.month_micros) \
                   > (storage_guests.key_number, storage_guests.expires_at, storage_guests.month_micros)",
        )
        .bind(&row.account_id)
        .bind(row.guest.as_slice())
        .bind(format!("{:#x}", row.owner))
        .bind(row.key_number as i32)
        .bind(&row.key_id)
        .bind(format!("{:#x}", row.key_address))
        .bind(&row.key_principal)
        .bind(row.expires_at)
        .bind(row.month_micros)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn due(
        &self,
        not_active_after: i64,
        seen_after: i64,
        at_most: usize,
    ) -> anyhow::Result<Vec<SealId>> {
        let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
            "SELECT seal_id FROM storage_accounts \
             WHERE account_id IS NOT NULL \
               AND (wanted_card IS NOT NULL \
                    OR (state = 'active' AND card_owner IS NOT NULL AND key_owner IS DISTINCT FROM card_owner) \
                    OR (state <> 'active' AND read_ms + $1 * 1000 <= (extract(epoch from now()) * 1000)::bigint) \
                    OR read_ms + $2 * 1000 <= (extract(epoch from now()) * 1000)::bigint) \
             ORDER BY (wanted_card IS NOT NULL \
                       OR (state = 'active' AND card_owner IS NOT NULL AND key_owner IS DISTINCT FROM card_owner)) DESC, \
                      tried_at ASC, read_ms ASC, seal_id ASC LIMIT $3",
        )
        .bind(not_active_after)
        .bind(seen_after)
        .bind(at_most as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(seal,)| Ok(SealId::try_from(seal.as_slice())?))
            .collect()
    }
}
