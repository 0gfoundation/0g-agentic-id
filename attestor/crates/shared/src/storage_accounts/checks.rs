//! What the routes, a boot and a merge ask for, against the store.

use super::ahead::{Ahead, AheadLimits};
use super::rows::{RowWrite, SeenState, StorageRow, StorageStore};
use super::settle::{self, brought_by, max_bytes, month_window, sight, standing_for, standing_of};
use super::Limits;
use crate::account_service::{
    AccountError, AccountService, Card, CardState, Standing, StorageMoney,
};
use crate::agent_storage::{
    files_to_read, AgentFile, AgentFiles, AgentOwners, AgentStorage, CardStanding, CleanUpKey,
    Deletion, FileAhead, ListedStorage, Offer, OwnAccount, OwnStorage, ReadKey, StorageAccess, StorageError,
    StorageView, Tended, Whose,
};
use crate::config::StorageAccounts;
use crate::kms::KmsClient;
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use futures::future::{BoxFuture, FutureExt, Shared};
use futures::stream::BoxStream;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub(super) const AWAY: &str = "the 0G account service cannot be reached at the moment; try again";
const NOT_READ: &str = "the attestor cannot read its records at the moment; try again";
const NO_LIST: &str = "the attestor cannot read the agent's list of files at the moment; try again";
const NO_OWNER: &str =
    "the attestor cannot tell at the moment whom the agent belongs to; try again";
pub(super) const KEYMAKER: &str = "the key maker cannot be reached at the moment; try again";
const KEYS_NOT_READY: &str =
    "the keys to this agent's storage are not ready; start the agent again";
pub(super) const BROKEN_KEY: &str =
    "a key to this agent's storage does not work; AgentDNA has to repair it";
const SWITCHED_OFF: &str =
    "storage from 0G accounts is switched off here at the moment; try again later";

/// How long after a refusal of the storage service the key is asked again.
const ASKED_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_millis(500);

/// What a guest key that could not be made says to the owner.
fn guest_said(error: settle::SettleError) -> StorageError {
    match error {
        settle::SettleError::Refused(op, code) => {
            tracing::error!(op, code = %code, "storage: a guest key could not be made");
            StorageError::Unavailable(AWAY.into())
        }
        settle::SettleError::Unavailable(op, why) => {
            tracing::warn!(op, why = %why, "storage: no answer for a guest key");
            no_answer(op)
        }
        settle::SettleError::Busy => StorageError::Busy,
    }
}

/// The sentence for whoever gave no answer.
fn no_answer(op: &str) -> StorageError {
    StorageError::Unavailable(if op == "kms" { KEYMAKER } else { AWAY }.into())
}

/// Whether a start makes a container, which reads all of its files, or wakes
/// one that has them on its disk.
#[derive(Clone, Copy)]
enum Container {
    New,
    There,
}

/// What one page of the account service came to: an answer, a refusal (an
/// answer too), or nothing at all.
enum Heard<T> {
    Yes(T),
    Refused,
    Nothing,
}

impl<T> Heard<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Heard<U> {
        match self {
            Self::Yes(value) => Heard::Yes(f(value)),
            Self::Refused => Heard::Refused,
            Self::Nothing => Heard::Nothing,
        }
    }
}

/// The attestor's own records could not be read: the database's word stays in
/// the log, the owner reads a sentence without a host in it.
pub(crate) fn records(error: impl std::fmt::Display) -> StorageError {
    tracing::warn!(error = %error, "storage: the attestor's records cannot be read");
    StorageError::Unavailable(NOT_READ.into())
}

async fn asked<T, E>(
    what: impl std::future::Future<Output = std::result::Result<T, E>>,
    limit: std::time::Duration,
) -> Option<T> {
    match tokio::time::timeout(limit, what).await {
        Ok(Ok(value)) => Some(value),
        _ => None,
    }
}

/// As [`asked`], with a deadline instead of a duration: whatever is left of it
/// is the whole call's time.
async fn asked_until<T, E>(
    what: impl std::future::Future<Output = std::result::Result<T, E>>,
    until: tokio::time::Instant,
) -> Option<T> {
    let left = until.saturating_duration_since(tokio::time::Instant::now());
    asked(what, left).await
}

/// What the account service said, as a word for the owner: its refusal no
/// person can put right reads like no answer, its code goes into the log.
pub(crate) fn said(error: &AccountError) -> StorageError {
    match error {
        AccountError::Refused { code, .. } if code == "storage_not_ready" => StorageError::NotReady,
        AccountError::Refused { op, code } => {
            tracing::error!(op, code = %code, "storage: the account service refused");
            StorageError::Unavailable(AWAY.into())
        }
        AccountError::Unavailable { op, why } => {
            tracing::warn!(op, why = %why, "storage: no answer from the account service");
            StorageError::Unavailable(AWAY.into())
        }
        one @ (AccountError::KeyTaken | AccountError::OtherCard) => {
            tracing::error!(error = %one, "storage: the account service said neither yes nor no");
            StorageError::Unavailable(AWAY.into())
        }
    }
}

/// The rules over the account service, with their two tables. Without a
/// service every owner-facing answer is off; a start still decides from the
/// row alone.
pub struct AccountStorage {
    pub(crate) settings: Option<StorageAccounts>,
    pub(crate) store: Arc<dyn StorageStore>,
    pub(crate) service: Option<Arc<dyn AccountService>>,
    pub(crate) kms: Arc<dyn KmsClient>,
    pub(crate) files: Arc<dyn AgentFiles>,
    pub(crate) owners: Arc<dyn AgentOwners>,
    pub(crate) limits: Limits,
    pub(crate) chain_id: u64,
    pub(crate) contract: Address,
    /// Unix seconds.
    pub(crate) now: Box<dyn Fn() -> i64 + Send + Sync>,
    /// Unix milliseconds: which of two readings of the cards began later.
    pub(crate) moment: Box<dyn Fn() -> i64 + Send + Sync>,
    /// The clean-up's keys that the storage service turned down for good.
    pub(super) dead_cleaners: Mutex<HashSet<Address>>,
    pub(super) ahead: Arc<Ahead>,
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
        owners: Arc<dyn AgentOwners>,
    ) -> Arc<Self> {
        Arc::new(Self {
            settings,
            store,
            service,
            kms,
            files,
            owners,
            limits: Limits::default(),
            chain_id,
            contract,
            now: Box::new(|| chrono::Utc::now().timestamp()),
            moment: Box::new(|| chrono::Utc::now().timestamp_millis()),
            dead_cleaners: Default::default(),
            ahead: Ahead::new(AheadLimits::default()),
        })
    }

    /// The clock the money window and the guest keys go by.
    pub fn with_limits(mut self: Arc<Self>, limits: Limits) -> Arc<Self> {
        Arc::get_mut(&mut self).expect("one holder").limits = limits;
        self
    }

    pub fn with_clock(
        mut self: Arc<Self>,
        now: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Arc<Self> {
        let now = Arc::new(now);
        let own = Arc::get_mut(&mut self).expect("one holder");
        own.moment = Box::new({
            let now = now.clone();
            move || now() * 1000
        });
        own.now = Box::new(move || now());
        self
    }

    /// The clock, said in milliseconds.
    #[cfg(test)]
    pub(crate) fn with_moments(
        mut self: Arc<Self>,
        moment: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Arc<Self> {
        let moment = Arc::new(moment);
        let own = Arc::get_mut(&mut self).expect("one holder");
        own.now = Box::new({
            let moment = moment.clone();
            move || moment() / 1000
        });
        own.moment = Box::new(move || moment());
        self
    }
}

#[async_trait::async_trait]
impl AgentStorage for AccountStorage {
    async fn own_account(&self, agent: SealId) -> Result<Option<OwnAccount>, StorageError> {
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(account) = row.as_ref().and_then(|row| row.account_id.clone()) else {
            return Ok(None);
        };
        let cap = row.expect("read").cap_micros;
        Ok(Some(OwnAccount {
            account,
            max_bytes: cap.map_or(0, max_bytes),
        }))
    }

    async fn read_the_card_again(&self, agent: SealId) {
        let Ok(Some(row)) = self.store.get(agent).await else {
            return;
        };
        let Some(account) = row.account_id.clone() else {
            return;
        };
        if (self.moment)() < row.read_ms + self.limits.card_again_after_ms {
            return;
        }
        let until = tokio::time::Instant::now() + self.limits.card_again;
        if let (row, Heard::Yes((cards, read_ms))) = self.read_cards(&row, &account, until).await {
            if sight(&cards, None).live.is_some() {
                self.note_once(&row, &cards, read_ms, None).await;
            }
        }
    }

    async fn look(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError> {
        let Some(service) = self.service.as_deref() else {
            return Err(StorageError::Off);
        };
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(account) = row.as_ref().and_then(|row| row.account_id.clone()) else {
            let files = asked(self.files.current_files(agent), self.limits.page).await;
            return Ok(StorageView {
                account: None,
                state: CardStanding::None,
                cap_micros: None,
                used_micros: None,
                held_bytes: None,
                max_bytes: None,
                paid_until: None,
                kept_until: None,
                offers: Some(Vec::new()),
                needed: files.map(|files| !files.is_empty()),
            });
        };
        let until = tokio::time::Instant::now() + self.limits.page;
        let (from, to) = month_window((self.now)());
        let row = row.unwrap_or_else(|| StorageRow::fresh(agent));
        let ((row_after, heard), money, held, files) = tokio::join!(
            self.read_cards(&row, &account, until),
            asked_until(service.money(&account, from, to), until),
            asked_until(self.files.held_bytes(&account), until),
            asked_until(self.files.current_files(agent), until),
        );
        let mut view = StorageView {
            account: Some(account.clone()),
            state: CardStanding::None,
            cap_micros: None,
            used_micros: None,
            held_bytes: held,
            max_bytes: None,
            paid_until: None,
            kept_until: None,
            offers: None,
            needed: None,
        };
        match heard {
            Heard::Yes((cards, read_ms)) => {
                self.note_once(&row_after, &cards, read_ms, money.clone())
                    .await;
                let seen = sight(&cards, money.clone());
                let noted = settle::noted(&row_after, &cards, money.clone());
                view.state = standing_of(noted.state, &row_after, owner, seen.live.as_deref());
                view.cap_micros = seen.cap_micros;
                match noted.state {
                    SeenState::Ending => view.paid_until = noted.ends_at,
                    SeenState::Unpaid => view.kept_until = noted.ends_at,
                    _ => {}
                }
                view.offers = Some(
                    cards
                        .iter()
                        .filter(|card| card.state == CardState::Offered)
                        .map(|card| Offer {
                            id: card.id.clone(),
                            sponsor_id: card.sponsor_id.clone(),
                            cap_micros: card.cap_micros,
                            expires_at: card.expires_at.unwrap_or(0),
                        })
                        .collect(),
                );
            }
            Heard::Refused | Heard::Nothing => {
                view.state = standing_for(&row_after, owner, None);
                view.cap_micros = row_after.cap_micros;
                match row_after.state {
                    SeenState::Ending => view.paid_until = row_after.ends_at,
                    SeenState::Unpaid => view.kept_until = row_after.ends_at,
                    _ => {}
                }
            }
        }
        view.used_micros = money.as_ref().map(|money| money.used_micros);
        view.max_bytes = view.cap_micros.map(max_bytes);
        view.needed = files.map(|files| !files.is_empty());
        Ok(view)
    }

    async fn open(&self, agent: SealId, owner: Address) -> Result<StorageView, StorageError> {
        let Some(service) = self.service.as_deref() else {
            return Err(StorageError::Off);
        };
        if let Err(error) = self.store.make(agent).await {
            return Err(records(error));
        }
        let turn = match self
            .store
            .take_turn(agent, self.limits.turn.as_secs() as i64)
            .await
        {
            Ok(Some(turn)) => turn,
            Ok(None) => return Err(StorageError::Busy),
            Err(error) => return Err(records(error)),
        };
        let said = match self.store.get(agent).await {
            Ok(Some(row)) if row.account_id.is_some() => Ok(()),
            Ok(_) => match tokio::time::timeout(self.limits.request, service.open(agent)).await {
                Ok(Ok(account)) => match self
                    .store
                    .write(agent, &turn.id, &RowWrite::Account(account))
                    .await
                {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(StorageError::Busy),
                    Err(error) => Err(records(error)),
                },
                Ok(Err(error)) => Err(said(&error)),
                Err(_) => Err(StorageError::Unavailable(AWAY.into())),
            },
            Err(error) => Err(records(error)),
        };
        if let Err(error) = self.store.end_turn(agent, &turn.id).await {
            tracing::warn!(error = %error, "storage: the turn stays until it runs out");
        }
        match said {
            Ok(()) => self.look(agent, owner).await,
            Err(error) => Err(error),
        }
    }

    async fn accept(
        &self,
        agent: SealId,
        owner: Address,
        offer: &str,
        wallet_signed: bool,
    ) -> Result<StorageView, StorageError> {
        let Some(service) = self.service.as_deref() else {
            return Err(StorageError::Off);
        };
        let turn = match self
            .store
            .take_turn(agent, self.limits.turn.as_secs() as i64)
            .await
        {
            Ok(Some(turn)) => turn,
            Ok(None) if self.store.get(agent).await.map_err(records)?.is_none() => {
                return Err(StorageError::NoSuchOffer)
            }
            Ok(None) => return Err(StorageError::Busy),
            Err(error) => return Err(records(error)),
        };
        let said = match tokio::time::timeout(
            self.limits.request,
            self.accept_under(agent, owner, offer, wallet_signed, service, &turn.id),
        )
        .await
        {
            Ok(said) => said,
            Err(_) => {
                tracing::warn!("storage: one accept is cut at its limit");
                Err(StorageError::Unavailable(AWAY.into()))
            }
        };
        if let Err(error) = self.store.end_turn(agent, &turn.id).await {
            tracing::warn!(error = %error, "storage: the turn stays until it runs out");
        }
        said
    }

    async fn ready(&self, agent: SealId, owner: Address) -> Result<(), StorageError> {
        self.ready_for(agent, owner, Container::New).await
    }

    async fn ready_to_resume(&self, agent: SealId, owner: Address) -> Result<(), StorageError> {
        self.ready_for(agent, owner, Container::There).await
    }

    fn read_ahead(&self, agent: SealId, access: &StorageAccess) -> bool {
        match &self.service {
            Some(service) => self.ahead.begin(agent, access, service.clone()),
            None => false,
        }
    }

    fn offer_files(&self, agent: SealId, access: &StorageAccess) -> bool {
        match &self.service {
            Some(service) => self.ahead.offer(agent, access, service.clone()),
            None => false,
        }
    }

    fn files_ahead(&self, agent: SealId) -> Option<BoxStream<'static, FileAhead>> {
        self.ahead.take(agent)
    }

    async fn for_boot(
        &self,
        agent: SealId,
        owner: Address,
    ) -> Result<Option<StorageAccess>, StorageError> {
        if self.settings.is_none() {
            return self.needs_no_settings(agent).await.map(|()| None);
        }
        let (files, own) =
            tokio::join!(self.files.current_files(agent), self.row_and_key(agent));
        let files = match files {
            Ok(files) => files,
            Err(_) => return Err(StorageError::Unavailable(NO_LIST.into())),
        };
        if !files.is_empty() {
            let settings = self
                .settings
                .as_ref()
                .ok_or_else(|| StorageError::Unavailable(SWITCHED_OFF.into()))?;
            let Some((row, secret)) = own? else {
                return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
            };
            let Some(account) = row.account_id.clone() else {
                return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
            };
            if row.key_id.is_none() || row.key_owner != Some(owner) {
                return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
            }
            let secret = match secret? {
                Some(secret) => secret,
                None => return Err(StorageError::Unavailable(KEYS_NOT_READY.into())),
            };
            let pays = row.card_owner == Some(owner) && row.state == SeenState::Active;
            let read = self
                .guests_at_boot(agent, owner, pays, &account, &files)
                .await?;
            let held = self
                .files
                .held_bytes(&account)
                .await
                .map_err(|_| StorageError::Unavailable(NOT_READ.into()))?;
            let access = StorageAccess {
                version: 1,
                relayer: settings.relayer.clone(),
                chain_id: self.chain_id,
                payouts: format!("{:#x}", settings.payouts),
                write: Some(OwnStorage {
                    account: account.clone(),
                    key: B256::from(secret),
                    max_bytes: row.cap_micros.map_or(0, max_bytes),
                    held_bytes: held,
                }),
                read,
                files: files_to_read(&files),
            };
            return Ok(Some(access));
        }
        let Some(settings) = self.settings.as_ref() else {
            return Ok(None);
        };
        let Some((row, secret)) = own? else {
            return Ok(None);
        };
        if row.account_id.is_none() {
            return Ok(None);
        }
        if !(row.key_id.is_some()
            && row.key_owner == Some(owner)
            && row.card_owner == Some(owner)
            && row.state == SeenState::Active)
        {
            return Ok(None);
        }
        let account = row.account_id.clone().expect("checked");
        let Some(secret) = secret? else {
            return Ok(None);
        };
        let held = self
            .files
            .held_bytes(&account)
            .await
            .map_err(|_| StorageError::Unavailable(NOT_READ.into()))?;
        Ok(Some(StorageAccess {
            version: 1,
            relayer: settings.relayer.clone(),
            chain_id: self.chain_id,
            payouts: format!("{:#x}", settings.payouts),
            write: Some(OwnStorage {
                account,
                key: B256::from(secret),
                max_bytes: row.cap_micros.map_or(0, max_bytes),
                held_bytes: held,
            }),
            read: Vec::new(),
            files: Vec::new(),
        }))
    }

    async fn for_merge(
        &self,
        source: SealId,
        reader: SealId,
    ) -> Result<Option<StorageAccess>, StorageError> {
        let files = match self.files.current_files(source).await {
            Ok(files) => files,
            Err(_) => return Err(StorageError::Unavailable(NO_LIST.into())),
        };
        if files.is_empty() {
            return Ok(None);
        }
        let Some(settings) = self.settings.as_ref() else {
            return Err(StorageError::Unavailable(SWITCHED_OFF.into()));
        };
        let owner = match self.owners.owner_now(reader).await {
            Ok(Some(owner)) => owner,
            Ok(None) | Err(_) => return Err(StorageError::Unavailable(NO_OWNER.into())),
        };
        let reader_row = self.store.get(reader).await.map_err(records)?;
        let own = reader_row.as_ref().and_then(|row| row.account_id.clone());
        let accounts = other_accounts(&files, None);
        let made = tokio::time::timeout(self.limits.request, async {
            let each = accounts.into_iter().map(|account| {
                let own = own.clone();
                let reader_row = &reader_row;
                let files = &files;
                async move {
                    if Some(&account) == own.as_ref() {
                        let Some(row) = reader_row.as_ref() else {
                            return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
                        };
                        if row.key_owner != Some(owner) {
                            return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
                        }
                        let Some(secret) = self.own_key_of(row, &account).await? else {
                            return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
                        };
                        Ok(ReadKey {
                            account,
                            key: B256::from(secret),
                        })
                    } else {
                        let guest = self
                            .guest_for(reader, owner, &account, account_sizes(&files, &account))
                            .await
                            .map_err(guest_said)?;
                        Ok(ReadKey {
                            account,
                            key: B256::from(guest.secret),
                        })
                    }
                }
            });
            futures::future::join_all(each).await
        })
        .await
        .map_err(|_| StorageError::Unavailable(AWAY.into()))?;
        let read = made.into_iter().collect::<Result<Vec<_>, _>>()?;
        Ok(Some(StorageAccess {
            version: 1,
            relayer: settings.relayer.clone(),
            chain_id: self.chain_id,
            payouts: format!("{:#x}", settings.payouts),
            write: None,
            read,
            files: Vec::new(),
        }))
    }

    async fn listed(
        &self,
        agents: &[(SealId, Address)],
    ) -> Result<HashMap<SealId, ListedStorage>, StorageError> {
        let wanted: Vec<SealId> = agents.iter().map(|(agent, _)| *agent).collect();
        let rows = self.store.get_many(&wanted).await.map_err(records)?;
        Ok(agents
            .iter()
            .filter_map(|(agent, owner)| {
                let row = rows.get(agent)?;
                row.account_id.as_ref()?;
                let cap = match row.state {
                    SeenState::Active | SeenState::Ending => row.cap_micros,
                    _ => None,
                };
                let ends_at = match row.state {
                    SeenState::Ending | SeenState::Unpaid => row.ends_at,
                    _ => None,
                };
                Some((
                    *agent,
                    ListedStorage {
                        state: standing_for(row, *owner, None),
                        cap_micros: cap,
                        ends_at,
                    },
                ))
            })
            .collect())
    }

    async fn clean_up_key(&self, agent: SealId) -> Result<Option<CleanUpKey>, StorageError> {
        self.cleaner_of(agent).await
    }

    async fn delete_file(&self, key: &CleanUpKey, hash: B256) -> Result<Deletion, StorageError> {
        self.delete_with(key, hash).await
    }

    async fn send_notices_code(&self, address: &str) -> Result<(), StorageError> {
        let Some(service) = self.service.as_deref() else {
            return Err(StorageError::Off);
        };
        match service.send_notices_code(address).await {
            Ok(()) => Ok(()),
            Err(AccountError::Refused { op, code }) => {
                tracing::error!(op, code = %code, "storage: the code for notices was not taken");
                Err(StorageError::NoticesRefused(code))
            }
            Err(AccountError::Unavailable { op, why }) => {
                tracing::warn!(op, why = %why, "storage: no answer about the notices address");
                Err(StorageError::Unavailable(AWAY.into()))
            }
            Err(_) => Err(StorageError::Unavailable(AWAY.into())),
        }
    }

    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), StorageError> {
        let Some(service) = self.service.as_deref() else {
            return Err(StorageError::Off);
        };
        match service.bind_notices(address, code).await {
            Ok(()) => Ok(()),
            Err(AccountError::Refused { op, code }) => {
                tracing::error!(op, code = %code, "storage: the address for notices was not taken");
                Err(StorageError::NoticesRefused(code))
            }
            Err(AccountError::Unavailable { op, why }) => {
                tracing::warn!(op, why = %why, "storage: no answer about the notices address");
                Err(StorageError::Unavailable(AWAY.into()))
            }
            Err(_) => Err(StorageError::Unavailable(AWAY.into())),
        }
    }

    async fn tend(&self) -> Result<Tended, StorageError> {
        if self.service.is_none() {
            return Ok(Tended::default());
        }
        let due = self
            .store
            .due(
                self.limits.not_active_after,
                self.limits.seen_after,
                self.limits.batch,
            )
            .await
            .map_err(records)?;
        let mut counted = Tended::default();
        let mut away = 0;
        for chunk in due.chunks(self.limits.chunk) {
            let held: Vec<Looked> = futures::future::join_all(
                chunk
                    .iter()
                    .map(|agent| self.look_after(*agent, true, None)),
            )
            .await;
            for outcome in held {
                match outcome {
                    Looked::Skipped | Looked::Cut => {}
                    Looked::Done => {
                        counted.agents += 1;
                        away = 0;
                    }
                    Looked::Answered => {
                        counted.agents += 1;
                        counted.failed += 1;
                        away = 0;
                    }
                    Looked::Away => {
                        counted.agents += 1;
                        counted.failed += 1;
                        away += 1;
                    }
                    Looked::Unowned => {
                        counted.agents += 1;
                        counted.failed += 1;
                    }
                }
            }
            if away >= self.limits.away_after {
                tracing::error!("storage: the account service is away; the pass ends early");
                break;
            }
        }
        let Some(service) = self.service.as_deref() else {
            return Ok(counted);
        };
        match service.notices_ready().await {
            Ok(true) => {}
            Ok(false) => tracing::error!(
                "storage: no agent can save anything until the notices address is bound again (POST /storage/notices)"
            ),
            Err(error) => tracing::warn!(error = %format!("{error:?}"), "storage: notices cannot be asked"),
        }
        Ok(counted)
    }
}

impl AccountStorage {
    /// One accept under a held turn: the wish, the settle, and the look that
    /// answers it.
    async fn accept_under(
        &self,
        agent: SealId,
        owner: Address,
        offer: &str,
        wallet_signed: bool,
        service: &dyn AccountService,
        turn: &str,
    ) -> Result<StorageView, StorageError> {
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row else {
            return Err(StorageError::NoSuchOffer);
        };
        let Some(account) = row.account_id.clone() else {
            return Err(StorageError::NoSuchOffer);
        };
        let until = tokio::time::Instant::now() + self.limits.page;
        let (row, heard) = self.read_cards(&row, &account, until).await;
        let (cards, read_ms) = match heard {
            Heard::Yes((cards, read_ms)) => (cards, read_ms),
            _ => return Err(StorageError::Unavailable(AWAY.into())),
        };
        let wanted = cards.iter().find(|card| card.id == offer);
        let acceptable = match wanted.map(|card| card.state) {
            Some(CardState::Offered) => true,
            Some(CardState::Active) => {
                (row.card_id.as_deref() == Some(offer) && row.card_owner == Some(owner))
                    || (row.wanted_card.as_deref() == Some(offer)
                        && row.wanted_owner == Some(owner))
            }
            _ => false,
        };
        if !acceptable {
            return Err(StorageError::NoSuchOffer);
        }
        if !wallet_signed {
            let seen = sight(&cards, None);
            if seen.state == SeenState::Active
                && seen.live.as_deref() != Some(offer)
                && !matches!(brought_by(&row, seen.live.as_deref()), Some(by) if by != owner)
            {
                return Err(StorageError::WalletNeeded);
            }
        }
        if !self
            .store
            .write(
                agent,
                turn,
                &RowWrite::Wanted {
                    card: offer.to_string(),
                    owner,
                },
            )
            .await
            .map_err(records)?
        {
            return Err(StorageError::Busy);
        }
        let mut row = row;
        row.wanted_card = Some(offer.to_string());
        row.wanted_owner = Some(owner);
        let keys = settle::KeySource {
            chain_id: self.chain_id,
            contract: self.contract,
        };
        match settle::settle(
            self.store.as_ref(),
            service,
            self.kms.as_ref(),
            &keys,
            &row,
            owner,
            turn,
            &cards,
            read_ms,
            &self.moment,
        )
        .await
        {
            Ok(_) => {}
            Err(settle::SettleError::Refused(_, code)) => {
                let now = self.look(agent, owner).await?;
                return Err(StorageError::CardRefused {
                    reason: code,
                    now: Box::new(now),
                });
            }
            Err(settle::SettleError::Unavailable(op, why)) => {
                tracing::warn!(op, why = %why, "storage: no answer while settling");
                return Err(no_answer(op));
            }
            Err(settle::SettleError::Busy) => return Err(StorageError::Busy),
        }
        self.look(agent, owner).await
    }
}

async fn while_it_goes_on<T>(
    wanted: impl std::future::Future<Output = T>,
    other: impl std::future::Future,
) -> T {
    let other = async {
        other.await;
        std::future::pending::<()>().await
    };
    tokio::select! {
        biased;
        got = wanted => got,
        () = other => unreachable!(),
    }
}

struct Begun<'a> {
    at: tokio::time::Instant,
    row: StorageRow,
    looked: Looked,
    cards: Option<Vec<Card>>,
    standing: Shared<BoxFuture<'a, Option<FirstWord>>>,
    guests: EarlyWords,
}

type EarlyWords = HashMap<String, (B256, FirstWord)>;
type RowAndKey = (StorageRow, Result<Option<[u8; 32]>, StorageError>);

#[derive(Clone)]
struct FirstWord {
    told: Option<Standing>,
    took: std::time::Duration,
}

/// What one pass over one agent came to.
#[derive(Clone, Copy, Debug)]
enum Looked {
    /// Somebody else held the turn.
    Skipped,
    /// Everything was done.
    Done,
    /// Something was said, but not well.
    Answered,
    /// No answer at all.
    Away,
    /// Whom the agent belongs to could not be said: everything stays, and it
    /// is not the account service's fault.
    Unowned,
    Cut,
}

fn went(answer: &Result<bool, settle::SettleError>) -> Looked {
    match answer {
        Ok(_) => Looked::Done,
        Err(settle::SettleError::Unavailable(op, why)) => {
            tracing::warn!(op, why = %why, "storage: no answer");
            Looked::Away
        }
        Err(one) => {
            tracing::warn!(one = ?one, "storage: the settle said no");
            Looked::Answered
        }
    }
}

fn other_accounts(files: &[AgentFile], except: Option<&str>) -> Vec<String> {
    let mut accounts = Vec::new();
    for file in files {
        if Some(file.account.as_str()) != except && !accounts.contains(&file.account) {
            accounts.push(file.account.clone());
        }
    }
    accounts
}

/// What the row alone says a start that cannot read the cards: a card in
/// force that somebody else brought is `Other`, whatever its last seen state.
fn row_alone_standing(row: &StorageRow, owner: Address) -> CardStanding {
    if row.card_owner == Some(owner) {
        return CardStanding::Active;
    }
    if row.card_id.is_some() {
        return CardStanding::Other;
    }
    standing_for(row, owner, None)
}

fn account_sizes(files: &[AgentFile], account: &str) -> Vec<u64> {
    files
        .iter()
        .filter(|file| file.account == account)
        .map(|file| file.size)
        .collect()
}

impl AccountStorage {
    fn keys(&self) -> settle::KeySource {
        settle::KeySource {
            chain_id: self.chain_id,
            contract: self.contract,
        }
    }

    async fn row_and_key(&self, agent: SealId) -> Result<Option<RowAndKey>, StorageError> {
        let Some(row) = self.store.get(agent).await.map_err(records)? else {
            return Ok(None);
        };
        let secret = match &row.account_id {
            Some(account) => self.own_key_of(&row, account).await,
            None => Ok(None),
        };
        Ok(Some((row, secret)))
    }

    /// The key of the row, derived by its number, given out only when its
    /// address is the one the row says.
    async fn own_key_of(
        &self,
        row: &StorageRow,
        account: &str,
    ) -> Result<Option<[u8; 32]>, StorageError> {
        let Some(owner) = row.key_owner.filter(|_| row.key_number > 0) else {
            return Ok(None);
        };
        let material = crate::account_service::storage_key_material(
            self.chain_id,
            self.contract,
            account,
            row.agent,
            owner,
            row.key_number,
        );
        let secret = self
            .kms
            .derive(&material)
            .await
            .map_err(|_| StorageError::Unavailable(KEYMAKER.into()))?;
        let address = crate::account_service::address_of(&secret);
        if row.key_address != Some(address) {
            tracing::error!("storage: the key of a row is not the one it says");
            return Err(StorageError::Unavailable(BROKEN_KEY.into()));
        }
        Ok(Some(secret))
    }

    /// The guest keys of a boot. The start check has made them; one that is
    /// missing has come up since, because the list names another account now or
    /// because a key has ended under a container that runs on. It is made here,
    /// but only while the present owner's own card pays.
    async fn guests_at_boot(
        &self,
        agent: SealId,
        owner: Address,
        pays: bool,
        own: &str,
        files: &[AgentFile],
    ) -> Result<Vec<ReadKey>, StorageError> {
        let each = other_accounts(files, Some(own))
            .into_iter()
            .map(|account| async move {
                if let Some(key) = self.living_guest_key(agent, owner, &account).await? {
                    return Ok(key);
                }
                if !pays {
                    return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
                }
                let guest = self
                    .guest_for(agent, owner, &account, account_sizes(files, &account))
                    .await
                    .map_err(guest_said)?;
                Ok(ReadKey {
                    account,
                    key: B256::from(guest.secret),
                })
            });
        tokio::time::timeout(self.limits.page, futures::future::join_all(each))
            .await
            .map_err(|_| StorageError::Unavailable(AWAY.into()))?
            .into_iter()
            .collect()
    }

    /// The living key that `agent`, who belongs to `owner`, has as a guest of
    /// `account`, derived by its number.
    async fn living_guest_key(
        &self,
        agent: SealId,
        owner: Address,
        account: &str,
    ) -> Result<Option<ReadKey>, StorageError> {
        let row = self.store.guest(account, agent).await.map_err(records)?;
        let Some(row) = row.filter(|row| row.owner == owner && row.expires_at > (self.now)())
        else {
            return Ok(None);
        };
        let material = crate::account_service::storage_key_material(
            self.chain_id,
            self.contract,
            account,
            agent,
            owner,
            row.key_number,
        );
        let secret = self
            .kms
            .derive(&material)
            .await
            .map_err(|_| StorageError::Unavailable(KEYMAKER.into()))?;
        if crate::account_service::address_of(&secret) != row.key_address {
            tracing::error!("storage: a guest key of a row is not the one it says");
            return Err(StorageError::Unavailable(BROKEN_KEY.into()));
        }
        Ok(Some(ReadKey {
            account: account.to_string(),
            key: B256::from(secret),
        }))
    }

    async fn guest_for(
        &self,
        reader: SealId,
        owner: Address,
        account: &str,
        sizes: Vec<u64>,
    ) -> Result<settle::Guest, settle::SettleError> {
        let service = self.service.as_deref().expect("asked with settings");
        settle::guest_key(
            self.store.as_ref(),
            service,
            self.kms.as_ref(),
            &self.keys(),
            reader,
            owner,
            account,
            &sizes,
            (self.now)(),
        )
        .await
    }

    /// Without the settings: an agent whose files lie on this storage waits
    /// until they are back, a clone without an account of its own too; everybody
    /// else goes on as before. A list that cannot be read holds up only an agent
    /// with a storage account, and where no agent ever had one nothing is read.
    async fn needs_no_settings(&self, agent: SealId) -> Result<(), StorageError> {
        let row = self.store.get(agent).await.map_err(records)?;
        let has_account = row.is_some_and(|row| row.account_id.is_some());
        if !has_account && self.store.is_empty().await.map_err(records)? {
            return Ok(());
        }
        match asked(self.files.current_files(agent), self.limits.page).await {
            Some(files) if files.is_empty() => Ok(()),
            Some(_) => Err(StorageError::Unavailable(SWITCHED_OFF.into())),
            None if has_account => Err(StorageError::Unavailable(NO_LIST.into())),
            None => Ok(()),
        }
    }

    async fn ready_for(
        &self,
        agent: SealId,
        owner: Address,
        container: Container,
    ) -> Result<(), StorageError> {
        if self.settings.is_none() {
            return self.needs_no_settings(agent).await;
        }
        if let Some(row) = self.row_in_order(agent, owner).await {
            return self.ready_at_once(agent, owner, row, container).await;
        }
        let Some(files) = asked(self.files.current_files(agent), self.limits.page).await else {
            return Err(StorageError::Unavailable(NO_LIST.into()));
        };
        if files.is_empty() {
            let until = tokio::time::Instant::now() + self.limits.page;
            self.look_after_inner(agent, false, Some(owner), Some(until)).await;
            return Ok(());
        }
        self.ready_on_files(agent, owner, &files, container, None).await
    }

    async fn row_in_order(&self, agent: SealId, owner: Address) -> Option<StorageRow> {
        let row = self.store.get(agent).await.ok().flatten()?;
        let in_order = row.account_id.is_some()
            && row.key_id.is_some()
            && row.key_owner == Some(owner)
            && row.card_owner == Some(owner)
            && row.wanted_card.is_none()
            && row.state == SeenState::Active;
        in_order.then_some(row)
    }

    async fn ready_at_once(
        &self,
        agent: SealId,
        owner: Address,
        row: StorageRow,
        container: Container,
    ) -> Result<(), StorageError> {
        let at = tokio::time::Instant::now();
        let until = at + self.limits.page;
        let standing = self.first_standing(row.clone(), until).boxed().shared();
        let read = async {
            tokio::join!(
                self.files_and_guests(agent, owner, &row, container, until),
                self.look_after_inner(agent, false, Some(owner), Some(until)),
            )
        };
        let (read, (looked, cards)) = while_it_goes_on(read, standing.clone()).await;
        let Some((files, guests)) = read else {
            return Err(StorageError::Unavailable(NO_LIST.into()));
        };
        if files.is_empty() {
            return Ok(());
        }
        let begun = Begun {
            at,
            row,
            looked,
            cards,
            standing,
            guests,
        };
        self.ready_on_files(agent, owner, &files, container, Some(begun))
            .await
    }

    async fn files_and_guests(
        &self,
        agent: SealId,
        owner: Address,
        row: &StorageRow,
        container: Container,
        until: tokio::time::Instant,
    ) -> Option<(Vec<AgentFile>, EarlyWords)> {
        let files = asked(self.files.current_files(agent), self.limits.page).await?;
        let (Container::New, Some(service)) = (container, self.service.as_deref()) else {
            return Some((files, EarlyWords::new()));
        };
        let each = other_accounts(&files, row.account_id.as_deref())
            .into_iter()
            .map(|account| async move {
                let living = asked_until(self.living_guest_key(agent, owner, &account), until).await;
                let key = living.flatten()?.key;
                let began = tokio::time::Instant::now();
                let told = asked_until(service.standing(&key.0), until).await;
                let took = began.elapsed();
                Some((account, (key, FirstWord { told, took })))
            });
        let guests = futures::future::join_all(each).await;
        Some((files, guests.into_iter().flatten().collect()))
    }

    async fn first_standing(
        &self,
        row: StorageRow,
        until: tokio::time::Instant,
    ) -> Option<FirstWord> {
        let service = self.service.as_deref()?;
        let account = row.account_id.clone()?;
        let secret = self.own_key_of(&row, &account).await.ok().flatten()?;
        let began = tokio::time::Instant::now();
        let told = asked_until(service.standing(&secret), until).await;
        Some(FirstWord {
            told,
            took: began.elapsed(),
        })
    }

    async fn ready_on_files(
        &self,
        agent: SealId,
        owner: Address,
        files: &[AgentFile],
        container: Container,
        begun: Option<Begun<'_>>,
    ) -> Result<(), StorageError> {
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row else {
            return Err(StorageError::CardMissing(CardStanding::None));
        };
        let Some(account) = row.account_id.clone() else {
            return Err(StorageError::CardMissing(CardStanding::None));
        };
        let others = other_accounts(files, Some(&account));
        let mut begun = begun;
        let at = begun
            .as_ref()
            .map_or_else(tokio::time::Instant::now, |begun| begun.at);
        let until = at + self.limits.start;
        let (looked, fresh) = match begun.as_mut() {
            Some(begun) if !matches!(begun.looked, Looked::Cut) => {
                (begun.looked, begun.cards.take())
            }
            _ => {
                self.look_after_inner(agent, false, Some(owner), Some(until))
                    .await
            }
        };
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row else {
            return Err(StorageError::CardMissing(CardStanding::None));
        };
        match (&fresh, looked) {
            (_, Looked::Cut) => return Err(StorageError::Unavailable(AWAY.into())),
            (Some(cards), Looked::Skipped) if Self::something_open(&row, cards) => {
                return Err(StorageError::Busy)
            }
            (Some(cards), _) if Self::something_open(&row, cards) => {
                return Err(StorageError::Unavailable(AWAY.into()))
            }
            _ => {}
        }
        let active_by_owner = match fresh.as_ref() {
            Some(cards) => {
                let seen = sight(cards, None);
                seen.state == SeenState::Active
                    && brought_by(&row, seen.live.as_deref()) == Some(owner)
            }
            None => row.card_owner == Some(owner),
        };
        if !active_by_owner {
            if fresh.is_none() && row.wanted_owner == Some(owner) {
                return Err(StorageError::Unavailable(AWAY.into()));
            }
            return match fresh.as_ref() {
                Some(cards) => {
                    let seen = sight(cards, None);
                    let state = settle::noted(&row, cards, None).state;
                    Err(StorageError::CardMissing(standing_of(
                        state,
                        &row,
                        owner,
                        seen.live.as_deref(),
                    )))
                }
                None => Err(StorageError::CardMissing(row_alone_standing(&row, owner))),
            };
        }
        if row.key_id.is_none() || row.key_owner != Some(owner) {
            tracing::warn!("storage: the key of the row was not made for this owner");
            return Err(StorageError::Unavailable(AWAY.into()));
        }
        let guest_futures: Vec<_> = others
            .iter()
            .map(|other| self.guest_for(agent, owner, other, account_sizes(files, other)))
            .collect();
        let left = until.saturating_duration_since(tokio::time::Instant::now());
        let (standing, early) = match begun {
            Some(begun) => {
                let is_same_row = begun.row.pays_and_opens() == row.pays_and_opens();
                (is_same_row.then_some(begun.standing), begun.guests)
            }
            None => (None, EarlyWords::new()),
        };
        let made = while_it_goes_on(
            tokio::time::timeout(left, futures::future::join_all(guest_futures)),
            futures::future::OptionFuture::from(standing.clone()),
        );
        let guests: Vec<settle::Guest> = match made.await {
            Ok(guests) => guests
                .into_iter()
                .collect::<Result<_, _>>()
                .map_err(guest_said)?,
            Err(_) => {
                tracing::warn!("storage: a guest key was not made inside the start");
                return Err(StorageError::Unavailable(AWAY.into()));
            }
        };
        let secret = self.own_key_of(&row, &account).await?;
        let Some(secret) = secret else {
            return Err(StorageError::Unavailable(KEYS_NOT_READY.into()));
        };
        let own_standing = async {
            let first_word = match standing {
                Some(standing) => standing.await,
                None => None,
            };
            self.standing_from(&secret, first_word).await
        };
        let needed = match container {
            Container::New => guests.as_slice(),
            Container::There => &[],
        };
        let (own_standing, guest_standings) = tokio::join!(
            own_standing,
            futures::future::join_all(
                needed
                    .iter()
                    .map(|guest| {
                        let first_word = early
                            .get(&guest.row.account_id)
                            .filter(|(key, _)| key.0 == guest.secret)
                            .map(|(_, word)| word.clone());
                        self.standing_from(&guest.secret, first_word)
                    })
            ),
        );
        let whose = self
            .store
            .agents_of_accounts(&others)
            .await
            .map_err(records)?;
        let mut refusals: Vec<(Whose, Standing)> = Vec::new();
        if let Some(standing) = own_standing.as_ref() {
            if !standing.serves {
                refusals.push((Whose::Own, standing.clone()));
            }
        }
        for (standing, guest) in guest_standings.iter().zip(needed) {
            if let Some(standing) = standing {
                if !standing.serves {
                    let Some(whose) = whose.get(&guest.row.account_id) else {
                        tracing::error!(
                            account_of_no_row = %guest.row.account_id,
                            "storage: a guest account that no row of ours names withheld a start"
                        );
                        return Err(StorageError::Unavailable(BROKEN_KEY.into()));
                    };
                    refusals.push((Whose::Agent(*whose), standing.clone()));
                }
            }
        }
        for (whose, standing) in refusals {
            if matches!(
                standing.reason.as_str(),
                "key_unknown" | "key_revoked" | "key_not_storage" | "account_inactive"
            ) {
                tracing::error!(
                    reason = %standing.reason,
                    "storage: a key this agent needs is broken; AgentDNA has to repair it"
                );
                return Err(StorageError::Unavailable(BROKEN_KEY.into()));
            }
            return Err(StorageError::Refused {
                whose,
                reason: standing.reason,
                resets_at: standing.resets_at,
            });
        }
        Ok(())
    }

    /// Whether the storage service serves this key. A refusal is asked again
    /// for a while, and the last answer counts.
    async fn standing_from(
        &self,
        secret: &[u8; 32],
        first_word: Option<FirstWord>,
    ) -> Option<Standing> {
        let service = self.service.as_deref()?;
        let (mut told, took) = match first_word {
            Some(FirstWord {
                told: Some(told), ..
            }) if told.serves => return Some(told),
            Some(FirstWord { told, took }) => {
                if took + ASKED_AGAIN_AFTER > self.limits.page {
                    return told;
                }
                (told, took)
            }
            None => (None, std::time::Duration::ZERO),
        };
        let began = tokio::time::Instant::now();
        let until = began + self.limits.page.saturating_sub(took);
        loop {
            if told.is_some() {
                if began.elapsed() + ASKED_AGAIN_AFTER > self.limits.not_served {
                    return told;
                }
                tokio::time::sleep(ASKED_AGAIN_AFTER).await;
            }
            if tokio::time::Instant::now() >= until {
                return told;
            }
            match asked_until(service.standing(secret), until).await {
                Some(next) if next.serves => return Some(next),
                Some(next) => told = Some(next),
                None => return told,
            }
        }
    }

    /// Reads the cards, settles what is open while the turn is free, and
    /// notes what was seen. One agent's trouble stays with that agent.
    async fn look_after(
        &self,
        agent: SealId,
        with_money: bool,
        owner: Option<Address>,
    ) -> Looked {
        self.look_after_inner(agent, with_money, owner, None).await.0
    }

    /// One reading of an agent's cards: the row before it and after it, and
    /// when the card in the row, the wish or their owners changed in between,
    /// the cards once more, not a third time. It gives back the last row, the
    /// cards with the millisecond in which the ones it uses were asked for.
    async fn read_cards(
        &self,
        row: &StorageRow,
        account: &str,
        until: tokio::time::Instant,
    ) -> (StorageRow, Heard<(Vec<Card>, i64)>) {
        let mut read_ms = (self.moment)();
        let mut heard = self.heard_until(account, until).await;
        let after = self
            .store
            .get(row.agent)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| row.clone());
        let before = (
            row.card_id.clone(),
            row.card_owner,
            row.wanted_card.clone(),
            row.wanted_owner,
        );
        let now = (
            after.card_id.clone(),
            after.card_owner,
            after.wanted_card.clone(),
            after.wanted_owner,
        );
        if before != now {
            read_ms = (self.moment)();
            heard = self.heard_until(account, until).await;
            return (
                self.store
                    .get(row.agent)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(after),
                heard.map(|cards| (cards, read_ms)),
            );
        }
        (after, heard.map(|cards| (cards, read_ms)))
    }

    /// Notes one reading in the row, once, dated by the millisecond in which
    /// its cards were asked for.
    async fn note_once(
        &self,
        row: &StorageRow,
        cards: &[Card],
        read_ms: i64,
        money: Option<StorageMoney>,
    ) {
        let mut seen = settle::noted(row, cards, money);
        seen.read_ms = read_ms;
        if let Err(error) = self.store.seen(&seen).await {
            tracing::warn!(error = %error, "storage: what was seen could not be noted");
        }
    }

    /// One reading; when something is open, the turn, a reading under it and
    /// the settle by those; and the one note of what was seen. `owner`: the
    /// present owner, when the caller was called with one; the pass asks the
    /// chain, and only for agents with something open.
    async fn look_after_inner(
        &self,
        agent: SealId,
        with_money: bool,
        owner: Option<Address>,
        until: Option<tokio::time::Instant>,
    ) -> (Looked, Option<Vec<Card>>) {
        let Some(service) = self.service.as_deref() else {
            return (Looked::Skipped, None);
        };
        let Some(row) = self.store.get(agent).await.ok().flatten() else {
            return (Looked::Skipped, None);
        };
        let Some(account) = row.account_id.clone() else {
            return (Looked::Skipped, None);
        };
        if let Err(error) = self.store.tried(agent, (self.now)()).await {
            tracing::warn!(error = %error, "storage: nobody learns that this was tried");
        }
        let read_until = self.bounded(until);
        let (row, heard) = self.read_cards(&row, &account, read_until).await;
        let (cards, read_ms) = match heard {
            Heard::Yes((cards, read_ms)) => (cards, read_ms),
            Heard::Refused => return (Looked::Answered, None),
            Heard::Nothing => return (Looked::Away, None),
        };
        let mut money = None;
        if with_money && !cards.iter().any(|card| card.state == CardState::Active) {
            let (from, to) = month_window((self.now)());
            money = asked_until(service.money(&account, from, to), read_until).await;
        }
        let open = Self::something_open(&row, &cards);
        if open {
            let owner = match owner {
                Some(owner) => Some(owner),
                None => match self.owners.owner_now(agent).await {
                    Ok(owner) => owner,
                    Err(error) => {
                        tracing::warn!(error = %error, "storage: whom the agent belongs to cannot be said");
                        self.note_once(&row, &cards, read_ms, money).await;
                        return (Looked::Unowned, None);
                    }
                },
            };
            let Some(owner) = owner else {
                tracing::warn!("storage: nobody knows whom the agent belongs to");
                self.note_once(&row, &cards, read_ms, money).await;
                return (Looked::Unowned, None);
            };
            let turn = self
                .store
                .take_turn(agent, self.limits.turn.as_secs() as i64)
                .await;
            match turn {
                Ok(Some(turn)) => {
                    let said = match until {
                        Some(at) => {
                            let left = at.saturating_duration_since(tokio::time::Instant::now());
                            tokio::time::timeout(
                                left,
                                self.settle_under(
                                    agent,
                                    service,
                                    &account,
                                    &row,
                                    owner,
                                    &turn.id,
                                    money,
                                    until,
                                ),
                            )
                            .await
                        }
                        None => {
                            Ok(self
                                .settle_under(
                                    agent,
                                    service,
                                    &account,
                                    &row,
                                    owner,
                                    &turn.id,
                                    money,
                                    None,
                                )
                                .await)
                        }
                    };
                    if let Err(error) = self.store.end_turn(agent, &turn.id).await {
                        tracing::warn!(error = %error, "storage: the turn stays until it runs out");
                    }
                    return match said {
                        Ok(said) => said,
                        Err(_) => (Looked::Cut, None),
                    };
                }
                _ => {
                    self.note_once(&row, &cards, read_ms, money).await;
                    return (Looked::Skipped, Some(cards));
                }
            }
        }
        self.note_once(&row, &cards, read_ms, money).await;
        (Looked::Done, Some(cards))
    }

    /// A wish, or a live card of whoever brought it while the key in the row is
    /// not one for them; live is `Active`, a card that hands back serves
    /// nothing any more.
    fn something_open(row: &StorageRow, cards: &[Card]) -> bool {
        if row.wanted_card.is_some() {
            return true;
        }
        cards
            .iter()
            .find(|card| card.state == CardState::Active)
            .is_some_and(|card| {
                let by = brought_by(row, Some(&card.id));
                by.is_some() && (row.key_id.is_none() || row.key_owner != by)
            })
    }

    /// The settle of what is open, under the turn, by a reading made under it,
    /// and the note of what came out.
    async fn settle_under(
        &self,
        agent: SealId,
        service: &dyn AccountService,
        account: &str,
        row: &StorageRow,
        owner: Address,
        turn: &str,
        money: Option<StorageMoney>,
        bound: Option<tokio::time::Instant>,
    ) -> (Looked, Option<Vec<Card>>) {
        let until = self.bounded(bound);
        let (row_under, heard_under) = self.read_cards(row, account, until).await;
        let (cards_under, read_under) = match heard_under {
            Heard::Yes((cards, read_ms)) => (cards, read_ms),
            Heard::Refused => return (Looked::Answered, None),
            Heard::Nothing => return (Looked::Away, None),
        };
        let answer = settle::settle(
            self.store.as_ref(),
            service,
            self.kms.as_ref(),
            &self.keys(),
            &row_under,
            owner,
            turn,
            &cards_under,
            read_under,
            &self.moment,
        )
        .await;
        let changed = match answer {
            Ok(changed) => changed,
            Err(one) => {
                if matches!(one, settle::SettleError::Refused(_, _)) {
                    let began = (self.moment)();
                    match self
                        .heard_until(account, self.bounded(bound))
                        .await
                    {
                        Heard::Yes(fresh) => {
                            let row_after = self
                                .store
                                .get(agent)
                                .await
                                .ok()
                                .flatten()
                                .unwrap_or(row_under);
                            self.note_once(&row_after, &fresh, began, money).await;
                        }
                        _ => {}
                    }
                }
                return (went(&Err(one)), None);
            }
        };
        let row_after = self
            .store
            .get(agent)
            .await
            .ok()
            .flatten()
            .unwrap_or(row_under);
        if !changed {
            self.note_once(&row_after, &cards_under, read_under, money)
                .await;
            return (Looked::Done, Some(cards_under));
        }
        let began = (self.moment)();
        match self
            .heard_until(account, self.bounded(bound))
            .await
        {
            Heard::Yes(fresh) => {
                self.note_once(&row_after, &fresh, began, money).await;
                (Looked::Done, Some(fresh))
            }
            Heard::Refused => (Looked::Answered, None),
            Heard::Nothing => (Looked::Done, None),
        }
    }

    fn bounded(&self, bound: Option<tokio::time::Instant>) -> tokio::time::Instant {
        let base = tokio::time::Instant::now() + self.limits.page;
        bound.map_or(base, |at| base.min(at))
    }

    async fn heard_until(&self, account: &str, until: tokio::time::Instant) -> Heard<Vec<Card>> {
        let left = until.saturating_duration_since(tokio::time::Instant::now());
        let Some(service) = self.service.as_deref() else {
            return Heard::Nothing;
        };
        match tokio::time::timeout(left, service.cards(account)).await {
            Ok(Ok(cards)) => Heard::Yes(cards),
            Ok(Err(one)) => match settle::said(one, "cards") {
                settle::SettleError::Refused(op, code) => {
                    tracing::warn!(op, code = %code, "storage: the account service refused");
                    Heard::Refused
                }
                _ => Heard::Nothing,
            },
            Err(_) => Heard::Nothing,
        }
    }
}
