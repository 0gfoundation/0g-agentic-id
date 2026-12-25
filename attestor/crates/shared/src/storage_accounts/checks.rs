//! What the routes, a boot and a merge ask for, against the store.

use super::rows::{RowWrite, Seen, SeenState, StorageRow, StorageStore};
use super::settle::{self, brought_by, max_bytes, month_window, sight, standing_for, standing_of};
use super::Limits;
use crate::account_service::{AccountError, AccountService, Card, CardState, Standing};
use crate::agent_storage::{
    AgentFile, AgentFiles, AgentStorage, CardStanding, ListedStorage, Offer, OwnAccount,
    OwnStorage, ReadKey, StorageAccess, StorageError, StorageView, Tended, Whose,
};
use crate::config::StorageAccounts;
use crate::kms::KmsClient;
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use std::collections::HashMap;
use std::sync::Arc;

const AWAY: &str = "the 0G account service cannot be reached at the moment; try again";
const NOT_READ: &str = "the attestor cannot read its records at the moment; try again";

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

    pub fn with_clock(
        mut self: Arc<Self>,
        now: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::get_mut(&mut self).expect("one holder").now = Box::new(now);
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
        let (from, to) = month_window((self.now)());
        let (cards, money, held, files) = tokio::join!(
            asked(service.cards(&account), self.limits.page),
            asked(service.money(&account, from, to), self.limits.page),
            asked(self.files.held_bytes(&account), self.limits.page),
            asked(self.files.current_files(agent), self.limits.page),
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
        match cards {
            Some(cards) => {
                let row = row.unwrap_or_else(|| StorageRow::fresh(agent));
                let seen = sight(&row, &cards, money.clone());
                view.state = standing_of(seen.state, &row, owner, seen.live.as_deref());
                view.cap_micros = seen.cap_micros;
                match seen.state {
                    SeenState::Ending => view.paid_until = seen.ends_at,
                    SeenState::Unpaid => view.kept_until = seen.ends_at,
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
            None => {
                let row = row.unwrap_or_else(|| StorageRow::fresh(agent));
                view.state = standing_for(&row, owner, None);
                view.cap_micros = row.cap_micros;
                match row.state {
                    SeenState::Ending => view.paid_until = row.ends_at,
                    SeenState::Unpaid => view.kept_until = row.ends_at,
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
        let files = match self.files.current_files(agent).await {
            Ok(files) => files,
            Err(_) => return Err(StorageError::Unavailable(NOT_READ.into())),
        };
        if files.is_empty() {
            let row = self.store.get(agent).await.map_err(records)?;
            if row
                .as_ref()
                .and_then(|row| row.account_id.as_ref())
                .is_none()
            {
                return Ok(());
            }
            match self.look_after(agent, false).await {
                Looked::Done | Looked::Skipped => {}
                one => {
                    tracing::warn!(trouble = ?one, "storage: a card could not be settled");
                }
            }
            return Ok(());
        }
        self.ready_on_files(agent, owner, &files).await
    }

    async fn for_boot(
        &self,
        agent: SealId,
        owner: Address,
    ) -> Result<Option<StorageAccess>, StorageError> {
        let files = match self.files.current_files(agent).await {
            Ok(files) => files,
            Err(_) => return Err(StorageError::Unavailable(NOT_READ.into())),
        };
        if !files.is_empty() {
            let settings = self
                .settings
                .as_ref()
                .ok_or_else(|| StorageError::Unavailable(AWAY.into()))?;
            let row = self.store.get(agent).await.map_err(records)?;
            let Some(row) = row else {
                return Err(StorageError::Unavailable(AWAY.into()));
            };
            let Some(account) = row.account_id.clone() else {
                return Err(StorageError::Unavailable(AWAY.into()));
            };
            if row.key_id.is_none() || row.key_owner != Some(owner) {
                return Err(StorageError::Unavailable(AWAY.into()));
            }
            let secret = match self.own_key_of(&row, &account).await? {
                Some(secret) => secret,
                None => return Err(StorageError::Unavailable(AWAY.into())),
            };
            let mut read = Vec::new();
            for other in other_accounts(&files, Some(&account)) {
                read.push(self.living_guest_key(agent, &other).await?);
            }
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
            };
            return Ok(Some(access));
        }
        let Some(settings) = self.settings.as_ref() else {
            return Ok(None);
        };
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row else {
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
        let Some(secret) = self.own_key_of(&row, &account).await? else {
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
        }))
    }

    async fn for_merge(
        &self,
        source: SealId,
        reader: SealId,
    ) -> Result<Option<StorageAccess>, StorageError> {
        let files = match self.files.current_files(source).await {
            Ok(files) => files,
            Err(_) => return Err(StorageError::Unavailable(NOT_READ.into())),
        };
        if files.is_empty() {
            return Ok(None);
        }
        let Some(settings) = self.settings.as_ref() else {
            return Err(StorageError::Unavailable(AWAY.into()));
        };
        let reader_row = self.store.get(reader).await.map_err(records)?;
        let own = reader_row.as_ref().and_then(|row| row.account_id.clone());
        let mut read = Vec::new();
        for account in other_accounts(&files, None) {
            if Some(&account) == own.as_ref() {
                let Some(row) = reader_row.as_ref() else {
                    return Err(StorageError::Unavailable(AWAY.into()));
                };
                let Some(secret) = self.own_key_of(row, &account).await? else {
                    return Err(StorageError::Unavailable(AWAY.into()));
                };
                read.push(ReadKey {
                    account,
                    key: B256::from(secret),
                });
            } else {
                let guest = self
                    .guest_for(reader, &account, files.iter().filter(|file| file.account == account).map(|file| file.size).sum())
                    .await
                    .map_err(|error| match error {
                        settle::SettleError::Refused(op, code) => {
                            tracing::error!(op, code = %code, "storage: a guest key could not be made");
                            StorageError::Unavailable(AWAY.into())
                        }
                        settle::SettleError::Unavailable(op, why) => {
                            tracing::warn!(op, why = %why, "storage: no answer for a guest key");
                            StorageError::Unavailable(AWAY.into())
                        }
                        settle::SettleError::Busy => StorageError::Busy,
                    })?;
                read.push(ReadKey {
                    account,
                    key: B256::from(guest.secret),
                });
            }
        }
        Ok(Some(StorageAccess {
            version: 1,
            relayer: settings.relayer.clone(),
            chain_id: self.chain_id,
            payouts: format!("{:#x}", settings.payouts),
            write: None,
            read,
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

    async fn send_notices_code(&self, _address: &str) -> Result<(), StorageError> {
        Err(StorageError::Off)
    }

    async fn bind_notices(&self, _address: &str, _code: &str) -> Result<(), StorageError> {
        Err(StorageError::Off)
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
            let mut held = Vec::new();
            for agent in chunk {
                held.push(self.look_after(*agent, true).await);
            }
            for outcome in held {
                if away >= self.limits.away_after {
                    break;
                }
                match outcome {
                    Looked::Skipped => {}
                    Looked::Done => counted.agents += 1,
                    Looked::Answered => {
                        counted.agents += 1;
                        counted.failed += 1;
                        away += 1;
                    }
                    Looked::Away => {
                        counted.agents += 1;
                        counted.failed += 1;
                        away += 1;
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
        let cards = asked(service.cards(&account), self.limits.page)
            .await
            .ok_or_else(|| StorageError::Unavailable(AWAY.into()))?;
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
            let seen = sight(&row, &cards, None);
            if seen.state == SeenState::Active
                && seen.live.as_deref() != Some(offer)
                && brought_by(&row, seen.live.as_deref()) == Some(owner)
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
            turn,
            &cards,
            None,
            (self.now)(),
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
                return Err(StorageError::Unavailable(AWAY.into()));
            }
            Err(settle::SettleError::Busy) => return Err(StorageError::Busy),
        }
        self.look(agent, owner).await
    }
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

fn account_bytes(files: &[AgentFile], account: &str) -> u64 {
    files
        .iter()
        .filter(|file| file.account == account)
        .map(|file| file.size)
        .sum()
}

impl AccountStorage {
    fn keys(&self) -> settle::KeySource {
        settle::KeySource {
            chain_id: self.chain_id,
            contract: self.contract,
        }
    }

    /// The key of the row, derived by its number, given out only when its
    /// address is the one the row says.
    async fn own_key_of(
        &self,
        row: &StorageRow,
        account: &str,
    ) -> Result<Option<[u8; 32]>, StorageError> {
        if row.key_number == 0 {
            return Ok(None);
        }
        let material = crate::account_service::storage_key_material(
            self.chain_id,
            self.contract,
            account,
            row.agent,
            row.key_number,
        );
        let secret = self
            .kms
            .derive(&material)
            .await
            .map_err(|error| records(error))?;
        let address = crate::account_service::mocks::address_of(&secret);
        if row.key_address != Some(address) {
            tracing::error!("storage: the key of a row is not the one it says");
            return Err(StorageError::Unavailable(AWAY.into()));
        }
        Ok(Some(secret))
    }

    /// A living guest key of `agent` for `account`, derived by its number.
    async fn living_guest_key(
        &self,
        agent: SealId,
        account: &str,
    ) -> Result<ReadKey, StorageError> {
        let row = self
            .store
            .guest(account, agent)
            .await
            .map_err(records)?
            .ok_or_else(|| StorageError::Unavailable(AWAY.into()))?;
        if row.expires_at <= (self.now)() {
            return Err(StorageError::Unavailable(AWAY.into()));
        }
        let material = crate::account_service::storage_key_material(
            self.chain_id,
            self.contract,
            account,
            agent,
            row.key_number,
        );
        let secret = self
            .kms
            .derive(&material)
            .await
            .map_err(|error| records(error))?;
        if crate::account_service::mocks::address_of(&secret) != row.key_address {
            tracing::error!("storage: a guest key of a row is not the one it says");
            return Err(StorageError::Unavailable(AWAY.into()));
        }
        Ok(ReadKey {
            account: account.to_string(),
            key: B256::from(secret),
        })
    }

    async fn guest_for(
        &self,
        reader: SealId,
        account: &str,
        bytes: u64,
    ) -> Result<settle::Guest, settle::SettleError> {
        let service = self.service.as_deref().expect("asked with settings");
        settle::guest_key(
            self.store.as_ref(),
            service,
            self.kms.as_ref(),
            &self.keys(),
            reader,
            account,
            bytes,
            (self.now)(),
        )
        .await
    }

    /// The whole start check for an agent whose data is on the new storage.
    async fn ready_on_files(
        &self,
        agent: SealId,
        owner: Address,
        files: &[AgentFile],
    ) -> Result<(), StorageError> {
        let Some(settings) = self.settings.as_ref() else {
            return Err(StorageError::Unavailable(AWAY.into()));
        };
        let _ = settings;
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row else {
            return Err(StorageError::CardMissing(CardStanding::None));
        };
        let Some(account) = row.account_id.clone() else {
            return Err(StorageError::CardMissing(CardStanding::None));
        };
        let others = other_accounts(files, Some(&account));
        let guest_futures: Vec<_> = others
            .iter()
            .map(|other| self.guest_for(agent, other, account_bytes(files, other)))
            .collect();
        let (cards, guests) = tokio::join!(
            self.asked_cards(&account),
            futures::future::join_all(guest_futures)
        );
        let (_, fresh) = self.look_after_inner(agent, false, cards.as_deref()).await;
        let cards = fresh.or(cards);
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row else {
            return Err(StorageError::CardMissing(CardStanding::None));
        };
        match cards.as_ref() {
            Some(cards) => {
                let seen = sight(&row, cards, None);
                if seen.state == SeenState::Active
                    && brought_by(&row, seen.live.as_deref()) == Some(owner)
                {
                } else {
                    return Err(StorageError::CardMissing(standing_of(
                        seen.state,
                        &row,
                        owner,
                        seen.live.as_deref(),
                    )));
                }
            }
            None => {
                if row.card_owner != Some(owner) && row.wanted_owner != Some(owner) {
                    return Err(StorageError::CardMissing(row_alone_standing(&row, owner)));
                }
            }
        }
        for guest in guests {
            if let Err(error) = guest {
                tracing::warn!(error = %format!("{error:?}"), "storage: a guest key could not be made");
                return Err(StorageError::Unavailable(AWAY.into()));
            }
        }
        let mut refusals = Vec::new();
        if let Some(secret) = self.own_key_of(&row, &account).await? {
            if let Some(standing) = self.asked_standing(&secret).await {
                if !standing.serves {
                    refusals.push((Whose::Own, standing));
                }
            }
        } else {
            return Err(StorageError::Unavailable(AWAY.into()));
        }
        let whose = self
            .store
            .agents_of_accounts(&others)
            .await
            .map_err(records)?;
        for other in &others {
            let Some(row) = self.store.guest(other, agent).await.map_err(records)? else {
                continue;
            };
            let material = crate::account_service::storage_key_material(
                self.chain_id,
                self.contract,
                other,
                agent,
                row.key_number,
            );
            let Ok(secret) = self.kms.derive(&material).await else {
                continue;
            };
            if let Some(standing) = self.asked_standing(&secret).await {
                if !standing.serves {
                    let whose = whose
                        .get(other)
                        .map(|agent| Whose::Agent(*agent))
                        .unwrap_or(Whose::Own);
                    refusals.push((whose, standing));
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
                return Err(StorageError::Unavailable(AWAY.into()));
            }
            return Err(StorageError::Refused {
                whose,
                reason: standing.reason,
                resets_at: standing.resets_at,
            });
        }
        Ok(())
    }

    async fn asked_cards(&self, account: &str) -> Option<Vec<Card>> {
        let Some(service) = self.service.as_deref() else {
            return None;
        };
        asked(service.cards(account), self.limits.page).await
    }

    async fn asked_standing(&self, secret: &[u8; 32]) -> Option<Standing> {
        let Some(service) = self.service.as_deref() else {
            return None;
        };
        asked(service.standing(secret), self.limits.page).await
    }

    /// Reads the cards, settles what is open while the turn is free, and
    /// notes what was seen. One agent's trouble stays with that agent.
    async fn look_after(&self, agent: SealId, with_money: bool) -> Looked {
        self.look_after_inner(agent, with_money, None).await.0
    }

    async fn look_after_inner(
        &self,
        agent: SealId,
        with_money: bool,
        cards: Option<&[Card]>,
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
        let cards = match cards {
            Some(cards) => Some(cards.to_vec()),
            None => asked(service.cards(&account), self.limits.page).await,
        };
        let mut looked = Looked::Done;
        if cards.is_none() {
            looked = Looked::Away;
        }
        let turn = self
            .store
            .take_turn(agent, self.limits.turn.as_secs() as i64)
            .await;
        let mut money = None;
        let mut settled: Option<Vec<Card>> = None;
        if let Ok(Some(turn)) = turn {
            if let Some(cards) = cards.clone() {
                match settle::settle(
                    self.store.as_ref(),
                    service,
                    self.kms.as_ref(),
                    &self.keys(),
                    &row,
                    &turn.id,
                    &cards,
                    None,
                    (self.now)(),
                )
                .await
                {
                    Ok(true) => {
                        settled = Some(
                            asked(service.cards(&account), self.limits.page)
                                .await
                                .unwrap_or(cards.clone()),
                        );
                    }
                    Ok(false) => settled = Some(cards),
                    Err(_) => looked = Looked::Answered,
                }
            }
            if let Err(error) = self.store.end_turn(agent, &turn.id).await {
                tracing::warn!(error = %error, "storage: the turn stays until it runs out");
            }
        } else {
            looked = Looked::Skipped;
        }
        let row = self.store.get(agent).await.ok().flatten().unwrap_or(row);
        let cards = settled.clone().or(cards);
        let seen = match cards.as_ref() {
            Some(cards) => {
                if with_money
                    && !cards
                        .iter()
                        .any(|card| matches!(card.state, CardState::Active))
                {
                    let (from, to) = month_window((self.now)());
                    money = asked(service.money(&account, from, to), self.limits.page).await;
                }
                sight(&row, cards, money)
            }
            None => return (looked, None),
        };
        if let Err(error) = self
            .store
            .seen(&Seen {
                agent,
                card_id: row.card_id.clone(),
                state: seen.state,
                ends_at: seen.ends_at,
                read_at: (self.now)(),
            })
            .await
        {
            tracing::warn!(error = %error, "storage: what was seen could not be noted");
        }
        (looked, cards)
    }
}
