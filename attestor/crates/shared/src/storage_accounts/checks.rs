//! What the routes, a boot and a merge ask for, against the store.

use super::rows::{RowWrite, SeenState, StorageRow, StorageStore};
use super::settle::{self, brought_by, max_bytes, month_window, sight, standing_for, standing_of};
use super::Limits;
use crate::account_service::{AccountError, AccountService, CardState};
use crate::agent_storage::{
    AgentFiles, AgentStorage, CardStanding, ListedStorage, Offer, OwnAccount, StorageAccess,
    StorageError, StorageView, Tended,
};
use crate::config::StorageAccounts;
use crate::kms::KmsClient;
use crate::types::SealId;
use alloy::primitives::Address;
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
    async fn own_account(&self, _agent: SealId) -> Result<Option<OwnAccount>, StorageError> {
        Ok(None)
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
            Ok(()) => {}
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
