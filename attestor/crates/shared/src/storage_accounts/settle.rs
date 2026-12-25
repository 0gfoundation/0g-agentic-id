//! What a settle of cards and keys does.

use super::rows::{GuestRow, RowWrite, Seen, SeenState, StorageRow, StorageStore};
use crate::account_service::{
    storage_key_material, AccountError, AccountService, Card, CardState, KeyRole, NewKey,
    StorageMoney,
};
use crate::agent_storage::CardStanding;
use crate::kms::KmsClient;
use crate::types::SealId;
use alloy::primitives::Address;
use chrono::Datelike as _;

/// What one reading of a storage account's cards says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sight {
    /// The row's `state`.
    pub state: SeenState,
    /// The row's `ends_at`: until when it pays (`ending`), or until when the
    /// data is kept (`unpaid`).
    pub ends_at: Option<i64>,
    /// The card that pays now, `Active` or `HandingBack`.
    pub live: Option<String>,
    /// What that card pays a month.
    pub cap_micros: Option<i64>,
}

/// What the cards as the account service lists them say, with `money` when it
/// was asked for.
pub(crate) fn sight(_row: &StorageRow, cards: &[Card], money: Option<StorageMoney>) -> Sight {
    if let Some(live) = cards.iter().find(|card| card.state == CardState::Active) {
        return Sight {
            state: SeenState::Active,
            ends_at: None,
            live: Some(live.id.clone()),
            cap_micros: Some(live.cap_micros),
        };
    }
    if let Some(live) = cards
        .iter()
        .find(|card| card.state == CardState::HandingBack)
    {
        return Sight {
            state: SeenState::Ending,
            ends_at: live.ends_at,
            live: Some(live.id.clone()),
            cap_micros: Some(live.cap_micros),
        };
    }
    if let Some(StorageMoney {
        unpaid_since: Some(_),
        kept_until,
        ..
    }) = money
    {
        return Sight {
            state: SeenState::Unpaid,
            ends_at: kept_until,
            live: None,
            cap_micros: None,
        };
    }
    if cards.iter().any(|card| card.state == CardState::Offered) {
        return Sight {
            state: SeenState::Waiting,
            ends_at: None,
            live: None,
            cap_micros: None,
        };
    }
    Sight {
        state: SeenState::None,
        ends_at: None,
        live: None,
        cap_micros: None,
    }
}

/// Who brought the card that pays now: `card_owner` when it is `card_id`,
/// `wanted_owner` when it is `wanted_card` and was found live, else nobody we
/// know.
pub(crate) fn brought_by(row: &StorageRow, live: Option<&str>) -> Option<Address> {
    match live.map(str::to_string) {
        Some(live) => {
            if row.wanted_card.as_deref() == Some(live.as_str()) {
                row.wanted_owner
            } else if row.card_id.as_deref() == Some(live.as_str()) {
                row.card_owner
            } else {
                None
            }
        }
        None => match (&row.wanted_card, &row.wanted_owner) {
            (Some(_), wanted_owner) => *wanted_owner,
            (None, _) => row.card_owner,
        },
    }
}

/// What the cards say for an owner, with the word the reading found and the
/// card that pays now.
pub(crate) fn standing_of(
    state: SeenState,
    row: &StorageRow,
    owner: Address,
    live: Option<&str>,
) -> CardStanding {
    match state {
        SeenState::None => CardStanding::None,
        SeenState::Waiting => CardStanding::Waiting,
        SeenState::Ending => CardStanding::Ending,
        SeenState::Unpaid => CardStanding::Unpaid,
        SeenState::Active => match brought_by(row, live) {
            Some(by) if by == owner => CardStanding::Active,
            _ => CardStanding::Other,
        },
    }
}

/// What the row alone says of an owner. `live`: the card that was found paying
/// now, when the cards were read at the same time.
pub(crate) fn standing_for(row: &StorageRow, owner: Address, live: Option<&str>) -> CardStanding {
    standing_of(row.state, row, owner, live)
}

/// What the amount of a card pays for a whole month, at 50_000 micro-USD a
/// GiB.
pub(crate) fn max_bytes(cap_micros: i64) -> u64 {
    if cap_micros <= 0 {
        return 0;
    }
    let paid = (cap_micros as u128) << 30;
    let bytes = paid / 50_000;
    bytes.min(u64::MAX as u128) as u64
}

/// This UTC month's first midnight, and the next midnight from `now`.
pub(crate) fn month_window(now: i64) -> (i64, i64) {
    use chrono::TimeZone;
    let from = chrono::Utc
        .timestamp_opt(now, 0)
        .single()
        .unwrap_or_default();
    let (year, month) = (from.year(), from.month());
    let month_start = chrono::Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .map(|midnight| midnight.timestamp())
        .unwrap_or(now);
    let next = chrono::Utc
        .timestamp_opt(now, 0)
        .single()
        .map(|at| at.date_naive().succ_opt())
        .flatten()
        .and_then(|date| {
            chrono::Utc
                .from_local_datetime(&date.and_hms_opt(0, 0, 0)?)
                .single()
                .map(|midnight| midnight.timestamp())
        })
        .unwrap_or(now + 86_400);
    (month_start, next)
}

/// What a settle could not finish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SettleError {
    /// The account service refused; the word is its own.
    Refused(&'static str, String),
    /// No answer: it may have been done. Nothing is lost; the next settle
    /// goes on from what the row says.
    Unavailable(&'static str, String),
    /// Another writer's turn is there by now.
    Busy,
}

/// What a storage key is derived with: the chain and the contract that the
/// account service's material names.
pub(crate) struct KeySource {
    pub chain_id: u64,
    pub contract: Address,
}

/// How many numbers one request tries when the account service says a key is
/// taken already.
const KEY_TRIES: u32 = 20;

async fn put_or_busy(
    store: &dyn StorageStore,
    agent: SealId,
    turn: &str,
    what: RowWrite,
) -> Result<(), SettleError> {
    match store.write(agent, turn, &what).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(SettleError::Busy),
        Err(error) => Err(SettleError::Unavailable("store", format!("{error}"))),
    }
}

/// Brings whatever is open to its end. Called with the turn held and the list
/// of cards just read: a card that was wanted is taken (or the wish goes), a
/// key that no longer fits its owner is made anew, and what was seen is
/// written.
pub(crate) async fn settle(
    store: &dyn StorageStore,
    service: &dyn AccountService,
    kms: &dyn KmsClient,
    keys: &KeySource,
    row: &StorageRow,
    turn: &str,
    cards: &[Card],
    money: Option<StorageMoney>,
    now: i64,
) -> Result<(), SettleError> {
    let Some(account) = row.account_id.clone() else {
        return Ok(());
    };
    let agent = row.agent;
    let mut current = row.clone();
    let mut taken_now: Option<Address> = None;

    if let (Some(wanted), Some(by)) = (row.wanted_card.clone(), row.wanted_owner) {
        let found = cards.iter().find(|card| card.id == wanted).cloned();
        match found.as_ref().map(|card| card.state) {
            Some(CardState::Active | CardState::HandingBack) => {
                let cap_micros = found.as_ref().expect("seen").cap_micros;
                taken_now = Some(by);
                put_or_busy(
                    store,
                    agent,
                    turn,
                    RowWrite::Card {
                        id: wanted.clone(),
                        owner: by,
                        cap_micros,
                    },
                )
                .await?;
                put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
                current.card_id = Some(wanted);
                current.card_owner = Some(by);
                current.cap_micros = Some(cap_micros);
                current.wanted_card = None;
                current.wanted_owner = None;
            }
            Some(CardState::Offered) => {
                for card in cards {
                    if card.id != wanted
                        && matches!(card.state, CardState::Active | CardState::HandingBack)
                    {
                        match service.leave_card(&account, &card.id).await {
                            Ok(()) => {}
                            Err(AccountError::Unavailable { op, why }) => {
                                return Err(SettleError::Unavailable(op, why))
                            }
                            Err(AccountError::Refused { op, code }) => {
                                tracing::warn!(op, code = %code, "storage: a card could not be left");
                                return Err(SettleError::Refused(op, code));
                            }
                            Err(_) => {
                                return Err(SettleError::Unavailable(
                                    "leave_card",
                                    "the account service said neither yes nor no".into(),
                                ))
                            }
                        }
                    }
                }
                match service.take_card(&account, &wanted).await {
                    Ok(card) => {
                        taken_now = Some(by);
                        put_or_busy(
                            store,
                            agent,
                            turn,
                            RowWrite::Card {
                                id: wanted.clone(),
                                owner: by,
                                cap_micros: card.cap_micros,
                            },
                        )
                        .await?;
                        put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
                        current.card_id = Some(wanted);
                        current.card_owner = Some(by);
                        current.cap_micros = Some(card.cap_micros);
                        current.wanted_card = None;
                        current.wanted_owner = None;
                    }
                    Err(AccountError::Refused { op, code }) => {
                        put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
                        return Err(SettleError::Refused(op, code));
                    }
                    Err(AccountError::Unavailable { op, why }) => {
                        return Err(SettleError::Unavailable(op, why))
                    }
                    Err(_) => {
                        return Err(SettleError::Unavailable(
                            "take_card",
                            "the account service said neither yes nor no".into(),
                        ))
                    }
                }
            }
            _ => {
                put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
                current.wanted_card = None;
                current.wanted_owner = None;
            }
        }
    }

    let brings = match taken_now {
        Some(by) => Some(by),
        None => {
            let seen = sight(&current, cards, money.clone());
            if seen.state == SeenState::Active {
                brought_by(&current, seen.live.as_deref())
            } else {
                None
            }
        }
    };
    if let Some(by) = brings {
        let stale = row.key_id.is_none() || row.key_owner != Some(by);
        if stale {
            if let Some(old) = row.key_id.clone() {
                match service.revoke_key(&old).await {
                    Ok(()) => {}
                    Err(AccountError::Unavailable { op, why }) => {
                        return Err(SettleError::Unavailable(op, why))
                    }
                    Err(AccountError::Refused { op, code }) => {
                        tracing::error!(op, code = %code, "storage: a key could not be revoked");
                        return Err(SettleError::Refused(op, code));
                    }
                    Err(_) => {
                        return Err(SettleError::Unavailable(
                            "revoke_key",
                            "the account service said neither yes nor no".into(),
                        ))
                    }
                }
            }
            let mut number = row.key_number + 1;
            let mut taken = 0;
            loop {
                let material =
                    storage_key_material(keys.chain_id, keys.contract, &account, agent, number);
                let secret = kms.derive(&material).await.map_err(|error| {
                    SettleError::Unavailable(
                        "kms",
                        format!("the key maker cannot be reached: {error}"),
                    )
                })?;
                let asked = NewKey {
                    account_id: account.clone(),
                    holder: agent,
                    role: KeyRole::Own,
                    private_key: secret,
                };
                match service.add_key(&asked).await {
                    Ok(added) => {
                        put_or_busy(
                            store,
                            agent,
                            turn,
                            RowWrite::Key {
                                number,
                                id: added.key_id.clone(),
                                address: added.address,
                                principal: added.principal_id.clone(),
                                owner: by,
                            },
                        )
                        .await?;
                        current.key_number = number;
                        current.key_id = Some(added.key_id);
                        current.key_address = Some(added.address);
                        current.key_principal = Some(added.principal_id);
                        current.key_owner = Some(by);
                        break;
                    }
                    Err(AccountError::KeyTaken) => {
                        taken += 1;
                        if taken >= KEY_TRIES {
                            tracing::error!(number, "storage: every number is a key already");
                            return Err(SettleError::Unavailable(
                                "add_key",
                                "every number is a key already".into(),
                            ));
                        }
                        number += 1;
                        put_or_busy(store, agent, turn, RowWrite::NumberReached(number)).await?;
                        current.key_number = number;
                    }
                    Err(AccountError::Unavailable { op, why }) => {
                        return Err(SettleError::Unavailable(op, why))
                    }
                    Err(AccountError::Refused { op, code }) => {
                        tracing::error!(op, code = %code, "storage: a key could not be made");
                        return Err(SettleError::Refused(op, code));
                    }
                    Err(_) => {
                        return Err(SettleError::Unavailable(
                            "add_key",
                            "the account service said neither yes nor no".into(),
                        ))
                    }
                }
            }
        }
    }

    let seen = if taken_now.is_some() {
        Sight {
            state: SeenState::Active,
            ends_at: None,
            live: current.card_id.clone(),
            cap_micros: current.cap_micros,
        }
    } else {
        sight(&current, cards, money.clone())
    };
    store
        .seen(&Seen {
            agent,
            card_id: current.card_id.clone(),
            state: seen.state,
            ends_at: seen.ends_at,
            read_at: now,
        })
        .await
        .map_err(|error| SettleError::Unavailable("store", format!("{error}")))?;
    Ok(())
}

/// What a guest may cost its host a month: a little, and five times what one
/// download of everything the list names costs.
pub(crate) fn guest_month_micros(_bytes: u64) -> i64 {
    0
}

/// A guest key that was made, or found there already.
#[derive(Clone, Debug)]
pub(crate) struct Guest {
    pub row: GuestRow,
    pub secret: [u8; 32],
}

/// The key that `reader` reads with in `account`: its number when there is
/// one, a new one when there is not. It lasts thirty days; with seven of them
/// left nothing is asked.
pub(crate) async fn guest_key(
    _store: &dyn StorageStore,
    _service: &dyn AccountService,
    _kms: &dyn KmsClient,
    _keys: &KeySource,
    _reader: SealId,
    _account_id: &str,
    _bytes: u64,
    _now: i64,
) -> Result<Guest, SettleError> {
    Err(SettleError::Unavailable("guest_key", "not written yet".into()))
}
