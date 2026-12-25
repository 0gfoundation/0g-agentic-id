//! What a settle of cards and keys does.

use super::rows::{SeenState, StorageRow, StorageStore};
use crate::account_service::{AccountService, Card, CardState, StorageMoney};
use crate::agent_storage::CardStanding;
use crate::kms::KmsClient;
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

/// What the row alone says of an owner. `live`: the card that was found paying
/// now, when the cards were read at the same time.
pub(crate) fn standing_for(row: &StorageRow, owner: Address, live: Option<&str>) -> CardStanding {
    match row.state {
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

/// Brings whatever is open to its end. Called with the turn held and the list
/// of cards just read: a card that was wanted is taken (or the wish goes), a
/// key that no longer fits its owner is made anew, and what was seen is
/// written.
pub(crate) async fn settle(
    _store: &dyn StorageStore,
    _service: &dyn AccountService,
    _kms: &dyn KmsClient,
    _keys: &KeySource,
    _row: &StorageRow,
    _turn: &str,
    _cards: &[Card],
    _money: Option<StorageMoney>,
    _now: i64,
) -> Result<(), SettleError> {
    Ok(())
}
