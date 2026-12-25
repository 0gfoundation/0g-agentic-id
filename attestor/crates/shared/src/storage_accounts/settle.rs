//! What a settle of cards and keys does.

use super::rows::{StorageRow, SeenState};
use crate::account_service::{Card, StorageMoney};
use crate::agent_storage::CardStanding;
use alloy::primitives::Address;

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
    let _ = (cards, money);
    Sight {
        state: SeenState::None,
        ends_at: None,
        live: None,
        cap_micros: None,
    }
}

/// What the row alone says of an owner. `live`: the card that was found paying
/// now, when the cards were read at the same time.
pub(crate) fn standing_for(_row: &StorageRow, _owner: Address, _live: Option<&str>) -> CardStanding {
    CardStanding::None
}

/// What the amount of a card pays for a whole month, at 50_000 micro-USD a
/// GiB.
pub(crate) fn max_bytes(_cap_micros: i64) -> u64 {
    0
}

/// This UTC month's first midnight, and the next midnight from `now`.
pub(crate) fn month_window(_now: i64) -> (i64, i64) {
    (0, 0)
}
