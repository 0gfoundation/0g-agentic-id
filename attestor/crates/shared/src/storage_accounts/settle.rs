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

/// What one reading of the cards notes in the row: state, end, and the amount
/// when the card that is live or handing back is the row's own. Without such a
/// card and without an answer about the money, a row that says `unpaid` keeps
/// `unpaid` and its end. The caller dates it with the millisecond in which
/// the cards it goes by were asked for.
pub(crate) fn noted(row: &StorageRow, cards: &[Card], money: Option<StorageMoney>) -> Seen {
    let seen = sight(cards, money.clone());
    let cap_micros = if seen.live.as_deref() == row.card_id.as_deref() {
        seen.cap_micros
    } else {
        None
    };
    let (state, ends_at) = if !matches!(seen.state, SeenState::Active | SeenState::Ending)
        && money.is_none()
        && row.state == SeenState::Unpaid
    {
        (SeenState::Unpaid, row.ends_at)
    } else {
        (seen.state, seen.ends_at)
    };
    Seen {
        agent: row.agent,
        card_id: row.card_id.clone(),
        state,
        ends_at,
        cap_micros,
        read_ms: 0,
    }
}

/// What the cards as the account service lists them say, with `money` when it
/// was asked for.
pub(crate) fn sight(cards: &[Card], money: Option<StorageMoney>) -> Sight {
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
/// `wanted_owner` when it is `wanted_card` and was found live. Without a live
/// card the row names the card in force: a wish says nothing about a card that
/// is not there.
pub(crate) fn brought_by(row: &StorageRow, live: Option<&str>) -> Option<Address> {
    let Some(live) = live else {
        return row.card_owner;
    };
    if row.wanted_card.as_deref() == Some(live) {
        row.wanted_owner
    } else if row.card_id.as_deref() == Some(live) {
        row.card_owner
    } else {
        None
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
    bytes.min(9_007_199_254_740_991) as u64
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

/// What the account service said, once, as a [`SettleError`]: a refusal keeps
/// its word, no answer stays no answer, and neither yes nor no is no answer
/// either.
pub(crate) fn said(error: AccountError, op: &'static str) -> SettleError {
    match error {
        AccountError::Unavailable { op, why } => SettleError::Unavailable(op, why),
        AccountError::Refused { op, code } => SettleError::Refused(op, code),
        AccountError::KeyTaken => {
            SettleError::Unavailable(op, "the account service said neither yes nor no".into())
        }
        AccountError::OtherCard => {
            SettleError::Unavailable(op, "the account service said neither yes nor no".into())
        }
    }
}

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

/// Brings whatever is open to its end, under the turn, by the row and the
/// cards as they were read under it: a wish of the present owner is finished
/// (the key first, the live cards left, the offer taken, one write), a wish of
/// somebody else is dropped, and a key that is not the present owner's is made
/// anew. Ok says whether a card was left or taken, so the caller knows to read
/// the cards again. What was seen is noted by the caller's reading, not here.
pub(crate) async fn settle(
    store: &dyn StorageStore,
    service: &dyn AccountService,
    kms: &dyn KmsClient,
    keys: &KeySource,
    row: &StorageRow,
    owner: Address,
    turn: &str,
    cards: &[Card],
    read_ms: i64,
    moment: &(dyn Fn() -> i64 + Sync),
) -> Result<bool, SettleError> {
    let Some(account) = row.account_id.clone() else {
        return Ok(false);
    };
    let agent = row.agent;
    let mut current = row.clone();
    let mut changed = false;

    if row.wanted_card.is_some() && row.wanted_owner != Some(owner) {
        put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
        current.wanted_card = None;
        current.wanted_owner = None;
    }
    if let Some(wanted) = current.wanted_card.clone() {
        let found = cards.iter().find(|card| card.id == wanted).cloned();
        match found.as_ref().map(|card| card.state) {
            Some(CardState::Active | CardState::HandingBack) => {
                let found = found.expect("seen");
                make_the_key(store, service, kms, keys, &mut current, owner, turn).await?;
                put_card(store, agent, turn, &found, owner, read_ms).await?;
                current.card_id = Some(wanted.clone());
                current.card_owner = Some(owner);
                current.cap_micros = Some(found.cap_micros);
                current.wanted_card = None;
                current.wanted_owner = None;
            }
            Some(CardState::Offered) => {
                make_the_key(store, service, kms, keys, &mut current, owner, turn).await?;
                for card in cards {
                    if card.id != wanted
                        && matches!(card.state, CardState::Active | CardState::HandingBack)
                    {
                        if let Err(one) = service.leave_card(&account, &card.id).await {
                            return Err(our_trouble(one, "leave_card"));
                        }
                    }
                }
                let asked_ms = moment();
                match service.take_card(&account, &wanted).await {
                    Ok(card) => {
                        put_card(store, agent, turn, &card, owner, asked_ms).await?;
                        current.card_id = Some(wanted.clone());
                        current.card_owner = Some(owner);
                        current.cap_micros = Some(card.cap_micros);
                        current.wanted_card = None;
                        current.wanted_owner = None;
                        changed = true;
                    }
                    Err(AccountError::Refused { op, code })
                        if matches!(
                            code.as_str(),
                            "sponsorship_state" | "sponsor_unfunded" | "not_found"
                        ) =>
                    {
                        put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
                        return Err(SettleError::Refused(op, code));
                    }
                    Err(one) => return Err(our_trouble(one, "take_card")),
                }
            }
            _ => {
                put_or_busy(store, agent, turn, RowWrite::NothingWanted).await?;
                current.wanted_card = None;
                current.wanted_owner = None;
            }
        }
    } else if let Some(live) = cards.iter().find(|card| card.state == CardState::Active) {
        if brought_by(&current, Some(&live.id)) == Some(owner)
            && (current.key_id.is_none() || current.key_owner != Some(owner))
        {
            make_the_key(store, service, kms, keys, &mut current, owner, turn).await?;
        }
    }
    Ok(changed)
}

/// The key of the row, made for `owner`: first the row says that the old one is
/// nobody's, number and the rest stay, then the next number is registered,
/// which ends every other key of this agent in its account.
async fn make_the_key(
    store: &dyn StorageStore,
    service: &dyn AccountService,
    kms: &dyn KmsClient,
    keys: &KeySource,
    current: &mut StorageRow,
    owner: Address,
    turn: &str,
) -> Result<(), SettleError> {
    if current.key_id.is_some() && current.key_owner == Some(owner) {
        return Ok(());
    }
    if current.key_owner.is_some() {
        put_or_busy(store, current.agent, turn, RowWrite::KeyOfNobody).await?;
        current.key_owner = None;
    }
    let account = current.account_id.clone().expect("the row has an account");
    let mut number = current.key_number + 1;
    let mut taken = 0;
    loop {
        let material = storage_key_material(
            keys.chain_id,
            keys.contract,
            &account,
            current.agent,
            owner,
            number,
        );
        let secret = kms.derive(&material).await.map_err(|error| {
            SettleError::Unavailable("kms", format!("the key maker cannot be reached: {error}"))
        })?;
        let asked = NewKey {
            account_id: account.clone(),
            holder: current.agent,
            role: KeyRole::Own,
            private_key: secret,
        };
        match service.add_key(&asked).await {
            Ok(added) => {
                put_or_busy(
                    store,
                    current.agent,
                    turn,
                    RowWrite::Key {
                        number,
                        id: added.key_id.clone(),
                        address: added.address,
                        principal: added.principal_id.clone(),
                        owner,
                    },
                )
                .await?;
                current.key_number = number;
                current.key_id = Some(added.key_id);
                current.key_address = Some(added.address);
                current.key_principal = Some(added.principal_id);
                current.key_owner = Some(owner);
                return Ok(());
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
                put_or_busy(store, current.agent, turn, RowWrite::NumberReached(number)).await?;
                current.key_number = number;
            }
            Err(one) => return Err(our_trouble(one, "add_key")),
        }
    }
}

/// The card in force, in one write: card, owner, amount, state, end, the
/// millisecond it was asked for, and the wish over.
async fn put_card(
    store: &dyn StorageStore,
    agent: SealId,
    turn: &str,
    card: &Card,
    owner: Address,
    asked_ms: i64,
) -> Result<(), SettleError> {
    let (state, ends_at) = match card.state {
        CardState::Active => (SeenState::Active, None),
        CardState::HandingBack => (SeenState::Ending, card.ends_at),
        _ => (SeenState::None, None),
    };
    put_or_busy(
        store,
        agent,
        turn,
        RowWrite::Card {
            id: card.id.clone(),
            owner,
            cap_micros: card.cap_micros,
            state,
            ends_at,
            read_ms: asked_ms,
        },
    )
    .await
}

/// What is neither the account service's three words about a card nor an
/// answer: our own trouble. Nothing is concluded from it. A refusal in other
/// words is an error in the log; no answer is warned of by the caller that
/// reads the result.
fn our_trouble(error: AccountError, op: &'static str) -> SettleError {
    match error {
        AccountError::Unavailable { op, why } => SettleError::Unavailable(op, why),
        AccountError::Refused { code, .. } => {
            tracing::error!(op, code = %code, "storage: the account service refused");
            SettleError::Unavailable(op, format!("the account service refused: {code}"))
        }
        one @ (AccountError::KeyTaken | AccountError::OtherCard) => {
            tracing::error!(error = %one, "storage: the account service said neither yes nor no");
            SettleError::Unavailable(op, "the account service said neither yes nor no".into())
        }
    }
}

const GUEST_LIFE: i64 = 30 * 86_400;
const GUEST_LEFT: i64 = 7 * 86_400;

/// What a guest may cost its host a month: 0.001 USD, and ten times what one
/// download of everything the list names there costs, each file at least one
/// micro-USD. A first start reads every file twice, and until it is billed a
/// download holds twice its price: ten leaves room for two such starts and a
/// merge within the same two hours.
pub(crate) fn guest_month_micros(sizes: &[u64]) -> i64 {
    let one_download = |size: u64| (size as u128 * 50_000).div_ceil(1 << 30).max(1);
    let all = sizes
        .iter()
        .map(|size| one_download(*size))
        .fold(0u128, u128::saturating_add);
    1_000u128
        .saturating_add(all.saturating_mul(10))
        .min(i64::MAX as u128) as i64
}

/// A guest key that was made, or found there already.
#[derive(Clone)]
pub(crate) struct Guest {
    pub row: GuestRow,
    pub secret: [u8; 32],
}

impl std::fmt::Debug for Guest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guest").field("row", &self.row).finish()
    }
}

/// The key that `reader`, who belongs to `owner` now, reads with in `account`:
/// its number when there is one, a new one when there is not or when it was made
/// for another owner. It lasts thirty days; with seven of them left nothing is
/// asked.
pub(crate) async fn guest_key(
    store: &dyn StorageStore,
    service: &dyn AccountService,
    kms: &dyn KmsClient,
    keys: &KeySource,
    reader: SealId,
    owner: Address,
    account_id: &str,
    sizes: &[u64],
    now: i64,
) -> Result<Guest, SettleError> {
    let budget = guest_month_micros(sizes);
    let old = store
        .guest(account_id, reader)
        .await
        .map_err(|error| SettleError::Unavailable("store", format!("{error}")))?;
    let left = old
        .as_ref()
        .filter(|row| row.owner == owner)
        .map_or(0, |row| row.expires_at - now);
    let kept = left >= GUEST_LEFT && old.as_ref().is_some_and(|row| row.month_micros >= budget);
    let mut used_number = false;
    if let Some(old) = old.as_ref() {
        if left > 0 && kept {
            let secret = derive_guest(kms, keys, account_id, reader, owner, old.key_number).await?;
            return Ok(Guest {
                row: old.clone(),
                secret,
            });
        }
        if left > 0 && left < GUEST_LEFT {
            match service.extend_key(&old.key_id, now + GUEST_LIFE).await {
                Ok(()) => {}
                Err(AccountError::Refused { op, code })
                    if code == "key_expired" || code == "key_revoked" || code == "not_found" =>
                {
                    tracing::warn!(op, code = %code, "storage: a guest key has ended");
                    used_number = true;
                }
                Err(one) => {
                    let said = said(one, "extend_key");
                    if let SettleError::Refused(op, code) = &said {
                        tracing::error!(op, code = %code, "storage: a guest key could not be extended");
                    }
                    return Err(said);
                }
            }
            if old.month_micros >= budget && !used_number {
                let row = GuestRow {
                    expires_at: now + GUEST_LIFE,
                    ..old.clone()
                };
                store
                    .put_guest(&row)
                    .await
                    .map_err(|error| SettleError::Unavailable("store", format!("{error}")))?;
                let secret =
                    derive_guest(kms, keys, account_id, reader, owner, old.key_number).await?;
                return Ok(Guest { row, secret });
            }
        }
    }

    let expires_at = now + GUEST_LIFE;
    let first = match (left > 0, used_number, old.as_ref()) {
        (_, true, Some(old)) => old.key_number + 1,
        (false, _, Some(old)) => old.key_number + 1,
        (true, _, Some(old)) => old.key_number,
        (_, _, None) => 1,
    };
    let mut number = first;
    for _ in 0..KEY_TRIES {
        let secret = derive_guest(kms, keys, account_id, reader, owner, number).await?;
        let asked = NewKey {
            account_id: account_id.to_string(),
            holder: reader,
            role: KeyRole::Guest {
                expires_at,
                month_micros: budget,
            },
            private_key: secret,
        };
        match service.add_key(&asked).await {
            Ok(added) => {
                let row = GuestRow {
                    account_id: account_id.to_string(),
                    guest: reader,
                    owner,
                    key_number: number,
                    key_id: added.key_id,
                    key_address: added.address,
                    key_principal: added.principal_id,
                    expires_at: added.expires_at.unwrap_or(expires_at),
                    month_micros: budget,
                };
                store
                    .put_guest(&row)
                    .await
                    .map_err(|error| SettleError::Unavailable("store", format!("{error}")))?;
                return Ok(Guest { row, secret });
            }
            Err(AccountError::KeyTaken) => {
                number += 1;
                continue;
            }
            Err(one) => {
                let said = said(one, "add_key");
                if let SettleError::Refused(op, code) = &said {
                    tracing::error!(op, code = %code, "storage: a guest key could not be made");
                }
                return Err(said);
            }
        }
    }
    Err(SettleError::Unavailable(
        "add_key",
        "every number is a guest key already".into(),
    ))
}

async fn derive_guest(
    kms: &dyn KmsClient,
    keys: &KeySource,
    account_id: &str,
    reader: SealId,
    owner: Address,
    number: u32,
) -> Result<[u8; 32], SettleError> {
    let material = storage_key_material(
        keys.chain_id,
        keys.contract,
        account_id,
        reader,
        owner,
        number,
    );
    kms.derive(&material).await.map_err(|error| {
        SettleError::Unavailable("kms", format!("the key maker cannot be reached: {error}"))
    })
}
