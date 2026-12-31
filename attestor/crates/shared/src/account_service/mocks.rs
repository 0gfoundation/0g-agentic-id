//! An account service and a storage service in memory, for tests. It refuses
//! what the real ones refuse: an address is a key once and for ever, a storage
//! account has one live card, a giver without money is not taken, and a key
//! whose account nobody pays for neither stores nor reads.

pub use super::address_of;
use super::{
    AccountError, AccountService, AddedKey, Card, CardState, Deletion, KeyRole, NewKey, Standing,
    StorageMoney, StoredFile,
};
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long a giver goes on paying for what is stored after ending a card, and
/// how long what nobody pays for is kept after that.
pub const GRACE_SECS: i64 = 30 * 86_400;

/// One call the service received, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountCall {
    Open(SealId),
    AddKey {
        account_id: String,
        holder: SealId,
        role: KeyRole,
        address: Address,
    },
    ExtendKey(String, i64),
    Cards(String),
    TakeCard(String, String),
    LeaveCard(String, String),
    Money(String),
    Standing(Address),
    DeleteFile(Address, B256),
    ReadFile(Address, B256),
    NoticesReady,
    SendNoticesCode(String),
    BindNotices(String),
}

#[derive(Clone, Debug)]
pub struct MockStorageAccount {
    pub agent: SealId,
    pub used_micros: i64,
    pub unpaid_since: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct MockKey {
    pub account_id: String,
    pub holder: SealId,
    pub role: KeyRole,
    pub address: Address,
    pub principal_id: String,
    pub expires_at: Option<i64>,
    pub revoked: bool,
}

#[derive(Default)]
struct State {
    accounts: BTreeMap<String, MockStorageAccount>,
    keys: BTreeMap<String, MockKey>,
    /// With the storage account each one is for; the newest last.
    cards: Vec<(String, Card)>,
    poor: BTreeSet<String>,
    /// What lies in each storage account.
    files: BTreeMap<String, BTreeSet<B256>>,
    contents: BTreeMap<B256, StoredFile>,
    refusals: HashMap<&'static str, AccountError>,
    takes: HashMap<&'static str, Duration>,
    notices: Option<String>,
    made: u32,
}

impl State {
    /// What the storage service says of a key, empty when it serves it.
    fn verdict(&self, address: Address, now: i64) -> &'static str {
        let Some(key) = self.keys.values().find(|k| k.address == address) else {
            return "key_unknown";
        };
        if key.revoked || key.expires_at.is_some_and(|at| at <= now) {
            return "key_revoked";
        }
        let card = self.cards.iter().rev().find(|(account, card)| {
            *account == key.account_id
                && matches!(card.state, CardState::Active | CardState::HandingBack)
        });
        match card {
            None => "no_funds",
            Some((_, card)) if card.state == CardState::HandingBack => "sponsor_ending",
            Some((_, card)) if self.poor.contains(&card.sponsor_id) => "no_funds",
            Some((account, card)) if self.accounts[account].used_micros >= card.cap_micros => {
                "sponsor_cap"
            }
            Some(_) => "",
        }
    }

    fn only_own_key(&mut self, asked: &NewKey, live: &AddedKey) {
        if asked.role != KeyRole::Own {
            return;
        }
        for (id, key) in self.keys.iter_mut() {
            if *id != live.key_id && key.principal_id == live.principal_id {
                key.revoked = true;
            }
        }
    }
}

pub struct MockAccountService {
    state: Mutex<State>,
    calls: Mutex<Vec<AccountCall>>,
    /// No call gets an answer while set.
    pub down: AtomicBool,
    /// The clock of both services, in unix seconds.
    pub now: AtomicI64,
    /// The code that was mailed last.
    pub mailed_code: Mutex<Option<String>>,
    /// Runs with every call before it is answered; its error is the answer.
    #[allow(clippy::type_complexity)]
    pub meanwhile: Mutex<Option<Box<dyn Fn(&AccountCall) -> Result<(), AccountError> + Send>>>,
}

fn refused(op: &'static str, code: &str) -> AccountError {
    AccountError::Refused {
        op,
        code: code.into(),
    }
}

impl MockAccountService {
    /// Ready: the notices user has its address.
    pub fn new() -> Arc<Self> {
        let service = Self {
            state: Default::default(),
            calls: Default::default(),
            down: AtomicBool::new(false),
            now: AtomicI64::new(1_798_190_000),
            mailed_code: Default::default(),
            meanwhile: Default::default(),
        };
        service.state.lock().unwrap().notices = Some("notices@example.com".into());
        Arc::new(service)
    }

    pub fn without_notices() -> Arc<Self> {
        let service = Self::new();
        service.state.lock().unwrap().notices = None;
        service
    }

    pub fn calls(&self) -> Vec<AccountCall> {
        self.calls.lock().unwrap().clone()
    }

    pub fn forget_calls(&self) {
        self.calls.lock().unwrap().clear();
    }

    /// Answers every `op` (`open`, `add_key`, `take_card`, …) with this.
    pub fn refuse(&self, op: &'static str, error: AccountError) {
        self.state.lock().unwrap().refusals.insert(op, error);
    }

    pub fn accept(&self, op: &'static str) {
        self.state.lock().unwrap().refusals.remove(op);
    }

    pub fn slow_down(&self, op: &'static str, takes: Duration) {
        self.state.lock().unwrap().takes.insert(op, takes);
    }

    pub fn pass_time(&self, secs: i64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }

    fn at(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    pub fn account_of(&self, agent: SealId) -> Option<String> {
        let state = self.state.lock().unwrap();
        state
            .accounts
            .iter()
            .find(|(_, a)| a.agent == agent)
            .map(|(id, _)| id.clone())
    }

    /// Somebody offers a card to a storage account. The answer is its id.
    pub fn offer(&self, account_id: &str, sponsor_id: &str, cap_micros: i64) -> String {
        let expires_at = self.at() + 7 * 86_400;
        let mut state = self.state.lock().unwrap();
        assert!(
            state.accounts.contains_key(account_id),
            "an offer to nobody"
        );
        state.made += 1;
        let card = Card {
            id: format!("card-{}", state.made),
            sponsor_id: sponsor_id.into(),
            state: CardState::Offered,
            cap_micros,
            ends_at: None,
            expires_at: Some(expires_at),
        };
        let id = card.id.clone();
        state.cards.push((account_id.into(), card));
        id
    }

    /// Its giver ends a card.
    pub fn hand_back(&self, card_id: &str) {
        let ends_at = self.at() + GRACE_SECS;
        let mut state = self.state.lock().unwrap();
        let card = state.cards.iter_mut().find(|(_, c)| c.id == card_id);
        let card = &mut card.expect("a card of this service").1;
        assert_eq!(card.state, CardState::Active, "only a live card is ended");
        card.state = CardState::HandingBack;
        card.ends_at = Some(ends_at);
    }

    /// Somebody revokes a key at the service itself.
    pub fn revoke(&self, key_id: &str) {
        let mut state = self.state.lock().unwrap();
        let key = state.keys.get_mut(key_id);
        key.expect("a key of this service").revoked = true;
    }

    /// Whether this 0G account has money. All have some until told otherwise.
    pub fn has_money(&self, sponsor_id: &str, yes: bool) {
        let mut state = self.state.lock().unwrap();
        if yes {
            state.poor.remove(sponsor_id);
        } else {
            state.poor.insert(sponsor_id.into());
        }
    }

    pub fn has_used(&self, account_id: &str, micros: i64) {
        let mut state = self.state.lock().unwrap();
        state.accounts.get_mut(account_id).unwrap().used_micros = micros;
    }

    /// A file comes to lie in a storage account.
    pub fn stores(&self, account_id: &str, hash: B256) {
        let mut state = self.state.lock().unwrap();
        state.files.entry(account_id.into()).or_default().insert(hash);
    }

    pub fn stores_bytes(&self, account_id: &str, hash: B256, bytes: &[u8]) {
        self.stores(account_id, hash);
        let file = StoredFile {
            bytes: bytes::Bytes::copy_from_slice(bytes),
            chunk_size: 1 << 20,
        };
        self.state.lock().unwrap().contents.insert(hash, file);
    }

    pub fn files_in(&self, account_id: &str) -> Vec<B256> {
        let state = self.state.lock().unwrap();
        let files = state.files.get(account_id);
        files.map(|f| f.iter().copied().collect()).unwrap_or_default()
    }

    pub fn key(&self, private_key: &[u8; 32]) -> Option<MockKey> {
        let address = address_of(private_key);
        let state = self.state.lock().unwrap();
        state.keys.values().find(|k| k.address == address).cloned()
    }

    pub fn keys(&self) -> Vec<MockKey> {
        self.state.lock().unwrap().keys.values().cloned().collect()
    }

    async fn take(&self, op: &'static str, call: AccountCall) -> Result<(), AccountError> {
        self.calls.lock().unwrap().push(call.clone());
        if let Some(meanwhile) = self.meanwhile.lock().unwrap().as_ref() {
            meanwhile(&call)?;
        }
        let takes = self.state.lock().unwrap().takes.get(op).copied();
        if let Some(takes) = takes {
            tokio::time::sleep(takes).await;
        }
        if self.down.load(Ordering::SeqCst) {
            return Err(AccountError::Unavailable {
                op,
                why: "no answer".into(),
            });
        }
        self.settle_cards();
        match self.state.lock().unwrap().refusals.get(op) {
            Some(refusal) => Err(refusal.clone()),
            None => Ok(()),
        }
    }

    /// What time alone changes: an offer lapses, a card handing back ends.
    fn settle_cards(&self) {
        let now = self.at();
        let mut state = self.state.lock().unwrap();
        for (_, card) in &mut state.cards {
            let lapsed = card.state == CardState::Offered && card.expires_at <= Some(now);
            let ended = card.state == CardState::HandingBack && card.ends_at <= Some(now);
            if lapsed || ended {
                card.state = CardState::Over;
            }
        }
        let paid: BTreeSet<String> = state
            .cards
            .iter()
            .filter(|(_, c)| matches!(c.state, CardState::Active | CardState::HandingBack))
            .map(|(account, _)| account.clone())
            .collect();
        for (id, account) in &mut state.accounts {
            let paid = paid.contains(id);
            if paid || account.used_micros == 0 {
                account.unpaid_since = None;
            } else if account.unpaid_since.is_none() {
                account.unpaid_since = Some(now);
            }
        }
    }
}

#[async_trait]
impl AccountService for MockAccountService {
    async fn open(&self, agent: SealId) -> Result<String, AccountError> {
        self.take("open", AccountCall::Open(agent)).await?;
        let mut state = self.state.lock().unwrap();
        if state.notices.is_none() {
            return Err(refused("open", "storage_not_ready"));
        }
        if let Some((id, _)) = state.accounts.iter().find(|(_, a)| a.agent == agent) {
            return Ok(id.clone());
        }
        state.made += 1;
        let id = format!("00000000-0000-7000-8000-{:012}", state.made);
        state.accounts.insert(
            id.clone(),
            MockStorageAccount {
                agent,
                used_micros: 0,
                unpaid_since: None,
            },
        );
        Ok(id)
    }

    async fn add_key(&self, key: &NewKey) -> Result<AddedKey, AccountError> {
        let address = address_of(&key.private_key);
        self.take(
            "add_key",
            AccountCall::AddKey {
                account_id: key.account_id.clone(),
                holder: key.holder,
                role: key.role,
                address,
            },
        )
        .await?;
        let mut state = self.state.lock().unwrap();
        if !state.accounts.contains_key(&key.account_id) {
            return Err(refused("add_key", "not_found"));
        }
        let now = self.at();
        if let Some((id, known)) = state.keys.iter_mut().find(|(_, k)| k.address == address) {
            let live = !known.revoked && known.expires_at.map_or(true, |at| at > now);
            let cleans = |role: KeyRole| role == KeyRole::Cleaner;
            if !live
                || known.account_id != key.account_id
                || known.holder != key.holder
                || cleans(known.role) != cleans(key.role)
            {
                return Err(AccountError::KeyTaken);
            }
            known.role = key.role;
            let added = AddedKey {
                key_id: id.clone(),
                principal_id: known.principal_id.clone(),
                address,
                expires_at: known.expires_at,
            };
            state.only_own_key(key, &added);
            return Ok(added);
        }
        let expires_at = match key.role {
            KeyRole::Own | KeyRole::Cleaner => None,
            KeyRole::Guest { expires_at, .. } => Some(expires_at),
        };
        state.made += 1;
        let key_id = format!("key-{}", state.made);
        let principal_id = match key.role {
            KeyRole::Cleaner => format!("principal-{}-clean-up", key.account_id),
            _ => format!("principal-{}-{:#x}", key.account_id, key.holder),
        };
        let added = AddedKey {
            key_id: key_id.clone(),
            principal_id: principal_id.clone(),
            address,
            expires_at,
        };
        state.keys.insert(
            key_id,
            MockKey {
                account_id: key.account_id.clone(),
                holder: key.holder,
                role: key.role,
                address,
                principal_id,
                expires_at,
                revoked: false,
            },
        );
        state.only_own_key(key, &added);
        Ok(added)
    }

    async fn extend_key(&self, key_id: &str, expires_at: i64) -> Result<(), AccountError> {
        self.take(
            "extend_key",
            AccountCall::ExtendKey(key_id.into(), expires_at),
        )
        .await?;
        let mut state = self.state.lock().unwrap();
        match state.keys.get_mut(key_id) {
            Some(key) if !key.revoked => {
                key.expires_at = Some(expires_at);
                Ok(())
            }
            _ => Err(refused("extend_key", "not_found")),
        }
    }

    async fn cards(&self, account_id: &str) -> Result<Vec<Card>, AccountError> {
        self.take("cards", AccountCall::Cards(account_id.into()))
            .await?;
        let state = self.state.lock().unwrap();
        if !state.accounts.contains_key(account_id) {
            return Err(refused("cards", "not_found"));
        }
        Ok(state
            .cards
            .iter()
            .rev()
            .filter(|(account, _)| account == account_id)
            .map(|(_, card)| card.clone())
            .collect())
    }

    async fn take_card(&self, account_id: &str, card_id: &str) -> Result<Card, AccountError> {
        self.take(
            "take_card",
            AccountCall::TakeCard(account_id.into(), card_id.into()),
        )
        .await?;
        let mut state = self.state.lock().unwrap();
        let Some(at) = state
            .cards
            .iter()
            .position(|(account, card)| account == account_id && card.id == card_id)
        else {
            return Err(refused("take_card", "not_found"));
        };
        let (account, card) = state.cards[at].clone();
        match card.state {
            CardState::Active => return Ok(card),
            CardState::Offered => {}
            _ => return Err(refused("take_card", "sponsorship_state")),
        }
        if state.cards.iter().any(|(a, c)| {
            *a == account && matches!(c.state, CardState::Active | CardState::HandingBack)
        }) {
            return Err(AccountError::OtherCard);
        }
        if state.poor.contains(&card.sponsor_id) {
            return Err(refused("take_card", "sponsor_unfunded"));
        }
        let card = &mut state.cards[at].1;
        card.state = CardState::Active;
        card.expires_at = None;
        let taken = card.clone();
        if let Some(account) = state.accounts.get_mut(&account) {
            account.unpaid_since = None;
        }
        Ok(taken)
    }

    async fn leave_card(&self, account_id: &str, card_id: &str) -> Result<(), AccountError> {
        self.take(
            "leave_card",
            AccountCall::LeaveCard(account_id.into(), card_id.into()),
        )
        .await?;
        {
            let mut state = self.state.lock().unwrap();
            let Some((_, card)) = state
                .cards
                .iter_mut()
                .find(|(account, card)| account == account_id && card.id == card_id)
            else {
                return Err(refused("leave_card", "not_found"));
            };
            match card.state {
                CardState::Offered => return Err(refused("leave_card", "sponsorship_state")),
                _ => card.state = CardState::Over,
            }
        }
        self.settle_cards();
        Ok(())
    }

    async fn money(
        &self,
        account_id: &str,
        _from: i64,
        _to: i64,
    ) -> Result<StorageMoney, AccountError> {
        self.take("money", AccountCall::Money(account_id.into()))
            .await?;
        let state = self.state.lock().unwrap();
        let account = state
            .accounts
            .get(account_id)
            .ok_or_else(|| refused("money", "not_found"))?;
        Ok(StorageMoney {
            used_micros: account.used_micros,
            unpaid_since: account.unpaid_since,
            kept_until: account.unpaid_since.map(|since| since + GRACE_SECS),
        })
    }

    async fn standing(&self, private_key: &[u8; 32]) -> Result<Standing, AccountError> {
        let address = address_of(private_key);
        self.take("standing", AccountCall::Standing(address))
            .await?;
        let now = self.at();
        let reason = self.state.lock().unwrap().verdict(address, now);
        Ok(Standing {
            serves: reason.is_empty(),
            reason: reason.into(),
            resets_at: None,
        })
    }

    async fn read_file(
        &self,
        private_key: &[u8; 32],
        hash: B256,
        most_bytes: u64,
    ) -> Result<Option<StoredFile>, AccountError> {
        let address = address_of(private_key);
        self.take("read_file", AccountCall::ReadFile(address, hash))
            .await?;
        let now = self.at();
        let state = self.state.lock().unwrap();
        let reason = state.verdict(address, now);
        if !reason.is_empty() {
            return Err(refused("read_file", reason));
        }
        let key = state.keys.values().find(|k| k.address == address);
        let account = &key.expect("it is served").account_id;
        if !state.files.get(account).is_some_and(|f| f.contains(&hash)) {
            return Ok(None);
        }
        let file = state.contents.get(&hash).expect("its bytes are here").clone();
        if file.bytes.len() as u64 > most_bytes {
            return Err(AccountError::Unavailable {
                op: "read_file",
                why: "too large".into(),
            });
        }
        Ok(Some(file))
    }

    async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: B256,
    ) -> Result<Deletion, AccountError> {
        let address = address_of(private_key);
        self.take("delete_file", AccountCall::DeleteFile(address, hash))
            .await?;
        let now = self.at();
        let mut state = self.state.lock().unwrap();
        let reason = state.verdict(address, now);
        if !reason.is_empty() {
            return Ok(Deletion::NotServed(reason.into()));
        }
        let key = state.keys.values().find(|k| k.address == address);
        let key = key.expect("it is served").clone();
        if key.role != KeyRole::Cleaner {
            return Ok(Deletion::NotServed("limit_delete".into()));
        }
        if let Some(files) = state.files.get_mut(&key.account_id) {
            files.remove(&hash);
        }
        Ok(Deletion::Gone)
    }

    async fn notices_ready(&self) -> Result<bool, AccountError> {
        self.take("notices_ready", AccountCall::NoticesReady)
            .await?;
        Ok(self.state.lock().unwrap().notices.is_some())
    }

    async fn send_notices_code(&self, address: &str) -> Result<(), AccountError> {
        self.take(
            "send_notices_code",
            AccountCall::SendNoticesCode(address.into()),
        )
        .await?;
        *self.mailed_code.lock().unwrap() = Some("424242".into());
        Ok(())
    }

    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), AccountError> {
        self.take("bind_notices", AccountCall::BindNotices(address.into()))
            .await?;
        if self.mailed_code.lock().unwrap().as_deref() != Some(code) {
            return Err(refused("bind_notices", "bad_code"));
        }
        self.state.lock().unwrap().notices = Some(address.into());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: SealId = SealId::repeat_byte(0x11);
    const OTHER: SealId = SealId::repeat_byte(0x22);

    fn own(account: &str, secret: u8) -> NewKey {
        NewKey {
            account_id: account.into(),
            holder: AGENT,
            role: KeyRole::Own,
            private_key: [secret; 32],
        }
    }

    async fn reason(service: &MockAccountService, secret: u8) -> String {
        service.standing(&[secret; 32]).await.unwrap().reason
    }

    #[tokio::test]
    async fn an_account_a_card_and_a_key_serve_together() {
        let s = MockAccountService::new();
        let account = s.open(AGENT).await.unwrap();
        assert_eq!(s.open(AGENT).await.unwrap(), account);
        assert_ne!(s.open(OTHER).await.unwrap(), account);

        let key = s.add_key(&own(&account, 1)).await.unwrap();
        assert_eq!(key.address, address_of(&[1; 32]));
        assert_eq!(reason(&s, 1).await, "no_funds");
        let card = s.offer(&account, "wang", 1_000_000);
        assert_eq!(reason(&s, 1).await, "no_funds");
        assert_eq!(
            s.take_card(&account, &card).await.unwrap().state,
            CardState::Active
        );
        assert_eq!(
            s.take_card(&account, &card).await.unwrap().state,
            CardState::Active
        );
        assert!(s.standing(&[1; 32]).await.unwrap().serves);
        s.has_used(&account, 1_000_000);
        assert_eq!(reason(&s, 1).await, "sponsor_cap");
    }

    #[tokio::test]
    async fn one_card_at_a_time_and_only_from_somebody_with_money() {
        let s = MockAccountService::new();
        let account = s.open(AGENT).await.unwrap();
        s.add_key(&own(&account, 1)).await.unwrap();
        let elsewhere = s.open(OTHER).await.unwrap();
        let wang = s.offer(&account, "wang", 1_000_000);
        let stray = s.take_card(&elsewhere, &wang).await.unwrap_err();
        assert!(stray.refused_with("not_found"));
        s.take_card(&account, &wang).await.unwrap();
        let li = s.offer(&account, "li", 1_000_000);
        assert_eq!(
            s.take_card(&account, &li).await,
            Err(AccountError::OtherCard)
        );

        s.hand_back(&wang);
        assert_eq!(reason(&s, 1).await, "sponsor_ending");
        assert_eq!(
            s.take_card(&account, &li).await,
            Err(AccountError::OtherCard)
        );
        s.leave_card(&account, &wang).await.unwrap();
        s.leave_card(&account, &wang).await.unwrap();
        s.has_money("li", false);
        let refused = s.take_card(&account, &li).await.unwrap_err();
        assert!(refused.refused_with("sponsor_unfunded"));
        assert_eq!(reason(&s, 1).await, "no_funds");
        s.has_money("li", true);
        s.take_card(&account, &li).await.unwrap();
        assert!(s.standing(&[1; 32]).await.unwrap().serves);
        let states: Vec<_> = s.cards(&account).await.unwrap();
        assert_eq!(states[0].sponsor_id, "li");
        assert_eq!(states[1].state, CardState::Over);
    }

    #[tokio::test]
    async fn an_address_is_a_key_once() {
        let s = MockAccountService::new();
        let account = s.open(AGENT).await.unwrap();
        let elsewhere = s.open(OTHER).await.unwrap();
        let first = s.add_key(&own(&account, 1)).await.unwrap();
        assert_eq!(s.add_key(&own(&account, 1)).await.unwrap(), first);
        assert_eq!(
            s.add_key(&own(&elsewhere, 1)).await,
            Err(AccountError::KeyTaken)
        );
        s.revoke(&first.key_id);
        assert_eq!(
            s.add_key(&own(&account, 1)).await,
            Err(AccountError::KeyTaken)
        );
        let second = s.add_key(&own(&account, 2)).await.unwrap();
        assert_eq!(second.principal_id, first.principal_id);
        assert_eq!(reason(&s, 1).await, "key_revoked");
    }

    #[tokio::test]
    async fn time_ends_offers_guests_and_what_nobody_pays_for() {
        let s = MockAccountService::new();
        let account = s.open(AGENT).await.unwrap();
        let card = s.offer(&account, "wang", 1_000_000);
        s.take_card(&account, &card).await.unwrap();
        let late = s.offer(&account, "li", 1_000_000);
        let guest = NewKey {
            account_id: account.clone(),
            holder: OTHER,
            role: KeyRole::Guest {
                expires_at: s.at() + 30 * 86_400,
                month_micros: 10_000,
            },
            private_key: [3; 32],
        };
        let asked = guest;
        let guest = s.add_key(&asked).await.unwrap();
        s.has_used(&account, 5);
        s.pass_time(8 * 86_400);
        assert!(s.standing(&[3; 32]).await.unwrap().serves);
        assert!(s
            .take_card(&account, &late)
            .await
            .unwrap_err()
            .refused_with("sponsorship_state"));
        s.extend_key(&guest.key_id, s.at() + 30 * 86_400)
            .await
            .unwrap();
        s.pass_time(29 * 86_400);
        assert!(s.standing(&[3; 32]).await.unwrap().serves);

        s.hand_back(&card);
        let ends = s.cards(&account).await.unwrap()[1].ends_at.unwrap();
        assert_eq!(s.money(&account, 0, 1).await.unwrap().kept_until, None);
        s.pass_time(GRACE_SECS);
        assert_eq!(s.cards(&account).await.unwrap()[1].state, CardState::Over);
        let money = s.money(&account, 0, 1).await.unwrap();
        assert_eq!(money.unpaid_since, Some(ends));
        assert_eq!(money.kept_until, Some(ends + GRACE_SECS));
        assert_eq!(reason(&s, 3).await, "key_revoked");
        assert_eq!(s.add_key(&asked).await, Err(AccountError::KeyTaken));
    }

    #[tokio::test]
    async fn only_the_clean_up_deletes_and_only_while_somebody_pays() {
        let s = MockAccountService::new();
        let account = s.open(AGENT).await.unwrap();
        let elsewhere = s.open(OTHER).await.unwrap();
        s.add_key(&own(&account, 1)).await.unwrap();
        let cleaner = |account: &str, secret: u8| NewKey {
            role: KeyRole::Cleaner,
            ..own(account, secret)
        };
        let key = s.add_key(&cleaner(&account, 2)).await.unwrap();
        assert_eq!(s.add_key(&cleaner(&account, 2)).await.unwrap(), key);
        assert_eq!(
            s.add_key(&own(&account, 2)).await,
            Err(AccountError::KeyTaken)
        );
        assert_eq!(
            s.add_key(&cleaner(&elsewhere, 2)).await,
            Err(AccountError::KeyTaken)
        );
        let (old, new) = (B256::repeat_byte(0xa1), B256::repeat_byte(0xa2));
        for hash in [old, new] {
            s.stores(&account, hash);
            s.stores(&elsewhere, hash);
        }
        let said = |word: &str| Ok(Deletion::NotServed(word.into()));
        assert_eq!(s.delete_file(&[9; 32], old).await, said("key_unknown"));
        assert_eq!(s.delete_file(&[2; 32], old).await, said("no_funds"));
        let card = s.offer(&account, "wang", 1_000_000);
        s.take_card(&account, &card).await.unwrap();
        assert_eq!(s.delete_file(&[1; 32], old).await, said("limit_delete"));
        assert_eq!(s.files_in(&account), [old, new]);
        for _ in 0..2 {
            assert_eq!(s.delete_file(&[2; 32], old).await, Ok(Deletion::Gone));
            assert_eq!(s.files_in(&account), [new]);
        }
        s.hand_back(&card);
        assert_eq!(s.delete_file(&[2; 32], new).await, said("sponsor_ending"));
        s.revoke(&key.key_id);
        assert_eq!(s.delete_file(&[2; 32], new).await, said("key_revoked"));
        assert_eq!(s.files_in(&account), [new]);
        assert_eq!(s.files_in(&elsewhere), [old, new]);
    }

    #[tokio::test]
    async fn without_an_address_for_notices_nothing_is_opened() {
        let s = MockAccountService::without_notices();
        assert!(s
            .open(AGENT)
            .await
            .unwrap_err()
            .refused_with("storage_not_ready"));
        s.send_notices_code("team@example.com").await.unwrap();
        assert!(s
            .bind_notices("team@example.com", "000000")
            .await
            .unwrap_err()
            .refused_with("bad_code"));
        assert!(!s.notices_ready().await.unwrap());
        s.bind_notices("team@example.com", "424242").await.unwrap();
        assert!(s.notices_ready().await.unwrap());
        s.open(AGENT).await.unwrap();
    }

    #[tokio::test]
    async fn it_can_be_away_refuse_and_be_told_what_happens_meanwhile() {
        let s = MockAccountService::new();
        s.down.store(true, Ordering::SeqCst);
        assert!(matches!(
            s.open(AGENT).await,
            Err(AccountError::Unavailable { op: "open", .. })
        ));
        s.down.store(false, Ordering::SeqCst);
        s.refuse("open", refused("open", "orgs_disabled"));
        assert!(s
            .open(AGENT)
            .await
            .unwrap_err()
            .refused_with("orgs_disabled"));
        s.accept("open");
        *s.meanwhile.lock().unwrap() = Some(Box::new(|call| match call {
            AccountCall::Cards(_) => Err(refused("cards", "not_found")),
            _ => Ok(()),
        }));
        let account = s.open(AGENT).await.unwrap();
        assert!(s.cards(&account).await.is_err());
        assert_eq!(s.calls().len(), 4);
        assert_eq!(s.account_of(AGENT), Some(account));
    }
}
