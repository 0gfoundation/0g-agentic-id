use super::rows::{MemoryStorageStore, Seen, SeenState, StorageStore};
use super::settle::{max_bytes, standing_for};
use super::tests::{an_agent_in_order, put_row, settings, KEYS, LI, WANG};
use super::AccountStorage;
use crate::account_service::mocks::{AccountCall, MockAccountService, GRACE_SECS};
use crate::account_service::{
    AccountError, AccountService, AddedKey, Card, CardState, KeyRole, NewKey, Standing,
    StorageMoney,
};
use crate::agent_storage::mocks::{MockAgentFiles, MockAgentOwners};
use crate::agent_storage::{AgentStorage as _, CardStanding, ListedStorage, StorageError};
use crate::kms::MockKmsClient;
use crate::types::SealId;
use alloy::primitives::Address;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const AGENT: SealId = SealId::repeat_byte(0x11);
const AWAY: &str = "the 0G account service cannot be reached at the moment; try again";

fn no_answer(op: &'static str) -> AccountError {
    AccountError::Unavailable {
        op,
        why: "no answer".into(),
    }
}

/// The account service as a network that a giver sits behind: the amount of
/// every live card is what the giver has set it to in their 0G account.
struct GiverChanged {
    inner: Arc<MockAccountService>,
    cap: AtomicI64,
    /// How long the next answer takes on its way back, in milliseconds.
    late: AtomicU64,
}

#[async_trait::async_trait]
impl AccountService for GiverChanged {
    async fn open(&self, agent: SealId) -> Result<String, AccountError> {
        self.inner.open(agent).await
    }
    async fn add_key(&self, key: &NewKey) -> Result<AddedKey, AccountError> {
        self.inner.add_key(key).await
    }
    async fn extend_key(&self, key_id: &str, expires_at: i64) -> Result<(), AccountError> {
        self.inner.extend_key(key_id, expires_at).await
    }
    async fn cards(&self, account_id: &str) -> Result<Vec<Card>, AccountError> {
        let mut cards = self.inner.cards(account_id).await?;
        let cap = self.cap.load(Ordering::SeqCst);
        if cap > 0 {
            for card in &mut cards {
                if card.state == CardState::Active {
                    card.cap_micros = cap;
                }
            }
        }
        let late = self.late.swap(0, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(late)).await;
        Ok(cards)
    }
    async fn take_card(&self, account_id: &str, card_id: &str) -> Result<Card, AccountError> {
        self.inner.take_card(account_id, card_id).await
    }
    async fn leave_card(&self, account_id: &str, card_id: &str) -> Result<(), AccountError> {
        self.inner.leave_card(account_id, card_id).await
    }
    async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<StorageMoney, AccountError> {
        self.inner.money(account_id, from, to).await
    }
    async fn standing(&self, private_key: &[u8; 32]) -> Result<Standing, AccountError> {
        self.inner.standing(private_key).await
    }
    async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: alloy::primitives::B256,
    ) -> Result<crate::account_service::Deletion, AccountError> {
        self.inner.delete_file(private_key, hash).await
    }
    async fn notices_ready(&self) -> Result<bool, AccountError> {
        self.inner.notices_ready().await
    }
    async fn send_notices_code(&self, address: &str) -> Result<(), AccountError> {
        self.inner.send_notices_code(address).await
    }
    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), AccountError> {
        self.inner.bind_notices(address, code).await
    }
}

/// A world whose clock is the account service's, so a test can move it.
fn world_on_the_clock(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    over: Arc<dyn AccountService>,
    files: Arc<MockAgentFiles>,
    owners: Arc<MockAgentOwners>,
) -> Arc<AccountStorage> {
    let clock = service.clone();
    AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(over),
        Arc::new(MockKmsClient::dev()),
        files,
        owners,
    )
    .with_clock(move || clock.now.load(Ordering::SeqCst))
}

#[tokio::test]
async fn a_changed_amount_is_taken_over_by_the_next_reading() {
    for (cap, what) in [(5_000_000i64, "raised"), (100_000, "lowered")] {
        for kind in ["a look", "a start", "a pass"] {
            let service = MockAccountService::new();
            let clock = service.clone();
            let store = MemoryStorageStore::with_now(move || clock.now.load(Ordering::SeqCst));
            let files = MockAgentFiles::new();
            an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, WANG).await;
            let over = Arc::new(GiverChanged {
                inner: service.clone(),
                cap: AtomicI64::new(cap),
                late: Default::default(),
            });
            let storage = world_on_the_clock(
                store.clone(),
                service.clone(),
                over.clone() as Arc<dyn AccountService>,
                files.clone(),
                MockAgentOwners::all(WANG),
            );
            over.cap.store(cap, Ordering::SeqCst);
            match kind {
                "a look" => {
                    let told = storage.look(AGENT, WANG).await.unwrap();
                    assert_eq!(told.cap_micros, Some(cap), "{what}, {kind}: the page");
                }
                "a start" => {
                    storage.ready(AGENT, WANG).await.unwrap();
                }
                _ => {
                    storage.tend().await.unwrap();
                }
            }
            let own = storage.own_account(AGENT).await.unwrap().unwrap();
            assert_eq!(
                own.max_bytes,
                max_bytes(cap),
                "{what}, after {kind}: the commit route"
            );
            let list = storage.listed(&[(AGENT, WANG)]).await.unwrap()[&AGENT].clone();
            assert_eq!(
                list,
                ListedStorage {
                    state: CardStanding::Active,
                    cap_micros: Some(cap),
                    ends_at: None,
                },
                "{what}, after {kind}: the list"
            );
            let boot = storage.for_boot(AGENT, WANG).await.unwrap().unwrap();
            assert_eq!(
                boot.write.unwrap().max_bytes,
                max_bytes(cap),
                "{what}, after {kind}: the boot"
            );
        }
    }
}

/// An agent in order whose giver sets the amount, and a clock that says
/// milliseconds: a network answers several times within one second.
async fn at_the_pace_of_a_network(cap: i64) -> (Arc<GiverChanged>, Arc<AccountStorage>) {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, WANG).await;
    let over = Arc::new(GiverChanged {
        inner: service.clone(),
        cap: AtomicI64::new(cap),
        late: Default::default(),
    });
    let began = tokio::time::Instant::now();
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(over.clone() as Arc<dyn AccountService>),
        Arc::new(MockKmsClient::dev()),
        files,
        MockAgentOwners::all(WANG),
    )
    .with_moments(move || 1_798_190_000_000 + began.elapsed().as_millis() as i64);
    (over, storage)
}

async fn what_the_card_pays_for(storage: &AccountStorage) -> u64 {
    let own = storage.own_account(AGENT).await.unwrap().unwrap();
    let list = storage.listed(&[(AGENT, WANG)]).await.unwrap()[&AGENT].clone();
    assert_eq!(
        list.cap_micros.map(max_bytes),
        Some(own.max_bytes),
        "the list and the commit route say the same"
    );
    own.max_bytes
}

async fn a_card_that_was_read_a_minute_ago() -> (Arc<GiverChanged>, Arc<AccountStorage>) {
    let (over, storage) = at_the_pace_of_a_network(300).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    storage.look(AGENT, WANG).await.unwrap();
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(300));
    over.inner.forget_calls();
    over.cap.store(1_000_000, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(60)).await;
    (over, storage)
}

#[tokio::test(start_paused = true)]
async fn a_card_is_read_again_for_a_save_once_a_minute() {
    let (over, storage) = at_the_pace_of_a_network(300).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    storage.look(AGENT, WANG).await.unwrap();
    over.inner.forget_calls();
    over.cap.store(1_000_000, Ordering::SeqCst);
    let account = over.inner.account_of(AGENT).unwrap();

    tokio::time::sleep(Duration::from_millis(59_999)).await;
    storage.read_the_card_again(AGENT).await;
    assert_eq!(over.inner.calls(), [], "read less than a minute ago");
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(300));

    tokio::time::sleep(Duration::from_millis(1)).await;
    for _ in 0..2 {
        storage.read_the_card_again(AGENT).await;
        assert_eq!(over.inner.calls(), [AccountCall::Cards(account.clone())], "once, and the cards only");
        assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(1_000_000));
    }
    let another = SealId::repeat_byte(0x12);
    storage.read_the_card_again(another).await;
    assert_eq!(over.inner.calls().len(), 1, "an agent without an account");
}

#[tokio::test(start_paused = true)]
async fn a_save_waits_three_seconds_for_its_card_and_no_longer() {
    let (over, storage) = a_card_that_was_read_a_minute_ago().await;
    over.late.store(3_001, Ordering::SeqCst);
    let began = tokio::time::Instant::now();
    storage.read_the_card_again(AGENT).await;
    assert_eq!(began.elapsed(), Duration::from_secs(3));
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(300), "the row as it was");

    over.late.store(2_999, Ordering::SeqCst);
    storage.read_the_card_again(AGENT).await;
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(1_000_000));
}

#[tokio::test(start_paused = true)]
async fn a_card_that_is_gone_is_left_to_the_pass() {
    let (over, storage) = a_card_that_was_read_a_minute_ago().await;
    let account = over.inner.account_of(AGENT).unwrap();
    let card = over.inner.cards(&account).await.unwrap().remove(0).id;
    over.inner.leave_card(&account, &card).await.unwrap();
    let before = storage.listed(&[(AGENT, WANG)]).await.unwrap()[&AGENT].clone();
    over.inner.forget_calls();
    for reading in 1..=2 {
        storage.read_the_card_again(AGENT).await;
        assert_eq!(over.inner.calls().len(), reading);
        assert_eq!(storage.listed(&[(AGENT, WANG)]).await.unwrap()[&AGENT], before);
    }
}

#[tokio::test(start_paused = true)]
async fn an_amount_raised_within_one_second_is_in_force_at_once() {
    let (over, storage) = at_the_pace_of_a_network(300).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    storage.look(AGENT, WANG).await.unwrap();
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(300));

    for cap in [1_000_000, 2_000_000, 400] {
        tokio::time::sleep(Duration::from_millis(100)).await;
        over.cap.store(cap, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let told = storage.look(AGENT, WANG).await.unwrap();
        assert_eq!(told.cap_micros, Some(cap), "the page");
        assert_eq!(
            what_the_card_pays_for(&storage).await,
            max_bytes(cap),
            "{cap}: looked at twice within one second"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_older_answer_that_comes_later_in_the_same_second_changes_nothing() {
    let (over, storage) = at_the_pace_of_a_network(300).await;
    over.late.store(700, Ordering::SeqCst);
    let slow = tokio::spawn({
        let storage = storage.clone();
        async move { storage.look(AGENT, WANG).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    over.cap.store(1_000_000, Ordering::SeqCst);
    storage.look(AGENT, WANG).await.unwrap();
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(1_000_000));

    let told = slow.await.unwrap().unwrap();
    assert_eq!(told.cap_micros, Some(300), "it was asked before the raise");
    assert_eq!(
        what_the_card_pays_for(&storage).await,
        max_bytes(1_000_000),
        "the reading that began later counts"
    );
}

#[tokio::test(start_paused = true)]
async fn cards_that_were_read_once_more_carry_the_date_of_the_second_reading() {
    let (over, storage) = at_the_pace_of_a_network(300).await;
    over.late.store(500, Ordering::SeqCst);
    let slow = tokio::spawn({
        let storage = storage.clone();
        async move { storage.look(AGENT, WANG).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let account = over.inner.account_of(AGENT).unwrap();
    let another = over.inner.offer(&account, "company", 1_000_000);
    storage.accept(AGENT, WANG, &another, true).await.unwrap();
    over.cap.store(2_000_000, Ordering::SeqCst);

    let told = slow.await.unwrap().unwrap();
    assert_eq!(told.cap_micros, Some(2_000_000), "the cards were read again");
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(2_000_000));
}

#[tokio::test(start_paused = true)]
async fn an_older_list_says_nothing_about_a_card_that_was_taken_after_it() {
    let (over, storage) = at_the_pace_of_a_network(0).await;
    let account = over.inner.account_of(AGENT).unwrap();
    over.late.store(500, Ordering::SeqCst);
    let slow = tokio::spawn({
        let storage = storage.clone();
        async move { storage.look(AGENT, WANG).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ending = over.inner.offer(&account, "company", 1_000_000);
    storage.accept(AGENT, WANG, &ending, true).await.unwrap();
    over.inner.hand_back(&ending);
    over.late.store(900, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let taken = over.inner.offer(&account, "company", 2_000_000);
    over.late.store(200, Ordering::SeqCst);
    let accept = tokio::spawn({
        let storage = storage.clone();
        async move { storage.accept(AGENT, WANG, &taken, true).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    over.inner.refuse("cards", no_answer("cards"));
    let _ = accept.await.unwrap();
    let told = slow.await.unwrap();
    assert!(told.is_ok(), "the slow look had its answer: {told:?}");

    assert_eq!(
        storage.listed(&[(AGENT, WANG)]).await.unwrap()[&AGENT],
        ListedStorage {
            state: CardStanding::Active,
            cap_micros: Some(2_000_000),
            ends_at: None,
        }
    );
}

#[tokio::test]
async fn of_two_readings_of_one_moment_the_one_noted_later_counts() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, WANG).await;
    let over = Arc::new(GiverChanged {
        inner: service.clone(),
        cap: AtomicI64::new(300),
        late: Default::default(),
    });
    let storage = world_on_the_clock(
        store,
        service,
        over.clone() as Arc<dyn AccountService>,
        files,
        MockAgentOwners::all(WANG),
    );
    storage.look(AGENT, WANG).await.unwrap();
    over.cap.store(1_000_000, Ordering::SeqCst);
    storage.look(AGENT, WANG).await.unwrap();
    assert_eq!(what_the_card_pays_for(&storage).await, max_bytes(1_000_000));
}

#[tokio::test]
async fn nobody_paying_is_noted_once_and_a_start_does_not_wipe_it() {
    let service = MockAccountService::new();
    let clock = service.clone();
    let store = MemoryStorageStore::with_now(move || clock.now.load(Ordering::SeqCst));
    let files = MockAgentFiles::new();
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, WANG).await;
    let storage = world_on_the_clock(
        store.clone(),
        service.clone(),
        service.clone() as Arc<dyn AccountService>,
        files.clone(),
        MockAgentOwners::all(WANG),
    );
    service.has_used(&account, 5);
    let card = service.cards(&account).await.unwrap()[0].id.clone();
    service.hand_back(&card);
    service.pass_time(GRACE_SECS + 1);

    storage.tend().await.unwrap();
    let row = store.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.state,
        SeenState::Unpaid,
        "the pass notes that nobody pays"
    );
    let kept = row.ends_at;
    assert!(kept.is_some(), "and until when the data is kept");
    let list = storage.listed(&[(AGENT, WANG)]).await.unwrap()[&AGENT].clone();
    assert_eq!(list.state, CardStanding::Unpaid);
    assert_eq!(list.ends_at, kept);

    service.pass_time(3_600);
    assert_eq!(
        storage.ready(AGENT, WANG).await.unwrap_err(),
        StorageError::CardMissing(CardStanding::Unpaid),
        "a start of an agent whose data is kept for nobody's money says so"
    );
    let row = store.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.ends_at),
        (SeenState::Unpaid, kept),
        "a start without an answer about the money keeps it"
    );
}

#[tokio::test(start_paused = true)]
async fn a_start_beside_an_accept_goes_by_the_cards_of_after_it() {
    let service = MockAccountService::new();
    let clock = service.clone();
    let store = MemoryStorageStore::with_now(move || clock.now.load(Ordering::SeqCst));
    let files = MockAgentFiles::new();
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, WANG).await;
    let over = Arc::new(GiverChanged {
        inner: service.clone(),
        cap: AtomicI64::new(0),
        late: Default::default(),
    });
    let storage = world_on_the_clock(
        store.clone(),
        service.clone(),
        over.clone() as Arc<dyn AccountService>,
        files.clone(),
        MockAgentOwners::all(WANG),
    );
    let offer = service.offer(&account, "buyer", 1_000_000);
    over.late.store(1_000, Ordering::SeqCst);
    let start = tokio::spawn({
        let storage = storage.clone();
        async move { storage.ready(AGENT, WANG).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let view = storage.accept(AGENT, WANG, &offer, true).await.unwrap();
    assert_eq!(view.state, CardStanding::Active);
    let said = start.await.unwrap();
    assert!(
        said.is_ok(),
        "the start reads the cards of after the accept: {said:?}"
    );
    assert!(
        storage.ready(AGENT, WANG).await.is_ok(),
        "and so does the next one"
    );
}

#[test]
fn the_row_alone_names_the_card_in_force_not_the_wish() {
    let mut row = super::rows::StorageRow::fresh(AGENT);
    row.state = SeenState::Active;
    row.card_id = Some("wang-s-card".into());
    row.card_owner = Some(WANG);
    row.wanted_card = Some("another-card".into());
    row.wanted_owner = Some(LI);
    assert_eq!(standing_for(&row, WANG, None), CardStanding::Active);
    assert_eq!(
        standing_for(&row, LI, None),
        CardStanding::Other,
        "a wish says nothing about a card that is not there"
    );
}

#[tokio::test]
async fn a_page_without_an_answer_names_the_card_in_force_not_the_wish() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let card = service.cards(&account).await.unwrap()[0].id.clone();
    let offer = service.offer(&account, "wang", 1_000_000);
    put_row(
        store.as_ref(),
        AGENT,
        None,
        None,
        None,
        Some((&offer, WANG)),
    )
    .await;
    store
        .seen(&Seen {
            agent: AGENT,
            card_id: Some(card),
            state: SeenState::Active,
            ends_at: None,
            cap_micros: None,
            read_ms: 1,
        })
        .await
        .unwrap();
    let storage = super::tests::world(store.clone(), service.clone(), files.clone());
    service.down.store(true, Ordering::SeqCst);

    assert_eq!(
        storage.look(AGENT, LI).await.unwrap().state,
        CardStanding::Active,
        "the card in force is Li's"
    );
    assert_eq!(
        storage.look(AGENT, WANG).await.unwrap().state,
        CardStanding::Other,
        "from the row alone a wish does not count"
    );
}

#[tokio::test]
async fn a_page_that_learns_nothing_of_the_money_says_what_the_row_says() {
    let service = MockAccountService::new();
    let clock = service.clone();
    let store = MemoryStorageStore::with_now(move || clock.now.load(Ordering::SeqCst));
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, WANG).await;
    let storage = world_on_the_clock(
        store.clone(),
        service.clone(),
        service.clone() as Arc<dyn AccountService>,
        files.clone(),
        MockAgentOwners::all(WANG),
    );
    service.has_used(&account, 5);
    let card = service.cards(&account).await.unwrap()[0].id.clone();
    service.hand_back(&card);
    service.pass_time(GRACE_SECS + 1);
    storage.tend().await.unwrap();
    let kept = store.get(AGENT).await.unwrap().unwrap().ends_at;

    service.pass_time(3_600);
    service.forget_calls();
    service.refuse(
        "money",
        AccountError::Unavailable {
            op: "money",
            why: "no answer".into(),
        },
    );
    let told = storage.look(AGENT, WANG).await.unwrap();
    assert_eq!(told.state, CardStanding::Unpaid);
    assert_eq!(told.kept_until, kept);
    let row = store.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.ends_at),
        (SeenState::Unpaid, kept),
        "the page and the row say the same"
    );
}
