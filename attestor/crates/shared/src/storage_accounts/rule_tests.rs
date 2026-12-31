use super::rows::{GuestRow, MemoryStorageStore, RowWrite, Seen, SeenState, StorageStore};
use super::settle::{self, guest_month_micros};
use super::tests::{
    an_agent_in_order, put_row, settings, world, BROKEN_KEY, KEYS, LI, NO_LIST, SWITCHED_OFF,
};
use super::{AccountStorage, Limits};
use crate::account_service::mocks::{address_of, AccountCall, MockAccountService, GRACE_SECS};
use crate::account_service::{
    storage_key_material, AccountError, AccountService, AddedKey, Card, KeyRole, NewKey, Standing,
    StorageMoney,
};
use crate::agent_storage::mocks::{MockAgentFiles, MockAgentOwners};
use crate::agent_storage::{
    AgentFile, AgentFiles, AgentStorage as _, CardStanding, ListedStorage, StorageError, Whose,
};
use crate::kms::{KmsClient, MockKmsClient};
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const SERVICE_AWAY: &str = "the 0G account service cannot be reached at the moment; try again";

struct SoldWorld {
    agent: SealId,
    buyer: Address,
    offer: String,
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    storage: Arc<AccountStorage>,
}

async fn sold_and_owed_a_reading(byte: u8) -> SoldWorld {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(byte);
    let account = service.open(agent).await.unwrap();
    let offer = service.offer(&account, "host", 2_500_000);
    service.take_card(&account, &offer).await.unwrap();
    let buyer = Address::repeat_byte(byte.wrapping_add(2));
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        None,
        Some((
            1,
            "key-of-the-buyer",
            Address::repeat_byte(byte.wrapping_add(3)),
            "principal-of-the-buyer",
            buyer,
        )),
        Some((&offer, buyer)),
    )
    .await;
    let storage = world(store.clone(), service.clone(), files);
    SoldWorld {
        agent,
        buyer,
        offer,
        store,
        service,
        storage,
    }
}

#[tokio::test]
async fn the_turn_comes_back_when_the_cards_cannot_be_read_again() {
    for (silent, name) in [(false, "the service refuses"), (true, "nobody answers")] {
        let one = sold_and_owed_a_reading(0x61).await;
        let reads = Arc::new(AtomicUsize::new(0));
        one.service.meanwhile.lock().unwrap().replace(Box::new({
            let reads = reads.clone();
            move |call| {
                if matches!(call, AccountCall::Cards(_)) {
                    let n = reads.fetch_add(1, Ordering::SeqCst);
                    if n == 1 {
                        return Err(if silent {
                            AccountError::Unavailable {
                                op: "cards",
                                why: "no answer".into(),
                            }
                        } else {
                            AccountError::Refused {
                                op: "cards",
                                code: "not_found".into(),
                            }
                        });
                    }
                }
                Ok(())
            }
        }));

        one.storage.ready(one.agent, one.buyer).await.unwrap();

        let row = one.store.get(one.agent).await.unwrap().unwrap();
        assert_eq!(
            row.wanted_card.as_deref(),
            Some(one.offer.as_str()),
            "{name}: nothing is settled without a reading under the turn"
        );
        assert_eq!(
            one.service
                .calls()
                .iter()
                .filter(|call| matches!(call, AccountCall::Cards(_)))
                .count(),
            2,
            "{name}: the cards were read once more under the turn"
        );
        assert!(
            one.store.take_turn(one.agent, 300).await.unwrap().is_some(),
            "{name}: the turn is another writer's again at once"
        );
    }
}

#[tokio::test]
async fn an_unpaid_card_tells_when_the_data_is_kept_until() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x27);
    let owner = Address::repeat_byte(0x37);
    let account = service.open(agent).await.unwrap();
    service.has_used(&account, 300_000);
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    let storage = world(store.clone(), service.clone(), files);

    let told = storage.look(agent, owner).await.unwrap();
    assert_eq!(told.state, CardStanding::Unpaid);
    assert_eq!(
        told.paid_until, None,
        "an unpaid card pays for nothing, whoever reads the view"
    );
    assert_eq!(
        told.kept_until,
        Some(1_798_190_000 + GRACE_SECS),
        "the data is kept until then"
    );
}

#[tokio::test]
async fn an_accept_of_the_card_the_owner_before_brought_is_no_such_offer() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x28);
    let (seller, buyer) = (Address::repeat_byte(0x9a), Address::repeat_byte(0x9b));
    let account = service.open(agent).await.unwrap();
    let card = service.offer(&account, "zheng", 1_750_000);
    service.take_card(&account, &card).await.unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&card, seller, 1_750_000)),
        None,
        None,
    )
    .await;
    let storage = world(store.clone(), service.clone(), files);

    assert_eq!(
        storage.accept(agent, buyer, &card, true).await.unwrap_err(),
        StorageError::NoSuchOffer,
        "the buyer cannot accept the seller's card a second time"
    );
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "nothing was asked for");
    assert_eq!(row.card_id.as_deref(), Some(card.as_str()));
}

#[tokio::test]
async fn the_card_in_force_of_its_owner_is_taken_again_with_a_login() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x29);
    let owner = Address::repeat_byte(0x9c);
    let account = service.open(agent).await.unwrap();
    let card = service.offer(&account, "wu", 1_150_000);
    service.take_card(&account, &card).await.unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&card, owner, 1_150_000)),
        None,
        None,
    )
    .await;
    let storage = world(store.clone(), service.clone(), files);

    let told = storage
        .accept(agent, owner, &card, false)
        .await
        .expect("the card in force and the owner's own needs no wallet");
    assert_eq!(told.state, CardStanding::Active);
    assert_eq!(told.cap_micros, Some(1_150_000));
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "nothing stays wanted");
    assert_eq!(row.key_owner, Some(owner), "the key is made for the owner");
}

struct Rewritten {
    inner: Arc<MockAccountService>,
    map: Box<dyn Fn(Standing) -> Standing + Send + Sync>,
}

#[async_trait::async_trait]
impl AccountService for Rewritten {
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
        self.inner.cards(account_id).await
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
        let told = self.inner.standing(private_key).await?;
        Ok((self.map)(told))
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

fn world_over(
    store: Arc<MemoryStorageStore>,
    service: Arc<dyn AccountService>,
    files: Arc<MockAgentFiles>,
    at: Option<Arc<AtomicI64>>,
) -> Arc<AccountStorage> {
    let built = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service),
        Arc::new(MockKmsClient::dev()),
        files,
        MockAgentOwners::all(LI),
    );
    match at {
        None => built.with_clock(|| 1_798_190_000),
        Some(at) => built.with_clock(move || at.load(Ordering::SeqCst)),
    }
}

#[tokio::test]
async fn records_that_cannot_be_read_stop_a_start_and_a_boot() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x3c);
    let owner = Address::repeat_byte(0x5c);
    let account = service.open(agent).await.unwrap();
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    files.stores_in(agent, &[&account]);
    *files.broken.lock().unwrap() = true;
    let storage = world(store.clone(), service.clone(), files);

    assert_eq!(
        storage.ready(agent, owner).await.unwrap_err(),
        StorageError::Unavailable(NO_LIST.into()),
        "a start cannot go on as if the agent had no storage"
    );
    assert_eq!(
        storage.for_boot(agent, owner).await.unwrap_err(),
        StorageError::Unavailable(NO_LIST.into()),
        "a boot cannot answer as if the agent had no storage"
    );
}

#[tokio::test]
async fn the_key_of_the_owner_before_stops_a_start() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x3d);
    let (former, present) = (Address::repeat_byte(0x5d), Address::repeat_byte(0x5e));
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, former).await;
    let card = store
        .get(agent)
        .await
        .unwrap()
        .unwrap()
        .card_id
        .clone()
        .unwrap();
    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    store
        .write(
            agent,
            &turn.id,
            &RowWrite::Card {
                id: card,
                owner: present,
                cap_micros: 1_000_000,
                state: SeenState::Active,
                ends_at: None,
                read_ms: 0,
            },
        )
        .await
        .unwrap();
    store.end_turn(agent, &turn.id).await.unwrap();
    service.refuse(
        "cards",
        AccountError::Refused {
            op: "cards",
            code: "forbidden".into(),
        },
    );
    let storage = world(store.clone(), service.clone(), files.clone());

    assert_eq!(
        storage.ready(agent, present).await.unwrap_err(),
        StorageError::Unavailable(SERVICE_AWAY.into()),
        "the row's key was made for another owner: the start waits for a new one"
    );
}

#[tokio::test(start_paused = true)]
async fn an_account_that_is_not_active_is_our_trouble_not_the_owner_s() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x3e);
    let owner = Address::repeat_byte(0x5f);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let with_standing = Arc::new(Rewritten {
        inner: service.clone(),
        map: Box::new(|mut told| {
            told.serves = false;
            told.reason = "account_inactive".into();
            told.resets_at = None;
            told
        }),
    });
    let storage = world_over(
        store.clone(),
        with_standing as Arc<dyn AccountService>,
        files,
        None,
    );

    assert_eq!(
        storage.ready(agent, owner).await.unwrap_err(),
        StorageError::Unavailable(BROKEN_KEY.into()),
        "an account that is not active is for AgentDNA to repair, not a word for the owner"
    );
}

#[tokio::test(start_paused = true)]
async fn a_refusal_tells_when_the_limit_of_the_card_ends() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x40);
    let owner = Address::repeat_byte(0x70);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let with_standing = Arc::new(Rewritten {
        inner: service.clone(),
        map: Box::new(|mut told| {
            told.serves = false;
            told.reason = "sponsor_cap".into();
            told.resets_at = Some(1_802_345_678);
            told
        }),
    });
    let storage = world_over(
        store.clone(),
        with_standing as Arc<dyn AccountService>,
        files,
        None,
    );

    assert_eq!(
        storage.ready(agent, owner).await.unwrap_err(),
        StorageError::Refused {
            whose: Whose::Own,
            reason: "sponsor_cap".into(),
            resets_at: Some(1_802_345_678),
        },
        "the owner learns until when the card pays for nothing new"
    );
}

/// The storage service hears of a change at the account service a moment after
/// it was made: until `known` it says that the key may not store.
fn hears_later(
    service: Arc<MockAccountService>,
    known: tokio::time::Instant,
    reason: &'static str,
) -> Arc<dyn AccountService> {
    Arc::new(Rewritten {
        inner: service,
        map: Box::new(move |mut told| {
            if tokio::time::Instant::now() < known {
                told.serves = false;
                told.reason = reason.into();
            }
            told
        }),
    })
}

fn standings_asked(service: &MockAccountService) -> usize {
    service
        .calls()
        .iter()
        .filter(|call| matches!(call, AccountCall::Standing(_)))
        .count()
}

#[tokio::test(start_paused = true)]
async fn whoever_brings_another_card_can_start_at_once() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x43);
    let owner = LI;
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let ended = store.get(agent).await.unwrap().unwrap().card_id.unwrap();
    service.hand_back(&ended);
    let another = service.offer(&account, "the-owner", 2_000_000);
    let began = tokio::time::Instant::now();
    let known = began + Duration::from_millis(1_200);
    let storage = world_over(
        store,
        hears_later(service.clone(), known, "sponsor_ending"),
        files,
        None,
    );

    let told = storage.accept(agent, owner, &another, true).await.unwrap();
    assert_eq!(told.state, CardStanding::Active);
    storage
        .ready(agent, owner)
        .await
        .expect("the card is there; the storage service hears of it a moment later");
    let took = began.elapsed();
    assert!(
        took >= Duration::from_millis(1_200) && took <= Duration::from_millis(1_700),
        "the start goes on as soon as the storage service knows: {took:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_clone_waits_too_until_the_storage_knows_its_source_s_new_amount() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (agent, source) = (SealId::repeat_byte(0x44), SealId::repeat_byte(0x45));
    let owner = LI;
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let theirs =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), source, owner).await;
    files.stores_in(agent, &[&account, &theirs]);
    let known = tokio::time::Instant::now() + Duration::from_millis(700);
    let storage = world_over(
        store,
        hears_later(service.clone(), known, "sponsor_cap"),
        files,
        None,
    );
    storage.ready(agent, owner).await.unwrap();
    assert!(
        standings_asked(&service) <= 6,
        "each of the two keys is asked until it is served, and no more"
    );
}

#[tokio::test(start_paused = true)]
async fn a_key_that_stays_refused_is_told_within_three_seconds() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x46);
    let owner = Address::repeat_byte(0x73);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let never = tokio::time::Instant::now() + Duration::from_secs(3_600);
    let storage = world_over(
        store,
        hears_later(service.clone(), never, "no_funds"),
        files,
        None,
    );
    service.forget_calls();
    let began = tokio::time::Instant::now();
    let refused = storage.ready(agent, owner).await.unwrap_err();
    let took = began.elapsed();
    assert!(
        matches!(&refused, StorageError::Refused { whose: Whose::Own, reason, .. } if reason == "no_funds"),
        "{refused:?}"
    );
    assert!(took <= Duration::from_secs(3), "{took:?}");
    let asked = standings_asked(&service);
    assert!((2..=7).contains(&asked), "asked {asked} times");
}

#[tokio::test(start_paused = true)]
async fn a_refusal_from_before_the_cards_were_read_is_not_the_last_word() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x49);
    let owner = Address::repeat_byte(0x76);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let known = tokio::time::Instant::now() + Duration::from_secs(4);
    let storage = world_over(store, hears_later(service.clone(), known, "no_funds"), files, None);
    service.slow_down("cards", Duration::from_millis(2_600));
    storage
        .ready(agent, owner)
        .await
        .expect("the money is there, and the storage service hears of it while the start waits");
}

#[tokio::test(start_paused = true)]
async fn an_early_refusal_of_a_source_s_key_is_asked_about_again() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (agent, source) = (SealId::repeat_byte(0x4a), SealId::repeat_byte(0x4b));
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let theirs =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), source, LI).await;
    files.stores_in(agent, &[&account, &theirs]);
    world(store.clone(), service.clone(), files.clone()).ready(agent, LI).await.unwrap();
    let known = tokio::time::Instant::now() + Duration::from_secs(4);
    let storage = world_over(store, hears_later(service.clone(), known, "sponsor_cap"), files, None);
    service.slow_down("cards", Duration::from_millis(2_600));
    storage
        .ready(agent, LI)
        .await
        .expect("the storage service hears of the new amount while the start waits");
}

#[tokio::test(start_paused = true)]
async fn a_source_s_refusal_counts_although_the_list_took_the_time() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (agent, source) = (SealId::repeat_byte(0x4c), SealId::repeat_byte(0x4d));
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let theirs =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), source, LI).await;
    files.stores_in(agent, &[&account, &theirs]);
    let storage = world(store.clone(), service.clone(), files.clone());
    storage.ready(agent, LI).await.unwrap();
    let paid = store.get(source).await.unwrap().unwrap().card_id.unwrap();
    service.hand_back(&paid);
    *files.takes.lock().unwrap() = Duration::from_millis(4_800);
    service.slow_down("standing", Duration::from_millis(400));
    let began = tokio::time::Instant::now();
    let told = storage.ready(agent, LI).await.unwrap_err();
    assert!(
        matches!(&told, StorageError::Refused { whose: Whose::Agent(whose), reason, .. } if *whose == source && reason == "sponsor_ending"),
        "{told:?}"
    );
    assert!(began.elapsed() <= Duration::from_secs(10), "{:?}", began.elapsed());
}

struct SlowKms(MockKmsClient, Duration);

#[async_trait::async_trait]
impl KmsClient for SlowKms {
    async fn derive(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        tokio::time::sleep(self.1).await;
        self.0.derive(material).await
    }

    async fn derive_v2(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        self.0.derive_v2(material).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_boot_gets_its_key_while_its_files_are_listed() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x5a);
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    files.stores_in(agent, &[&account]);
    *files.takes.lock().unwrap() = Duration::from_millis(300);
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service as Arc<dyn AccountService>),
        Arc::new(SlowKms(MockKmsClient::dev(), Duration::from_millis(250))),
        files,
        MockAgentOwners::all(LI),
    )
    .with_clock(|| 1_798_190_000);
    let began = tokio::time::Instant::now();
    let access = storage.for_boot(agent, LI).await.unwrap().unwrap();
    assert_eq!(access.write.unwrap().account, account);
    assert!(began.elapsed() <= Duration::from_millis(350), "{:?}", began.elapsed());
}

struct SilentOnce {
    inner: MockKmsClient,
    about: Vec<u8>,
    was: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl KmsClient for SilentOnce {
    async fn derive(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        if material == self.about && !self.was.swap(true, Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.inner.derive(material).await
    }

    async fn derive_v2(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        self.inner.derive_v2(material).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_the_keymaker_says_nothing_of_holds_a_start_up_for_five_seconds_at_most() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (agent, source) = (SealId::repeat_byte(0x4e), SealId::repeat_byte(0x4f));
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let theirs =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), source, LI).await;
    files.stores_in(agent, &[&account, &theirs]);
    world(store.clone(), service.clone(), files.clone())
        .ready(agent, LI)
        .await
        .unwrap();
    let guest = store.guest(&theirs, agent).await.unwrap().unwrap();
    let kms = Arc::new(SilentOnce {
        inner: MockKmsClient::dev(),
        about: storage_key_material(16602, KEYS.contract, &theirs, agent, LI, guest.key_number),
        was: Default::default(),
    });
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service as Arc<dyn AccountService>),
        kms.clone(),
        files,
        MockAgentOwners::all(LI),
    )
    .with_clock(|| 1_798_190_000);
    let began = tokio::time::Instant::now();
    storage.ready(agent, LI).await.unwrap();
    assert!(kms.was.load(Ordering::SeqCst), "nobody asked the keymaker");
    assert!(began.elapsed() <= Duration::from_millis(5_500), "{:?}", began.elapsed());
}

#[tokio::test(start_paused = true)]
async fn all_questions_about_a_key_together_end_after_five_seconds() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x48);
    let owner = Address::repeat_byte(0x75);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let never = tokio::time::Instant::now() + Duration::from_secs(3_600);
    let storage = world_over(
        store,
        hears_later(service.clone(), never, "no_funds"),
        files,
        None,
    );
    service.slow_down("standing", Duration::from_millis(2_400));
    let began = tokio::time::Instant::now();
    let refused = storage.ready(agent, owner).await.unwrap_err();
    assert!(
        matches!(&refused, StorageError::Refused { reason, .. } if reason == "no_funds"),
        "the first answer came in time: {refused:?}"
    );
    let took = began.elapsed();
    assert!(took <= Duration::from_secs(5), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn no_answer_after_a_refusal_leaves_the_refusal() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x47);
    let owner = Address::repeat_byte(0x74);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let away = service.clone();
    let refused_once = Arc::new(Rewritten {
        inner: service.clone(),
        map: Box::new(move |mut told| {
            told.serves = false;
            told.reason = "no_funds".into();
            away.down.store(true, Ordering::SeqCst);
            told
        }),
    });
    let storage = world_over(store, refused_once as Arc<dyn AccountService>, files, None);
    let refused = storage.ready(agent, owner).await.unwrap_err();
    assert!(
        matches!(&refused, StorageError::Refused { reason, .. } if reason == "no_funds"),
        "the last answer counts: {refused:?}"
    );
}

#[tokio::test]
async fn an_ended_or_a_foreign_card_moves_no_agent_of_the_old_storage() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (ended, sold) = (SealId::repeat_byte(0x41), SealId::repeat_byte(0x42));
    let (owner, seller) = (Address::repeat_byte(0x60), Address::repeat_byte(0x61));
    an_agent_in_order(store.clone(), service.clone(), files.clone(), ended, owner).await;
    let ended_card = store
        .get(ended)
        .await
        .unwrap()
        .unwrap()
        .card_id
        .clone()
        .unwrap();
    store
        .seen(&Seen {
            agent: ended,
            card_id: Some(ended_card),
            state: SeenState::Ending,
            ends_at: Some(1_800_100_000),
            cap_micros: None,
            read_ms: 1_700_100_000_000,
        })
        .await
        .unwrap();
    an_agent_in_order(store.clone(), service.clone(), files.clone(), sold, owner).await;
    let sold_card = store
        .get(sold)
        .await
        .unwrap()
        .unwrap()
        .card_id
        .clone()
        .unwrap();
    let turn = store.take_turn(sold, 60).await.unwrap().unwrap();
    store
        .write(
            sold,
            &turn.id,
            &RowWrite::Card {
                id: sold_card.clone(),
                owner: seller,
                cap_micros: 1_000_000,
                state: SeenState::Active,
                ends_at: None,
                read_ms: 0,
            },
        )
        .await
        .unwrap();
    store.end_turn(sold, &turn.id).await.unwrap();
    store
        .seen(&Seen {
            agent: sold,
            card_id: Some(sold_card),
            state: SeenState::Active,
            ends_at: None,
            cap_micros: None,
            read_ms: 1_700_100_001_000,
        })
        .await
        .unwrap();
    *files.files.lock().unwrap() = HashMap::new();
    let storage = world(store.clone(), service.clone(), files);

    assert_eq!(
        storage.for_boot(ended, owner).await.unwrap(),
        None,
        "a card that has ended gives no storage at a boot"
    );
    assert_eq!(
        storage.for_boot(sold, owner).await.unwrap(),
        None,
        "a card somebody else than the present owner brought gives no storage at a boot"
    );
}

#[tokio::test]
async fn a_guest_key_is_given_out_only_while_it_lives_and_only_from_its_own_address() {
    let agent = SealId::repeat_byte(0x43);
    let owner = Address::repeat_byte(0x62);
    let source = SealId::repeat_byte(0x44);
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let source_account = service.open(source).await.unwrap();
    let source_card = service.offer(&source_account, "yan", 1_000_000);
    service
        .take_card(&source_account, &source_card)
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        source,
        Some(&source_account),
        None,
        None,
        None,
    )
    .await;
    let own_account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    files.stores_in(agent, &[&own_account, &source_account]);
    let at = Arc::new(AtomicI64::new(1_798_190_000));
    let storage = world_over(
        store.clone(),
        service.clone() as Arc<dyn AccountService>,
        files.clone(),
        Some(at.clone()),
    );
    storage.ready(agent, owner).await.unwrap();
    let first = storage.for_boot(agent, owner).await.unwrap().unwrap();
    at.fetch_add(35 * 86_400, Ordering::SeqCst);
    let later = storage.for_boot(agent, owner).await.unwrap().unwrap();
    assert_eq!((first.read.len(), later.read.len()), (1, 1));
    assert_ne!(
        first.read[0].key, later.read[0].key,
        "a guest key that has run out is never given out"
    );

    let other = SealId::repeat_byte(0x45);
    let other_owner = Address::repeat_byte(0x63);
    let other_source = SealId::repeat_byte(0x46);
    let service_again = MockAccountService::new();
    let store_again = MemoryStorageStore::new();
    let files_again = MockAgentFiles::new();
    let other_source_account = service_again.open(other_source).await.unwrap();
    let other_account = an_agent_in_order(
        store_again.clone(),
        service_again.clone(),
        files_again.clone(),
        other,
        other_owner,
    )
    .await;
    files_again.stores_in(other, &[&other_account, &other_source_account]);
    store_again
        .put_guest(&GuestRow {
            account_id: other_source_account.clone(),
            guest: other,
            owner: other_owner,
            key_number: 1,
            key_id: "guest-key-of-nobody".into(),
            key_address: Address::repeat_byte(0x87),
            key_principal: "principal-of-nobody".into(),
            expires_at: 1_798_190_000 + 30 * 86_400,
            month_micros: 11_165,
        })
        .await
        .unwrap();
    let other_storage = world(store_again.clone(), service_again.clone(), files_again);
    assert!(
        matches!(
            other_storage.for_boot(other, other_owner).await,
            Err(StorageError::Unavailable(_))
        ),
        "a guest key that is not the one the row says is never given out"
    );
}

#[tokio::test]
async fn a_guest_key_of_a_merge_costs_what_there_is_to_read() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (source, reader, host) = (
        SealId::repeat_byte(0x47),
        SealId::repeat_byte(0x48),
        SealId::repeat_byte(0x49),
    );
    let host_account = service.open(host).await.unwrap();
    files.stores_in(source, &[&host_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    let told = storage
        .for_merge(source, reader)
        .await
        .unwrap()
        .expect("the source stores on the new storage");
    assert!(told.write.is_none());
    assert_eq!(told.read.len(), 1);
    assert_eq!(told.read[0].account, host_account);
    let row = store.guest(&host_account, reader).await.unwrap().unwrap();
    let budget = guest_month_micros(&[5_000_000]);
    assert_eq!(
        row.month_micros, budget,
        "its month is worth the bytes it has to read"
    );
    assert_eq!(row.key_number, 1);
    let made = service
        .keys()
        .into_iter()
        .find(|key| key.holder == reader)
        .unwrap();
    assert!(
        matches!(made.role, KeyRole::Guest { month_micros, .. } if month_micros == budget),
        "the account service knows the same limit"
    );
}

#[tokio::test]
async fn a_merge_reads_the_reader_s_own_account_with_the_reader_s_own_key() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let (source, reader) = (SealId::repeat_byte(0x4a), SealId::repeat_byte(0x4b));
    let reader_owner = LI;
    let reader_account = an_agent_in_order(
        store.clone(),
        service.clone(),
        files.clone(),
        reader,
        reader_owner,
    )
    .await;
    files.stores_in(source, &[&reader_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    let told = storage
        .for_merge(source, reader)
        .await
        .unwrap()
        .expect("the source stores in the reader's own account");
    assert!(told.write.is_none());
    assert_eq!(told.read.len(), 1);
    assert_eq!(told.read[0].account, reader_account);
    let own_key = MockKmsClient::dev()
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &reader_account,
            reader,
            reader_owner,
            1,
        ))
        .await
        .unwrap();
    assert_eq!(told.read[0].key, B256::from(own_key));
    assert_eq!(
        store.guest(&reader_account, reader).await.unwrap(),
        None,
        "the reader's own account is never read as a guest"
    );
    let made = service
        .keys()
        .into_iter()
        .find(|key| key.holder == reader)
        .unwrap();
    assert!(
        matches!(made.role, KeyRole::Own),
        "the reader keeps the place of its own key"
    );
}

fn numbered(byte: u16) -> SealId {
    let mut id = [0u8; 32];
    id[0] = 0x7b;
    id[30] = (byte >> 8) as u8;
    id[31] = (byte & 0xff) as u8;
    B256::from(id)
}

fn poison_cards(service: &MockAccountService, away: bool, accounts: Vec<String>) {
    service
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if let AccountCall::Cards(one) = call {
                if accounts.contains(one) {
                    return Err(if away {
                        AccountError::Unavailable {
                            op: "cards",
                            why: "no answer for this one".into(),
                        }
                    } else {
                        AccountError::Refused {
                            op: "cards",
                            code: "forbidden".into(),
                        }
                    });
                }
            }
            Ok(())
        }));
}

#[tokio::test]
async fn failures_with_an_answer_do_not_end_a_pass_and_a_working_one_starts_the_count_anew() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    let files = MockAgentFiles::new();
    let mut refused = Vec::new();
    for n in 1..=30u16 {
        let agent = numbered(n);
        refused.push((agent, service.open(agent).await.unwrap()));
    }
    for (agent, account) in &refused {
        put_row(store.as_ref(), *agent, Some(account), None, None, None).await;
    }
    poison_cards(
        &service,
        false,
        refused.iter().map(|(_, account)| account.clone()).collect(),
    );
    let storage = world(store.clone(), service.clone(), files).with_limits(Limits {
        not_active_after: 0,
        seen_after: 0,
        batch: 30,
        chunk: 1,
        away_after: 20,
        ..Limits::default()
    });
    let pass = storage.tend().await.unwrap();
    assert_eq!(
        (pass.agents, pass.failed),
        (30, 30),
        "a refusal is an answer: the pass reads them all"
    );

    let service = MockAccountService::new();
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    let files = MockAgentFiles::new();
    let mut silent = Vec::new();
    for n in 41..=52u16 {
        let agent = numbered(n);
        let account = service.open(agent).await.unwrap();
        put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
        if n % 3 != 2 {
            silent.push(account);
        }
    }
    poison_cards(&service, true, silent.clone());
    let storage = world(store.clone(), service.clone(), files).with_limits(Limits {
        not_active_after: 0,
        seen_after: 0,
        batch: 12,
        chunk: 1,
        away_after: 3,
        ..Limits::default()
    });
    let pass = storage.tend().await.unwrap();
    assert_eq!(
        (pass.agents, pass.failed),
        (12, 8),
        "one that works between two without an answer starts the count anew"
    );
}

#[tokio::test]
async fn an_agent_whose_cards_cannot_be_read_goes_to_the_end_of_the_line() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    let files = MockAgentFiles::new();
    let (first, later) = (numbered(0x61), numbered(0x62));
    let first_account = service.open(first).await.unwrap();
    let later_account = service.open(later).await.unwrap();
    put_row(
        store.as_ref(),
        first,
        Some(&first_account),
        None,
        None,
        None,
    )
    .await;
    poison_cards(&service, true, vec![first_account.clone()]);
    let storage = world(store.clone(), service.clone(), files).with_limits(Limits {
        not_active_after: 0,
        seen_after: 0,
        batch: 10,
        chunk: 1,
        away_after: 20,
        ..Limits::default()
    });
    let pass = storage.tend().await.unwrap();
    assert_eq!((pass.agents, pass.failed), (1, 1));

    put_row(
        store.as_ref(),
        later,
        Some(&later_account),
        None,
        None,
        None,
    )
    .await;
    service.forget_calls();
    storage.tend().await.unwrap();
    let calls = service.calls();
    assert_eq!(
        calls[0],
        AccountCall::Cards(later_account.clone()),
        "the next pass begins with the others"
    );
    assert!(
        calls.contains(&AccountCall::Cards(first_account.clone())),
        "the one that could not be read is still looked at"
    );
}

#[tokio::test]
async fn a_look_after_leaves_the_turn_free_and_asks_no_money_of_a_card_in_force() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x55);
    let owner = Address::repeat_byte(0x65);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, owner).await;
    let storage = world(store.clone(), service.clone(), files).with_limits(Limits {
        not_active_after: 0,
        seen_after: 0,
        batch: 1,
        chunk: 1,
        away_after: 20,
        ..Limits::default()
    });
    service.forget_calls();
    storage.tend().await.unwrap();
    let said = service.calls();
    assert!(
        said.iter()
            .any(|call| matches!(call, AccountCall::Cards(_))),
        "the agent was looked at"
    );
    assert!(
        !said
            .iter()
            .any(|call| matches!(call, AccountCall::Money(_))),
        "nobody asks for the money of an agent whose card is in force"
    );
    assert!(
        store.take_turn(agent, 300).await.unwrap().is_some(),
        "after the look the turn is another writer's"
    );
}

#[tokio::test]
async fn the_list_names_only_agents_with_an_account_and_no_amount_of_an_ended_card() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let owner = Address::repeat_byte(0x66);
    let (active, unpaid, none) = (
        SealId::repeat_byte(0x56),
        SealId::repeat_byte(0x57),
        SealId::repeat_byte(0x58),
    );
    let active_account = service.open(active).await.unwrap();
    let unpaid_account = service.open(unpaid).await.unwrap();
    put_row(
        store.as_ref(),
        active,
        Some(&active_account),
        Some(("card-of-the-owner", owner, 2_100_000)),
        None,
        None,
    )
    .await;
    store
        .seen(&Seen {
            agent: active,
            card_id: Some("card-of-the-owner".into()),
            state: SeenState::Active,
            ends_at: None,
            cap_micros: None,
            read_ms: 1,
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        unpaid,
        Some(&unpaid_account),
        Some(("card-that-has-ended", owner, 2_200_000)),
        None,
        None,
    )
    .await;
    store
        .seen(&Seen {
            agent: unpaid,
            card_id: Some("card-that-has-ended".into()),
            state: SeenState::Unpaid,
            ends_at: Some(1_800_600_000),
            cap_micros: None,
            read_ms: 1,
        })
        .await
        .unwrap();
    put_row(store.as_ref(), none, None, None, None, None).await;
    let storage = world(store.clone(), service.clone(), files);

    let told = storage
        .listed(&[(active, owner), (unpaid, owner), (none, owner)])
        .await
        .unwrap();
    assert_eq!(
        told.len(),
        2,
        "a row without a storage account leaves its agent out of the list"
    );
    assert_eq!(
        told[&active],
        ListedStorage {
            state: CardStanding::Active,
            cap_micros: Some(2_100_000),
            ends_at: None,
        },
        "the amount is there while a card pays"
    );
    assert_eq!(
        told[&unpaid],
        ListedStorage {
            state: CardStanding::Unpaid,
            cap_micros: None,
            ends_at: Some(1_800_600_000),
        },
        "a card that has ended tells no amount"
    );
    assert!(!told.contains_key(&none));
}

struct RevokedKey {
    inner: Arc<MockAccountService>,
}

#[async_trait::async_trait]
impl AccountService for RevokedKey {
    async fn open(&self, agent: SealId) -> Result<String, AccountError> {
        self.inner.open(agent).await
    }

    async fn add_key(&self, key: &NewKey) -> Result<AddedKey, AccountError> {
        self.inner.add_key(key).await
    }

    async fn extend_key(&self, _key_id: &str, _expires_at: i64) -> Result<(), AccountError> {
        Err(AccountError::Refused {
            op: "extend_key",
            code: "key_revoked".into(),
        })
    }

    async fn cards(&self, account_id: &str) -> Result<Vec<Card>, AccountError> {
        self.inner.cards(account_id).await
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

async fn settle_once(
    store: &dyn StorageStore,
    service: &dyn AccountService,
    kms: &dyn KmsClient,
    agent: SealId,
    account: &str,
    now: i64,
) -> Result<bool, settle::SettleError> {
    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    let row = store.get(agent).await.unwrap().unwrap();
    let cards = service.cards(account).await.unwrap();
    let owner = row.wanted_owner.or(row.card_owner).expect("an owner");
    let done = settle::settle(
        store,
        service,
        kms,
        &KEYS,
        &row,
        owner,
        &turn.id,
        &cards,
        now,
        &|| now,
    )
    .await;
    store.end_turn(agent, &turn.id).await.unwrap();
    done
}

#[tokio::test]
async fn the_card_in_force_belongs_to_whoever_brought_it_while_another_is_wanted() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x59);
    let (bringer, asker) = (Address::repeat_byte(0x69), Address::repeat_byte(0x6a));
    let account = service.open(agent).await.unwrap();
    let in_force = service.offer(&account, "zhao", 1_600_000);
    service.take_card(&account, &in_force).await.unwrap();
    let other = service.offer(&account, "qian", 1_700_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&in_force, bringer, 1_600_000)),
        None,
        Some((&other, asker)),
    )
    .await;
    let storage = world(store.clone(), service.clone(), files);

    assert_eq!(
        storage.look(agent, bringer).await.unwrap().state,
        CardStanding::Active,
        "the card in force is the bringer's, although somebody asks for another one"
    );
    assert_eq!(
        storage.look(agent, asker).await.unwrap().state,
        CardStanding::Other,
        "who asked for another card owns nothing yet"
    );
}

#[tokio::test]
async fn a_number_that_turned_out_to_be_taken_is_remembered_for_the_next_settle() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = MockKmsClient::dev();
    let agent = SealId::repeat_byte(0x5a);
    let (former, buyer) = (Address::repeat_byte(0x6b), Address::repeat_byte(0x6c));
    let account = service.open(agent).await.unwrap();
    let old = service.offer(&account, "sun", 1_300_000);
    service.take_card(&account, &old).await.unwrap();
    let old_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [11; 32],
        })
        .await
        .unwrap();
    let fresh = service.offer(&account, "zhou", 1_400_000);
    service.leave_card(&account, &old).await.unwrap();
    service.take_card(&account, &fresh).await.unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&old, former, 1_300_000)),
        Some((
            1,
            &old_key.key_id,
            old_key.address,
            &old_key.principal_id,
            former,
        )),
        Some((&fresh, buyer)),
    )
    .await;
    let elsewhere = service.open(SealId::repeat_byte(0x5b)).await.unwrap();
    let taken = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
            buyer,
            2,
        ))
        .await
        .unwrap();
    service
        .add_key(&NewKey {
            account_id: elsewhere,
            holder: agent,
            role: KeyRole::Own,
            private_key: taken,
        })
        .await
        .unwrap();
    let counted = Arc::new(AtomicUsize::new(0));
    service.meanwhile.lock().unwrap().replace(Box::new({
        let counted = counted.clone();
        move |_| {
            let n = counted.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 3 {
                return Err(AccountError::Unavailable {
                    op: "add_key",
                    why: "no answer".into(),
                });
            }
            Ok(())
        }
    }));

    let lost = settle_once(
        store.as_ref(),
        service.as_ref(),
        &kms,
        agent,
        &account,
        1_798_190_000,
    )
    .await;
    assert!(
        matches!(lost, Err(settle::SettleError::Unavailable(_, _))),
        "the number three got no answer: {lost:?}"
    );
    *service.meanwhile.lock().unwrap() = None;
    settle_once(
        store.as_ref(),
        service.as_ref(),
        &kms,
        agent,
        &account,
        1_798_190_000,
    )
    .await
    .unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        row.key_number, 4,
        "the next settle begins after the number that was reached"
    );
    let number_four = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
            buyer,
            4,
        ))
        .await
        .unwrap();
    assert_eq!(row.key_address, Some(address_of(&number_four)));
}

#[tokio::test]
async fn a_wanted_card_that_is_in_force_already_counts_as_a_change() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x5c);
    let (former, buyer) = (Address::repeat_byte(0x6d), Address::repeat_byte(0x6e));
    let account = service.open(agent).await.unwrap();
    let old = service.offer(&account, "feng", 1_300_000);
    service.take_card(&account, &old).await.unwrap();
    let wanted = service.offer(&account, "tang", 1_450_000);
    service.leave_card(&account, &old).await.unwrap();
    service.take_card(&account, &wanted).await.unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&old, former, 1_300_000)),
        Some((
            1,
            "key-of-the-buyer",
            Address::repeat_byte(0x88),
            "principal-of-the-buyer",
            buyer,
        )),
        Some((&wanted, buyer)),
    )
    .await;
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store.clone(),
        Some(service.clone() as Arc<dyn AccountService>),
        Arc::new(MockKmsClient::dev()),
        files,
        MockAgentOwners::all(buyer),
    )
    .with_clock(|| 1_798_190_000)
    .with_limits(Limits {
        not_active_after: 0,
        seen_after: 0,
        batch: 1,
        chunk: 1,
        away_after: 20,
        ..Limits::default()
    });
    service.forget_calls();
    storage.tend().await.unwrap();

    let reads = service
        .calls()
        .iter()
        .filter(|call| matches!(call, AccountCall::Cards(_)))
        .count();
    assert_eq!(
        reads, 2,
        "the reading before and the reading under the turn"
    );
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.card_id.as_deref(), Some(wanted.as_str()));
    assert_eq!(row.wanted_card, None);
    assert_eq!(row.card_owner, Some(buyer));
}

#[tokio::test]
async fn a_longer_list_raises_the_guest_key_s_month() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = MockKmsClient::dev();
    let (reader, host) = (SealId::repeat_byte(0x5d), SealId::repeat_byte(0x5e));
    let host_account = service.open(host).await.unwrap();
    let now = 1_798_190_000;

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();

    let grown = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[50_000_000],
        now,
    )
    .await
    .unwrap();
    assert_eq!(grown.row.key_number, 1, "the same key serves a bigger list");
    assert_eq!(grown.secret, first.secret);
    assert_eq!(
        grown.row.month_micros,
        guest_month_micros(&[50_000_000]),
        "the month is worth the bigger list"
    );
    assert_eq!(
        store
            .guest(&host_account, reader)
            .await
            .unwrap()
            .unwrap()
            .month_micros,
        guest_month_micros(&[50_000_000])
    );
}

#[tokio::test]
async fn a_guest_key_is_worth_its_list_from_the_first_day() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = MockKmsClient::dev();
    let (reader, host) = (SealId::repeat_byte(0x5f), SealId::repeat_byte(0x50));
    let host_account = service.open(host).await.unwrap();

    settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[50_000_000],
        1_798_190_000,
    )
    .await
    .unwrap();
    let made = service
        .keys()
        .into_iter()
        .find(|key| key.holder == reader)
        .unwrap();
    assert!(
        matches!(made.role, KeyRole::Guest { month_micros, .. } if month_micros == guest_month_micros(&[50_000_000])),
        "the account service knows what the key may cost from its first day"
    );
}

#[tokio::test]
async fn a_guest_key_that_was_revoked_is_followed_by_the_next_number() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = MockKmsClient::dev();
    let (reader, host) = (SealId::repeat_byte(0x51), SealId::repeat_byte(0x52));
    let host_account = service.open(host).await.unwrap();
    let now = 1_798_190_000;

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();
    let gone: Arc<dyn AccountService> = Arc::new(RevokedKey {
        inner: service.clone(),
    });

    let second = settle::guest_key(
        store.as_ref(),
        gone.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[5_000_000],
        now + 24 * 86_400,
    )
    .await
    .unwrap();
    assert_eq!(
        second.row.key_number, 2,
        "a guest key that was revoked is never waited for"
    );
    assert_ne!(second.secret, first.secret);
}

#[tokio::test]
async fn after_an_extension_the_row_says_the_new_end() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = MockKmsClient::dev();
    let (reader, host) = (SealId::repeat_byte(0x53), SealId::repeat_byte(0x54));
    let host_account = service.open(host).await.unwrap();
    let now = 1_798_190_000;

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();

    let later = now + 24 * 86_400;
    let held = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &kms,
        &KEYS,
        reader,
        LI,
        &host_account,
        &[5_000_000],
        later,
    )
    .await
    .unwrap();
    assert_eq!(held.row.key_number, 1);
    assert_eq!(held.secret, first.secret);
    assert_eq!(
        store
            .guest(&host_account, reader)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        later + 30 * 86_400,
        "after an extension the row says the new end"
    );
}

const SELLER: Address = Address::repeat_byte(0x51);
const BUYER: Address = Address::repeat_byte(0x52);

async fn sold_with_an_open_wish(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    files: Arc<MockAgentFiles>,
    storage: Arc<AccountStorage>,
    agent: SealId,
    buyer: Address,
) -> String {
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, SELLER).await;
    let offer = service.offer(&account, "buyer-sponsor", 1_000_000);
    service.refuse(
        "leave_card",
        AccountError::Unavailable {
            op: "leave_card",
            why: "no answer".into(),
        },
    );
    assert!(storage.accept(agent, buyer, &offer, true).await.is_err());
    service.accept("leave_card");
    offer
}

/// The reviewer's 9: every single call answers inside its own limit, and one
/// start on v2 must still end inside 5 + 10 + 5 s, the turn given back right
/// after; on v1 it ends inside 5 + 5 s and whatever comes out refuses nobody.
#[tokio::test(start_paused = true)]
async fn one_start_with_every_call_slow_ends_inside_its_limits() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x41);
    let storage = world(store.clone(), service.clone(), files.clone());
    sold_with_an_open_wish(
        store.clone(),
        service.clone(),
        files.clone(),
        storage.clone(),
        agent,
        BUYER,
    )
    .await;
    for (op, secs) in [
        ("cards", 4),
        ("leave_card", 9),
        ("take_card", 9),
        ("add_key", 25),
        ("standing", 4),
    ] {
        service.slow_down(op, Duration::from_secs(secs));
    }
    service.forget_calls();
    let since = tokio::time::Instant::now();
    let said = storage.ready(agent, BUYER).await;
    assert_eq!(
        said.unwrap_err(),
        StorageError::Unavailable(SERVICE_AWAY.into()),
        "a wish that the start's ten seconds cannot settle stops the start"
    );
    assert!(
        since.elapsed() <= Duration::from_secs(20),
        "5 s for the list, 10 s for the reading and the settling, 5 s for the standings: {} s",
        since.elapsed().as_secs()
    );
    assert!(
        !service
            .calls()
            .iter()
            .any(|call| matches!(call, AccountCall::Standing(_))),
        "a start that stops at the card asks nobody for standings"
    );
    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    store.end_turn(agent, &turn.id).await.unwrap();
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        row.card_owner, Some(SELLER),
        "the seller's card stays in force after a start cut at its limit: {row:?}"
    );
    assert!(
        row.wanted_card.is_some(),
        "the buyer's wish stays for the next start: {row:?}"
    );

    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x42);
    let storage = world(store.clone(), service.clone(), files.clone());
    sold_with_an_open_wish(
        store.clone(),
        service.clone(),
        files.clone(),
        storage.clone(),
        agent,
        BUYER,
    )
    .await;
    files.files.lock().unwrap().remove(&agent);
    storage.ready(agent, BUYER).await.unwrap();
    service.slow_down("cards", Duration::from_secs(25));
    let since = tokio::time::Instant::now();
    let said = storage.ready(agent, BUYER).await;
    assert!(said.is_ok(), "an agent on v1 is never refused by the check: {said:?}");
    assert!(
        since.elapsed() <= Duration::from_secs(5),
        "the reading and the settling of a v1 start have five seconds together: {} s",
        since.elapsed().as_secs()
    );
}

struct AChainThatSaysNothing;

#[async_trait::async_trait]
impl AgentFiles for AChainThatSaysNothing {
    async fn current_files(&self, _agent: SealId) -> anyhow::Result<Vec<AgentFile>> {
        tokio::time::sleep(Duration::from_secs(600)).await;
        Ok(Vec::new())
    }
    async fn held_bytes(&self, _account: &str) -> anyhow::Result<u64> {
        Ok(0)
    }
}

/// The reviewer's 8: a chain read is five seconds, and a start that never
/// hears from the chain does not wait for it, not even for an agent that
/// has no row.
#[tokio::test(start_paused = true)]
async fn a_start_does_not_wait_for_a_chain_that_says_nothing() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let agent = SealId::repeat_byte(0x43);
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store.clone(),
        Some(service as Arc<dyn AccountService>),
        Arc::new(MockKmsClient::dev()),
        Arc::new(AChainThatSaysNothing),
        MockAgentOwners::all(LI),
    )
    .with_clock(|| 1_798_190_000);
    let since = tokio::time::Instant::now();
    let said = storage.ready(agent, BUYER).await;
    assert_eq!(
        said.unwrap_err(),
        StorageError::Unavailable(NO_LIST.into()),
        "a list of files that cannot be read stops the start"
    );
    assert!(
        since.elapsed() <= Duration::from_secs(6),
        "the chain read is cut at its own limit, not waited out: {} s",
        since.elapsed().as_secs()
    );
}

/// The reviewer's 11: a start that is refused for want of a card has made no
/// guest key in another agent's account.
#[tokio::test]
async fn a_start_without_a_card_makes_no_guest_key() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service.clone(), files.clone());
    let host = SealId::repeat_byte(0x44);
    let host_account = an_agent_in_order(store.clone(), service.clone(), files.clone(), host, SELLER).await;
    let agent = SealId::repeat_byte(0x45);
    storage.open(agent, BUYER).await.unwrap();
    files.stores_in(agent, &[&host_account]);
    let before = service.keys().len();
    let said = storage.ready(agent, BUYER).await;
    assert!(
        matches!(said, Err(StorageError::CardMissing(_))),
        "an agent whose account has no card is not started: {said:?}"
    );
    assert_eq!(
        service.keys().len(),
        before,
        "no guest key is made while the card refuses the start"
    );
}

/// The same for a live card that somebody else brought: nothing is made and
/// nothing more is asked.
#[tokio::test]
async fn a_start_with_somebody_else_s_card_makes_no_guest_key_and_asks_nothing() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service.clone(), files.clone());
    let host = SealId::repeat_byte(0x46);
    let host_account = an_agent_in_order(store.clone(), service.clone(), files.clone(), host, SELLER).await;
    let agent = SealId::repeat_byte(0x47);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, SELLER).await;
    files.stores_in(agent, &[&host_account]);
    let before = service.keys().len();
    service.forget_calls();
    let said = storage.ready(agent, BUYER).await;
    assert!(
        matches!(said, Err(StorageError::CardMissing(_))),
        "a live card of the owner before does not start anything: {said:?}"
    );
    assert_eq!(
        service.keys().len(),
        before,
        "no guest key is made for a card that somebody else brought"
    );
    assert!(
        service
            .calls()
            .iter()
            .all(|call| matches!(call, AccountCall::Cards(_))),
        "the start is answered with the reading alone: {:?}",
        service.calls()
    );
}

/// The same without hearing a single card: the row alone refuses, and again
/// nothing is made and nothing more is asked.
#[tokio::test]
async fn a_start_that_hears_nothing_decides_by_the_row_alone() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let host = SealId::repeat_byte(0x4d);
    let host_account = an_agent_in_order(store.clone(), service.clone(), files.clone(), host, SELLER).await;
    let agent = SealId::repeat_byte(0x4e);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, SELLER).await;
    files.stores_in(agent, &[&host_account]);
    service.refuse(
        "cards",
        AccountError::Refused {
            op: "cards",
            code: "forbidden".into(),
        },
    );
    let before = service.keys().len();
    service.forget_calls();
    let storage = world(store.clone(), service.clone(), files.clone());
    let said = storage.ready(agent, BUYER).await;
    assert_eq!(
        said.unwrap_err(),
        StorageError::CardMissing(CardStanding::Other),
        "the row says whose card is in force when the account service says nothing"
    );
    assert_eq!(
        service.keys().len(),
        before,
        "no guest key is made when the row alone refuses"
    );
    assert!(
        service
            .calls()
            .iter()
            .all(|call| matches!(call, AccountCall::Cards(_))),
        "after the refused reading nothing else is asked: {:?}",
        service.calls()
    );
}

/// A wish that somebody else's held turn is settling stops the start with
/// `Busy`, and the start goes on when the turn is given back.
#[tokio::test]
async fn a_start_beside_a_held_turn_is_busy_until_it_is_free() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x48);
    let storage = world(store.clone(), service.clone(), files.clone());
    sold_with_an_open_wish(
        store.clone(),
        service.clone(),
        files.clone(),
        storage.clone(),
        agent,
        BUYER,
    )
    .await;
    let held = store.take_turn(agent, 60).await.unwrap().unwrap();
    let said = storage.ready(agent, BUYER).await;
    assert_eq!(
        said.unwrap_err(),
        StorageError::Busy,
        "another request is settling this wish: the owner learns whose turn it is"
    );
    store.end_turn(agent, &held.id).await.unwrap();
    storage.ready(agent, BUYER).await.unwrap();
}

/// §2: without the settings whoever has files on v2 waits, a clone without a
/// storage account of its own too; everybody else goes on as before. A list that
/// cannot be read holds up only an agent that has an account.
#[tokio::test]
async fn without_the_settings_whoever_has_files_there_waits() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let blind = super::build(
        None,
        16602,
        KEYS.contract,
        None,
        Arc::new(MockKmsClient::dev()),
        store.clone(),
        files.clone(),
        MockAgentOwners::all(LI),
    )
    .await
    .unwrap();
    let no_row = SealId::repeat_byte(0x49);
    let no_account = SealId::repeat_byte(0x4a);
    put_row(store.as_ref(), no_account, None, None, None, None).await;
    files.stores_in(no_row, &["an account no row names"]);
    files.stores_in(no_account, &["an account no row names"]);
    for agent in [no_row, no_account] {
        blind.ready(agent, LI).await.unwrap();
        assert_eq!(
            blind.for_boot(agent, LI).await.unwrap(),
            None,
            "where no agent ever had a storage account no list is read"
        );
    }
    let unread = SealId::repeat_byte(0x4d);
    let unread_account = service.open(unread).await.unwrap();
    put_row(store.as_ref(), unread, Some(&unread_account), None, None, None).await;
    *files.broken.lock().unwrap() = true;
    for agent in [no_row, no_account] {
        blind.ready(agent, LI).await.unwrap();
        assert_eq!(blind.for_boot(agent, LI).await.unwrap(), None);
    }
    for said in [
        blind.ready(unread, LI).await.unwrap_err(),
        blind.for_boot(unread, LI).await.unwrap_err(),
    ] {
        assert_eq!(said, StorageError::Unavailable(NO_LIST.into()));
    }
    *files.broken.lock().unwrap() = false;
    let v2 = SealId::repeat_byte(0x4b);
    let v2_account = service.open(v2).await.unwrap();
    put_row(store.as_ref(), v2, Some(&v2_account), None, None, None).await;
    files.stores_in(v2, &[&v2_account]);
    assert_eq!(
        blind.ready(v2, LI).await.unwrap_err(),
        StorageError::Unavailable(SWITCHED_OFF.into()),
        "an agent on v2 does not start while the attestor has no settings"
    );
    let clone = SealId::repeat_byte(0x4e);
    files.stores_in(clone, &[&v2_account]);
    for said in [
        blind.ready(clone, LI).await.unwrap_err(),
        blind.for_boot(clone, LI).await.unwrap_err(),
    ] {
        assert_eq!(
            said,
            StorageError::Unavailable(SWITCHED_OFF.into()),
            "nor a clone of it that has no storage account yet"
        );
    }
    let v1 = SealId::repeat_byte(0x4c);
    let v1_account = service.open(v1).await.unwrap();
    put_row(store.as_ref(), v1, Some(&v1_account), None, None, None).await;
    blind.ready(v1, LI).await.unwrap();
}

/// A guest key that the start's time in what is left of it does not reach
/// stops the start inside its limits, so it is not waited out.
#[tokio::test(start_paused = true)]
async fn a_guest_key_that_is_not_made_inside_the_start_stops_it() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service.clone(), files.clone());
    let host = SealId::repeat_byte(0x4f);
    let host_account = an_agent_in_order(store.clone(), service.clone(), files.clone(), host, LI).await;
    let agent = SealId::repeat_byte(0x50);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    files.stores_in(agent, &[&host_account]);
    service.slow_down("add_key", Duration::from_secs(60));
    let since = tokio::time::Instant::now();
    let said = storage.ready(agent, LI).await;
    assert_eq!(
        said.unwrap_err(),
        StorageError::Unavailable(SERVICE_AWAY.into()),
        "a guest key that cannot be made does not let the start through"
    );
    assert!(
        since.elapsed() <= Duration::from_secs(10),
        "the guests are made inside what is left of the start: {} s",
        since.elapsed().as_secs()
    );
}

/// §5.2: the buyer's key is there and the seller's card is still in force.
/// While nobody can say what became of the buyer's wish, no start goes on at
/// the seller's expense.
#[tokio::test]
async fn a_wish_that_nobody_answers_about_lets_no_start_through() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x53);
    let storage = world(store.clone(), service.clone(), files.clone());
    sold_with_an_open_wish(
        store.clone(),
        service.clone(),
        files.clone(),
        storage.clone(),
        agent,
        BUYER,
    )
    .await;
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        (row.card_owner, row.key_owner, row.wanted_owner),
        (Some(SELLER), Some(BUYER), Some(BUYER))
    );
    for silent in ["cards", "leave_card"] {
        service.refuse(
            silent,
            AccountError::Unavailable {
                op: "cards",
                why: "no answer".into(),
            },
        );
        assert_eq!(
            storage.ready(agent, BUYER).await,
            Err(StorageError::Unavailable(SERVICE_AWAY.into())),
            "nobody answers {silent}"
        );
        service.accept(silent);
    }
    storage.ready(agent, BUYER).await.unwrap();
    assert_eq!(
        store.get(agent).await.unwrap().unwrap().card_owner,
        Some(BUYER)
    );
}

/// Whoever gave no answer is named: a key maker that is away is not the
/// account service.
#[tokio::test]
async fn a_key_maker_that_is_away_is_named() {
    struct Away;
    #[async_trait::async_trait]
    impl crate::kms::KmsClient for Away {
        async fn derive(&self, _: &[u8]) -> anyhow::Result<[u8; 32]> {
            anyhow::bail!("away")
        }
        async fn derive_v2(&self, _: &[u8]) -> anyhow::Result<[u8; 32]> {
            anyhow::bail!("away")
        }
    }
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x4f);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let host = service.open(SealId::repeat_byte(0x50)).await.unwrap();
    files.stores_in(agent, &[&account, &host]);
    let newcomer = SealId::repeat_byte(0x51);
    let theirs = service.open(newcomer).await.unwrap();
    let offer = service.offer(&theirs, "yan", 1_000_000);
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store.clone(),
        Some(service),
        Arc::new(Away),
        files,
        MockAgentOwners::all(LI),
    )
    .with_clock(|| 1_798_190_000);
    let away = StorageError::Unavailable(
        "the key maker cannot be reached at the moment; try again".into(),
    );
    assert_eq!(storage.ready(agent, LI).await.unwrap_err(), away);
    assert_eq!(storage.for_boot(agent, LI).await.unwrap_err(), away);
    assert_eq!(
        storage.accept(newcomer, LI, &offer, true).await.unwrap_err(),
        StorageError::NoSuchOffer,
        "an agent without a row has no storage account to give a card to"
    );
    put_row(store.as_ref(), newcomer, Some(&theirs), None, None, None).await;
    assert_eq!(
        storage.accept(newcomer, LI, &offer, true).await.unwrap_err(),
        away
    );
}
