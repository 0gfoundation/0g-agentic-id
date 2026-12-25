use super::rows::{GuestRow, MemoryStorageStore, RowWrite, Seen, SeenState, StorageStore};
use super::settle::guest_month_micros;
use super::tests::{an_agent_in_order, put_row, settings, world, KEYS};
use super::{AccountStorage, Limits};
use crate::account_service::mocks::{AccountCall, MockAccountService, GRACE_SECS};
use crate::account_service::{
    storage_key_material, AccountError, AccountService, AddedKey, Card, KeyRole, NewKey, Standing,
    StorageMoney,
};
use crate::agent_storage::mocks::MockAgentFiles;
use crate::agent_storage::{AgentStorage as _, CardStanding, ListedStorage, StorageError, Whose};
use crate::kms::{KmsClient as _, MockKmsClient};
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;

const RECORDS: &str = "the attestor cannot read its records at the moment; try again";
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
            row.card_id.as_deref(),
            Some(one.offer.as_str()),
            "{name}: the settle took the wanted card"
        );
        assert_eq!(
            one.service
                .calls()
                .iter()
                .filter(|call| matches!(call, AccountCall::Cards(_)))
                .count(),
            2,
            "{name}: the cards were read again after the settle"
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

    async fn revoke_key(&self, key_id: &str) -> Result<(), AccountError> {
        self.inner.revoke_key(key_id).await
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
        StorageError::Unavailable(RECORDS.into()),
        "a start cannot go on as if the agent had no storage"
    );
    assert_eq!(
        storage.for_boot(agent, owner).await.unwrap_err(),
        StorageError::Unavailable(RECORDS.into()),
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

#[tokio::test]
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
        StorageError::Unavailable(SERVICE_AWAY.into()),
        "an account that is not active is for AgentDNA to repair, not a word for the owner"
    );
}

#[tokio::test]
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
            read_at: 1_700_100_000,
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
            read_at: 1_700_100_001,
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
    at.fetch_add(35 * 86_400, Ordering::SeqCst);
    assert!(
        matches!(
            storage.for_boot(agent, owner).await,
            Err(StorageError::Unavailable(_))
        ),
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
    let budget = guest_month_micros(5_000_000);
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
    let reader_owner = Address::repeat_byte(0x64);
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
            read_at: 1,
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
            read_at: 1,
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
