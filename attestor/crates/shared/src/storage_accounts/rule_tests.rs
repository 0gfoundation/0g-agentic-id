use super::rows::{MemoryStorageStore, StorageStore};
use super::tests::{put_row, world};
use super::AccountStorage;
use crate::account_service::mocks::{AccountCall, MockAccountService, GRACE_SECS};
use crate::account_service::{AccountError, AccountService as _};
use crate::agent_storage::mocks::MockAgentFiles;
use crate::agent_storage::{AgentStorage as _, CardStanding, StorageError};
use crate::types::SealId;
use alloy::primitives::Address;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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
