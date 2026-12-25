use super::rows::{MemoryStorageStore, StorageStore};
use super::tests::{put_row, world};
use super::AccountStorage;
use crate::account_service::mocks::{AccountCall, MockAccountService};
use crate::account_service::{AccountError, AccountService as _};
use crate::agent_storage::mocks::MockAgentFiles;
use crate::agent_storage::AgentStorage as _;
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
