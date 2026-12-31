use super::rows::{MemoryStorageStore, RowWrite, StorageRow, StorageStore};
use super::tests::{an_agent_in_order, world, AWAY, BROKEN_KEY, KEYS, LI, WANG};
use crate::account_service::mocks::{AccountCall, MockAccountService};
use crate::account_service::{
    address_of, cleaner_key_material, AccountError, AccountService as _, KeyRole, NewKey,
};
use crate::agent_storage::mocks::MockAgentFiles;
use crate::agent_storage::{AgentStorage as _, CleanUpKey, Deletion, StorageError};
use crate::kms::{KmsClient as _, MockKmsClient};
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const AGENT: SealId = SealId::repeat_byte(0x41);
const OTHER: SealId = SealId::repeat_byte(0x42);

async fn cleaner_secret(account: &str, number: u32) -> [u8; 32] {
    let material = cleaner_key_material(16602, KEYS.contract, account, number);
    MockKmsClient::dev().derive(&material).await.unwrap()
}

async fn cleaner(account: &str, number: u32) -> CleanUpKey {
    CleanUpKey {
        account: account.into(),
        private_key: cleaner_secret(account, number).await,
    }
}

fn keys_asked_for(service: &MockAccountService) -> Vec<Address> {
    let calls = service.calls();
    let asked = calls.iter().filter_map(|call| match call {
        AccountCall::AddKey {
            role: KeyRole::Cleaner,
            address,
            ..
        } => Some(*address),
        _ => None,
    });
    asked.collect()
}

async fn row(store: &MemoryStorageStore, agent: SealId) -> StorageRow {
    store.get(agent).await.unwrap().unwrap()
}

#[tokio::test]
async fn the_clean_up_has_one_key_of_its_own_in_an_account() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let storage = world(store.clone(), service.clone(), files);
    let before = row(&store, AGENT).await;

    let key = storage.clean_up_key(AGENT).await.unwrap().unwrap();
    assert_eq!(key, cleaner(&account, 1).await);
    let address = address_of(&key.private_key);
    assert_eq!(keys_asked_for(&service), [address]);
    let known = service.key(&key.private_key).unwrap();
    assert_eq!((known.role, known.holder), (KeyRole::Cleaner, AGENT));
    assert_eq!(
        row(&store, AGENT).await,
        StorageRow {
            cleaner_number: 1,
            cleaner_address: Some(address),
            ..before
        }
    );

    let calls = service.calls().len();
    assert_eq!(storage.clean_up_key(AGENT).await.unwrap(), Some(key));
    assert_eq!(service.calls().len(), calls, "it is known from then on");
    let boot = storage.for_boot(AGENT, LI).await.unwrap().unwrap();
    assert_eq!(
        Some(address_of(&boot.write.unwrap().key.0)),
        before.key_address,
        "the agent goes on with its own"
    );
}

#[tokio::test]
async fn an_agent_without_a_storage_account_has_nothing_to_clean() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let storage = world(store.clone(), service.clone(), MockAgentFiles::new());
    assert_eq!(storage.clean_up_key(AGENT).await, Ok(None));
    store.make(AGENT).await.unwrap();
    assert_eq!(storage.clean_up_key(AGENT).await, Ok(None));
    assert_eq!(service.calls(), []);
}

#[tokio::test]
async fn a_key_that_was_made_and_never_noted_is_found_again() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let storage = world(store.clone(), service.clone(), files);
    let made = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: AGENT,
            role: KeyRole::Cleaner,
            private_key: cleaner_secret(&account, 1).await,
        })
        .await
        .unwrap();
    let key = storage.clean_up_key(AGENT).await.unwrap().unwrap();
    assert_eq!(key, cleaner(&account, 1).await);
    let found = service.key(&key.private_key).unwrap();
    assert_eq!(found.address, made.address);
    assert_eq!(row(&store, AGENT).await.cleaner_number, 1);
}

#[tokio::test]
async fn a_key_that_works_no_more_is_followed_by_the_next() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let storage = world(store.clone(), service.clone(), files);
    for number in 1..=2 {
        let made = service
            .add_key(&NewKey {
                account_id: account.clone(),
                holder: AGENT,
                role: KeyRole::Cleaner,
                private_key: cleaner_secret(&account, number).await,
            })
            .await
            .unwrap();
        service.revoke(&made.key_id);
    }
    let key = storage.clean_up_key(AGENT).await.unwrap().unwrap();
    assert_eq!(key, cleaner(&account, 3).await);
    assert_eq!(row(&store, AGENT).await.cleaner_number, 3);

    let turn = store.take_turn(AGENT, 60).await.unwrap().unwrap();
    let another = RowWrite::Cleaner {
        number: 3,
        address: WANG,
    };
    assert!(store.write(AGENT, &turn.id, &another).await.unwrap());
    store.end_turn(AGENT, &turn.id).await.unwrap();
    assert_eq!(
        storage.clean_up_key(AGENT).await,
        Err(StorageError::Unavailable(BROKEN_KEY.into())),
        "a key that is not the noted one is never used"
    );
}

/// The storage service turns a key down for good: the next pass has another
/// one. What another key would not change leaves it as it is.
#[tokio::test]
async fn a_key_that_was_taken_back_is_followed_by_the_next() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let storage = world(store.clone(), service.clone(), files.clone());
    let hash = B256::repeat_byte(0xa1);
    let not = |word: &str| Ok(Deletion::NotServed(word.into()));

    let first = cleaner(&account, 1).await;
    assert_eq!(storage.clean_up_key(AGENT).await, Ok(Some(first.clone())));
    service.has_money("wang", false);
    assert_eq!(storage.delete_file(&first, hash).await, not("no_funds"));
    service.has_money("wang", true);
    let boot = storage.for_boot(AGENT, LI).await.unwrap().unwrap();
    let own = CleanUpKey {
        account: account.clone(),
        private_key: boot.write.unwrap().key.0,
    };
    assert_eq!(storage.delete_file(&own, hash).await, not("limit_delete"));
    assert!(storage.dead_cleaners.lock().unwrap().is_empty());

    for number in 1..=2 {
        let key = cleaner(&account, number).await;
        for _ in 0..2 {
            assert_eq!(storage.clean_up_key(AGENT).await, Ok(Some(key.clone())));
        }
        assert_eq!(row(&store, AGENT).await.cleaner_number, number);
        let again = NewKey {
            account_id: account.clone(),
            holder: AGENT,
            role: KeyRole::Cleaner,
            private_key: key.private_key,
        };
        service.revoke(&service.add_key(&again).await.unwrap().key_id);
        for _ in 0..2 {
            assert_eq!(storage.delete_file(&key, hash).await, not("key_revoked"));
        }
    }

    let third = cleaner(&account, 3).await;
    assert_eq!(storage.clean_up_key(AGENT).await, Ok(Some(third.clone())));
    assert_eq!(storage.delete_file(&third, hash).await, Ok(Deletion::Gone));
    let started_again = world(store.clone(), service.clone(), files);
    assert_eq!(started_again.clean_up_key(AGENT).await, Ok(Some(third)));
}

#[tokio::test]
async fn a_key_is_made_by_one_at_a_time_and_noted_only_when_it_is_there() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let storage = world(store.clone(), service.clone(), files);

    let turn = store.take_turn(AGENT, 60).await.unwrap().unwrap();
    assert_eq!(storage.clean_up_key(AGENT).await, Err(StorageError::Busy));
    assert_eq!(keys_asked_for(&service), Vec::<Address>::new());
    store.end_turn(AGENT, &turn.id).await.unwrap();

    service.down.store(true, Ordering::SeqCst);
    assert_eq!(
        storage.clean_up_key(AGENT).await,
        Err(StorageError::Unavailable(AWAY.into()))
    );
    assert_eq!(row(&store, AGENT).await.cleaner_number, 0);
    service.down.store(false, Ordering::SeqCst);

    let (one, two) = tokio::join!(storage.clean_up_key(AGENT), storage.clean_up_key(AGENT));
    let made = one.clone().or(two.clone()).unwrap().unwrap();
    for said in [one, two] {
        assert!(
            said == Ok(Some(made.clone())) || said == Err(StorageError::Busy),
            "{said:?}"
        );
    }
    assert_eq!(storage.clean_up_key(AGENT).await, Ok(Some(made)));
    assert_eq!(row(&store, AGENT).await.cleaner_number, 1);
}

#[tokio::test]
async fn a_file_goes_from_the_account_of_the_key_and_from_no_other() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let storage = {
        for agent in [AGENT, OTHER] {
            an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
        }
        world(store.clone(), service.clone(), files)
    };
    let (old, new) = (B256::repeat_byte(0xa1), B256::repeat_byte(0xa2));
    let account = service.account_of(AGENT).unwrap();
    let elsewhere = service.account_of(OTHER).unwrap();
    for at in [&account, &elsewhere] {
        service.stores(at, old);
        service.stores(at, new);
    }
    let key = storage.clean_up_key(AGENT).await.unwrap().unwrap();
    for _ in 0..2 {
        assert_eq!(storage.delete_file(&key, old).await, Ok(Deletion::Gone));
    }
    assert_eq!(service.files_in(&account), [new]);
    assert_eq!(service.files_in(&elsewhere), [old, new]);

    service.has_money("wang", false);
    assert_eq!(
        storage.delete_file(&key, new).await,
        Ok(Deletion::NotServed("no_funds".into()))
    );
    service.has_money("wang", true);
    service.refuse(
        "delete_file",
        AccountError::Unavailable {
            op: "delete_file",
            why: "https://storage.test/v1/files: status 503".into(),
        },
    );
    let Err(StorageError::Unavailable(said)) = storage.delete_file(&key, new).await else {
        panic!("nothing was concluded from no answer");
    };
    assert!(!said.contains("storage.test"), "{said}");
    assert_eq!(service.files_in(&account), [new]);
    service.accept("delete_file");
    assert_eq!(storage.delete_file(&key, new).await, Ok(Deletion::Gone));
    assert_eq!(service.files_in(&account), Vec::<B256>::new());
}

#[test]
fn a_clean_up_key_is_not_printed() {
    let key = CleanUpKey {
        account: "00000000-0000-7000-8000-000000000001".into(),
        private_key: [0x5e; 32],
    };
    let said = format!("{key:?} {:?}", Some(Arc::new(key.clone())));
    assert!(said.contains(&key.account));
    assert!(!said.contains("94") && !said.contains("5e5e"), "{said}");
}
