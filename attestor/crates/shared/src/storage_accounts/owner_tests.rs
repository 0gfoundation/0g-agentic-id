use super::rows::{MemoryStorageStore, RowWrite, SeenState, StorageStore};
use super::settle::{self, Guest};
use super::tests::{an_agent_in_order, world, KEYS, KEYS_NOT_READY, LI, NO_OWNER, WANG};
use super::AccountStorage;
use crate::account_service::mocks::{AccountCall, MockAccountService};
use crate::account_service::{address_of, storage_key_material, AccountService, KeyRole, NewKey};
use crate::agent_storage::mocks::{MockAgentFiles, MockAgentOwners};
use crate::agent_storage::{AgentOwners, AgentStorage as _, OwnersOnChain, StorageError};
use crate::kms::{KmsClient as _, MockKmsClient};
use crate::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
use crate::traits::DeploymentRepo as _;
use crate::types::SealId;
use alloy::primitives::{Address, B256, U256};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const NOW: i64 = 1_798_190_000;

async fn asked_by(
    store: &MemoryStorageStore,
    service: &MockAccountService,
    reader: SealId,
    owner: Address,
    account: &str,
) -> Guest {
    settle::guest_key(
        store,
        service,
        &MockKmsClient::dev(),
        &KEYS,
        reader,
        owner,
        account,
        &[5_000_000],
        NOW,
    )
    .await
    .unwrap()
}

async fn key_of(account: &str, reader: SealId, owner: Address, number: u32) -> [u8; 32] {
    let material = storage_key_material(16602, KEYS.contract, account, reader, owner, number);
    MockKmsClient::dev().derive(&material).await.unwrap()
}

#[tokio::test]
async fn a_guest_key_is_made_for_the_owner_the_reader_has_now() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let reader = SealId::repeat_byte(0x31);
    let host = service.open(SealId::repeat_byte(0x32)).await.unwrap();

    let wangs = asked_by(&store, &service, reader, WANG, &host).await;
    assert_eq!((wangs.row.key_number, wangs.row.owner), (1, WANG));
    assert_eq!(wangs.secret, key_of(&host, reader, WANG, 1).await);

    let before = service.calls().len();
    let lis = asked_by(&store, &service, reader, LI, &host).await;
    assert_eq!((lis.row.key_number, lis.row.owner), (2, LI));
    assert_eq!(lis.secret, key_of(&host, reader, LI, 2).await);
    assert_eq!(lis.row.key_address, address_of(&lis.secret));
    let asked = service.calls().split_off(before);
    assert!(
        matches!(&asked[..], [AccountCall::AddKey { address, .. }] if *address == lis.row.key_address),
        "the former owner's key is neither extended nor revoked: {asked:?}"
    );

    let before = service.calls().len();
    let again = asked_by(&store, &service, reader, LI, &host).await;
    assert_eq!(again.row, lis.row);
    assert_eq!(service.calls().len(), before, "it is there already");
    assert_eq!(
        store.guest(&host, reader).await.unwrap(),
        Some(lis.row),
        "the row is the present owner's"
    );
}

#[tokio::test]
async fn a_boot_is_never_given_the_guest_key_of_a_former_owner() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x33);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let host = service.open(SealId::repeat_byte(0x34)).await.unwrap();
    files.stores_in(agent, &[&account, &host]);
    let storage = world(store.clone(), service.clone(), files.clone());

    let wangs = asked_by(&store, &service, agent, WANG, &host).await;
    let told = storage.for_boot(agent, LI).await.unwrap().unwrap();
    assert_eq!(told.read.len(), 1);
    assert_ne!(told.read[0].key, B256::from(wangs.secret));
    assert_eq!(
        told.read[0].key,
        B256::from(key_of(&host, agent, LI, 2).await),
        "the present owner's, made for this boot"
    );

    let lis = asked_by(&store, &service, agent, LI, &host).await;
    let told = storage.for_boot(agent, LI).await.unwrap().unwrap();
    assert_eq!(told.read[0].key, B256::from(lis.secret));

    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    let wangs_card = RowWrite::Card {
        id: "wangs-card".into(),
        owner: WANG,
        cap_micros: 1_000_000,
        state: SeenState::Active,
        ends_at: None,
        read_ms: 0,
    };
    store
        .write(agent, &turn.id, &wangs_card)
        .await
        .unwrap();
    store.end_turn(agent, &turn.id).await.unwrap();
    let another = service.open(SealId::repeat_byte(0x38)).await.unwrap();
    files.stores_in(agent, &[&account, &host, &another]);
    let before = service.calls().len();
    assert_eq!(
        storage.for_boot(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(KEYS_NOT_READY.into()),
        "a former owner's card has no key made for the present one"
    );
    assert_eq!(service.calls().len(), before);
}

fn merging(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    files: Arc<MockAgentFiles>,
    owners: Arc<MockAgentOwners>,
) -> Arc<AccountStorage> {
    AccountStorage::over(
        Some(super::tests::settings()),
        16602,
        KEYS.contract,
        store,
        Some(service),
        Arc::new(MockKmsClient::dev()),
        files,
        owners,
    )
    .with_clock(|| NOW)
}

#[tokio::test]
async fn a_merge_reads_with_a_key_of_the_owner_the_clone_has_now() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let (source, reader) = (SealId::repeat_byte(0x35), SealId::repeat_byte(0x36));
    let host = service.open(source).await.unwrap();
    files.stores_in(source, &[&host]);
    let owners = MockAgentOwners::new([(reader, WANG)]);
    let storage = merging(store.clone(), service.clone(), files, owners.clone());

    let wangs = storage.for_merge(source, reader).await.unwrap().unwrap();
    assert_eq!(
        wangs.read[0].key,
        B256::from(key_of(&host, reader, WANG, 1).await)
    );

    owners.sold(reader, LI);
    let lis = storage.for_merge(source, reader).await.unwrap().unwrap();
    assert_eq!(
        lis.read[0].key,
        B256::from(key_of(&host, reader, LI, 2).await)
    );

    let before = service.calls().len();
    owners.down.store(true, Ordering::SeqCst);
    assert_eq!(
        storage.for_merge(source, reader).await.unwrap_err(),
        StorageError::Unavailable(NO_OWNER.into()),
        "nobody is given a key while the owner cannot be said"
    );
    owners.down.store(false, Ordering::SeqCst);
    assert_eq!(
        storage
            .for_merge(source, SealId::repeat_byte(0x37))
            .await
            .unwrap_err(),
        StorageError::Unavailable(NO_OWNER.into()),
        "nor somebody whom nobody knows"
    );
    assert_eq!(service.calls().len(), before, "nothing was made for either");
}

#[tokio::test]
async fn a_merge_of_an_agent_that_stores_as_before_asks_for_no_owner() {
    let owners = MockAgentOwners::new([]);
    let storage = merging(
        MemoryStorageStore::new(),
        MockAccountService::new(),
        MockAgentFiles::new(),
        owners.clone(),
    );
    let told = storage
        .for_merge(SealId::repeat_byte(0x38), SealId::repeat_byte(0x39))
        .await
        .unwrap();
    assert!(told.is_none());
    assert!(owners.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_stand_in_leaves_an_agent_one_key_of_its_own() {
    let service = MockAccountService::new();
    let (agent, guest) = (SealId::repeat_byte(0x3a), SealId::repeat_byte(0x3b));
    let account = service.open(agent).await.unwrap();
    let add = |holder: SealId, role: KeyRole, byte: u8| NewKey {
        account_id: account.clone(),
        holder,
        role,
        private_key: [byte; 32],
    };
    let first = service.add_key(&add(agent, KeyRole::Own, 1)).await.unwrap();
    let reads = KeyRole::Guest {
        expires_at: NOW + 86_400,
        month_micros: 1_000,
    };
    let others = service.add_key(&add(guest, reads, 2)).await.unwrap();
    let second = service.add_key(&add(agent, KeyRole::Own, 3)).await.unwrap();
    let live = |address: Address| {
        service
            .keys()
            .iter()
            .any(|key| key.address == address && !key.revoked)
    };
    assert!(!live(first.address), "the one before is revoked");
    assert!(live(others.address), "a guest's key is not the agent's own");
    assert!(live(second.address));
    service.add_key(&add(agent, KeyRole::Own, 3)).await.unwrap();
    assert!(live(second.address), "asked for again it stays");
}

#[tokio::test]
async fn the_owner_now_is_the_chain_s_and_before_the_mint_the_one_it_is_made_for() {
    let (minted, new) = (SealId::repeat_byte(0x3c), SealId::repeat_byte(0x3d));
    let deployments = InMemoryDeploymentRepo::new();
    for (seal, agent_id) in [(minted, Some(U256::from(7))), (new, None)] {
        let mut known = deployment_fixture(seal);
        known.owner = WANG;
        known.agent_id = agent_id;
        deployments.insert(&known).await.unwrap();
    }
    let chain = Arc::new(MockChain::new());
    chain.set_owner_of(LI);
    let owners = OwnersOnChain {
        chain: chain.clone(),
        deployments: Arc::new(deployments),
    };
    assert_eq!(owners.owner_now(minted).await.unwrap(), Some(LI));
    assert_eq!(owners.owner_now(new).await.unwrap(), Some(WANG));
    assert_eq!(
        owners.owner_now(SealId::repeat_byte(0x3e)).await.unwrap(),
        None
    );
    chain.set_owner_of_failure(true);
    assert!(owners.owner_now(minted).await.is_err());
    assert_eq!(owners.owner_now(new).await.unwrap(), Some(WANG));
}
