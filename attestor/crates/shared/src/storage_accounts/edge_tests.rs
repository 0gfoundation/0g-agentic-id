use super::rows::{
    MemoryStorageStore, PostgresStorageStore, RowWrite, Seen, SeenState, StorageStore,
};
use super::settle;
use super::tests::{an_agent_in_order, put_row, settings, test_database_url, KEYS};
use super::{build, AccountStorage};
use crate::account_service::mocks::{MockAccountService, GRACE_SECS};
use crate::account_service::{
    address_of, storage_key_material, AccountError, AccountService, KeyRole, NewKey,
};
use crate::agent_storage::mocks::{MockAgentFiles, MockAgentOwners};
use crate::agent_storage::{AgentStorage as _, CardStanding, StorageError};
use crate::kms::{KmsClient as _, MockKmsClient};
use crate::types::SealId;
use alloy::primitives::Address;
use std::cell::RefCell;
use std::io::Write;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Once};

const S: Address = Address::repeat_byte(0xa1);
const ANOTHER: Address = Address::repeat_byte(0xd4);
const AGENT: SealId = SealId::repeat_byte(0x31);
const UNKNOWN_BRINGER: SealId = SealId::repeat_byte(0x37);
const SOMEONE_ELSES_AGENT: SealId = SealId::repeat_byte(0x38);

thread_local! {
    static LINES: RefCell<Vec<String>> = RefCell::new(Vec::new());
}

struct Sink;

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LINES.with(|lines| {
            lines
                .borrow_mut()
                .push(String::from_utf8_lossy(buf).into_owned());
        });
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ToSink;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ToSink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        Sink
    }
}

static CAPTURED: Once = Once::new();

fn capture_the_log() {
    CAPTURED.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt().with_writer(ToSink).finish(),
        );
    });
    LINES.with(|lines| lines.borrow_mut().clear());
}

fn the_log() -> String {
    LINES.with(|lines| lines.borrow().join(""))
}

fn a_small_world() -> (
    Arc<MemoryStorageStore>,
    Arc<MockAccountService>,
    Arc<MockAgentFiles>,
    Arc<AccountStorage>,
) {
    let service = MockAccountService::new();
    let clock = service.clone();
    let store = MemoryStorageStore::with_now({
        let clock = clock.clone();
        move || clock.now.load(SeqCst)
    });
    let files = MockAgentFiles::new();
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store.clone(),
        Some(service.clone()),
        Arc::new(MockKmsClient::dev()),
        files.clone(),
        MockAgentOwners::all(S),
    )
    .with_clock(move || clock.now.load(SeqCst));
    (store, service, files, storage)
}

#[tokio::test]
async fn without_settings_the_rows_are_answered_not_ignored() {
    let (store, service, files, _) = a_small_world();
    let blind = build(
        None,
        16602,
        KEYS.contract,
        None,
        Arc::new(MockKmsClient::dev()),
        store.clone(),
        files.clone(),
        MockAgentOwners::all(S),
    )
    .await
    .unwrap();
    let agent = SealId::repeat_byte(0x41);
    let account = service.open(agent).await.unwrap();
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    let said = blind.own_account(agent).await.unwrap();
    assert_eq!(said.map(|own| own.account), Some(account.clone()));
    let listed = blind
        .listed(&[(agent, S)])
        .await
        .unwrap()
        .get(&agent)
        .cloned();
    assert!(listed.is_some(), "the table is not empty any more");
}

#[tokio::test]
async fn without_settings_a_boot_reads_one_row_and_no_list_of_files() {
    let (store, service, files, _storage) = a_small_world();
    let without_an_account = SealId::repeat_byte(0x41);
    let without_a_row = SealId::repeat_byte(0x42);
    let _ = service.open(without_an_account).await.unwrap();
    put_row(store.as_ref(), without_an_account, None, None, None, None).await;
    let blind = build(
        None,
        16602,
        KEYS.contract,
        None,
        Arc::new(MockKmsClient::dev()),
        store.clone(),
        files.clone(),
        MockAgentOwners::all(S),
    )
    .await
    .unwrap();
    *files.broken.lock().unwrap() = true;
    for agent in [without_an_account, without_a_row] {
        let said = blind.for_boot(agent, S).await;
        assert_eq!(
            said,
            Ok(None),
            "nothing on the new storage: no list is asked"
        );
    }
}

#[tokio::test]
async fn without_settings_a_row_with_an_account_and_nothing_on_v2_boots_as_on_v1() {
    let (store, service, files, _storage) = a_small_world();
    let agent = SealId::repeat_byte(0x43);
    let account = service.open(agent).await.unwrap();
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    let blind = build(
        None,
        16602,
        KEYS.contract,
        None,
        Arc::new(MockKmsClient::dev()),
        store,
        files,
        MockAgentOwners::all(S),
    )
    .await
    .unwrap();
    let said = blind.for_boot(agent, S).await;
    assert_eq!(
        said,
        Ok(None),
        "the list is empty, so nothing is on the new storage"
    );
}

/// What an application's key can do for an owner whose card pays no more, and
/// what stays with the owner's wallet.
#[tokio::test]
async fn whoever_acts_for_the_owner_brings_a_card_once_theirs_has_ended() {
    let (store, service, files, storage) = a_small_world();
    let ending = SealId::repeat_byte(0x41);
    let over = SealId::repeat_byte(0x42);
    let never = SealId::repeat_byte(0x43);
    let row = |agent| {
        let store = store.clone();
        async move { store.get(agent).await.unwrap().unwrap() }
    };
    for agent in [over, ending] {
        let account =
            an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, S).await;
        service.has_used(&account, 120_000);
        service.hand_back(&row(agent).await.card_id.unwrap());
        if agent == over {
            service.pass_time(GRACE_SECS);
        }
    }
    let account = service.open(never).await.unwrap();
    put_row(store.as_ref(), never, Some(&account), None, None, None).await;

    for (agent, stood) in [
        (ending, CardStanding::Ending),
        (over, CardStanding::Unpaid),
        (never, CardStanding::Waiting),
    ] {
        let before = row(agent).await;
        let account = before.account_id.clone().unwrap();
        let theirs = service.offer(&account, "an application", 3_000_000);
        let view = storage.look(agent, S).await.unwrap();
        assert_eq!(view.state, stood);
        assert_eq!(view.paid_until.is_some(), agent == ending);
        assert_eq!(view.kept_until.is_some(), agent == over, "the offer hides it not");
        let on_its_old_storage = agent == never;
        let start = match on_its_old_storage {
            true => Ok(()),
            false => Err(StorageError::CardMissing(stood)),
        };
        assert_eq!(storage.ready(agent, S).await, start, "{stood:?}");

        let view = storage.accept(agent, S, &theirs, false).await.unwrap();
        assert_eq!(view.state, CardStanding::Active, "{stood:?}");
        assert_eq!(view.cap_micros, Some(3_000_000));
        assert_eq!(storage.ready(agent, S).await, Ok(()), "{stood:?}");
        let taken = row(agent).await;
        assert_eq!(taken.card_id, Some(theirs.clone()));
        assert_eq!(taken.card_owner, Some(S), "brought for the owner");
        if before.key_address.is_some() {
            assert_eq!(taken.key_address, before.key_address, "the agent's own key");
        }
        let boot = storage.for_boot(agent, S).await.unwrap().unwrap();
        let key = boot.write.expect("it stores").key;
        assert_eq!(Some(address_of(&key.0)), taken.key_address);

        let own = service.offer(&account, "wang", 2_000_000);
        assert_eq!(
            storage.accept(agent, S, &own, false).await,
            Err(StorageError::WalletNeeded),
            "a card in force yields to the owner's wallet only"
        );
        let view = storage.accept(agent, S, &own, true).await.unwrap();
        assert_eq!(view.cap_micros, Some(2_000_000), "{stood:?}");
        assert_eq!(storage.ready(agent, S).await, Ok(()), "{stood:?}");
    }
}

/// The month's amount is used up: the card still pays for what is stored, and
/// it is the owner's to raise or to replace.
#[tokio::test]
async fn a_card_whose_month_is_used_up_is_still_the_owner_s() {
    let (store, service, files, storage) = a_small_world();
    let account = an_agent_in_order(store.clone(), service.clone(), files, AGENT, S).await;
    let theirs = service.offer(&account, "an application", 3_000_000);
    service.has_used(&account, 1_000_000);
    let refused = storage.ready(AGENT, S).await;
    assert!(
        matches!(&refused, Err(StorageError::Refused { reason, .. }) if reason == "sponsor_cap"),
        "{refused:?}"
    );
    assert_eq!(
        storage.accept(AGENT, S, &theirs, false).await,
        Err(StorageError::WalletNeeded)
    );
    let row = store.get(AGENT).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "nothing was asked for");
    let view = storage.accept(AGENT, S, &theirs, true).await.unwrap();
    assert_eq!(view.cap_micros, Some(3_000_000));
    assert_eq!(storage.ready(AGENT, S).await, Ok(()));
}

#[tokio::test]
async fn a_login_replaces_a_live_card_only_when_somebody_else_brought_it() {
    let (store, service, files, storage) = a_small_world();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, S).await;
    let offer = service.offer(&account, "buyer", 1_000_000);
    let said = storage.accept(AGENT, S, &offer, false).await;
    assert!(
        matches!(said, Err(StorageError::WalletNeeded)),
        "the present owner's live card: {said:?}"
    );

    let a_card_nobody_is_known_to_have_brought = async {
        let account = service.open(UNKNOWN_BRINGER).await.unwrap();
        let giver = service.offer(&account, "giver", 1_000_000);
        service.take_card(&account, &giver).await.unwrap();
        let secret = MockKmsClient::dev()
            .derive(&storage_key_material(
                16602,
                KEYS.contract,
                &account,
                UNKNOWN_BRINGER,
                S,
                1,
            ))
            .await
            .unwrap();
        let key = service
            .add_key(&NewKey {
                account_id: account.clone(),
                holder: UNKNOWN_BRINGER,
                role: KeyRole::Own,
                private_key: secret,
            })
            .await
            .unwrap();
        put_row(
            store.as_ref(),
            UNKNOWN_BRINGER,
            Some(&account),
            None,
            Some((1, &key.key_id, key.address, &key.principal_id, S)),
            None,
        )
        .await;
        (account, giver)
    }
    .await;
    let (account, giver) = a_card_nobody_is_known_to_have_brought;
    let offer = service.offer(&account, "buyer", 1_000_000);
    let said = storage.accept(UNKNOWN_BRINGER, S, &offer, false).await;
    assert!(
        matches!(said, Err(StorageError::WalletNeeded)),
        "a card whose bringer the row does not know: {said:?}"
    );
    let _ = giver;

    let account = service.open(SOMEONE_ELSES_AGENT).await.unwrap();
    let theirs = service.offer(&account, "theirs", 1_000_000);
    service.take_card(&account, &theirs).await.unwrap();
    let secret = MockKmsClient::dev()
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            SOMEONE_ELSES_AGENT,
            S,
            1,
        ))
        .await
        .unwrap();
    let key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: SOMEONE_ELSES_AGENT,
            role: KeyRole::Own,
            private_key: secret,
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        SOMEONE_ELSES_AGENT,
        Some(&account),
        Some((&theirs, ANOTHER, 1_000_000)),
        Some((1, &key.key_id, key.address, &key.principal_id, S)),
        None,
    )
    .await;
    let offer = service.offer(&account, "buyer", 1_000_000);
    let said = storage.accept(SOMEONE_ELSES_AGENT, S, &offer, false).await;
    assert!(
        matches!(said, Ok(_)),
        "a live card that somebody else brought yields to a login: {said:?}"
    );
}

#[tokio::test]
async fn swallowed_notices_are_logged_with_the_reason_and_not_the_address() {
    let (store, service, _files, storage) = a_small_world();
    let _ = store;
    capture_the_log();
    service.refuse(
        "send_notices_code",
        AccountError::Unavailable {
            op: "send_notices_code",
            why: "no answer".into(),
        },
    );
    service.refuse(
        "bind_notices",
        AccountError::Unavailable {
            op: "bind_notices",
            why: "no answer".into(),
        },
    );
    let address = "the-owner@example.test";
    let said = storage.send_notices_code(address).await;
    assert!(matches!(said, Err(StorageError::Unavailable(_))));
    let said = storage.bind_notices(address, "123456").await;
    assert!(matches!(said, Err(StorageError::Unavailable(_))));
    let log = the_log();
    assert!(log.contains("send_notices_code"), "{log}");
    assert!(log.contains("bind_notices"), "{log}");
    assert!(log.contains("no answer"), "{log}");
    assert!(!log.contains(address), "{log}");
    assert!(!log.contains("123456"), "{log}");
}

#[tokio::test]
async fn a_guest_is_shown_by_its_row_and_never_by_its_secret() {
    let (store, service, _files, _storage) = a_small_world();
    let host = SealId::repeat_byte(0x52);
    let account = service.open(host).await.unwrap();
    let guest = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        &MockKmsClient::dev(),
        &KEYS,
        AGENT,
        S,
        &account,
        &[5_000_000],
        1_798_190_000,
    )
    .await
    .unwrap();
    let said = format!("{guest:?}");
    assert!(said.contains(&account), "{said}");
    assert!(!said.contains(&format!("{:?}", guest.secret)), "{said}");
    assert!(
        !said.contains(&format!(
            "{:x}",
            alloy::primitives::B256::from(guest.secret)
        )),
        "{said}"
    );
}

#[tokio::test]
async fn a_merge_reads_its_own_account_with_the_key_of_its_present_owner_only() {
    let (store, service, files, storage) = a_small_world();
    let source = SealId::repeat_byte(0x42);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, S).await;
    files.stores_in(source, &[&account]);
    let told = storage.for_merge(source, AGENT).await.unwrap();
    assert!(
        told.is_some() && told.as_ref().unwrap().read.len() == 1,
        "the reader's own account is read with its own key: {told:?}"
    );

    let (store, service, files, storage) = a_small_world();
    let agent_of_a_former_owner = SealId::repeat_byte(0x43);
    let account = service.open(agent_of_a_former_owner).await.unwrap();
    let secret = MockKmsClient::dev()
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent_of_a_former_owner,
            ANOTHER,
            1,
        ))
        .await
        .unwrap();
    let key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent_of_a_former_owner,
            role: KeyRole::Own,
            private_key: secret,
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        agent_of_a_former_owner,
        Some(&account),
        None,
        Some((1, &key.key_id, key.address, &key.principal_id, ANOTHER)),
        None,
    )
    .await;
    files.stores_in(source, &[&account]);
    let said = storage.for_merge(source, agent_of_a_former_owner).await;
    assert!(
        matches!(said, Err(StorageError::Unavailable(_))),
        "a key that was made for another owner is never handed out: {said:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_guest_keys_of_a_merge_are_made_at_once_within_one_request() {
    let (store, service, files, storage) = a_small_world();
    let source = SealId::repeat_byte(0x44);
    let first = service.open(SealId::repeat_byte(0x45)).await.unwrap();
    let second = service.open(SealId::repeat_byte(0x46)).await.unwrap();
    files.stores_in(source, &[&first, &second]);
    service.slow_down("add_key", std::time::Duration::from_secs(20));
    let began = tokio::time::Instant::now();
    let told = storage.for_merge(source, AGENT).await.unwrap();
    assert!(
        told.is_some() && told.as_ref().unwrap().read.len() == 2,
        "{told:?}"
    );
    assert!(
        began.elapsed() < std::time::Duration::from_secs(30),
        "two keys of twenty seconds are made side by side, not one after the other: {:?}",
        began.elapsed()
    );

    let (store, service, files, storage) = a_small_world();
    let source = SealId::repeat_byte(0x47);
    let only = service.open(SealId::repeat_byte(0x48)).await.unwrap();
    files.stores_in(source, &[&only]);
    service.slow_down("add_key", std::time::Duration::from_secs(35));
    let said = storage.for_merge(source, AGENT).await;
    assert!(
        matches!(said, Err(StorageError::Unavailable(_))),
        "a key that is not made in time says so: {said:?}"
    );
}

#[test]
fn the_money_of_a_guest_at_the_edges() {
    let gib = 1u64 << 30;
    assert_eq!(settle::guest_month_micros(&[]), 1_000);
    assert_eq!(settle::guest_month_micros(&[0]), 1_010);
    assert_eq!(settle::guest_month_micros(&[gib]), 501_000);
    assert_eq!(settle::guest_month_micros(&[gib + 1]), 501_010);
    assert_eq!(
        settle::guest_month_micros(&[0, gib]),
        1_000 + 10 * (1 + 50_000)
    );
    let a_thousand_files_of_one_byte = vec![1u64; 1_000];
    assert_eq!(
        settle::guest_month_micros(&a_thousand_files_of_one_byte),
        1_000 + 10 * 1_000
    );
    assert_eq!(
        settle::guest_month_micros(&[u64::MAX]),
        8_589_934_592_001_000
    );
}

#[test]
fn the_money_of_a_card_never_passes_a_json_number() {
    let at_the_edge = 9007199254740991u64;
    assert_eq!(
        settle::max_bytes(419_430_399_999),
        9_007_199_254_719_517,
        "one below the edge"
    );
    assert_eq!(
        settle::max_bytes(419_430_400_000),
        at_the_edge,
        "the amount whose bytes first reach the edge"
    );
    assert_eq!(settle::max_bytes(419_430_400_001), at_the_edge);
    assert_eq!(settle::max_bytes(1_000_000_000_000), at_the_edge);
    assert_eq!(settle::max_bytes(i64::MAX), at_the_edge);
    assert_eq!(settle::max_bytes(1_000_000), 21_474_836_480);
    assert_eq!(settle::max_bytes(0), 0);
    assert_eq!(settle::max_bytes(-1), 0);
}

async fn the_pass_takes_what_is_open_first(store: Arc<dyn StorageStore>, agents: u32) {
    let now = chrono::Utc::now().timestamp();
    let seal = |n: u32| SealId::from(alloy::primitives::U256::from(n + 1));
    for n in 0..agents {
        let agent = seal(n);
        store.make(agent).await.unwrap();
        let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
        store
            .write(agent, &turn.id, &RowWrite::Account(format!("account-{n}")))
            .await
            .unwrap();
        store.end_turn(agent, &turn.id).await.unwrap();
        store
            .tried(agent, now - 10 * 86_400 + n as i64 * 60)
            .await
            .unwrap();
        store
            .seen(&Seen {
                agent,
                card_id: None,
                state: SeenState::Waiting,
                ends_at: None,
                cap_micros: None,
                read_ms: (now - 10 * 86_400 + n as i64 * 60) * 1000,
            })
            .await
            .unwrap();
    }
    let wishing = seal(agents - 1);
    store.make(wishing).await.unwrap();
    let turn = store.take_turn(wishing, 60).await.unwrap().unwrap();
    store
        .write(
            wishing,
            &turn.id,
            &RowWrite::Account(format!("account-{}", agents - 1)),
        )
        .await
        .unwrap();
    store
        .write(
            wishing,
            &turn.id,
            &RowWrite::Wanted {
                card: "wanted".into(),
                owner: ANOTHER,
            },
        )
        .await
        .unwrap();
    store.end_turn(wishing, &turn.id).await.unwrap();
    store.tried(wishing, now).await.unwrap();
    store
        .seen(&Seen {
            agent: wishing,
            card_id: None,
            state: SeenState::Waiting,
            ends_at: None,
            cap_micros: None,
            read_ms: now * 1000,
        })
        .await
        .unwrap();

    let with_another_owners_key = seal(agents - 2);
    let with_nobodys_key = seal(agents - 3);
    for agent in [with_another_owners_key, with_nobodys_key] {
        let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
        let mut writes = vec![
            RowWrite::Key {
                number: 1,
                id: "key-1".into(),
                address: Address::repeat_byte(0x99),
                principal: "principal-1".into(),
                owner: S,
            },
            RowWrite::Card {
                id: "their-card".into(),
                owner: ANOTHER,
                cap_micros: 1_000_000,
                state: SeenState::Active,
                ends_at: None,
                read_ms: now * 1000,
            },
        ];
        if agent == with_nobodys_key {
            writes.push(RowWrite::KeyOfNobody);
        }
        for what in &writes {
            assert!(store.write(agent, &turn.id, what).await.unwrap());
        }
        store.end_turn(agent, &turn.id).await.unwrap();
        store.tried(agent, now).await.unwrap();
    }

    let limits = super::Limits::default();
    let first_ten = store
        .due(limits.not_active_after, limits.seen_after, 10)
        .await
        .unwrap();
    assert!(
        first_ten.contains(&wishing),
        "an open wish does not wait behind ten thousand closed ones: {first_ten:?}"
    );
    assert!(
        first_ten.contains(&with_another_owners_key),
        "a card that is active while its key is another owner's is open too: {first_ten:?}"
    );
    assert!(
        first_ten.contains(&with_nobodys_key),
        "so is one whose key is nobody's: the making of the next one was cut short: {first_ten:?}"
    );
    let all = store
        .due(limits.not_active_after, limits.seen_after, agents as usize)
        .await
        .unwrap();
    assert_eq!(all.len(), agents as usize);
    let open = &all[..3];
    assert!(
        open.contains(&wishing)
            && open.contains(&with_another_owners_key)
            && open.contains(&with_nobodys_key),
        "the open ones come first: {open:?}"
    );
    assert_eq!(
        all[3],
        seal(0),
        "within the rest, whoever was tried longest ago"
    );
}

#[tokio::test]
async fn the_pass_takes_what_is_open_first_in_memory() {
    the_pass_takes_what_is_open_first(MemoryStorageStore::new(), 10_000).await;
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn the_pass_takes_what_is_open_first_in_postgres() {
    let pool = crate::repo::connect(&test_database_url()).await.unwrap();
    let empty = "TRUNCATE storage_accounts, storage_guests";
    sqlx::query(empty).execute(&pool).await.unwrap();
    the_pass_takes_what_is_open_first(PostgresStorageStore::new(pool.clone()), 1_000).await;
    sqlx::query(empty).execute(&pool).await.unwrap();
}

#[test]
fn the_index_of_the_readings_is_gone() {
    let schema = include_str!("../schema.sql");
    assert!(!schema.contains("storage_accounts_read_"), "{schema}");
}
