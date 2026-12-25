use super::rows::{
    GuestRow, MemoryStorageStore, PostgresStorageStore, RowWrite, Seen, SeenState, StorageRow,
    StorageStore,
};
use super::settle;
use super::settle::{max_bytes, month_window, sight, standing_for, Sight};
use super::{AccountStorage, Limits};
use crate::account_service::mocks::{address_of, AccountCall, MockAccountService};
use crate::account_service::{
    storage_key_material, AccountError, AccountService, Card, CardState, KeyRole, NewKey,
    StorageMoney,
};
use crate::agent_storage::mocks::MockAgentFiles;
use crate::agent_storage::{AgentStorage as _, CardStanding, StorageError, StorageView};
use crate::kms::{KmsClient, MockKmsClient};
use crate::types::SealId;
use alloy::primitives::Address;
use chrono::TimeZone as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

fn owner(byte: u8) -> Address {
    Address::repeat_byte(byte)
}

fn test_database_url() -> String {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    format!(
        "{}{}application_name=agentdna_{}",
        url,
        if url.contains('?') { '&' } else { '?' },
        hex::encode(rand::random::<[u8; 8]>())
    )
}

async fn the_store_protects_its_writers(
    store: Arc<dyn StorageStore>,
    turn_secs: i64,
    let_the_turn_go: impl Fn(),
) {
    let (a, b) = (SealId::repeat_byte(0x51), SealId::repeat_byte(0x52));
    assert!(store.is_empty().await.unwrap());
    let (one, two) = tokio::join!(store.make(a), store.make(a));
    one.unwrap();
    two.unwrap();
    assert!(
        store.is_empty().await.unwrap(),
        "a row that was only made has no account yet"
    );
    let row = store.get(a).await.unwrap().expect("the row was made");
    assert_eq!(row, StorageRow::fresh(a));
    assert_eq!(store.get(b).await.unwrap(), None);

    let first = store
        .take_turn(a, turn_secs)
        .await
        .unwrap()
        .expect("the first writer takes the turn");
    assert!(
        store.take_turn(a, turn_secs).await.unwrap().is_none(),
        "while it is held nobody else takes it"
    );
    assert!(
        store
            .write(
                a,
                &first.id,
                &RowWrite::Wanted {
                    card: "card-1".into(),
                    owner: owner(0x61)
                }
            )
            .await
            .unwrap(),
        "the writer of the turn writes"
    );
    assert!(
        !store
            .write(a, "not-the-turn", &RowWrite::NothingWanted)
            .await
            .unwrap(),
        "a write without the turn does nothing"
    );
    store.end_turn(a, &first.id).await.unwrap();

    let second = store
        .take_turn(a, turn_secs)
        .await
        .unwrap()
        .expect("after it ends another writer takes it");
    assert!(
        !store
            .write(a, &first.id, &RowWrite::NothingWanted)
            .await
            .unwrap(),
        "a late write of the first writer does nothing"
    );
    assert!(store
        .write(a, &second.id, &RowWrite::NothingWanted)
        .await
        .unwrap());
    let_the_turn_go();
    store.end_turn(a, &second.id).await.unwrap();

    let third = store
        .take_turn(a, turn_secs)
        .await
        .unwrap()
        .expect("a turn that ran out is taken by somebody else");
    assert!(store
        .write(
            a,
            &third.id,
            &RowWrite::Account("00000000-0000-7000-8000-000000000001".into())
        )
        .await
        .unwrap());
    assert!(
        !store
            .write(a, &third.id, &RowWrite::Account("another-one".into()))
            .await
            .unwrap(),
        "the account is set only while it is null"
    );
    assert!(
        !store.is_empty().await.unwrap(),
        "an agent with an account is not nobody"
    );
    store.end_turn(a, &third.id).await.unwrap();

    store.make(b).await.unwrap();
    let b_turn = store
        .take_turn(b, turn_secs)
        .await
        .unwrap()
        .expect("another agent has its own turn");
    assert!(store
        .write(
            b,
            &b_turn.id,
            &RowWrite::Account("00000000-0000-7000-8000-000000000002".into())
        )
        .await
        .unwrap());
    store.end_turn(b, &b_turn.id).await.unwrap();

    let seen = Seen {
        agent: a,
        card_id: None,
        state: SeenState::Waiting,
        ends_at: None,
        read_at: 500,
    };
    store.seen(&seen).await.unwrap();
    let another_card = Seen {
        agent: a,
        card_id: Some("another-card".into()),
        state: SeenState::Active,
        ends_at: None,
        read_at: 600,
    };
    store.seen(&another_card).await.unwrap();
    let same_card_older = Seen {
        agent: a,
        card_id: None,
        state: SeenState::Unpaid,
        ends_at: Some(1),
        read_at: 400,
    };
    store.seen(&same_card_older).await.unwrap();
    let row = store.get(a).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.read_at),
        (SeenState::Waiting, 500),
        "a reading of another card, and an older one of the same card, land not"
    );

    let accounts = vec![
        "00000000-0000-7000-8000-000000000001".to_string(),
        "00000000-0000-7000-8000-000000000002".to_string(),
    ];
    let who = store.agents_of_accounts(&accounts).await.unwrap();
    assert_eq!(
        who,
        [(accounts[0].clone(), a), (accounts[1].clone(), b)]
            .into_iter()
            .collect(),
        "both stores name the agents of their accounts alike"
    );
    let many = store
        .get_many(&[a, b, SealId::repeat_byte(0x53)])
        .await
        .unwrap();
    assert_eq!(many.len(), 2);

    assert_eq!(
        store.due(0, 0, 10).await.unwrap(),
        vec![b, a],
        "the oldest read comes first, whatever the store"
    );
    assert_eq!(store.due(0, 0, 1).await.unwrap(), vec![b]);

    let guest = GuestRow {
        account_id: "00000000-0000-7000-8000-000000000002".into(),
        guest: SealId::repeat_byte(0x61),
        key_number: 1,
        key_id: "key-1".into(),
        key_address: owner(0x71),
        key_principal: "principal-1".into(),
        expires_at: 100,
        month_micros: 10_000,
    };
    let (one, two) = tokio::join!(store.put_guest(&guest), store.put_guest(&guest));
    one.unwrap();
    two.unwrap();
    assert_eq!(
        store
            .guest(&guest.account_id, guest.guest)
            .await
            .unwrap()
            .as_ref(),
        Some(&guest)
    );

    let later = GuestRow {
        expires_at: 199,
        ..guest.clone()
    };
    store.put_guest(&later).await.unwrap();
    assert_eq!(
        store
            .guest(&guest.account_id, guest.guest)
            .await
            .unwrap()
            .as_ref(),
        Some(&later)
    );

    let richer = GuestRow {
        month_micros: 12_000,
        ..later.clone()
    };
    store.put_guest(&richer).await.unwrap();
    assert_eq!(
        store
            .guest(&guest.account_id, guest.guest)
            .await
            .unwrap()
            .as_ref(),
        Some(&richer)
    );

    let earlier = GuestRow {
        expires_at: 150,
        month_micros: 1_000_000,
        ..richer.clone()
    };
    store.put_guest(&earlier).await.unwrap();
    assert_eq!(
        store
            .guest(&guest.account_id, guest.guest)
            .await
            .unwrap()
            .as_ref(),
        Some(&richer),
        "an earlier expiry wins over nothing, however rich it is"
    );

    let grown = GuestRow {
        key_number: 2,
        expires_at: 1,
        month_micros: 1,
        ..richer.clone()
    };
    store.put_guest(&grown).await.unwrap();
    assert_eq!(
        store
            .guest(&guest.account_id, guest.guest)
            .await
            .unwrap()
            .as_ref(),
        Some(&grown),
        "a higher number wins"
    );
    assert_eq!(
        store
            .guest(&guest.account_id, SealId::repeat_byte(0x62))
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn one_writer_at_a_time_two_rows_two_guests_in_memory() {
    let at = Arc::new(AtomicI64::new(1_000));
    let store = MemoryStorageStore::with_now({
        let at = at.clone();
        move || at.load(Ordering::SeqCst)
    });
    the_store_protects_its_writers(store, 60, || {
        at.store(at.load(Ordering::SeqCst) + 10_000, Ordering::SeqCst)
    })
    .await;
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn one_writer_at_a_time_two_rows_two_guests_in_postgres() {
    let pool = crate::repo::connect(&test_database_url()).await.unwrap();
    let store = PostgresStorageStore::new(pool);
    the_store_protects_its_writers(store, 2, || {
        std::thread::sleep(std::time::Duration::from_millis(2_100))
    })
    .await;
}

fn card(id: &str, state: CardState, cap_micros: i64) -> Card {
    Card {
        id: id.into(),
        sponsor_id: "wang".into(),
        state,
        cap_micros,
        ends_at: None,
        expires_at: None,
    }
}

#[test]
fn what_a_list_of_cards_says() {
    let row = StorageRow::fresh(SealId::repeat_byte(0x11));
    let money = |used: i64, unpaid_since: Option<i64>, kept_until: Option<i64>| StorageMoney {
        used_micros: used,
        unpaid_since,
        kept_until,
    };
    let cases: Vec<(Vec<Card>, Option<StorageMoney>, Sight)> = vec![
        (
            vec![card("c-live", CardState::Active, 1_000_000)],
            None,
            Sight {
                state: SeenState::Active,
                ends_at: None,
                live: Some("c-live".into()),
                cap_micros: Some(1_000_000),
            },
        ),
        (
            vec![
                card("c-over", CardState::Over, 1_000_000),
                card("c-back", CardState::HandingBack, 2_000_000),
            ],
            None,
            Sight {
                state: SeenState::Ending,
                ends_at: None,
                live: Some("c-back".into()),
                cap_micros: Some(2_000_000),
            },
        ),
        (
            vec![],
            Some(money(10, Some(100), Some(400))),
            Sight {
                state: SeenState::Unpaid,
                ends_at: Some(400),
                live: None,
                cap_micros: None,
            },
        ),
        (
            vec![card("c-offer", CardState::Offered, 1_000_000)],
            Some(money(10, Some(100), Some(400))),
            Sight {
                state: SeenState::Unpaid,
                ends_at: Some(400),
                live: None,
                cap_micros: None,
            },
        ),
        (
            vec![card("c-offer", CardState::Offered, 1_000_000)],
            None,
            Sight {
                state: SeenState::Waiting,
                ends_at: None,
                live: None,
                cap_micros: None,
            },
        ),
        (
            vec![card("c-over", CardState::Over, 1_000_000)],
            Some(money(0, None, None)),
            Sight {
                state: SeenState::None,
                ends_at: None,
                live: None,
                cap_micros: None,
            },
        ),
        (
            vec![],
            None,
            Sight {
                state: SeenState::None,
                ends_at: None,
                live: None,
                cap_micros: None,
            },
        ),
    ];
    for (cards, money, want) in cases {
        assert_eq!(sight(&row, &cards, money), want, "for {cards:?}");
    }
    let handing_back = card("c-back", CardState::HandingBack, 1_000_000);
    let mut handing_back = handing_back;
    handing_back.ends_at = Some(1_234_567_890);
    let seen = sight(&row, &[handing_back], None);
    assert_eq!(
        (seen.state, seen.ends_at),
        (SeenState::Ending, Some(1_234_567_890))
    );
}

#[test]
fn whose_card_the_word_active_names() {
    let mut row = StorageRow::fresh(SealId::repeat_byte(0x11));
    row.state = SeenState::Active;
    row.card_id = Some("c-wang".into());
    row.card_owner = Some(owner(0x11));
    assert_eq!(
        standing_for(&row, owner(0x11), Some("c-wang")),
        CardStanding::Active
    );
    assert_eq!(
        standing_for(&row, owner(0x22), Some("c-wang")),
        CardStanding::Other
    );
    assert_eq!(
        standing_for(&row, owner(0x11), None),
        CardStanding::Active,
        "from the row alone the card in force is the owner's"
    );
    assert_eq!(
        standing_for(&row, owner(0x11), Some("another-card")),
        CardStanding::Other,
        "a card nobody here took is nobody's we know"
    );

    row.wanted_card = Some("c-li".into());
    row.wanted_owner = Some(owner(0x22));
    assert_eq!(
        standing_for(&row, owner(0x22), Some("c-li")),
        CardStanding::Active
    );
    assert_eq!(
        standing_for(&row, owner(0x22), None),
        CardStanding::Active,
        "while a card is wanted, the row alone names who asked for it"
    );
    assert_eq!(
        standing_for(&row, owner(0x11), Some("c-li")),
        CardStanding::Other,
        "the old card's owner does not own the new one"
    );

    for (state, standing) in [
        (SeenState::None, CardStanding::None),
        (SeenState::Waiting, CardStanding::Waiting),
        (SeenState::Ending, CardStanding::Ending),
        (SeenState::Unpaid, CardStanding::Unpaid),
    ] {
        row.state = state;
        assert_eq!(standing_for(&row, owner(0x11), None), standing);
    }
}

#[test]
fn how_much_a_card_pays_for() {
    assert_eq!(max_bytes(1_000_000), 21_474_836_480);
    assert_eq!(max_bytes(2_000_000), 42_949_672_960);
    assert_eq!(max_bytes(0), 0);
    assert_eq!(max_bytes(-1), 0);
    assert_eq!(max_bytes(i64::MAX), u64::MAX);
}

#[test]
fn the_month_and_its_midnights() {
    let noon = chrono::Utc
        .with_ymd_and_hms(2026, 12, 25, 12, 30, 30)
        .unwrap()
        .timestamp();
    let (from, to) = month_window(noon);
    let midnight = |y, m, d| {
        chrono::Utc
            .with_ymd_and_hms(y, m, d, 0, 0, 0)
            .unwrap()
            .timestamp()
    };
    assert_eq!(from, midnight(2026, 12, 1));
    assert_eq!(to, midnight(2026, 12, 26));
    let (from, to) = month_window(midnight(2026, 1, 1));
    assert_eq!((from, to), (midnight(2026, 1, 1), midnight(2026, 1, 2)));
}

const KEYS: settle::KeySource = settle::KeySource {
    chain_id: 16602,
    contract: Address::repeat_byte(0x5b),
};

const WANG: Address = Address::repeat_byte(0x21);
const LI: Address = Address::repeat_byte(0x22);

async fn put_row(
    store: &dyn StorageStore,
    agent: SealId,
    account: Option<&str>,
    card: Option<(&str, Address, i64)>,
    key: Option<(u32, &str, Address, &str, Address)>,
    wanted: Option<(&str, Address)>,
) {
    store.make(agent).await.unwrap();
    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    if let Some(account) = account {
        store
            .write(agent, &turn.id, &RowWrite::Account(account.into()))
            .await
            .unwrap();
    }
    if let Some((id, owner, cap_micros)) = card {
        store
            .write(
                agent,
                &turn.id,
                &RowWrite::Card {
                    id: id.into(),
                    owner,
                    cap_micros,
                },
            )
            .await
            .unwrap();
    }
    if let Some((number, id, address, principal, owner)) = key {
        store
            .write(
                agent,
                &turn.id,
                &RowWrite::Key {
                    number,
                    id: id.into(),
                    address,
                    principal: principal.into(),
                    owner,
                },
            )
            .await
            .unwrap();
    }
    if let Some((card, owner)) = wanted {
        store
            .write(
                agent,
                &turn.id,
                &RowWrite::Wanted {
                    card: card.into(),
                    owner,
                },
            )
            .await
            .unwrap();
    }
    store.end_turn(agent, &turn.id).await.unwrap();
}

async fn settle_it(
    store: &dyn StorageStore,
    service: &MockAccountService,
    kms: &dyn KmsClient,
    agent: SealId,
    account: &str,
    money: Option<StorageMoney>,
    now: i64,
) -> Result<(), settle::SettleError> {
    let turn = store.take_turn(agent, 60).await.unwrap().expect("the turn");
    let row = store.get(agent).await.unwrap().unwrap();
    let cards = service.cards(account).await.unwrap();
    let done = settle::settle(
        store, service, kms, &KEYS, &row, &turn.id, &cards, money, now,
    )
    .await;
    store.end_turn(agent, &turn.id).await.unwrap();
    done
}

/// Wang's card and key, Li's offer just taken at the service, the row as a
/// process that died right after the take left it.
async fn sold_to_li(store: &dyn StorageStore, service: &MockAccountService) -> String {
    let account = service.open(SealId::repeat_byte(0x11)).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: SealId::repeat_byte(0x11),
            role: KeyRole::Own,
            private_key: [1; 32],
        })
        .await
        .unwrap();
    let li = service.offer(&account, "li", 2_000_000);
    service.leave_card(&account, &wang).await.unwrap();
    service.take_card(&account, &li).await.unwrap();
    put_row(
        store,
        SealId::repeat_byte(0x11),
        Some(&account),
        Some((&wang, WANG, 1_000_000)),
        Some((
            1,
            &wang_key.key_id,
            wang_key.address,
            &wang_key.principal_id,
            WANG,
        )),
        Some((&li, LI)),
    )
    .await;
    account
}

#[tokio::test]
async fn a_settle_of_a_sold_agent_takes_the_new_owners_card_and_key() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let account = sold_to_li(store.as_ref(), &service).await;
    let li = service.cards(&account).await.unwrap()[0].id.clone();

    settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        SealId::repeat_byte(0x11),
        &account,
        None,
        1_000,
    )
    .await
    .unwrap();

    let row = store.get(SealId::repeat_byte(0x11)).await.unwrap().unwrap();
    assert_eq!(row.card_id.as_deref(), Some(li.as_str()));
    assert_eq!(row.card_owner, Some(LI));
    assert_eq!(row.cap_micros, Some(2_000_000));
    assert_eq!(row.wanted_card, None, "nothing is wanted any more");
    assert_eq!(row.key_number, 2, "the first key was made for Wang");
    assert_eq!(row.key_owner, Some(LI));
    assert_eq!((row.state, row.read_at), (SeenState::Active, 1_000));
    let number_two = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            SealId::repeat_byte(0x11),
            2,
        ))
        .await
        .unwrap();
    assert_eq!(row.key_address, Some(address_of(&number_two)));
    let keys = service.keys();
    assert!(
        keys.iter().any(|key| key.principal_id.contains("11")
            && !key.revoked
            && key.address == address_of(&number_two)),
        "Li's key is the live one: {keys:?}"
    );
    assert!(
        keys.iter()
            .any(|key| key.address == address_of(&[1; 32]) && key.revoked),
        "Wang's key is dead"
    );
}

#[tokio::test]
async fn a_wanted_offer_is_taken_once_the_live_card_is_left() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [2; 32],
        })
        .await
        .unwrap();
    let li = service.offer(&account, "li", 2_000_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&wang, WANG, 1_000_000)),
        Some((
            1,
            &wang_key.key_id,
            wang_key.address,
            &wang_key.principal_id,
            WANG,
        )),
        Some((&li, LI)),
    )
    .await;

    settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        agent,
        &account,
        None,
        1_000,
    )
    .await
    .unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.card_id.as_deref(), Some(li.as_str()));
    assert_eq!(row.card_owner, Some(LI));
    let calls = service.calls();
    assert_eq!(
        &calls[calls.len() - 4..calls.len() - 2],
        &[
            AccountCall::LeaveCard(account.clone(), wang.clone()),
            AccountCall::TakeCard(account.clone(), li.clone()),
        ],
        "the live card is left before the offer is taken"
    );
    assert!(
        matches!(calls[calls.len() - 2], AccountCall::RevokeKey(_))
            && matches!(calls[calls.len() - 1], AccountCall::AddKey { .. }),
        "then the old key is revoked and the new one made: {calls:?}"
    );
}

#[tokio::test]
async fn a_refused_take_ends_the_wish_and_the_old_card_is_gone() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [3; 32],
        })
        .await
        .unwrap();
    let li = service.offer(&account, "li", 2_000_000);
    service.has_money("li", false);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&wang, WANG, 1_000_000)),
        Some((
            1,
            &wang_key.key_id,
            wang_key.address,
            &wang_key.principal_id,
            WANG,
        )),
        Some((&li, LI)),
    )
    .await;

    let refused = settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        agent,
        &account,
        None,
        1_000,
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused,
        settle::SettleError::Refused("take_card", "sponsor_unfunded".into())
    );

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "nothing is wanted any more");
    assert_eq!(
        row.state,
        SeenState::None,
        "the giver without money does not pay, and the old card was left"
    );
    assert_eq!(row.card_id.as_deref(), Some(wang.as_str()));
}

#[tokio::test]
async fn a_take_without_an_answer_keeps_the_wish() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [4; 32],
        })
        .await
        .unwrap();
    let li = service.offer(&account, "li", 2_000_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&wang, WANG, 1_000_000)),
        Some((
            1,
            &wang_key.key_id,
            wang_key.address,
            &wang_key.principal_id,
            WANG,
        )),
        Some((&li, LI)),
    )
    .await;
    service.refuse(
        "take_card",
        AccountError::Unavailable {
            op: "take_card",
            why: "no answer".into(),
        },
    );

    let error = settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        agent,
        &account,
        None,
        1_000,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, settle::SettleError::Unavailable(_, _)));

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        row.wanted_card.as_deref(),
        Some(li.as_str()),
        "it stays wanted"
    );
    service.accept("take_card");
    settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        agent,
        &account,
        None,
        2_000,
    )
    .await
    .unwrap();
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        row.card_owner,
        Some(LI),
        "the next settle goes on from there"
    );
}

#[tokio::test]
async fn the_old_key_is_dead_before_the_new_one_exists() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let account = sold_to_li(store.as_ref(), &service).await;
    service.forget_calls();
    service.refuse(
        "revoke_key",
        AccountError::Unavailable {
            op: "revoke_key",
            why: "no answer".into(),
        },
    );

    let error = settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        SealId::repeat_byte(0x11),
        &account,
        None,
        1_000,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, settle::SettleError::Unavailable(_, _)));
    assert!(
        !service
            .calls()
            .iter()
            .any(|call| matches!(call, AccountCall::AddKey { .. })),
        "no new key while the old one may still live"
    );
    let row = store.get(SealId::repeat_byte(0x11)).await.unwrap().unwrap();
    assert_eq!(
        row.key_owner,
        Some(WANG),
        "the row says whose key it still is"
    );

    service.accept("revoke_key");
    settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        SealId::repeat_byte(0x11),
        &account,
        None,
        2_000,
    )
    .await
    .unwrap();
    let row = store.get(SealId::repeat_byte(0x11)).await.unwrap().unwrap();
    assert_eq!((row.key_number, row.key_owner), (2, Some(LI)));
}

#[tokio::test]
async fn a_number_that_is_taken_already_goes_up() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let agent = SealId::repeat_byte(0x11);
    let account = sold_to_li(store.as_ref(), &service).await;
    let elsewhere = service.open(SealId::repeat_byte(0x22)).await.unwrap();
    let taken = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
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

    settle_it(
        store.as_ref(),
        &service,
        kms.as_ref(),
        agent,
        &account,
        None,
        1_000,
    )
    .await
    .unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.key_number, 3, "the second number was taken already");
    let number_three = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
            3,
        ))
        .await
        .unwrap();
    assert_eq!(row.key_address, Some(address_of(&number_three)));
}

fn settings() -> crate::config::StorageAccounts {
    crate::config::StorageAccounts {
        account_url: "https://account.test".into(),
        signin_domain: "account.test".into(),
        relayer: "https://storage.test".into(),
        payouts: Address::repeat_byte(0x77),
        card_micros: 1_000_000,
    }
}

fn world(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    files: Arc<MockAgentFiles>,
) -> Arc<AccountStorage> {
    AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service as Arc<dyn AccountService>),
        Arc::new(MockKmsClient::dev()),
        files,
    )
    .with_clock(|| 1_798_190_000)
}

/// An account, Wang's live card and the row that sees it.
async fn an_agent_with_a_card(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    files: Arc<MockAgentFiles>,
) -> String {
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [7; 32],
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&wang, WANG, 1_000_000)),
        Some((1, &key.key_id, key.address, &key.principal_id, WANG)),
        None,
    )
    .await;
    files.stores_in(agent, &[&account]);
    *files.held.lock().unwrap() = std::collections::HashMap::from([(account.clone(), 5_000_000)]);
    service.has_used(&account, 300_000);
    account
}

const AWAY: &str = "the 0G account service cannot be reached at the moment; try again";

#[tokio::test]
async fn a_look_tells_each_owner_what_the_storage_has_and_changes_nothing() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let account = an_agent_with_a_card(store.clone(), service.clone(), files.clone()).await;
    let storage = world(store.clone(), service.clone(), files.clone());
    let agent = SealId::repeat_byte(0x11);

    let told = storage.look(agent, LI).await.unwrap();
    assert_eq!(
        told,
        StorageView {
            account: Some(account.clone()),
            state: CardStanding::Other,
            cap_micros: Some(1_000_000),
            used_micros: Some(300_000),
            held_bytes: Some(5_000_000),
            max_bytes: Some(21_474_836_480),
            paid_until: None,
            kept_until: None,
            offers: Some(Vec::new()),
            needed: Some(true),
        },
        "Li sees a former owner's card"
    );
    assert_eq!(
        storage.look(agent, WANG).await.unwrap().state,
        CardStanding::Active,
        "Wang sees his own"
    );
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.read_at),
        (SeenState::None, 0),
        "the row is as it was"
    );
    assert_eq!(
        store.get(agent).await.unwrap().unwrap().card_id,
        Some("card-2".into())
    );
}

#[tokio::test(start_paused = true)]
async fn what_does_not_come_in_time_is_none_and_the_rest_stands() {
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let store = MemoryStorageStore::new();
    let account = an_agent_with_a_card(store.clone(), service.clone(), files.clone()).await;
    let agent = SealId::repeat_byte(0x11);
    store
        .seen(&Seen {
            agent,
            card_id: Some("card-2".into()),
            state: SeenState::Ending,
            ends_at: Some(2_000),
            read_at: 1_000,
        })
        .await
        .unwrap();
    let storage = world(store, service.clone(), files.clone()).with_limits(Limits {
        page: std::time::Duration::from_millis(200),
        ..Limits::default()
    });

    service.slow_down("cards", std::time::Duration::from_secs(30));
    let told = storage.look(agent, WANG).await.unwrap();
    assert_eq!(
        (told.state, told.paid_until),
        (CardStanding::Ending, Some(2_000)),
        "a page that does not come leaves the row's word"
    );
    assert_eq!(told.offers, None, "nothing can be said of the cards");
    assert_eq!(told.used_micros, Some(300_000));
    assert_eq!(told.held_bytes, Some(5_000_000));
    assert_eq!(told.needed, Some(true));

    service.slow_down("cards", std::time::Duration::from_secs(0));
    service.forget_calls();
    service.refuse(
        "money",
        AccountError::Unavailable {
            op: "money",
            why: "no answer".into(),
        },
    );
    let told = storage.look(agent, WANG).await.unwrap();
    assert_eq!(
        told,
        StorageView {
            account: Some(account),
            state: CardStanding::Active,
            cap_micros: Some(1_000_000),
            used_micros: None,
            held_bytes: Some(5_000_000),
            max_bytes: Some(21_474_836_480),
            paid_until: None,
            kept_until: None,
            offers: Some(Vec::new()),
            needed: Some(true),
        },
        "only the month's money is missing"
    );

    service.accept("money");
    *files.broken.lock().unwrap() = true;
    let told = storage.look(agent, WANG).await.unwrap();
    assert_eq!(
        (told.held_bytes, told.needed),
        (None, None),
        "what the files cannot say is None, the rest stands"
    );
}

#[tokio::test]
async fn an_agent_without_a_storage_account_is_asked_for_nothing() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service, files);
    let told = storage.look(SealId::repeat_byte(0x33), LI).await.unwrap();
    assert_eq!(
        told,
        StorageView {
            account: None,
            state: CardStanding::None,
            cap_micros: None,
            used_micros: None,
            held_bytes: None,
            max_bytes: None,
            paid_until: None,
            kept_until: None,
            offers: Some(Vec::new()),
            needed: Some(false),
        }
    );
    assert!(store.is_empty().await.unwrap(), "look makes no row");
}

#[tokio::test]
async fn an_open_that_got_no_answer_is_told_and_repeated() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service.clone(), files);
    let agent = SealId::repeat_byte(0x11);
    service.refuse(
        "open",
        AccountError::Unavailable {
            op: "open",
            why: "no answer".into(),
        },
    );
    assert_eq!(
        storage.open(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(AWAY.into())
    );
    assert_eq!(store.get(agent).await.unwrap().unwrap().account_id, None);

    service.accept("open");
    let told = storage.open(agent, LI).await.unwrap();
    assert_eq!(
        told.account,
        Some("00000000-0000-7000-8000-000000000001".into())
    );
    assert_eq!(told.state, CardStanding::None);
    assert_eq!(
        storage.look(agent, LI).await.unwrap().account,
        told.account.clone()
    );

    service.forget_calls();
    storage.open(agent, LI).await.unwrap();
    assert!(
        !service
            .calls()
            .iter()
            .any(|call| matches!(call, AccountCall::Open(_))),
        "with an id in the row the account service is not asked to open anything"
    );
}

#[tokio::test]
async fn an_account_the_service_will_not_open_is_told_its_own_word() {
    let store = MemoryStorageStore::new();
    let without = MockAccountService::without_notices();
    let files = MockAgentFiles::new();
    let storage = world(store, without.clone(), files.clone());
    let agent = SealId::repeat_byte(0x11);
    assert_eq!(
        storage.open(agent, LI).await.unwrap_err(),
        StorageError::NotReady
    );

    let service = MockAccountService::new();
    let storage = world(MemoryStorageStore::new(), service.clone(), files);
    service.refuse(
        "open",
        AccountError::Refused {
            op: "open",
            code: "orgs_disabled".into(),
        },
    );
    assert_eq!(
        storage.open(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(AWAY.into()),
        "a refusal no person can put right reads like no answer"
    );
}

#[tokio::test]
async fn an_accept_takes_the_first_card_and_answers_with_the_look() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    files.stores_in(agent, &[&account]);
    *files.held.lock().unwrap() = std::collections::HashMap::from([(account.clone(), 0)]);
    let offer = service.offer(&account, "wang", 1_000_000);
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    let storage = world(store, service.clone(), files);

    let told = storage.accept(agent, WANG, &offer, true).await.unwrap();
    assert_eq!(told.account, Some(account.clone()));
    assert_eq!(told.state, CardStanding::Active);
    assert_eq!(told.cap_micros, Some(1_000_000));
    assert_eq!(told.max_bytes, Some(21_474_836_480));
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.card_id.as_deref(), Some(offer.as_str()));
    assert_eq!(row.card_owner, Some(WANG));
    assert_eq!(row.key_owner, Some(WANG), "the key is made for the taker");
    assert_eq!(row.wanted_card, None);

    let again = storage.accept(agent, WANG, &offer, true).await.unwrap();
    assert_eq!(
        again.state,
        CardStanding::Active,
        "the same request again answers the same"
    );
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.key_number, 1, "no second key for the same owner");
}

#[tokio::test]
async fn an_offer_that_is_not_there_or_not_for_this_agent_is_no_such_offer() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let elsewhere = service.open(SealId::repeat_byte(0x22)).await.unwrap();
    let offer = service.offer(&account, "wang", 1_000_000);
    let stray = service.offer(&elsewhere, "li", 1_000_000);
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    let storage = world(store, service.clone(), files);

    for bad in ["card-999", stray.as_str()] {
        assert_eq!(
            storage.accept(agent, WANG, bad, true).await.unwrap_err(),
            StorageError::NoSuchOffer,
            "a card that is not offered to this agent"
        );
    }
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.wanted_card, None, "nothing was asked for");
}

#[tokio::test]
async fn a_live_card_of_the_owner_is_replaced_with_their_wallet_only() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let first = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &first).await.unwrap();
    let second = service.offer(&account, "wang", 2_000_000);
    let key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [9; 32],
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&first, WANG, 1_000_000)),
        Some((1, &key.key_id, key.address, &key.principal_id, WANG)),
        None,
    )
    .await;
    let storage = world(store, service.clone(), files);

    assert_eq!(
        storage
            .accept(agent, WANG, &second, false)
            .await
            .unwrap_err(),
        StorageError::WalletNeeded,
        "a login may not replace a live card the owner brought"
    );
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.wanted_card, None, "nothing was asked for");

    let told = storage.accept(agent, WANG, &second, true).await.unwrap();
    assert_eq!(told.state, CardStanding::Active);
    assert_eq!(told.cap_micros, Some(2_000_000));
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.card_id.as_deref(), Some(second.as_str()));
    assert_eq!(
        row.key_number, 1,
        "the key was made for Wang already; a new card of his needs no new key"
    );
    assert!(
        service
            .cards(&account)
            .await
            .unwrap()
            .iter()
            .any(|card| card.id == first && card.state == CardState::Over),
        "the old card is left"
    );
}

#[tokio::test]
async fn a_giver_without_money_leaves_the_old_card_gone_and_says_so() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let first = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &first).await.unwrap();
    let second = service.offer(&account, "li", 2_000_000);
    service.has_money("li", false);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&first, WANG, 1_000_000)),
        None,
        None,
    )
    .await;
    let storage = world(store, service.clone(), files);

    let refused = storage.accept(agent, LI, &second, true).await.unwrap_err();
    let StorageError::CardRefused { reason, now } = refused else {
        panic!("the refusal says the code: {refused:?}");
    };
    assert_eq!(reason, "sponsor_unfunded");
    assert_eq!(
        now.state,
        CardStanding::Waiting,
        "no card pays; the offer of the giver without money is still there"
    );
    assert_eq!(now.account, Some(account.clone()));
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.wanted_card, None);
    assert!(
        service
            .cards(&account)
            .await
            .unwrap()
            .iter()
            .any(|card| card.id == first && card.state == CardState::Over),
        "the old card was left before the new one was asked for"
    );
}

#[tokio::test]
async fn a_card_that_hands_back_or_a_card_of_the_same_owner_stays() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let first = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &first).await.unwrap();
    let second = service.offer(&account, "li", 2_000_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&first, WANG, 1_000_000)),
        None,
        None,
    )
    .await;
    let storage = world(store, service.clone(), files);

    service.hand_back(&first);
    let told = storage.accept(agent, LI, &second, true).await.unwrap();
    assert_eq!(told.state, CardStanding::Active);
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(row.card_id.as_deref(), Some(second.as_str()));
    assert_eq!(
        service
            .cards(&account)
            .await
            .unwrap()
            .iter()
            .find(|card| card.id == second)
            .unwrap()
            .state,
        CardState::Active,
        "a card handing back is left, the offer is taken"
    );
}

#[tokio::test]
async fn two_owners_do_not_accept_at_the_same_time() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    let li = service.offer(&account, "li", 1_000_000);
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    let storage = world(store.clone(), service.clone(), files);

    let held = store.take_turn(agent, 60).await.unwrap().unwrap();
    assert_eq!(
        storage.accept(agent, LI, &li, true).await.unwrap_err(),
        StorageError::Busy
    );
    store.end_turn(agent, &held.id).await.unwrap();
    let done = storage.accept(agent, WANG, &wang, true).await.unwrap();
    assert_eq!(done.state, CardStanding::Active);
    let row = storage_row_of(&storage, agent).await;
    assert_eq!(
        row.card_owner,
        Some(WANG),
        "the one who held the turn takes it"
    );
}

async fn storage_row_of(storage: &AccountStorage, agent: SealId) -> StorageRow {
    let store = &storage.store;
    store.get(agent).await.unwrap().unwrap()
}
