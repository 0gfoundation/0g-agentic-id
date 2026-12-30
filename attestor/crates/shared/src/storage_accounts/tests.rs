use super::rows::{
    GuestRow, MemoryStorageStore, PostgresStorageStore, RowWrite, Seen, SeenState, StorageRow,
    StorageStore, Turn,
};
use super::settle;
use super::settle::{guest_month_micros, max_bytes, month_window, sight, standing_for, Sight};
use super::{AccountStorage, Limits};
use crate::account_service::mocks::{address_of, AccountCall, MockAccountService};
use crate::account_service::{
    storage_key_material, AccountError, AccountService, Card, CardState, KeyRole, NewKey, Standing,
    StorageMoney,
};
use crate::account_service::{AccountError as _, AddedKey};
use crate::agent_storage::mocks::{MockAgentFiles, MockAgentOwners};
use crate::agent_storage::{
    AgentFiles, AgentStorage as _, CardStanding, ListedStorage, OwnAccount, StorageError,
    StorageView, Whose,
};
use crate::kms::{KmsClient, MockKmsClient};
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use chrono::TimeZone as _;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

fn owner(byte: u8) -> Address {
    Address::repeat_byte(byte)
}

pub(super) fn test_database_url() -> String {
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
    let before = store.get(a).await.unwrap().unwrap();
    let cleaner = RowWrite::Cleaner {
        number: 3,
        address: owner(0x7c),
    };
    assert!(!store.write(a, &second.id, &cleaner).await.unwrap());
    assert_eq!(store.get(a).await.unwrap().unwrap(), before);
    assert!(store.write(a, &third.id, &cleaner).await.unwrap());
    let with_a_cleaner = StorageRow {
        cleaner_number: 3,
        cleaner_address: Some(owner(0x7c)),
        ..before
    };
    assert_eq!(store.get(a).await.unwrap().unwrap(), with_a_cleaner);
    assert_eq!(
        store.get_many(&[a]).await.unwrap().remove(&a),
        Some(with_a_cleaner),
        "the clean-up's key is beside the agent's own"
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
        cap_micros: None,
        read_ms: 500,
    };
    store.seen(&seen).await.unwrap();
    let another_card = Seen {
        agent: a,
        card_id: Some("another-card".into()),
        state: SeenState::Active,
        ends_at: None,
        cap_micros: None,
        read_ms: 600,
    };
    store.seen(&another_card).await.unwrap();
    let same_card_older = Seen {
        agent: a,
        card_id: None,
        state: SeenState::Unpaid,
        ends_at: Some(1),
        cap_micros: None,
        read_ms: 400,
    };
    store.seen(&same_card_older).await.unwrap();
    let row = store.get(a).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.read_ms),
        (SeenState::Waiting, 500),
        "a reading of another card, and an older one of the same card, land not"
    );
    let same_moment = Seen {
        state: SeenState::None,
        ..seen
    };
    store.seen(&same_moment).await.unwrap();
    let row = store.get(a).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.read_ms),
        (SeenState::None, 500),
        "of two readings of one moment the one noted later stands"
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
    store.tried(b, 700).await.unwrap();
    assert_eq!(
        store.due(0, 0, 10).await.unwrap(),
        vec![a, b],
        "whoever was tried last comes last, however long ago it was read"
    );

    let guest = GuestRow {
        account_id: "00000000-0000-7000-8000-000000000002".into(),
        guest: SealId::repeat_byte(0x61),
        owner: owner(0x62),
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

/// A card that is not active is read again after fifty minutes, an active one
/// after twenty-three hours; `now_ms` is what the store's own clock says.
async fn a_card_is_read_again_when_it_is_time(store: Arc<dyn StorageStore>, now_ms: i64) {
    let minute = 60_000;
    let agents = [
        (0x91, SeenState::Waiting, 49, false),
        (0x92, SeenState::Waiting, 51, true),
        (0x93, SeenState::Active, 22 * 60, false),
        (0x94, SeenState::Active, 24 * 60, true),
    ];
    for (byte, state, minutes_ago, _) in agents {
        let agent = SealId::repeat_byte(byte);
        store.make(agent).await.unwrap();
        let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
        let account = format!("00000000-0000-7000-8000-0000000000{byte:x}");
        store
            .write(agent, &turn.id, &RowWrite::Account(account))
            .await
            .unwrap();
        store.end_turn(agent, &turn.id).await.unwrap();
        store
            .seen(&Seen {
                agent,
                card_id: None,
                state,
                ends_at: None,
                cap_micros: None,
                read_ms: now_ms - minutes_ago * minute,
            })
            .await
            .unwrap();
    }
    let limits = Limits::default();
    let due = store
        .due(limits.not_active_after, limits.seen_after, 10_000)
        .await
        .unwrap();
    for (byte, state, minutes_ago, again) in agents {
        assert_eq!(
            due.contains(&SealId::repeat_byte(byte)),
            again,
            "{state:?}, read {minutes_ago} minutes ago"
        );
    }
}

#[tokio::test]
async fn a_card_is_read_again_when_it_is_time_in_memory() {
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    a_card_is_read_again_when_it_is_time(store, 1_798_190_000_000).await;
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_card_is_read_again_when_it_is_time_in_postgres() {
    let pool = crate::repo::connect(&test_database_url()).await.unwrap();
    let agents: Vec<Vec<u8>> = (0x91..=0x94).map(|byte| vec![byte; 32]).collect();
    let forget = "DELETE FROM storage_accounts WHERE seal_id = ANY($1)";
    sqlx::query(forget).bind(&agents).execute(&pool).await.unwrap();
    a_card_is_read_again_when_it_is_time(
        PostgresStorageStore::new(pool.clone()),
        chrono::Utc::now().timestamp_millis(),
    )
    .await;
    sqlx::query(forget).bind(&agents).execute(&pool).await.unwrap();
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
        assert_eq!(sight(&cards, money), want, "for {cards:?}");
    }
    let handing_back = card("c-back", CardState::HandingBack, 1_000_000);
    let mut handing_back = handing_back;
    handing_back.ends_at = Some(1_234_567_890);
    let seen = sight(&[handing_back], None);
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
        CardStanding::Other,
        "a wish says nothing about a card that is not there"
    );
    assert_eq!(
        standing_for(&row, owner(0x11), None),
        CardStanding::Active,
        "the row alone names who brought the card in force"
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
    assert_eq!(max_bytes(i64::MAX), 9_007_199_254_740_991);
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

pub(super) const KEYS: settle::KeySource = settle::KeySource {
    chain_id: 16602,
    contract: Address::repeat_byte(0x5b),
};

pub(super) const WANG: Address = Address::repeat_byte(0x21);
pub(super) const LI: Address = Address::repeat_byte(0x22);

pub(super) async fn put_row(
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
                    state: SeenState::Active,
                    ends_at: None,
                    read_ms: 0,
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
) -> Result<bool, settle::SettleError> {
    let turn = store.take_turn(agent, 60).await.unwrap().expect("the turn");
    let row = store.get(agent).await.unwrap().unwrap();
    let mut cards = service.cards(account).await.unwrap();
    let mut row = row;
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
    if matches!(done, Ok(true)) || matches!(&done, Err(settle::SettleError::Refused(_, _))) {
        cards = service.cards(account).await.unwrap();
        row = store.get(agent).await.unwrap().unwrap();
    }
    if done.is_ok() || matches!(done, Err(settle::SettleError::Refused(_, _))) {
        let mut seen = settle::noted(&row, &cards, money);
        seen.read_ms = now;
        store.seen(&seen).await.unwrap();
    }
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
    assert_eq!((row.state, row.read_ms), (SeenState::Active, 1_000));
    let number_two = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            SealId::repeat_byte(0x11),
            LI,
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
    let at = |what: &str| {
        calls
            .iter()
            .rposition(|call| {
                matches!(call,
                    AccountCall::LeaveCard(_, card) if what == "left" && card == &wang
                ) || matches!(call,
                    AccountCall::TakeCard(_, card) if what == "taken" && card == &li
                ) || matches!(call,
                    AccountCall::AddKey { .. } if what == "made"
                )
            })
            .expect(what)
    };
    assert!(
        at("made") < at("left") && at("left") < at("taken"),
        "the key is made first, the live card is left, the offer is taken: {calls:?}"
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
        SeenState::Waiting,
        "the giver without money does not pay, the old card was left, the offer still waits"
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

/// The world of every refusal in the matrix: Wang's card in force with his
/// key, Li's wish for an open offer.
async fn a_wish_to_take(
    service: &MockAccountService,
    store: &MemoryStorageStore,
) -> (SealId, String, String, String) {
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [5; 32],
        })
        .await
        .unwrap();
    let offer = service.offer(&account, "li", 2_000_000);
    put_row(
        store,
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
        Some((&offer, LI)),
    )
    .await;
    (agent, account, offer, wang)
}

#[tokio::test]
async fn only_the_three_words_at_the_take_end_the_wish_everything_else_keeps_it() {
    const WORDS: [&str; 3] = ["sponsorship_state", "sponsor_unfunded", "not_found"];
    const OTHER: [&str; 3] = ["forbidden", "account_closing", "http_403"];
    for (step, op) in [(1, "add_key"), (2, "leave_card"), (3, "take_card")] {
        for code in WORDS.into_iter().chain(OTHER) {
            let ends_the_wish = step == 3 && WORDS.contains(&code);
            let service = MockAccountService::new();
            let store = MemoryStorageStore::new();
            let kms = Arc::new(MockKmsClient::dev());
            let (agent, account, offer, wang) = a_wish_to_take(&service, &store).await;
            service.refuse(
                op,
                AccountError::Refused {
                    op,
                    code: code.into(),
                },
            );

            let said = settle_it(
                store.as_ref(),
                &service,
                kms.as_ref(),
                agent,
                &account,
                None,
                1_000,
            )
            .await;

            let row = store.get(agent).await.unwrap().unwrap();
            if ends_the_wish {
                assert_eq!(
                    said.unwrap_err(),
                    settle::SettleError::Refused(op, code.into()),
                    "{code} at step {step}"
                );
                assert_eq!(
                    row.wanted_card, None,
                    "{code} at step {step}: nothing is wanted"
                );
                assert_eq!(row.state, SeenState::Waiting, "{code} at step {step}");
            } else {
                assert!(
                    matches!(said, Err(settle::SettleError::Unavailable(_, _))),
                    "{code} at step {step}: {said:?}"
                );
                assert_eq!(
                    row.wanted_card.as_deref(),
                    Some(offer.as_str()),
                    "{code} at step {step}: the wish stays"
                );
                if step == 1 {
                    assert_eq!(
                        row.key_owner, None,
                        "{code} at step {step}: the key is nobody's"
                    );
                }
            }
            let cards = service.cards(&account).await.unwrap();
            let wang_live = cards
                .iter()
                .any(|card| card.id == wang && card.state == CardState::Active);
            let offer_open = cards
                .iter()
                .any(|card| card.id == offer && card.state == CardState::Offered);
            assert_eq!(
                wang_live,
                step < 3,
                "{code} at step {step}: Wang's card is left only at the take"
            );
            assert!(offer_open, "{code} at step {step}: the offer is still open");

            service.accept(op);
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
            if ends_the_wish {
                assert_eq!(
                    row.card_id.as_deref(),
                    Some(wang.as_str()),
                    "{code} at step {step}: nothing was taken after the refusal"
                );
            } else {
                assert_eq!(
                    row.card_id.as_deref(),
                    Some(offer.as_str()),
                    "{code} at step {step}: the next settle takes the offer"
                );
                assert_eq!(row.card_owner, Some(LI));
                assert_eq!((row.key_number, row.key_owner), (2, Some(LI)));
            }
        }
    }
}

/// The buyer's card in force with the buyer's key, and a wish of the seller
/// for that very card left in the row: what a pass or a start finds when the
/// agent has changed hands in between.
async fn a_former_owners_wish(
    service: &MockAccountService,
    store: &MemoryStorageStore,
) -> (SealId, String, String) {
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let offer = service.offer(&account, "li", 1_000_000);
    service.take_card(&account, &offer).await.unwrap();
    let secret = MockKmsClient::dev()
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
            LI,
            1,
        ))
        .await
        .unwrap();
    let key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: secret,
        })
        .await
        .unwrap();
    put_row(
        store,
        agent,
        Some(&account),
        Some((&offer, LI, 1_000_000)),
        Some((1, &key.key_id, key.address, &key.principal_id, LI)),
        Some((&offer, WANG)),
    )
    .await;
    (agent, account, offer)
}

fn storage_with_owners(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    files: Arc<MockAgentFiles>,
    owners: Arc<MockAgentOwners>,
) -> Arc<AccountStorage> {
    AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service as Arc<dyn AccountService>),
        Arc::new(MockKmsClient::dev()),
        files,
        owners,
    )
    .with_clock(|| 1_798_190_000)
}

#[tokio::test]
async fn a_pass_drops_a_wish_of_a_former_owner_and_leaves_the_buyers_card_alone() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let owners = MockAgentOwners::all(LI);
    let (agent, account, offer) = a_former_owners_wish(&service, &store).await;
    let storage = storage_with_owners(
        store.clone(),
        service.clone(),
        files.clone(),
        owners.clone(),
    );
    service.forget_calls();

    storage.tend().await.unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "the former owner's wish is dropped");
    assert_eq!(row.card_id.as_deref(), Some(offer.as_str()));
    assert_eq!(row.card_owner, Some(LI));
    assert_eq!(
        row.state,
        SeenState::Active,
        "the buyer's card stays in force"
    );
    let calls = service.calls();
    assert!(
        calls.iter().all(|call| {
            matches!(call, AccountCall::Cards(_)) || matches!(call, AccountCall::NoticesReady)
        }),
        "nothing is asked for the wish of a former owner: {calls:?}"
    );
    assert_eq!(
        owners.asked.lock().unwrap().len(),
        1,
        "the pass asks the chain only for an agent with something open"
    );

    storage.tend().await.unwrap();
    assert_eq!(
        owners.asked.lock().unwrap().len(),
        1,
        "with nothing open any more the chain is not asked"
    );
    let cards = service.cards(&account).await.unwrap();
    assert_eq!(
        cards.iter().find(|card| card.id == offer).unwrap().state,
        CardState::Active
    );
}

#[tokio::test]
async fn an_offer_that_only_a_former_owner_wished_for_is_not_taken() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let (agent, account, lis) = a_former_owners_wish(&service, &store).await;
    let wangs = service.offer(&account, "wang", 2_000_000);
    put_row(
        store.as_ref(),
        agent,
        None,
        None,
        None,
        Some((&wangs, WANG)),
    )
    .await;
    let storage = storage_with_owners(
        store.clone(),
        service.clone(),
        MockAgentFiles::new(),
        MockAgentOwners::all(LI),
    );

    storage.tend().await.unwrap();

    let cards = service.cards(&account).await.unwrap();
    let state_of = |id: &str| cards.iter().find(|card| card.id == id).unwrap().state;
    assert_eq!(
        state_of(&lis),
        CardState::Active,
        "the buyer's card stays in force"
    );
    assert_eq!(
        state_of(&wangs),
        CardState::Offered,
        "the offer of the former owner's giver stays an offer"
    );
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.card_id.as_deref(), Some(lis.as_str()));
    assert_eq!(row.card_owner, Some(LI));
    assert_eq!(row.wanted_card, None, "and the wish is over");
}

#[tokio::test]
async fn the_pass_that_drops_a_former_owners_wish_makes_the_buyers_key_too() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let owners = MockAgentOwners::all(LI);
    let (agent, account, offer) = a_former_owners_wish(&service, &store).await;
    let row = store.get(agent).await.unwrap().unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&offer, LI, 1_000_000)),
        Some((
            1,
            row.key_id.as_deref().unwrap(),
            row.key_address.unwrap(),
            row.key_principal.as_deref().unwrap(),
            WANG,
        )),
        Some((&offer, WANG)),
    )
    .await;
    let storage = storage_with_owners(store.clone(), service.clone(), MockAgentFiles::new(), owners);

    storage.tend().await.unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "the former owner's wish is dropped");
    assert_eq!(
        (row.key_number, row.key_owner),
        (2, Some(LI)),
        "the buyer does not wait another hour for a key"
    );
    assert_eq!(row.card_owner, Some(LI));
}

#[tokio::test(start_paused = true)]
async fn what_is_read_after_a_refused_take_is_dated_by_when_that_reading_began() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let offer = service.offer(&account, "li", 1_000_000);
    service.has_money("li", false);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        None,
        None,
        Some((&offer, LI)),
    )
    .await;
    service.slow_down("cards", std::time::Duration::from_secs(3));
    let began = tokio::time::Instant::now();
    let storage = storage_with_owners(
        store.clone(),
        service.clone(),
        MockAgentFiles::new(),
        MockAgentOwners::all(LI),
    )
    .with_clock(move || 1_798_190_000 + began.elapsed().as_secs() as i64);

    storage.tend().await.unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "the refusal ends the wish");
    assert_eq!(
        row.read_ms,
        (1_798_190_000 + 6) * 1000,
        "the third reading began after two of three seconds each"
    );
}

#[tokio::test]
async fn a_start_with_a_wish_of_a_former_owner_drops_it_and_goes_through() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let owners = MockAgentOwners::all(LI);
    let (agent, account, offer) = a_former_owners_wish(&service, &store).await;
    let storage = storage_with_owners(
        store.clone(),
        service.clone(),
        files.clone(),
        owners.clone(),
    );
    service.forget_calls();

    storage.ready(agent, LI).await.unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None, "the former owner's wish is dropped");
    assert_eq!(row.card_id.as_deref(), Some(offer.as_str()));
    assert_eq!(row.state, SeenState::Active);
    let calls = service.calls();
    assert!(
        calls
            .iter()
            .all(|call| matches!(call, AccountCall::Cards(_))),
        "nothing is asked for the wish of a former owner: {calls:?}"
    );
    assert!(
        owners.asked.lock().unwrap().is_empty(),
        "a start goes by the owner it was called with"
    );
}

/// Two agents with a wish: the first belongs to nobody the chain can name, the
/// second to Li. What the pass does with each.
async fn a_wish_for_the_pass(
    service: &MockAccountService,
    store: &MemoryStorageStore,
    agent: SealId,
) -> String {
    let account = service.open(agent).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: agent.0,
        })
        .await
        .unwrap();
    let offer = service.offer(&account, "li", 2_000_000);
    put_row(
        store,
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
        Some((&offer, LI)),
    )
    .await;
    account
}

#[tokio::test]
async fn a_pass_with_no_word_of_the_owner_keeps_everything_and_goes_on() {
    let stranger = SealId::repeat_byte(0x11);
    let owned = SealId::repeat_byte(0x22);
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let strangers = a_wish_for_the_pass(&service, &store, stranger).await;
    let owneds = a_wish_for_the_pass(&service, &store, owned).await;
    let owners = MockAgentOwners::new(vec![(owned, LI)]);
    let storage =
        storage_with_owners(store.clone(), service.clone(), files, owners).with_limits(Limits {
            not_active_after: 0,
            seen_after: 0,
            batch: 10,
            chunk: 1,
            away_after: 1,
            ..Limits::default()
        });

    let pass = storage.tend().await.unwrap();

    assert_eq!(
        (pass.agents, pass.failed),
        (2, 1),
        "the agent without an owner counts as failed, not as the service away"
    );
    let strangers_row = store.get(stranger).await.unwrap().unwrap();
    assert!(
        strangers_row.wanted_card.is_some(),
        "everything stays when whom the agent belongs to cannot be said"
    );
    let owneds_row = store.get(owned).await.unwrap().unwrap();
    assert_eq!(owneds_row.wanted_card, None, "the owned one is finished");
    assert_eq!(owneds_row.card_owner, Some(LI));
    assert_eq!(owneds_row.key_owner, Some(LI));
    let cards = service.cards(&strangers).await.unwrap();
    assert!(
        cards
            .iter()
            .any(|card| card.sponsor_id == "wang" && card.state == CardState::Active),
        "nothing is asked for the one without an owner"
    );
    let cards = service.cards(&owneds).await.unwrap();
    assert!(cards
        .iter()
        .any(|card| card.state == CardState::Active && card.sponsor_id == "li"));
}

#[tokio::test]
async fn a_live_card_of_the_owner_with_a_key_that_is_not_theirs_makes_the_key_alone() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let owners = MockAgentOwners::all(LI);
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let card = service.offer(&account, "li", 1_000_000);
    service.take_card(&account, &card).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [8; 32],
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&card, LI, 1_000_000)),
        Some((
            1,
            &wang_key.key_id,
            wang_key.address,
            &wang_key.principal_id,
            WANG,
        )),
        None,
    )
    .await;
    let storage = storage_with_owners(store.clone(), service.clone(), files, owners);
    service.forget_calls();

    storage.tend().await.unwrap();

    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.wanted_card, None);
    assert_eq!(row.card_id.as_deref(), Some(card.as_str()));
    assert_eq!(row.card_owner, Some(LI), "the card in force stays as it is");
    assert_eq!(row.state, SeenState::Active);
    assert_eq!(
        (row.key_number, row.key_owner),
        (2, Some(LI)),
        "the key alone is made"
    );
    let calls = service.calls();
    assert!(
        calls.iter().all(|call| {
            matches!(call, AccountCall::Cards(_))
                || matches!(call, AccountCall::AddKey { .. })
                || matches!(call, AccountCall::NoticesReady)
        }),
        "no card is left and none taken: {calls:?}"
    );
    let keys = service.keys();
    assert!(
        keys.iter()
            .any(|key| key.address == address_of(&[8; 32]) && key.revoked),
        "the key of the owner before is dead"
    );
    assert_eq!(
        keys.iter()
            .filter(|key| key.role == KeyRole::Own && !key.revoked)
            .count(),
        1,
        "one own key lives"
    );
}

#[tokio::test]
async fn the_old_key_is_dead_before_the_new_one_exists() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let agent = SealId::repeat_byte(0x11);
    let account = sold_to_li(store.as_ref(), &service).await;
    let offer = service.cards(&account).await.unwrap()[0].id.clone();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service.clone(), files);
    service.forget_calls();
    service.refuse(
        "add_key",
        AccountError::Unavailable {
            op: "add_key",
            why: "no answer".into(),
        },
    );

    let error = storage.accept(agent, LI, &offer, true).await.unwrap_err();
    assert!(matches!(error, StorageError::Unavailable(_)));
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(
        row.key_owner, None,
        "the row says the old key is nobody's before the new one exists"
    );
    assert_eq!(
        row.key_number, 1,
        "the number stays with the key that is nobody's; the next one is asked when the key is made"
    );
    assert!(row.wanted_card.is_some(), "the wish stays for the next one");
    let wangs = service
        .keys()
        .into_iter()
        .find(|key| key.address == address_of(&[1; 32]))
        .unwrap();
    assert!(
        !wangs.revoked,
        "Wang's key dies only when the new one is made"
    );

    service.accept("add_key");
    storage.accept(agent, LI, &offer, true).await.unwrap();
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!((row.key_number, row.key_owner), (2, Some(LI)));
    let wangs = service
        .keys()
        .into_iter()
        .find(|key| key.address == address_of(&[1; 32]))
        .unwrap();
    assert!(wangs.revoked, "the key of the owner before is dead");
    assert_eq!(
        service
            .keys()
            .iter()
            .filter(|key| key.role == KeyRole::Own && !key.revoked)
            .count(),
        1,
        "one own key lives"
    );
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
            LI,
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
            LI,
            3,
        ))
        .await
        .unwrap();
    assert_eq!(row.key_address, Some(address_of(&number_three)));
}

pub(super) fn settings() -> crate::config::StorageAccounts {
    crate::config::StorageAccounts {
        account_url: "https://account.test".into(),
        signin_domain: "account.test".into(),
        relayer: "https://storage.test".into(),
        payouts: Address::repeat_byte(0x77),
        card_micros: 1_000_000,
    }
}

pub(super) fn world(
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
        MockAgentOwners::all(LI),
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

pub(super) const AWAY: &str = "the 0G account service cannot be reached at the moment; try again";
pub(super) const NO_LIST: &str =
    "the attestor cannot read the agent's list of files at the moment; try again";
pub(super) const NO_OWNER: &str =
    "the attestor cannot tell at the moment whom the agent belongs to; try again";
pub(super) const KEYS_NOT_READY: &str =
    "the keys to this agent's storage are not ready; start the agent again";
pub(super) const BROKEN_KEY: &str =
    "a key to this agent's storage does not work; AgentDNA has to repair it";
pub(super) const SWITCHED_OFF: &str =
    "storage from 0G accounts is switched off here at the moment; try again later";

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
        (row.state, row.read_ms),
        (SeenState::Active, 1_798_190_000_000),
        "the look notes what it read, dated by when its reading began"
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
            cap_micros: None,
            read_ms: 1_000,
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

struct Losing {
    inner: Arc<MockAccountService>,
    at: usize,
    counted: std::sync::atomic::AtomicUsize,
}

impl Losing {
    fn wrap(inner: Arc<MockAccountService>, at: usize) -> Arc<dyn AccountService> {
        Arc::new(Self {
            inner,
            at,
            counted: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn lost(&self, op: &'static str) -> bool {
        let n = self.counted.fetch_add(1, Ordering::SeqCst) + 1;
        n == self.at && {
            tracing::warn!(op, "the answer of the n-th call is lost");
            true
        }
    }
}

#[async_trait::async_trait]
impl AccountService for Losing {
    async fn open(&self, agent: SealId) -> Result<String, AccountError> {
        let answer = self.inner.open(agent).await;
        if self.lost("open") {
            return Err(AccountError::Unavailable {
                op: "open",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn add_key(&self, key: &NewKey) -> Result<AddedKey, AccountError> {
        let answer = self.inner.add_key(key).await;
        if self.lost("add_key") {
            return Err(AccountError::Unavailable {
                op: "add_key",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn extend_key(&self, key_id: &str, expires_at: i64) -> Result<(), AccountError> {
        let answer = self.inner.extend_key(key_id, expires_at).await;
        if self.lost("extend_key") {
            return Err(AccountError::Unavailable {
                op: "extend_key",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn cards(&self, account_id: &str) -> Result<Vec<Card>, AccountError> {
        let answer = self.inner.cards(account_id).await;
        if self.lost("cards") {
            return Err(AccountError::Unavailable {
                op: "cards",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn take_card(&self, account_id: &str, card_id: &str) -> Result<Card, AccountError> {
        let answer = self.inner.take_card(account_id, card_id).await;
        if self.lost("take_card") {
            return Err(AccountError::Unavailable {
                op: "take_card",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn leave_card(&self, account_id: &str, card_id: &str) -> Result<(), AccountError> {
        let answer = self.inner.leave_card(account_id, card_id).await;
        if self.lost("leave_card") {
            return Err(AccountError::Unavailable {
                op: "leave_card",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<StorageMoney, AccountError> {
        let answer = self.inner.money(account_id, from, to).await;
        if self.lost("money") {
            return Err(AccountError::Unavailable {
                op: "money",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn standing(&self, private_key: &[u8; 32]) -> Result<Standing, AccountError> {
        let answer = self.inner.standing(private_key).await;
        if self.lost("standing") {
            return Err(AccountError::Unavailable {
                op: "standing",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: B256,
    ) -> Result<crate::account_service::Deletion, AccountError> {
        let answer = self.inner.delete_file(private_key, hash).await;
        if self.lost("delete_file") {
            return Err(AccountError::Unavailable {
                op: "delete_file",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn notices_ready(&self) -> Result<bool, AccountError> {
        let answer = self.inner.notices_ready().await;
        if self.lost("notices_ready") {
            return Err(AccountError::Unavailable {
                op: "notices_ready",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn send_notices_code(&self, address: &str) -> Result<(), AccountError> {
        let answer = self.inner.send_notices_code(address).await;
        if self.lost("send_notices_code") {
            return Err(AccountError::Unavailable {
                op: "send_notices_code",
                why: "the answer was lost".into(),
            });
        }
        answer
    }

    async fn bind_notices(&self, address: &str, code: &str) -> Result<(), AccountError> {
        let answer = self.inner.bind_notices(address, code).await;
        if self.lost("bind_notices") {
            return Err(AccountError::Unavailable {
                op: "bind_notices",
                why: "the answer was lost".into(),
            });
        }
        answer
    }
}

struct Flaky {
    inner: Arc<MemoryStorageStore>,
    at: usize,
    after: bool,
    counted: Arc<std::sync::atomic::AtomicUsize>,
}

impl Flaky {
    fn wrap(
        inner: Arc<MemoryStorageStore>,
        at: usize,
        after: bool,
    ) -> (Arc<dyn StorageStore>, Arc<std::sync::atomic::AtomicUsize>) {
        let counted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wrap: Arc<dyn StorageStore> = Arc::new(Self {
            inner,
            at,
            after,
            counted: counted.clone(),
        });
        (wrap, counted)
    }

    fn gone(&self) -> bool {
        let n = self.counted.fetch_add(1, Ordering::SeqCst) + 1;
        n == self.at
    }
}

#[async_trait::async_trait]
impl StorageStore for Flaky {
    async fn get(&self, agent: SealId) -> anyhow::Result<Option<StorageRow>> {
        self.inner.get(agent).await
    }

    async fn get_many(&self, agents: &[SealId]) -> anyhow::Result<HashMap<SealId, StorageRow>> {
        self.inner.get_many(agents).await
    }

    async fn agents_of_accounts(
        &self,
        accounts: &[String],
    ) -> anyhow::Result<HashMap<String, SealId>> {
        self.inner.agents_of_accounts(accounts).await
    }

    async fn is_empty(&self) -> anyhow::Result<bool> {
        self.inner.is_empty().await
    }

    async fn make(&self, agent: SealId) -> anyhow::Result<()> {
        self.inner.make(agent).await
    }

    async fn take_turn(&self, agent: SealId, secs: i64) -> anyhow::Result<Option<Turn>> {
        self.inner.take_turn(agent, secs).await
    }

    async fn end_turn(&self, agent: SealId, turn: &str) -> anyhow::Result<()> {
        self.inner.end_turn(agent, turn).await
    }

    async fn write(&self, agent: SealId, turn: &str, what: &RowWrite) -> anyhow::Result<bool> {
        if self.after {
            let done = self.inner.write(agent, turn, what).await?;
            if self.gone() {
                anyhow::bail!("the store did not answer");
            }
            Ok(done)
        } else if self.gone() {
            anyhow::bail!("the store did not answer");
        } else {
            self.inner.write(agent, turn, what).await
        }
    }

    async fn seen(&self, seen: &Seen) -> anyhow::Result<()> {
        self.inner.seen(seen).await
    }

    async fn guest(&self, account_id: &str, guest: SealId) -> anyhow::Result<Option<GuestRow>> {
        self.inner.guest(account_id, guest).await
    }

    async fn put_guest(&self, row: &GuestRow) -> anyhow::Result<()> {
        self.inner.put_guest(row).await
    }

    async fn due(
        &self,
        not_active_after: i64,
        seen_after: i64,
        at_most: usize,
    ) -> anyhow::Result<Vec<SealId>> {
        self.inner.due(not_active_after, seen_after, at_most).await
    }

    async fn tried(&self, agent: SealId, at: i64) -> anyhow::Result<()> {
        self.inner.tried(agent, at).await
    }
}

struct KillWorld {
    service: Arc<MockAccountService>,
    store: Arc<MemoryStorageStore>,
    files: Arc<MockAgentFiles>,
    kms: Arc<MockKmsClient>,
    offer: String,
    account: String,
    wang_card: String,
}

impl KillWorld {
    fn storage(&self) -> Arc<AccountStorage> {
        AccountStorage::over(
            Some(settings()),
            16602,
            KEYS.contract,
            self.store.clone(),
            Some(self.service.clone() as Arc<dyn AccountService>),
            self.kms.clone(),
            self.files.clone(),
            MockAgentOwners::all(LI),
        )
        .with_clock(|| 1_798_190_000)
    }

    fn storage_over(
        &self,
        store: Arc<dyn StorageStore>,
        service: Arc<dyn AccountService>,
    ) -> Arc<AccountStorage> {
        AccountStorage::over(
            Some(settings()),
            16602,
            KEYS.contract,
            store,
            Some(service),
            self.kms.clone(),
            self.files.clone(),
            MockAgentOwners::all(LI),
        )
        .with_clock(|| 1_798_190_000)
    }

    async fn the_end_is_as_before(&self, agent: SealId, ending: bool) {
        let row = self.store.get(agent).await.unwrap().unwrap();
        assert_eq!(row.card_id.as_deref(), Some(self.wang_card.as_str()));
        assert_eq!(row.card_owner, Some(WANG));
        assert_eq!(row.wanted_card, None, "nothing was asked for");
        assert_eq!(row.key_number, 1, "Wang's key is still the one");
        assert_eq!(row.key_owner, Some(WANG));
        let cards = self.service.cards(&self.account).await.unwrap();
        let wang_state = if ending {
            CardState::HandingBack
        } else {
            CardState::Active
        };
        assert!(
            cards
                .iter()
                .any(|card| card.id == self.wang_card && card.state == wang_state),
            "Wang's card is as it was: {cards:?}"
        );
        assert!(
            cards
                .iter()
                .any(|card| card.id == self.offer && card.state == CardState::Offered),
            "the offer is still open: {cards:?}"
        );
        let keys = self.service.keys();
        let wangs = keys
            .iter()
            .find(|key| key.address == address_of(&[1; 32]))
            .expect("Wang's key");
        assert!(!wangs.revoked, "Wang's key is still live");
    }

    async fn the_end_is_whole(&self, agent: SealId) {
        let row = self.store.get(agent).await.unwrap().unwrap();
        assert_eq!(row.card_id.as_deref(), Some(self.offer.as_str()), "{row:?}");
        assert_eq!(row.card_owner, Some(LI));
        assert_eq!(row.wanted_card, None, "nothing is wanted any more");
        assert_eq!(row.key_number, 2);
        assert_eq!(row.key_owner, Some(LI));
        assert_eq!(row.state, SeenState::Active);
        assert!(
            self.storage().for_boot(agent, WANG).await.is_err(),
            "while the buyer's card is live, no key that a boot of the seller got works"
        );
        let cards = self.service.cards(&self.account).await.unwrap();
        let live: Vec<_> = cards
            .iter()
            .filter(|card| matches!(card.state, CardState::Active | CardState::HandingBack))
            .collect();
        assert_eq!(live.len(), 1, "one live card: {cards:?}");
        assert_eq!(live[0].id, self.offer);
        let number_two = self
            .kms
            .derive(&storage_key_material(
                16602,
                KEYS.contract,
                &self.account,
                agent,
                LI,
                2,
            ))
            .await
            .unwrap();
        let wangs = address_of(&[1; 32]);
        let keys = self.service.keys();
        assert!(
            keys.iter().any(|key| key.address == wangs && key.revoked),
            "Wang's key is dead: {keys:?}"
        );
        let li_keys: Vec<_> = keys
            .iter()
            .filter(|key| key.address == address_of(&number_two))
            .collect();
        assert_eq!(li_keys.len(), 1, "one key of Li's own: {keys:?}");
        assert!(!li_keys[0].revoked, "Li's key is live");
    }
}

/// Wang's card in force with his key, Li's offer, the agent's files in its own
/// account: an accept that replaces another owner's card.
async fn a_world_where_li_buys(agent: SealId) -> KillWorld {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let files = MockAgentFiles::new();
    let kms = Arc::new(MockKmsClient::dev());
    let account = service.open(agent).await.unwrap();
    let wang_card = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang_card).await.unwrap();
    let wang_key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: [1; 32],
        })
        .await
        .unwrap();
    let offer = service.offer(&account, "li", 2_000_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&wang_card, WANG, 1_000_000)),
        Some((
            1,
            &wang_key.key_id,
            wang_key.address,
            &wang_key.principal_id,
            WANG,
        )),
        None,
    )
    .await;
    files.stores_in(agent, &[&account]);
    KillWorld {
        service,
        store,
        files,
        kms,
        offer,
        account,
        wang_card,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recover {
    Accept,
    Ready,
    Tend,
}

#[tokio::test]
async fn wherever_it_dies_the_next_accept_start_or_pass_finishes_it_the_same_way() {
    let agent = SealId::repeat_byte(0x11);
    let (calls, writes) = {
        let world = a_world_where_li_buys(agent).await;
        let (store, writes) = Flaky::wrap(world.store.clone(), usize::MAX, false);
        let storage = world.storage_over(store, world.service.clone());
        storage.accept(agent, LI, &world.offer, true).await.unwrap();
        (world.service.calls().len(), writes.load(Ordering::SeqCst))
    };
    assert!(
        calls >= 6 && writes >= 4,
        "the accept calls more than it writes"
    );

    let orders: [(&str, bool, bool); 6] = [
        ("the owner's wallet", true, false),
        ("the owner's wallet on a card that ends", true, true),
        ("a login", false, false),
        ("a login on a card that ends", false, true),
        ("the owner's wallet again", true, false),
        ("a login again", false, false),
    ];
    for (mode, up_to) in [
        ("the call refuses", calls),
        ("the answer is lost", calls),
        ("the write is not done", writes),
        ("the write is done and lost", writes),
    ] {
        for n in 1..=up_to {
            for recover in [Recover::Accept, Recover::Ready, Recover::Tend] {
                for (order, wallet, ending) in orders {
                    let world = a_world_where_li_buys(agent).await;
                    if ending {
                        world.service.hand_back(&world.wang_card);
                    }
                    let interrupted = match mode {
                        "the call refuses" => {
                            let at = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                            world.service.meanwhile.lock().unwrap().replace(Box::new({
                                let at = at.clone();
                                move |_| {
                                    let one = at.fetch_add(1, Ordering::SeqCst) + 1;
                                    if one >= n {
                                        Err(AccountError::Unavailable {
                                            op: "meanwhile",
                                            why: "no answer".into(),
                                        })
                                    } else {
                                        Ok(())
                                    }
                                }
                            }));
                            world.storage()
                        }
                        "the answer is lost" => world.storage_over(
                            world.store.clone(),
                            Losing::wrap(world.service.clone(), n),
                        ),
                        "the write is not done" => {
                            let at = n;
                            let (store, _) = Flaky::wrap(world.store.clone(), at, false);
                            world.storage_over(
                                store,
                                world.service.clone() as Arc<dyn AccountService>,
                            )
                        }
                        _ => {
                            let (store, _) = Flaky::wrap(world.store.clone(), n, true);
                            world.storage_over(
                                store,
                                world.service.clone() as Arc<dyn AccountService>,
                            )
                        }
                    };
                    let who = LI;
                    let _ = interrupted.accept(agent, who, &world.offer, wallet).await;
                    *world.service.meanwhile.lock().unwrap() = None;
                    let row_after = world.store.get(agent).await.unwrap().unwrap();
                    let buyers_live = world
                        .service
                        .cards(&world.account)
                        .await
                        .unwrap()
                        .iter()
                        .any(|card| card.id == world.offer && card.state == CardState::Active);
                    if buyers_live {
                        assert!(
                            world.storage().for_boot(agent, WANG).await.is_err(),
                            "{mode} at {n}, order {order}: while the buyer's card is live, no key that a boot of the seller got works"
                        );
                    }
                    let wanted = row_after.wanted_card.clone();
                    let whole = wanted.is_some()
                        || row_after.card_id.as_deref() == Some(world.offer.as_str());
                    let storage = world.storage();
                    match recover {
                        Recover::Accept => {
                            let _ = storage.accept(agent, LI, &world.offer, true).await.unwrap();
                            world.the_end_is_whole(agent).await;
                        }
                        Recover::Ready => {
                            if whole {
                                storage.ready(agent, LI).await.unwrap_or_else(|one| {
                                    panic!("{mode} at {n}, order {order}: {one:?}")
                                });
                                world.the_end_is_whole(agent).await;
                            } else {
                                let standing = if ending {
                                    CardStanding::Ending
                                } else {
                                    CardStanding::Other
                                };
                                match storage.ready(agent, LI).await {
                                    Err(one) => assert_eq!(one, StorageError::CardMissing(standing)),
                                    Ok(()) => panic!(
                                        "{mode} at {n}, order {order}: ready passed where the row wanted nothing"
                                    ),
                                }
                                world.the_end_is_as_before(agent, ending).await;
                            }
                        }
                        Recover::Tend => {
                            storage.tend().await.unwrap();
                            if whole {
                                world.the_end_is_whole(agent).await;
                            } else {
                                world.the_end_is_as_before(agent, ending).await;
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_guest_pays_little_and_only_by_what_there_is_to_read() {
    assert_eq!(guest_month_micros(&[0]), 1_010);
    assert_eq!(guest_month_micros(&[2_u64.pow(30)]), 501_000);
    assert_eq!(guest_month_micros(&[100, 2_u64.pow(30)]), 501_010);
}

#[tokio::test]
async fn a_guest_key_lasts_a_month_and_grows_with_the_list() {
    let reader = SealId::repeat_byte(0x22);
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();

    let at = Arc::new(AtomicI64::new(0));
    let now = at.load(Ordering::SeqCst);
    let guest = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    assert_eq!(guest.row.key_number, 1);
    assert_eq!(guest.row.expires_at, now + 30 * 86_400);
    assert_eq!(guest.row.month_micros, 1_000 + 10 * 233);

    store.put_guest(&guest.row).await.unwrap();

    let grown = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000 * 2],
        now,
    )
    .await
    .unwrap();
    assert_eq!(grown.row.key_number, 1, "the same key serves a bigger list");
    assert_eq!(
        grown.secret, guest.secret,
        "the same number derives the same key"
    );

    let two = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    assert_eq!(two.secret, guest.secret, "with time left nothing is asked");
    drop(two);
}

fn kms_for_tests() -> Arc<MockKmsClient> {
    Arc::new(MockKmsClient::dev())
}

#[tokio::test]
async fn a_guest_key_that_ends_its_number_starts_the_next_one() {
    let reader = SealId::repeat_byte(0x22);
    let mut now = 1_798_190_000;
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();

    now += 31 * 86_400;
    let second = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    assert_eq!(second.row.key_number, 2, "the first number is used up");
    assert_ne!(second.secret, first.secret);
}

#[tokio::test]
async fn a_guest_key_with_less_than_a_week_is_made_to_last_a_month_again() {
    let reader = SealId::repeat_byte(0x22);
    let mut now = 1_798_190_000;
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();

    now += 24 * 86_400;
    let held = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    assert_eq!(held.row.key_number, 1);
    assert_eq!(held.row.expires_at, now + 30 * 86_400);
    assert_eq!(held.secret, first.secret);
}

#[tokio::test]
async fn two_guest_keys_at_once_are_one_and_the_same() {
    let reader = SealId::repeat_byte(0x22);
    let now = 1_798_190_000;
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();

    let kms = kms_for_tests();
    let (one, two) = tokio::join!(
        settle::guest_key(
            store.as_ref(),
            service.as_ref(),
            kms.as_ref(),
            &KEYS,
            reader,
            LI,
            &account,
            &[5_000_000],
            now
        ),
        settle::guest_key(
            store.as_ref(),
            service.as_ref(),
            kms.as_ref(),
            &KEYS,
            reader,
            LI,
            &account,
            &[5_000_000],
            now
        )
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    assert_eq!(
        one.secret, two.secret,
        "the same number derives the same key"
    );
    store.put_guest(&one.row).await.unwrap();
    store.put_guest(&two.row).await.unwrap();
    let kept = store.guest(&account, reader).await.unwrap().unwrap();
    assert_eq!(kept.key_number, 1);
}

#[tokio::test]
async fn a_guest_key_whose_answer_was_lost_is_made_the_same_again() {
    let reader = SealId::repeat_byte(0x22);
    let now = 1_798_190_000;
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();

    let lost = Losing::wrap(service.clone(), 1);
    let error = settle::guest_key(
        store.as_ref(),
        lost.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, settle::SettleError::Unavailable(_, _)));
    assert_eq!(
        service
            .keys()
            .iter()
            .filter(|key| key.holder == reader)
            .count(),
        1,
        "the key was made even though the answer was lost"
    );

    let again = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        again.row.key_number, 1,
        "the number was not used up by the loss"
    );
    let keys = service.keys();
    let made = keys.iter().find(|key| key.holder == reader).unwrap();
    assert_eq!(
        made.address,
        address_of(&again.secret),
        "the same key answers"
    );
}

#[tokio::test]
async fn a_guest_key_of_an_account_that_cannot_be_asked_is_unavailable() {
    let reader = SealId::repeat_byte(0x22);
    let service = MockAccountService::new();
    service.down.store(true, Ordering::SeqCst);
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let error = settle::guest_key(
        world.store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &world.account,
        &[5_000_000],
        1_798_190_000,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, settle::SettleError::Unavailable(_, _)));
}

#[tokio::test]
async fn a_login_may_not_replace_a_card_whose_taking_was_cut() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let first = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &first).await.unwrap();
    let second = service.offer(&account, "thief", 2_000_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        None,
        None,
        Some((&first, WANG)),
    )
    .await;
    let storage = world(store, service.clone(), files);
    let said = storage.accept(agent, WANG, &second, false).await;
    let cards = service.cards(&account).await.unwrap();
    assert!(cards
        .iter()
        .any(|card| card.id == first && card.state == CardState::Active));
    assert_eq!(said.unwrap_err(), StorageError::WalletNeeded);
}

#[tokio::test]
async fn a_wanted_card_that_is_ending_is_told_as_ending() {
    let service = MockAccountService::new();
    let store = MemoryStorageStore::new();
    let kms = Arc::new(MockKmsClient::dev());
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let first = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &first).await.unwrap();
    service.hand_back(&first);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        None,
        None,
        Some((&first, WANG)),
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
    assert_eq!(row.state, SeenState::Ending);
    assert!(row.key_id.is_some(), "the key is made for the wanter");
    assert_eq!(row.key_owner, Some(WANG));
    assert_eq!(row.card_id.as_deref(), Some(first.as_str()));
    assert_eq!(row.card_owner, Some(WANG));
    assert_eq!(row.wanted_card, None, "the wish is over");
    assert_eq!(
        row.read_ms, 1_000,
        "dated by the reading, nothing was taken"
    );
}

/// An agent on the new storage: files in its own account, its owner's card
/// live, its key made. `ready` then asks one `cards` and the standings.
pub(super) async fn an_agent_in_order(
    store: Arc<MemoryStorageStore>,
    service: Arc<MockAccountService>,
    files: Arc<MockAgentFiles>,
    agent: SealId,
    owner: Address,
) -> String {
    let account = service.open(agent).await.unwrap();
    let card = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &card).await.unwrap();
    let secret = MockKmsClient::dev()
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
            owner,
            1,
        ))
        .await
        .unwrap();
    let key = service
        .add_key(&NewKey {
            account_id: account.clone(),
            holder: agent,
            role: KeyRole::Own,
            private_key: secret,
        })
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&card, owner, 1_000_000)),
        Some((1, &key.key_id, key.address, &key.principal_id, owner)),
        None,
    )
    .await;
    files.stores_in(agent, &[&account]);
    account
}

#[tokio::test]
async fn a_start_of_an_agent_in_order_asks_one_cards_and_the_standings() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let storage = world(store.clone(), service.clone(), files);

    storage.ready(agent, LI).await.unwrap();

    service.forget_calls();
    storage.ready(agent, LI).await.unwrap();
    let said: Vec<_> = service
        .calls()
        .iter()
        .map(|call| match call {
            AccountCall::Cards(_) => "cards",
            AccountCall::Standing(_) => "standing",
            one => {
                panic!("no other call goes out for an agent in order: {one:?}");
            }
        })
        .collect();
    assert_eq!(
        said,
        vec!["cards", "standing"],
        "one cards, the standing of the own key"
    );
}

#[tokio::test]
async fn a_start_of_an_agent_whose_data_is_not_there_costs_one_current_files() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let storage = world(store.clone(), service.clone(), files);

    storage.ready(SealId::repeat_byte(0x33), LI).await.unwrap();
    assert_eq!(
        storage
            .own_account(SealId::repeat_byte(0x33))
            .await
            .unwrap(),
        None
    );
    assert!(
        service.calls().is_empty(),
        "nothing is asked of the account service"
    );
    assert!(store.is_empty().await.unwrap(), "nothing is written either");
}

#[tokio::test]
async fn a_start_of_an_agent_without_an_account_of_its_own_is_told_no_card() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    files.stores_in(agent, &["00000000-0000-7000-8000-000000000099"]);
    let storage = world(store.clone(), service.clone(), files);
    assert_eq!(
        storage.ready(agent, LI).await.unwrap_err(),
        StorageError::CardMissing(CardStanding::None)
    );
}

#[tokio::test]
async fn a_start_names_whose_card_it_misses() {
    let agent = SealId::repeat_byte(0x11);
    let cases = [
        ("a former owner's card", WANG, CardStanding::Other),
        ("a card that is ending", WANG, CardStanding::Ending),
        ("no card at all", WANG, CardStanding::None),
        ("an offer nobody took", WANG, CardStanding::Waiting),
    ];
    for (name, whose, standing) in cases {
        let store = MemoryStorageStore::new();
        let service = MockAccountService::new();
        let files = MockAgentFiles::new();
        let account =
            an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, whose).await;
        if name.contains("ending") {
            let card = service.cards(&account).await.unwrap()[0].id.clone();
            service.hand_back(&card);
        }
        if name.contains("no card") {
            let card = service.cards(&account).await.unwrap()[0].id.clone();
            service.leave_card(&account, &card).await.unwrap();
        }
        if name.contains("offer") {
            let card = service.cards(&account).await.unwrap()[0].id.clone();
            service.leave_card(&account, &card).await.unwrap();
            service.offer(&account, "stranger", 1_000_000);
        }
        let storage = world(store, service, files);
        assert_eq!(
            storage.ready(agent, LI).await.unwrap_err(),
            StorageError::CardMissing(standing),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_start_without_the_settings_is_unavailable_to_an_agent_on_the_new_storage() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    files.stores_in(agent, &[&account]);
    let storage = AccountStorage::over(
        None,
        16602,
        KEYS.contract,
        store,
        None,
        Arc::new(MockKmsClient::dev()),
        files,
        MockAgentOwners::all(LI),
    );
    assert_eq!(
        storage.ready(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(SWITCHED_OFF.into())
    );
    let told = storage.for_boot(agent, LI).await.unwrap_err();
    assert_eq!(
        told,
        StorageError::Unavailable(SWITCHED_OFF.into()),
        "an agent on the new storage never gets an answer that says nothing"
    );
}

#[tokio::test]
async fn a_start_decides_from_the_row_when_the_cards_cannot_be_read() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let storage = world(store.clone(), service.clone(), files);

    service.down.store(true, Ordering::SeqCst);
    storage.ready(agent, LI).await.unwrap();

    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, WANG).await;
    let storage = world(store.clone(), service.clone(), files.clone());
    service.down.store(true, Ordering::SeqCst);
    assert_eq!(
        storage.ready(agent, LI).await.unwrap_err(),
        StorageError::CardMissing(CardStanding::Other),
        "the row alone says whose card it last saw"
    );
}

#[tokio::test]
async fn a_start_makes_a_key_for_every_other_account_of_the_list() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let other = SealId::repeat_byte(0x22);
    let other_account = service.open(other).await.unwrap();
    let host_card = service.offer(&other_account, "host", 1_000_000);
    service.take_card(&other_account, &host_card).await.unwrap();
    put_row(
        store.as_ref(),
        other,
        Some(&other_account),
        None,
        None,
        None,
    )
    .await;
    files.stores_in(agent, &[&account, &other_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    storage.ready(agent, LI).await.unwrap();
    assert!(
        store.guest(&other_account, agent).await.unwrap().is_some(),
        "a guest key for the other account is made"
    );

    let storage = world(store, service.clone(), files.clone());
    files.stores_in(
        SealId::repeat_byte(0x33),
        &["00000000-0000-7000-8000-000000000099"],
    );
    service.refuse(
        "add_key",
        AccountError::Unavailable {
            op: "add_key",
            why: "no answer".into(),
        },
    );
    assert_eq!(
        storage
            .ready(SealId::repeat_byte(0x33), LI)
            .await
            .unwrap_err(),
        StorageError::CardMissing(CardStanding::None),
        "an agent without a storage account is told that first"
    );
}

#[tokio::test]
async fn a_key_of_the_list_that_cannot_be_made_stops_the_start() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let other = SealId::repeat_byte(0x22);
    let other_account = service.open(other).await.unwrap();
    files.stores_in(agent, &[&account, &other_account]);
    service.refuse(
        "add_key",
        AccountError::Unavailable {
            op: "add_key",
            why: "no answer".into(),
        },
    );
    let storage = world(store, service, files);
    assert_eq!(
        storage.ready(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(AWAY.into()),
        "a guest key that could not be made"
    );
}

#[tokio::test(start_paused = true)]
async fn the_standings_of_the_keys_stop_or_do_not_stop_a_start() {
    let agent = SealId::repeat_byte(0x11);
    let cases = [
        (
            "sponsor_cap",
            StorageError::Refused {
                whose: Whose::Own,
                reason: "sponsor_cap".into(),
                resets_at: None,
            },
        ),
        ("key_unknown", StorageError::Unavailable(BROKEN_KEY.into())),
    ];
    for (word, want) in cases {
        let store = MemoryStorageStore::new();
        let service = MockAccountService::new();
        let files = MockAgentFiles::new();
        an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
        service.has_used(&service.account_of(agent).unwrap(), 1_000_000);
        let storage = world(store.clone(), service.clone(), files.clone());
        let _ = &files;
        let standing = if word == "sponsor_cap" {
            storage.ready(agent, LI).await.unwrap_err()
        } else {
            service.revoke(&store.get(agent).await.unwrap().unwrap().key_id.unwrap());
            storage.ready(agent, LI).await.unwrap_err()
        };
        assert_eq!(
            standing, want,
            "the word {word} stops a start in its own way"
        );

        let storage = world(store.clone(), service.clone(), files.clone());
        service.down.store(true, Ordering::SeqCst);
        storage.ready(agent, LI).await.unwrap();
        service.down.store(false, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_guest_key_names_the_agent_whose_account_it_is() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let other = SealId::repeat_byte(0x22);
    let other_account = service.open(other).await.unwrap();
    let other_card = service.offer(&other_account, "host", 1_000_000);
    service
        .take_card(&other_account, &other_card)
        .await
        .unwrap();
    put_row(
        store.as_ref(),
        other,
        Some(&other_account),
        None,
        None,
        None,
    )
    .await;
    files.stores_in(agent, &[&account, &other_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    storage.ready(agent, LI).await.unwrap();
    service.forget_calls();
    service.has_used(&other_account, 1_000_000);
    let refused = storage.ready(agent, LI).await.unwrap_err();
    assert_eq!(
        refused,
        StorageError::Refused {
            whose: Whose::Agent(other),
            reason: "sponsor_cap".into(),
            resets_at: None,
        },
        "whose account it is, from the table"
    );

    service.forget_calls();
    storage.ready_to_resume(agent, LI).await.unwrap();
    let standings = |calls: Vec<AccountCall>| {
        calls
            .iter()
            .filter(|call| matches!(call, AccountCall::Standing(_)))
            .count()
    };
    assert_eq!(
        standings(service.calls()),
        1,
        "a container that is there has the files: only its own key is asked about"
    );
    service.has_used(&account, 1_000_000);
    assert_eq!(
        storage.ready_to_resume(agent, LI).await.unwrap_err(),
        StorageError::Refused {
            whose: Whose::Own,
            reason: "sponsor_cap".into(),
            resets_at: None,
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_refused_key_does_not_hold_up_an_agent_that_is_not_on_the_new_storage() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    *files.files.lock().unwrap() = HashMap::new();
    *files.takes.lock().unwrap() = std::time::Duration::from_millis(300);
    let storage = world(store, service.clone(), files);
    service.has_used(&account, 1_000_000);

    service.forget_calls();
    let began = tokio::time::Instant::now();
    storage.ready(agent, LI).await.unwrap();
    assert!(began.elapsed() < std::time::Duration::from_secs(1), "{:?}", began.elapsed());
    let standings = service
        .calls()
        .iter()
        .filter(|call| matches!(call, AccountCall::Standing(_)))
        .count();
    assert_eq!(standings, 1, "asked while the list was on its way, not again: {:?}", service.calls());
}

#[tokio::test]
async fn a_start_of_an_agent_that_is_not_on_the_new_storage_asks_for_its_cards_only() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    *files.files.lock().unwrap() = HashMap::new();
    let storage = world(store, service.clone(), files.clone());

    service.forget_calls();
    storage.ready(agent, LI).await.unwrap();
    let said: Vec<_> = service
        .calls()
        .iter()
        .map(|call| match call {
            AccountCall::Cards(_) => "cards",
            AccountCall::Money(_) => "money",
            AccountCall::Standing(_) => "standing",
            one => panic!("nothing else is asked of a v1 agent: {one:?}"),
        })
        .collect();
    assert_eq!(
        said,
        vec!["cards"],
        "its cards are read, whatever else is logged"
    );
    let _ = account;
}

#[tokio::test]
async fn for_boot_gives_the_key_of_an_agent_in_order() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    *files.held.lock().unwrap() = HashMap::from([(account.clone(), 5_000_000)]);
    let kms = Arc::new(MockKmsClient::dev());
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store.clone(),
        Some(service as Arc<dyn AccountService>),
        kms.clone(),
        files,
        MockAgentOwners::all(LI),
    )
    .with_clock(|| 1_798_190_000);

    let told = storage
        .for_boot(agent, LI)
        .await
        .unwrap()
        .expect("it moves");
    let number_one = kms
        .derive(&storage_key_material(
            16602,
            KEYS.contract,
            &account,
            agent,
            LI,
            1,
        ))
        .await
        .unwrap();
    assert_eq!(told.relayer, "https://storage.test");
    assert_eq!(told.chain_id, 16602);
    assert_eq!(told.payouts, format!("{:#x}", Address::repeat_byte(0x77)));
    assert_eq!(told.write.as_ref().unwrap().account, account);
    assert_eq!(told.write.as_ref().unwrap().key, B256::from(number_one));
    assert_eq!(told.write.as_ref().unwrap().max_bytes, 21_474_836_480);
    assert_eq!(told.write.as_ref().unwrap().held_bytes, 5_000_000);
    assert!(told.read.is_empty(), "its own account needs no guest key");
    assert_eq!(told.version, 1);
}

/// The list can name another account between the start check and the boot: the
/// source of a clone hands in its own first list in that moment.
#[tokio::test(start_paused = true)]
async fn a_boot_makes_the_guest_key_that_its_start_could_not_know_of() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let storage = world(store.clone(), service.clone(), files.clone());
    storage.ready(agent, LI).await.unwrap();

    let source = service.open(SealId::repeat_byte(0x22)).await.unwrap();
    files.stores_in(agent, &[&account, &source]);
    service.slow_down("add_key", std::time::Duration::from_secs(60));
    let since = tokio::time::Instant::now();
    assert_eq!(
        storage.for_boot(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(AWAY.into())
    );
    assert!(since.elapsed() <= std::time::Duration::from_secs(5));

    service.slow_down("add_key", std::time::Duration::ZERO);
    let told = storage.for_boot(agent, LI).await.unwrap().unwrap();
    assert_eq!(told.read.len(), 1);
    assert_eq!(told.read[0].account, source);
    let calls = service.calls().len();
    assert_eq!(
        storage.for_boot(agent, LI).await.unwrap().unwrap().read,
        told.read,
        "the next boot has the same key"
    );
    assert_eq!(service.calls().len(), calls, "and nobody is asked for it");

    let later = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service.clone()),
        Arc::new(MockKmsClient::dev()),
        files,
        MockAgentOwners::all(LI),
    )
    .with_clock(|| 1_798_190_000 + 28 * 86_400);
    assert_eq!(
        later.for_boot(agent, LI).await.unwrap().unwrap().read,
        told.read
    );
    assert_eq!(
        service.calls().len(),
        calls,
        "a boot leaves a key alone that lives two more days"
    );
}

#[tokio::test]
async fn for_boot_needs_a_key_made_for_this_owner() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, WANG).await;
    let storage = world(store, service, files);
    assert_eq!(
        storage.for_boot(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(KEYS_NOT_READY.into()),
        "the key was made for Wang, never a None for an agent on the new storage"
    );
}

#[tokio::test]
async fn for_boot_needs_the_key_to_match_its_address() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let row = store.get(agent).await.unwrap().unwrap();
    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    store
        .write(
            agent,
            &turn.id,
            &RowWrite::Key {
                number: 1,
                id: "key-1".into(),
                address: Address::repeat_byte(0x45),
                principal: "principal".into(),
                owner: LI,
            },
        )
        .await
        .unwrap();
    store.end_turn(agent, &turn.id).await.unwrap();
    let _ = row;
    let storage = world(store, service, files);
    assert_eq!(
        storage.for_boot(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(BROKEN_KEY.into()),
        "a key that is not the one in the row is not given out"
    );
    let _ = account;
}

#[tokio::test]
async fn for_boot_needs_a_living_guest_key_for_every_other_account() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let other = SealId::repeat_byte(0x22);
    let other_account = service.open(other).await.unwrap();
    let host_card = service.offer(&other_account, "host", 1_000_000);
    service.take_card(&other_account, &host_card).await.unwrap();
    put_row(
        store.as_ref(),
        other,
        Some(&other_account),
        None,
        None,
        None,
    )
    .await;
    files.stores_in(agent, &[&account, &other_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    storage.ready(agent, LI).await.unwrap();
    let told = storage
        .for_boot(agent, LI)
        .await
        .unwrap()
        .expect("it moves");
    assert_eq!(told.read.len(), 1);
    assert_eq!(told.read[0].account, other_account);

    let row = store.guest(&other_account, agent).await.unwrap().unwrap();
    store
        .put_guest(&GuestRow {
            key_number: 2,
            expires_at: 1,
            ..row
        })
        .await
        .unwrap();
    let anew = storage.for_boot(agent, LI).await.unwrap().unwrap();
    assert_ne!(
        anew.read[0].key, told.read[0].key,
        "a guest key that has ended is not given out"
    );
    let row = store.guest(&other_account, agent).await.unwrap().unwrap();
    assert_eq!(row.key_number, 3);

    let own = store.get(agent).await.unwrap().unwrap();
    store
        .put_guest(&GuestRow {
            key_number: 4,
            expires_at: 1,
            ..row
        })
        .await
        .unwrap();
    store
        .seen(&Seen {
            agent,
            card_id: own.card_id.clone(),
            state: SeenState::Ending,
            ends_at: Some(1_800_000_000),
            cap_micros: None,
            read_ms: own.read_ms + 1,
        })
        .await
        .unwrap();
    let before = service.calls().len();
    assert_eq!(
        storage.for_boot(agent, LI).await.unwrap_err(),
        StorageError::Unavailable(KEYS_NOT_READY.into()),
        "nor made anew once the card of its owner has ended"
    );
    assert_eq!(service.calls().len(), before);
}

#[tokio::test]
async fn for_boot_of_an_agent_not_on_the_new_storage_needs_the_card_of_its_owner() {
    let agent = SealId::repeat_byte(0x11);
    let cases = [
        ("its owner's card", LI, true),
        ("a former owner's", WANG, false),
    ];
    for (name, whose, moves) in cases {
        let store = MemoryStorageStore::new();
        let service = MockAccountService::new();
        let files = MockAgentFiles::new();
        let account =
            an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, whose).await;
        store
            .seen(&Seen {
                agent,
                card_id: Some("card-2".into()),
                state: SeenState::Active,
                ends_at: None,
                cap_micros: None,
                read_ms: 1,
            })
            .await
            .unwrap();
        *files.files.lock().unwrap() = HashMap::new();
        let storage = world(store, service, files);
        let told = storage.for_boot(agent, LI).await.unwrap();
        assert_eq!(told.is_some(), moves, "{name}: {told:?}");
        if let Some(told) = told {
            assert!(told.read.is_empty());
            assert_eq!(told.write.as_ref().unwrap().account, account);
        }
    }
}

#[tokio::test]
async fn for_merge_reads_the_source_with_the_readers_keys() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let source = SealId::repeat_byte(0x11);
    let account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), source, WANG).await;
    let host = SealId::repeat_byte(0x22);
    let host_account = service.open(host).await.unwrap();
    let reader = SealId::repeat_byte(0x33);
    let reader_account =
        an_agent_in_order(store.clone(), service.clone(), files.clone(), reader, LI).await;
    files.stores_in(source, &[&account, &host_account, &reader_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    let told = storage
        .for_merge(source, reader)
        .await
        .unwrap()
        .expect("it reads");
    assert!(told.write.is_none(), "a merge reads only");
    let accounts: Vec<&str> = told.read.iter().map(|key| key.account.as_str()).collect();
    assert_eq!(accounts.len(), 3);
    assert!(accounts.contains(&account.as_str()));
    assert!(accounts.contains(&host_account.as_str()));
    assert!(accounts.contains(&reader_account.as_str()));
    let own = told
        .read
        .iter()
        .find(|key| key.account == reader_account)
        .unwrap();
    let other = told
        .read
        .iter()
        .find(|key| key.account == host_account)
        .unwrap();
    let reader_key = storage.own_account(reader).await.unwrap().unwrap();
    assert_ne!(B256::from(own.key), B256::from(other.key));

    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let storage = world(store, service, files);
    let told = storage.for_merge(source, reader).await.unwrap();
    assert!(
        told.is_none(),
        "a source that stores nothing on the new storage"
    );
}

#[tokio::test]
async fn for_merge_without_a_key_or_settings_is_unavailable() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let source = SealId::repeat_byte(0x11);
    let host = SealId::repeat_byte(0x22);
    let host_account = service.open(host).await.unwrap();
    files.stores_in(source, &[&host_account]);
    let storage = world(store.clone(), service.clone(), files.clone());

    service.refuse(
        "add_key",
        AccountError::Unavailable {
            op: "add_key",
            why: "no answer".into(),
        },
    );
    assert_eq!(
        storage
            .for_merge(source, SealId::repeat_byte(0x33))
            .await
            .unwrap_err(),
        StorageError::Unavailable(AWAY.into()),
        "a guest key that cannot be made"
    );

    let storage = AccountStorage::over(
        None,
        16602,
        KEYS.contract,
        store,
        None,
        Arc::new(MockKmsClient::dev()),
        files,
        MockAgentOwners::all(LI),
    );
    assert_eq!(
        storage
            .for_merge(source, SealId::repeat_byte(0x33))
            .await
            .unwrap_err(),
        StorageError::Unavailable(SWITCHED_OFF.into()),
        "without the settings"
    );
}

#[tokio::test]
async fn own_account_names_the_account_and_the_most_it_may_hold() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let storage = world(store.clone(), service.clone(), files.clone());
    assert_eq!(
        storage.own_account(agent).await.unwrap(),
        Some(OwnAccount {
            account: account.clone(),
            max_bytes: 21_474_836_480,
        })
    );

    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    store
        .write(agent, &turn.id, &RowWrite::NothingWanted)
        .await
        .unwrap();
    store.end_turn(agent, &turn.id).await.unwrap();
    let turn = store.take_turn(agent, 60).await.unwrap().unwrap();
    store
        .write(
            agent,
            &turn.id,
            &RowWrite::Card {
                id: "none".into(),
                owner: LI,
                cap_micros: 0,
                state: SeenState::Active,
                ends_at: None,
                read_ms: 0,
            },
        )
        .await
        .unwrap();
    store.end_turn(agent, &turn.id).await.unwrap();
    let storage = world(store, service, files);
    assert_eq!(
        storage
            .own_account(agent)
            .await
            .unwrap()
            .map(|own| own.max_bytes),
        Some(0),
        "when there never was a card it holds nothing"
    );
    let storage = world(
        MemoryStorageStore::new(),
        MockAccountService::new(),
        MockAgentFiles::new(),
    );
    assert_eq!(storage.own_account(agent).await.unwrap(), None);
}

#[tokio::test]
async fn a_short_guest_key_with_a_longer_list_is_extended_and_raised_at_once() {
    let reader = SealId::repeat_byte(0x22);
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();
    let now = 1_798_190_000;

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();
    service.forget_calls();

    let later = now + 24 * 86_400;
    let again = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[50_000_000],
        later,
    )
    .await
    .unwrap();
    assert_eq!(
        again.row.key_number, 1,
        "the same key is raised, not replaced"
    );
    assert_eq!(again.row.month_micros, guest_month_micros(&[50_000_000]));
    assert_eq!(
        again.row.expires_at,
        later + 30 * 86_400,
        "and it is made to last a month again"
    );
    assert_eq!(again.secret, first.secret);
    let kept = store.guest(&account, reader).await.unwrap().unwrap();
    assert_eq!(kept.month_micros, guest_month_micros(&[50_000_000]));
    let said = service
        .calls()
        .iter()
        .filter(|call| {
            format!("{call:?}").contains("AddKey") || format!("{call:?}").contains("ExtendKey")
        })
        .count();
    assert_eq!(said, 2, "one call does both");
}

#[tokio::test]
async fn the_list_of_agents_comes_from_one_reading_of_many() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    an_agent_in_order(
        store.clone(),
        service.clone(),
        files.clone(),
        SealId::repeat_byte(0x11),
        LI,
    )
    .await;
    an_agent_in_order(
        store.clone(),
        service.clone(),
        files.clone(),
        SealId::repeat_byte(0x22),
        WANG,
    )
    .await;
    for agent in [SealId::repeat_byte(0x11), SealId::repeat_byte(0x22)] {
        let row = store.get(agent).await.unwrap().unwrap();
        store
            .seen(&Seen {
                agent,
                card_id: row.card_id.clone(),
                state: SeenState::Active,
                ends_at: None,
                cap_micros: None,
                read_ms: 1_798_189_000_000,
            })
            .await
            .unwrap();
    }
    let storage = world(store, service, files);

    let agents: Vec<(SealId, Address)> = (1..=200)
        .map(|n| (SealId::with_last_byte(n as u8), LI))
        .chain([
            (SealId::repeat_byte(0x11), LI),
            (SealId::repeat_byte(0x22), LI),
        ])
        .collect();
    let told = storage.listed(&agents).await.unwrap();
    assert_eq!(told.len(), 2, "an agent without an account is left out");
    assert_eq!(
        told[&SealId::repeat_byte(0x11)],
        ListedStorage {
            state: CardStanding::Active,
            cap_micros: Some(1_000_000),
            ends_at: None,
        },
        "Li sees his own; the amount is there when a card pays"
    );
    assert_eq!(
        told[&SealId::repeat_byte(0x22)],
        ListedStorage {
            state: CardStanding::Other,
            cap_micros: Some(1_000_000),
            ends_at: None,
        },
        "Wang's card is not Li's"
    );
}

fn agent_no(n: u16) -> SealId {
    let mut bytes = [0u8; 32];
    bytes[30] = (n >> 8) as u8;
    bytes[31] = (n & 0xff) as u8;
    B256::from(bytes)
}

#[tokio::test]
async fn a_pass_reads_every_due_agent_once() {
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    for n in 1..=200u16 {
        let agent = agent_no(n);
        let account = service.open(agent).await.unwrap();
        put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    }
    let storage = world(store.clone(), service.clone(), files);
    let storage = storage.with_limits(Limits {
        not_active_after: 3_000,
        seen_after: 4_000,
        batch: 200,
        chunk: 4,
        away_after: 20,
        ..Limits::default()
    });

    let pass = storage.tend().await.unwrap();
    assert_eq!(
        pass.agents, 200,
        "every due agent, whatever chunk it came in"
    );
    let again = storage.tend().await.unwrap();
    assert_eq!(again.agents, 0, "what was seen is seen: no agent twice");
}

#[tokio::test]
async fn two_thousand_five_hundred_due_agents_take_three_passes_and_none_twice() {
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    for n in 1..=2_500u16 {
        let agent = agent_no(n);
        let account = service.open(agent).await.unwrap();
        put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    }
    let storage = world(store.clone(), service.clone(), files.clone());
    let storage = storage.with_limits(Limits {
        not_active_after: 3_000,
        seen_after: 82800,
        batch: 1000,
        chunk: 4,
        away_after: 20,
        ..Limits::default()
    });

    let first = storage.tend().await.unwrap();
    let second = storage.tend().await.unwrap();
    let third = storage.tend().await.unwrap();
    let fourth = storage.tend().await.unwrap();
    assert_eq!(
        (first.agents, second.agents, third.agents, fourth.agents),
        (1000, 1000, 500, 0)
    );
    let cards: usize = service
        .calls()
        .iter()
        .filter(|call| matches!(call, AccountCall::Cards(_)))
        .count();
    assert_eq!(cards, 2_500, "no agent is read twice");
    let money: usize = service
        .calls()
        .iter()
        .filter(|call| matches!(call, AccountCall::Money(_)))
        .count();
    assert_eq!(
        money, 2_500,
        "no card being live, the money asks for each of them once"
    );
}

#[tokio::test]
async fn an_agent_that_always_fails_holds_up_nobody() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let mut agents = Vec::new();
    for (n, who) in [(0x31, "poison"), (0x32, "fine"), (0x33, "fine")] {
        let agent = agent_no(n);
        let account = service.open(agent).await.unwrap();
        put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
        agents.push((agent, who));
    }
    let poisoned: Vec<String> = vec![service.open(agents[0].0).await.unwrap()];
    service
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if let AccountCall::Cards(one) = call {
                if poisoned.contains(one) {
                    return Err(AccountError::Unavailable {
                        op: "cards",
                        why: "no answer for this one".into(),
                    });
                }
            }
            Ok(())
        }));
    let storage = world(store.clone(), service.clone(), files);
    let storage = storage.with_limits(Limits {
        not_active_after: 3_000,
        seen_after: 4_000,
        away_after: 20,
        ..Limits::default()
    });

    let pass = storage.tend().await.unwrap();
    assert_eq!(pass.agents, 3, "each agent was looked at");
    assert_eq!(pass.failed, 1, "only its own trouble");
    let mut rows = Vec::new();
    for (agent, _) in &agents {
        rows.push(store.get(*agent).await.unwrap().unwrap().state);
    }
    assert_eq!(
        rows,
        vec![SeenState::None, SeenState::None, SeenState::None]
    );
}

#[tokio::test(start_paused = true)]
async fn a_service_that_is_away_ends_the_pass_after_twenty_in_a_row() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    for n in 1..=60u16 {
        let agent = agent_no(n);
        let account = service.open(agent).await.unwrap();
        put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
    }
    service.down.store(true, Ordering::SeqCst);
    let storage = world(store, service, files);
    let storage = storage.with_limits(Limits {
        not_active_after: 3_000,
        seen_after: 4_000,
        batch: 30,
        chunk: 1,
        away_after: 20,
        ..Limits::default()
    });

    let pass = storage.tend().await.unwrap();
    assert_eq!((pass.agents, pass.failed), (20, 20), "the pass ends early");
}

#[tokio::test]
async fn a_pass_ends_by_saying_whether_notices_can_save_anything() {
    let without = MockAccountService::without_notices();
    let files = MockAgentFiles::new();
    let storage = world(MemoryStorageStore::new(), without, files.clone());
    storage.tend().await.unwrap();

    let service = MockAccountService::new();
    *service.mailed_code.lock().unwrap() = Some("424242".into());
    let storage = world(MemoryStorageStore::new(), service.clone(), files.clone());
    storage.send_notices_code("team@example.com").await.unwrap();
    storage
        .bind_notices("team@example.com", "424242")
        .await
        .unwrap();
    assert!(service.notices_ready().await.unwrap());

    service.refuse(
        "bind_notices",
        AccountError::Refused {
            op: "bind_notices",
            code: "bad_code".into(),
        },
    );
    assert_eq!(
        storage
            .bind_notices("team@example.com", "000000")
            .await
            .unwrap_err(),
        StorageError::NoticesRefused("bad_code".into())
    );

    service.refuse(
        "send_notices_code",
        AccountError::Refused {
            op: "send_notices_code",
            code: "too_many".into(),
        },
    );
    assert_eq!(
        storage
            .send_notices_code("team@example.com")
            .await
            .unwrap_err(),
        StorageError::NoticesRefused("too_many".into())
    );
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn without_settings_an_empty_table_gives_no_storage_and_a_row_a_start() {
    let pool = crate::repo::connect(&test_database_url()).await.unwrap();
    let agent = SealId::repeat_byte(0x11);
    let files = MockAgentFiles::new();
    files.stores_in(agent, &["00000000-0000-7000-8000-000000000099"]);
    sqlx::query("DELETE FROM storage_accounts")
        .execute(&pool)
        .await
        .unwrap();
    let built = super::build(
        None,
        16602,
        Address::repeat_byte(0x5b),
        None,
        Arc::new(MockKmsClient::dev()),
        PostgresStorageStore::new(pool.clone()),
        files.clone() as Arc<dyn AgentFiles>,
        MockAgentOwners::all(LI),
    )
    .await
    .unwrap();
    assert!(
        matches!((*built).for_boot(agent, LI).await, Ok(None)),
        "without settings and an empty table every agent stores as before"
    );
    assert!(matches!(
        (*built).look(agent, LI).await,
        Err(StorageError::Off)
    ));
    sqlx::query("INSERT INTO storage_accounts(seal_id,account_id) VALUES($1,$2)")
        .bind(agent.as_slice())
        .bind("00000000-0000-7000-8000-000000000099")
        .execute(&pool)
        .await
        .unwrap();
    let built = super::build(
        None,
        16602,
        Address::repeat_byte(0x5b),
        None,
        Arc::new(MockKmsClient::dev()),
        PostgresStorageStore::new(pool.clone()),
        files.clone() as Arc<dyn AgentFiles>,
        MockAgentOwners::all(LI),
    )
    .await
    .unwrap();
    let clones = files;
    assert!(
        matches!(
            (*built).for_boot(agent, LI).await,
            Err(StorageError::Unavailable(_))
        ),
        "a row with an account but no settings stops an agent on the new storage"
    );
    let clone = SealId::repeat_byte(0x12);
    clones.stores_in(clone, &["00000000-0000-7000-8000-000000000099"]);
    assert_eq!(
        (*built).ready(clone, LI).await.unwrap_err(),
        StorageError::Unavailable(SWITCHED_OFF.into()),
        "and its clone, which has no row yet"
    );
    sqlx::query("DELETE FROM storage_accounts WHERE seal_id=$1")
        .bind(agent.as_slice())
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_standings_are_asked_at_the_same_time() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let mut all = vec![account];
    for byte in [0x22u8, 0x23, 0x24] {
        let other = SealId::repeat_byte(byte);
        let theirs = service.open(other).await.unwrap();
        let card = service.offer(&theirs, "host", 1_000_000);
        service.take_card(&theirs, &card).await.unwrap();
        put_row(store.as_ref(), other, Some(&theirs), None, None, None).await;
        all.push(theirs);
    }
    files.stores_in(agent, &all.iter().map(String::as_str).collect::<Vec<_>>());
    let storage = world(store.clone(), service.clone(), files.clone());
    storage.ready(agent, LI).await.unwrap();
    service.slow_down("standing", std::time::Duration::from_millis(300));
    let began = std::time::Instant::now();
    storage.ready(agent, LI).await.unwrap();
    let took = began.elapsed();
    assert!(
        took < std::time::Duration::from_millis(550),
        "four keys, 300 ms each: {took:?}"
    );
}

#[tokio::test]
async fn a_start_that_can_only_fail_at_the_boot_is_refused() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let li = service.cards(&account).await.unwrap()[0].id.clone();
    let key = service.keys()[0].clone();
    service.leave_card(&account, &li).await.unwrap();
    let wang = service.offer(&account, "wang", 1_000_000);
    service.take_card(&account, &wang).await.unwrap();
    let row = store.get(agent).await.unwrap().unwrap();
    let store = MemoryStorageStore::new();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((&wang, WANG, 1_000_000)),
        Some((
            1,
            row.key_id.as_deref().unwrap(),
            row.key_address.unwrap(),
            row.key_principal.as_deref().unwrap(),
            LI,
        )),
        None,
    )
    .await;
    let _ = key;
    service.refuse(
        "add_key",
        AccountError::Unavailable {
            op: "add_key",
            why: "away".into(),
        },
    );
    let storage = world(store.clone(), service.clone(), files.clone());
    let start = storage.ready(agent, WANG).await;
    let boot = storage.for_boot(agent, WANG).await;
    assert!(boot.is_err(), "the key was made for Li: {boot:?}");
    assert!(
        start.is_err(),
        "the start went through and the boot cannot: {start:?}"
    );
}

#[tokio::test]
async fn a_card_that_was_left_is_not_noted_as_active() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    files.stores_in(agent, &[]);
    let row = store.get(agent).await.unwrap().unwrap();
    let second = service.offer(&account, "li", 2_000_000);
    let store = MemoryStorageStore::new();
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        Some((row.card_id.as_deref().unwrap(), LI, 1_000_000)),
        Some((
            1,
            row.key_id.as_deref().unwrap(),
            row.key_address.unwrap(),
            row.key_principal.as_deref().unwrap(),
            LI,
        )),
        Some((&second, LI)),
    )
    .await;
    service.refuse(
        "take_card",
        AccountError::Refused {
            op: "take_card",
            code: "sponsor_unfunded".into(),
        },
    );
    let storage = world(store.clone(), service.clone(), files.clone());
    storage.ready(agent, LI).await.unwrap();
    let cards = service.cards(&account).await.unwrap();
    assert!(
        !cards.iter().any(|card| card.state == CardState::Active),
        "{cards:?}"
    );
    let row = store.get(agent).await.unwrap().unwrap();
    let boot = storage.for_boot(agent, LI).await.unwrap();
    assert_ne!(
        row.state,
        SeenState::Active,
        "no card pays any more; at the boot it gets {boot:?}"
    );
}

#[tokio::test]
async fn a_card_taken_by_a_start_is_noted_as_in_force_a_second_later_too() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let agent = SealId::repeat_byte(0x11);
    let account = service.open(agent).await.unwrap();
    let card = service.offer(&account, "li", 1_000_000);
    put_row(
        store.as_ref(),
        agent,
        Some(&account),
        None,
        None,
        Some((&card, LI)),
    )
    .await;
    let second = std::sync::atomic::AtomicI64::new(1_798_190_000);
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store.clone(),
        Some(service.clone()),
        Arc::new(MockKmsClient::dev()),
        MockAgentFiles::new(),
        MockAgentOwners::all(LI),
    )
    .with_clock(move || second.fetch_add(1, Ordering::SeqCst));
    storage.ready(agent, LI).await.unwrap();
    let row = store.get(agent).await.unwrap().unwrap();
    assert_eq!(row.card_id.as_deref(), Some(card.as_str()));
    assert_eq!(row.state, SeenState::Active);
    assert!(
        storage.for_boot(agent, LI).await.unwrap().is_some(),
        "the boot right after it moves the agent"
    );
}

#[tokio::test]
async fn a_lost_answer_never_tells_the_owner_that_the_card_is_missing() {
    for n in 1..=8 {
        let store = MemoryStorageStore::new();
        let service = MockAccountService::new();
        let files = MockAgentFiles::new();
        let agent = SealId::repeat_byte(0x11);
        let account = service.open(agent).await.unwrap();
        let card = service.offer(&account, "li", 1_000_000);
        put_row(
            store.as_ref(),
            agent,
            Some(&account),
            None,
            None,
            Some((&card, LI)),
        )
        .await;
        files.stores_in(agent, &[&account]);
        let storage = AccountStorage::over(
            Some(settings()),
            16602,
            KEYS.contract,
            store.clone(),
            Some(Losing::wrap(service.clone(), n)),
            Arc::new(MockKmsClient::dev()),
            files.clone(),
            MockAgentOwners::all(LI),
        )
        .with_clock(|| 1_798_190_000);
        let said = storage.ready(agent, LI).await;
        assert!(
            !matches!(said, Err(StorageError::CardMissing(_))),
            "Li brought a card and the {n}th answer was lost: {said:?}, {:?}",
            service.calls()
        );
    }
}

#[tokio::test]
async fn while_the_service_is_away_a_start_asks_for_the_cards_once() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let storage = world(store.clone(), service.clone(), files);
    service.down.store(true, Ordering::SeqCst);
    service.forget_calls();
    storage.ready(agent, LI).await.unwrap();
    let cards = service
        .calls()
        .iter()
        .filter(|call| matches!(call, AccountCall::Cards(_)))
        .count();
    assert_eq!(
        cards,
        1,
        "each one waits five seconds: {:?}",
        service.calls()
    );
}

#[tokio::test]
async fn accounts_that_are_gone_hold_up_nobody() {
    let store = MemoryStorageStore::with_now(|| 1_798_190_000);
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    for byte in 1..=25u8 {
        put_row(
            store.as_ref(),
            SealId::repeat_byte(byte),
            Some(&format!("gone-{byte}")),
            None,
            None,
            None,
        )
        .await;
    }
    let mut good = Vec::new();
    for byte in 101..=130u8 {
        let agent = SealId::repeat_byte(byte);
        let account = service.open(agent).await.unwrap();
        put_row(store.as_ref(), agent, Some(&account), None, None, None).await;
        good.push(agent);
    }
    let storage = world(store.clone(), service.clone(), files);
    for _ in 0..3 {
        storage.tend().await.unwrap();
    }
    let mut unread = 0;
    for agent in &good {
        if store.get(*agent).await.unwrap().unwrap().read_ms == 0 {
            unread += 1;
        }
    }
    assert_eq!(
        unread, 0,
        "after three passes {unread} of 30 agents in order were never looked at"
    );
}

#[tokio::test]
async fn a_guest_key_the_service_no_longer_knows_starts_the_next_number() {
    let reader = SealId::repeat_byte(0x22);
    let agent = SealId::repeat_byte(0x11);
    let world = a_world_where_li_buys(agent).await;
    let account = world.account.clone();
    let service = world.service.clone();
    let store = world.store.clone();
    let now = 1_798_190_000;

    let first = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[5_000_000],
        now,
    )
    .await
    .unwrap();
    store.put_guest(&first.row).await.unwrap();
    service.revoke(&first.row.key_id);

    let again = settle::guest_key(
        store.as_ref(),
        service.as_ref(),
        kms_for_tests().as_ref(),
        &KEYS,
        reader,
        LI,
        &account,
        &[50_000],
        now + 24 * 86_400,
    )
    .await
    .unwrap();
    assert_eq!(again.row.key_number, 2, "the first number is used up");
    assert_ne!(again.secret, first.secret);
    assert_eq!(again.row.month_micros, 1_030);
}

#[tokio::test]
async fn a_start_waits_once_for_the_cards_and_once_for_the_standings() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let theirs = service.open(SealId::repeat_byte(0x22)).await.unwrap();
    files.stores_in(agent, &[account.as_str(), theirs.as_str()]);
    put_row(
        store.as_ref(),
        SealId::repeat_byte(0x22),
        Some(&theirs),
        None,
        None,
        None,
    )
    .await;
    let storage = world(store.clone(), service.clone(), files).with_limits(Limits {
        page: std::time::Duration::from_millis(400),
        ..Limits::default()
    });
    let card = service.offer(&theirs, "host", 1_000_000);
    service.take_card(&theirs, &card).await.unwrap();
    storage.ready(agent, LI).await.unwrap();
    service.slow_down("cards", std::time::Duration::from_secs(30));
    service.slow_down("standing", std::time::Duration::from_secs(30));
    service.forget_calls();
    let began = std::time::Instant::now();
    storage.ready(agent, LI).await.unwrap();
    let took = began.elapsed();
    assert_eq!(
        service
            .calls()
            .iter()
            .filter(|call| matches!(call, AccountCall::Standing(_)))
            .count(),
        2,
        "the own standing and the guest's, asked although nobody answered about the cards: {:?}",
        service.calls()
    );
    assert!(
        took < std::time::Duration::from_millis(1200),
        "one wait of 400 ms for the cards and one for the standings together: {took:?} {:?}",
        service.calls()
    );
}

#[tokio::test]
async fn a_start_asks_for_the_standing_although_the_cards_were_refused() {
    let store = MemoryStorageStore::new();
    let service = MockAccountService::new();
    let files = MockAgentFiles::new();
    let agent = SealId::repeat_byte(0x11);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), agent, LI).await;
    let storage = world(store.clone(), service.clone(), files);
    storage.ready(agent, LI).await.unwrap();
    service.refuse(
        "cards",
        AccountError::Refused {
            op: "cards",
            code: "forbidden".into(),
        },
    );
    service.forget_calls();
    storage.ready(agent, LI).await.unwrap();
    assert!(
        service
            .calls()
            .iter()
            .any(|call| matches!(call, AccountCall::Standing(_))),
        "a no is an answer: {:?}",
        service.calls()
    );
}
