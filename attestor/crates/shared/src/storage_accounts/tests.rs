use super::rows::{
    GuestRow, MemoryStorageStore, PostgresStorageStore, RowWrite, Seen, SeenState, StorageRow,
    StorageStore,
};
use super::settle::{max_bytes, month_window, sight, standing_for, Sight};
use crate::account_service::{Card, CardState, StorageMoney};
use crate::agent_storage::CardStanding;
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
