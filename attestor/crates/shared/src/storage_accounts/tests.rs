use super::rows::{
    GuestRow, MemoryStorageStore, PostgresStorageStore, RowWrite, Seen, SeenState, StorageRow,
    StorageStore,
};
use crate::types::SealId;
use alloy::primitives::Address;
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
    assert!(!store.is_empty().await.unwrap());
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
    let older = Seen {
        agent: a,
        card_id: Some("another-card".into()),
        state: SeenState::Active,
        ends_at: None,
        read_at: 400,
    };
    store.seen(&older).await.unwrap();
    let row = store.get(a).await.unwrap().unwrap();
    assert_eq!((row.state, row.read_at), (SeenState::Waiting, 500));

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
    the_store_protects_its_writers(store, 0, || {
        std::thread::sleep(std::time::Duration::from_millis(200))
    })
    .await;
}
