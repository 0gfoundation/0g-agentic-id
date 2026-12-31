use alloy::primitives::Address;
use attestor_shared::broker::{Placement, PlacementRepo};
use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo};
use attestor_shared::placements::PlacementsMirror;
use attestor_shared::placements::{
    CreateNotes, InMemoryCreateNotes, PlacementsQuery, PostgresCreateNotes, PostgresPlacementRepo,
    PostgresSpentEnvelopes,
};
use attestor_shared::repo::PostgresDeploymentRepo;
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SpentEnvelopes};
use attestor_shared::traits::DeploymentRepo;
use attestor_shared::types::SealId;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

const BROKER: &str = "broker-app";

fn payer(byte: u8) -> Address {
    Address::repeat_byte(byte)
}

fn placement(sandbox_id: &str, p: Address) -> Placement {
    Placement {
        sandbox_id: sandbox_id.into(),
        broker_app_id: BROKER.into(),
        seal_id: SealId::repeat_byte(7),
        payer: p,
        provider_app_id: "provider-app".into(),
        preview_urls: BTreeMap::from([(8080, format!("https://8080-{sandbox_id}.provider.test"))]),
        hourly_micros: None,
        stopped_hourly_micros: None,
    }
}

async fn placements_agree(repo: &dyn PlacementRepo, query: &dyn PlacementsQuery) {
    let one = placement("sb-1", payer(0x11));
    let two = placement("sb-2", payer(0x22));
    let moved = Placement {
        provider_app_id: "another-app".into(),
        ..one.clone()
    };
    repo.record(&one).await.unwrap();
    repo.record(&one).await.unwrap();
    repo.record(&two).await.unwrap();
    let priced = {
        let mut placement = placement("sb-priced", payer(0x33));
        placement.hourly_micros = Some(10800);
        placement.stopped_hourly_micros = Some(200);
        placement
    };
    repo.record(&priced).await.unwrap();
    assert_eq!(repo.get("sb-priced").await.unwrap(), Some(priced.clone()));
    let repriced = {
        let mut placement = placement("sb-priced", payer(0x33));
        placement.hourly_micros = Some(40000);
        placement.stopped_hourly_micros = Some(200);
        placement
    };
    assert!(
        repo.record(&repriced).await.is_err(),
        "a locked price cannot change"
    );
    assert!(
        repo.record(&moved).await.is_err(),
        "a sandbox cannot change its placement"
    );
    assert_eq!(repo.get("sb-1").await.unwrap(), Some(one.clone()));
    assert_eq!(repo.get("sb-x").await.unwrap(), None);
    let many = repo
        .get_many(&["sb-x".into(), "sb-2".into(), "sb-1".into()])
        .await
        .unwrap();
    assert_eq!(many.len(), 2, "{many:?}");
    assert_eq!(many["sb-1"], one);
    assert_eq!(many["sb-2"], two);
    let mut expected = vec![payer(0x11), payer(0x22), payer(0x33)];
    expected.sort();
    let mut payers = query.payers_of_broker(BROKER).await.unwrap();
    payers.sort();
    assert_eq!(payers, expected);
    assert!(query.payers_of_broker("none").await.unwrap().is_empty());
    assert!(query.at_other_brokers(BROKER).await.unwrap().is_empty());
    assert_eq!(
        query.at_other_brokers("").await.unwrap(),
        ["sb-1", "sb-2", "sb-priced"]
    );
}

async fn spent_agree(spent: &dyn SpentEnvelopes) {
    let wallet = payer(0x11);
    let expires_at = chrono::Utc::now().timestamp() + 300;
    assert!(spent.spend(wallet, "n-1", expires_at).await.unwrap());
    assert!(
        !spent.spend(wallet, "n-1", expires_at).await.unwrap(),
        "one envelope buys one call"
    );
    assert!(spent.is_spent(wallet, "n-1").await.unwrap());
    assert!(!spent.is_spent(wallet, "n-2").await.unwrap());
    assert!(
        spent.spend(payer(0x22), "n-1", expires_at).await.unwrap(),
        "another wallet may use the same nonce"
    );
}

/// How each store writes a note that is old enough for the pass of lost
/// creates: the twin's clock jumps back for it, Postgres is seeded with an
/// older `sent_at` written by the database's own clock.
struct OldNote {
    make: Box<
        dyn Fn(Arc<dyn CreateNotes>, SealId, Address) -> futures::future::BoxFuture<'static, i64>
            + Send,
    >,
}

pub async fn notes_agree(notes: Arc<dyn CreateNotes>, old: &OldNote) {
    let p = payer(0x11);
    let fresh = notes.note(BROKER, SealId::repeat_byte(1), p).await.unwrap();
    let stale = (old.make)(notes.clone(), SealId::repeat_byte(2), p).await;
    let other = (old.make)(notes.clone(), SealId::repeat_byte(3), payer(0x22)).await;
    let rows = notes.notes_of(p).await.unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].id, stale);
    assert_eq!(rows[1].id, fresh);
    assert!(rows[1].age_secs < 60, "{rows:?}");
    let now = chrono::Utc::now().timestamp();
    for row in &rows {
        assert!((now - row.sent_at - row.age_secs).abs() < 60, "{rows:?}");
    }
    assert_eq!(notes.count_at_other_brokers(BROKER).await.unwrap(), 0);
    assert_eq!(notes.count_at_other_brokers("").await.unwrap(), 3);
    assert!(
        (699..760).contains(&rows[0].age_secs),
        "the old one first: {rows:?}"
    );
    notes.settle(&[fresh]).await.unwrap();
    let rows = notes.notes_of(p).await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].id, stale, "the settled note went");
    let payers = notes.payers_with_old_notes(BROKER, 600).await.unwrap();
    assert_eq!(payers, vec![payer(0x11), payer(0x22)], "oldest first");
    let nobody = notes
        .payers_with_old_notes("last-years-broker", 600)
        .await
        .unwrap();
    assert!(
        nobody.is_empty(),
        "those creates were not sent there: {nobody:?}"
    );
    assert!(notes
        .payers_with_old_notes(BROKER, 800)
        .await
        .unwrap()
        .is_empty());
    notes.settle(&[other]).await.unwrap();
    let payers = notes.payers_with_old_notes(BROKER, 600).await.unwrap();
    assert_eq!(payers, vec![payer(0x11)]);
}

async fn owners_agree(repo: &dyn DeploymentRepo) {
    let before = repo.owners().await.unwrap();
    for (seal, owner) in [(0xa1, 0xb2), (0xa2, 0xb1), (0xa3, 0xb2)] {
        let mut agent = deployment_fixture(SealId::repeat_byte(seal));
        agent.owner = payer(owner);
        repo.insert(&agent).await.unwrap();
    }
    let mut owners = repo.owners().await.unwrap();
    owners.retain(|owner| !before.contains(owner));
    assert_eq!(owners, [payer(0xb1), payer(0xb2)], "each once");
}

async fn mock_notes(at: Arc<AtomicI64>) -> Arc<InMemoryCreateNotes> {
    InMemoryCreateNotes::with_now(move || at.load(Ordering::SeqCst))
}

fn mock_old_note(at: Arc<AtomicI64>) -> OldNote {
    OldNote {
        make: Box::new(move |notes: Arc<dyn CreateNotes>, seal, payer| {
            let at = at.clone();
            Box::pin(async move {
                let back = at.fetch_sub(700, Ordering::SeqCst) - 700;
                let id = notes.note(BROKER, seal, payer).await.unwrap();
                at.store(back + 700, Ordering::SeqCst);
                id
            })
        }),
    }
}

fn pg_old_note(pool: PgPool) -> OldNote {
    OldNote {
        make: Box::new(move |notes: Arc<dyn CreateNotes>, seal, payer| {
            let pool = pool.clone();
            Box::pin(async move {
                let _ = notes;
                sqlx::query_scalar::<_, i64>(
                    "INSERT INTO placed_creates(broker_app_id,seal_id,payer,sent_at) \
                     VALUES($1,$2,$3,now() - interval '700 seconds') RETURNING id",
                )
                .bind(BROKER)
                .bind(seal.as_slice())
                .bind(format!("{payer:#x}"))
                .fetch_one(&pool)
                .await
                .unwrap()
            })
        }),
    }
}

#[tokio::test]
async fn the_mock_stores_agree_with_themselves() {
    let rows = PlacementsMirror::new();
    placements_agree(rows.as_ref(), rows.as_ref()).await;
    spent_agree(InMemorySpentEnvelopes::new().as_ref()).await;
    let at = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
    let notes = mock_notes(at.clone()).await;
    notes_agree(notes, &mock_old_note(at)).await;
    owners_agree(&InMemoryDeploymentRepo::new()).await;
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_and_the_mock_agree() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    for table in [
        "sandbox_placements",
        "placed_creates",
        "spent_envelopes",
        "deployments",
    ] {
        sqlx::query(&format!("DELETE FROM {table}"))
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO sandbox_placements(sandbox_id,broker_app_id,seal_id,payer,provider_app_id,preview_urls,created_at) \
         VALUES('sb-written-before','broker-app',decode(repeat('9',64),'hex'),'0x'||repeat('aa',20),'provider-app','{}',now()) \
         ON CONFLICT (sandbox_id) DO NOTHING",
    )
    .execute(&pool)
    .await
    .unwrap();
    let written_before = PostgresPlacementRepo::new(pool.clone());
    let read_back = written_before
        .get("sb-written-before")
        .await
        .unwrap()
        .expect("a row written before the prices were kept");
    assert_eq!(read_back.hourly_micros, None);
    assert_eq!(read_back.stopped_hourly_micros, None);
    assert_eq!(read_back.provider_app_id, "provider-app");
    sqlx::query("DELETE FROM sandbox_placements WHERE sandbox_id='sb-written-before'")
        .execute(&pool)
        .await
        .unwrap();
    let rows = PostgresPlacementRepo::new(pool.clone());
    let spent = PostgresSpentEnvelopes::new(pool.clone());
    let notes: Arc<dyn CreateNotes> = PostgresCreateNotes::new(pool.clone());
    let mock_rows = PlacementsMirror::new();
    placements_agree(rows.as_ref(), rows.as_ref()).await;
    placements_agree(mock_rows.as_ref(), mock_rows.as_ref()).await;
    spent_agree(spent.as_ref()).await;
    spent_agree(InMemorySpentEnvelopes::new().as_ref()).await;
    notes_agree(notes, &pg_old_note(pool.clone())).await;
    owners_agree(PostgresDeploymentRepo::new(pool.clone()).as_ref()).await;
    let at = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
    notes_agree(mock_notes(at.clone()).await, &mock_old_note(at)).await;
}
