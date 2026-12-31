use alloy::primitives::{Bytes, TxHash, B256, U256};
use attestor_shared::first_data::{
    DueFile, FirstData, FirstFile, InMemoryFirstData, PostgresFirstData, SentEntry, KEPT_AFTER_STORED_SECS,
    KEPT_WITHOUT_AN_AGENT_SECS,
};
use attestor_shared::mocks::deployment_fixture;
use attestor_shared::repo::PostgresDeploymentRepo;
use attestor_shared::{DeploymentRepo, SealId};
use chrono::{DateTime, Duration, Utc};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

async fn empty_db() -> (PgPool, Arc<PostgresDeploymentRepo>) {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    sqlx::query("DELETE FROM first_data").execute(&pool).await.unwrap();
    let repo = PostgresDeploymentRepo::new(pool.clone());
    (pool, repo)
}

async fn agent(repo: &PostgresDeploymentRepo) -> SealId {
    let seal = B256::from(rand::random::<[u8; 32]>());
    repo.insert(&deployment_fixture(seal)).await.unwrap();
    seal
}

async fn mint(repo: &PostgresDeploymentRepo, seal: SealId) {
    repo.set_agent_id(seal, U256::from(rand::random::<u64>() >> 1)).await.unwrap();
}

fn told(mut due: Vec<DueFile>) -> Vec<(B256, SealId, Bytes, Option<Option<TxHash>>, u32)> {
    due.sort_by_key(|f| f.root);
    due.into_iter().map(|f| (f.root, f.seal_id, f.content, f.sent.map(|s| s.tx_hash), f.tries)).collect()
}

fn just_now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_keeps_first_data_like_the_mock() {
    let (_, repo) = empty_db().await;
    let mut claimed = 0;
    for seed in 1..=40u64 {
        let (pool, _) = empty_db().await;
        let mut rng = StdRng::seed_from_u64(seed);
        let mut agents = vec![];
        for _ in 0..3 {
            agents.push(agent(&repo).await);
        }
        let minted: Arc<Mutex<BTreeSet<SealId>>> = Arc::default();
        let mock = InMemoryFirstData::where_minted({
            let minted = minted.clone();
            Arc::new(move |seal| minted.lock().unwrap().contains(&seal))
        });
        let pg = PostgresFirstData::new(pool);
        let mut roots = vec![B256::ZERO];
        for step in 0..60 {
            let seal = agents[rng.gen_range(0..3)];
            let root = roots[rng.gen_range(0..roots.len())];
            let far = [-1i64, 1][rng.gen_range(0..2)] * rng.gen_range(100..1_000_000);
            match rng.gen_range(0..11) {
                0 | 1 => {
                    let files: Vec<FirstFile> = (0..rng.gen_range(0..3))
                        .map(|_| FirstFile {
                            root: if rng.gen_bool(0.2) { root } else { B256::from(rng.gen::<[u8; 32]>()) },
                            content: (0..rng.gen_range(0..50)).map(|_| rng.gen::<u8>()).collect::<Vec<_>>().into(),
                        })
                        .collect();
                    roots.extend(files.iter().map(|f| f.root));
                    mock.keep(seal, &files).await.unwrap();
                    pg.keep(seal, &files).await.unwrap();
                }
                2 if minted.lock().unwrap().insert(seal) => mint(&repo, seal).await,
                3 => {
                    mock.hold(root, far).await.unwrap();
                    pg.hold(root, far).await.unwrap();
                }
                4 | 5 => {
                    let sent = rng.gen_bool(0.7).then(|| SentEntry {
                        at: just_now(),
                        tx_hash: rng.gen_bool(0.5).then(|| B256::from(rng.gen::<[u8; 32]>())),
                    });
                    mock.sending(root, sent.clone()).await.unwrap();
                    pg.sending(root, sent).await.unwrap();
                }
                10 => {
                    mock.drop_unsent(seal).await.unwrap();
                    pg.drop_unsent(seal).await.unwrap();
                }
                6 => {
                    mock.stored(root).await.unwrap();
                    pg.stored(root).await.unwrap();
                }
                7 => {
                    mock.again(root, far, "not yet").await.unwrap();
                    pg.again(root, far, "not yet").await.unwrap();
                }
                _ => {
                    let most = rng.gen_range(1..5);
                    let (x, y) = (pg.claim(far, most).await.unwrap(), mock.claim(far, most).await.unwrap());
                    claimed += x.len();
                    assert_eq!(told(x), told(y), "seed {seed}, step {step}");
                }
            }
            assert_eq!(pg.content(root).await.unwrap(), mock.content(root).await.unwrap(), "seed {seed}, step {step}");
            let of = [vec![], vec![seal], agents.clone()][rng.gen_range(0..3)].clone();
            let names = |roots: Vec<B256>| roots.into_iter().collect::<BTreeSet<_>>();
            assert_eq!(
                names(pg.kept_for(&of).await.unwrap()),
                names(mock.kept_for(&of).await.unwrap()),
                "seed {seed}, step {step}"
            );
            assert_eq!((pg.forget().await.unwrap(), mock.forget().await.unwrap()), (0, 0), "nothing is old");
        }
    }
    assert!(claimed > 200, "{claimed}");
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_lets_first_data_go_when_nobody_needs_it() {
    let (pool, repo) = empty_db().await;
    let pg = PostgresFirstData::new(pool.clone());
    let (with, without) = (agent(&repo).await, agent(&repo).await);
    mint(&repo, with).await;
    let file = |byte: u8| FirstFile {
        root: B256::repeat_byte(byte),
        content: vec![byte; 9].into(),
    };
    pg.keep(with, &[file(1), file(2), file(3)]).await.unwrap();
    pg.keep(without, &[file(4), file(5)]).await.unwrap();
    pg.stored(file(1).root).await.unwrap();
    pg.stored(file(2).root).await.unwrap();
    let age = |root: B256, column: &'static str, secs: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query(&format!("UPDATE first_data SET {column} = {column} - make_interval(secs => $2) WHERE root = $1"))
                .bind(root.as_slice())
                .bind(secs as f64)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    age(file(1).root, "stored_at", KEPT_AFTER_STORED_SECS + 60).await;
    age(file(2).root, "stored_at", KEPT_AFTER_STORED_SECS - 60).await;
    age(file(3).root, "created_at", 100 * KEPT_WITHOUT_AN_AGENT_SECS).await;
    age(file(4).root, "created_at", KEPT_WITHOUT_AN_AGENT_SECS + 60).await;
    age(file(5).root, "created_at", KEPT_WITHOUT_AN_AGENT_SECS - 60).await;
    assert_eq!(pg.forget().await.unwrap(), 2);
    let mut left = pg.kept_for(&[with, without]).await.unwrap();
    left.sort();
    assert_eq!(left, [2, 3, 5].map(|n| file(n).root));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_gives_a_file_to_one_of_many() {
    let (pool, repo) = empty_db().await;
    let pg = PostgresFirstData::new(pool);
    let seal = agent(&repo).await;
    mint(&repo, seal).await;
    let files: Vec<FirstFile> = (0..40u8)
        .map(|n| FirstFile {
            root: B256::repeat_byte(n + 1),
            content: vec![n].into(),
        })
        .collect();
    pg.keep(seal, &files).await.unwrap();
    let takers: Vec<_> = (0..12)
        .map(|_| {
            let pg = pg.clone();
            tokio::spawn(async move {
                let mut got = vec![];
                loop {
                    match pg.claim(600, 3).await.unwrap() {
                        due if due.is_empty() => return got,
                        due => got.extend(due.into_iter().map(|f| f.root)),
                    }
                }
            })
        })
        .collect();
    let mut all = vec![];
    for taker in takers {
        all.extend(taker.await.unwrap());
    }
    let each: BTreeSet<_> = all.iter().copied().collect();
    assert_eq!((all.len(), each.len()), (40, 40));
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_remembers_until_when_the_owner_is_awaited() {
    let (_, repo) = empty_db().await;
    let (one, other) = (agent(&repo).await, agent(&repo).await);
    let nothing = attestor_shared::AwaitedFromOwner::default();
    assert_eq!(repo.awaited_from_owner(one).await.unwrap(), nothing);
    for awaited in [
        attestor_shared::AwaitedFromOwner {
            credentials_until: Some(just_now() + Duration::seconds(60)),
            storage_card_until: Some(just_now() + Duration::seconds(20)),
        },
        attestor_shared::AwaitedFromOwner {
            storage_card_until: Some(just_now() + Duration::seconds(20)),
            ..nothing
        },
    ] {
        repo.await_from_owner(one, awaited).await.unwrap();
        assert_eq!(repo.awaited_from_owner(one).await.unwrap(), awaited);
        assert_eq!(repo.awaited_from_owner(other).await.unwrap(), nothing);
        assert_eq!(repo.awaited_from_owner(B256::ZERO).await.unwrap(), nothing);
    }
}
