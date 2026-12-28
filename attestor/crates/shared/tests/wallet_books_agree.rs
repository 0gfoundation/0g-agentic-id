use alloy::primitives::{Address, B256};
use attestor_shared::wallet::{InMemoryBook, PostgresBook, Sent, WalletBook};
use chrono::{DateTime, Duration, Utc};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn some(rng: &mut StdRng, nonce: u64, now: DateTime<Utc>) -> Sent {
    let big = |rng: &mut StdRng| match rng.gen_range(0..3) {
        0 => rng.gen_range(0..5),
        1 => u128::from(rng.gen::<u64>()),
        _ => rng.gen::<u128>() >> 1,
    };
    Sent {
        nonce,
        what: ["update", "mint", ""][rng.gen_range(0..3)].into(),
        raw: (0..rng.gen_range(0..200)).map(|_| rng.gen()).collect(),
        hashes: (0..rng.gen_range(0..4))
            .map(|_| B256::from(rng.gen::<[u8; 32]>()))
            .collect(),
        void: rng.gen_bool(0.2),
        tip: big(rng),
        most: big(rng),
        priced_at: now - Duration::seconds(rng.gen_range(0..100)),
        settled_at: None,
        settled_block: None,
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_keeps_the_wallets_book_like_the_mock() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    for seed in 1..=40u64 {
        let mut rng = StdRng::seed_from_u64(seed);
        let sender = |rng: &mut StdRng| Address::from(rng.gen::<[u8; 20]>());
        let (mine, theirs) = (sender(&mut rng), sender(&mut rng));
        let (mock, pg) = (InMemoryBook::new(), PostgresBook::new(pool.clone(), mine));
        let stranger = PostgresBook::new(pool.clone(), theirs);
        let mut now = DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
        let mut hashes = vec![B256::ZERO];
        for step in 0..80 {
            now += Duration::seconds(rng.gen_range(0..200));
            let nonce = rng.gen_range(0..14);
            let block = [rng.gen_range(0..100), u64::MAX][usize::from(rng.gen_bool(0.1))];
            match rng.gen_range(0..9) {
                0..=3 => {
                    let mut sent = some(&mut rng, nonce, now);
                    if let Some(had) = mock
                        .known(nonce)
                        .await
                        .unwrap()
                        .first()
                        .filter(|s| s.nonce == nonce)
                    {
                        sent.hashes = [had.hashes.clone(), sent.hashes].concat();
                    }
                    hashes.extend(&sent.hashes);
                    mock.write(&sent).await.unwrap();
                    pg.write(&sent).await.unwrap();
                    stranger.write(&some(&mut rng, nonce, now)).await.unwrap();
                }
                4 => {
                    mock.strike(nonce).await.unwrap();
                    pg.strike(nonce).await.unwrap();
                }
                5 | 6 => {
                    mock.settle(nonce, block, now).await.unwrap();
                    pg.settle(nonce, block, now).await.unwrap();
                }
                7 => {
                    let settled_by = rng.gen_range(0..100);
                    assert_eq!(
                        mock.reopen(nonce, settled_by).await.unwrap(),
                        pg.reopen(nonce, settled_by).await.unwrap(),
                        "seed {seed}, step {step}"
                    );
                }
                _ => {
                    let before = now - Duration::seconds(rng.gen_range(0..4000));
                    mock.forget(before).await.unwrap();
                    pg.forget(before).await.unwrap();
                }
            }
            let from = rng.gen_range(0..14);
            assert_eq!(
                mock.known(from).await.unwrap(),
                pg.known(from).await.unwrap(),
                "seed {seed}, step {step}"
            );
            assert_eq!(mock.open().await.unwrap(), pg.open().await.unwrap(), "seed {seed}, step {step}");
            let since = now - Duration::seconds(rng.gen_range(0..2000));
            assert_eq!(
                mock.raised_since(since).await.unwrap(),
                pg.raised_since(since).await.unwrap(),
                "seed {seed}, step {step}"
            );
            let hash = hashes[rng.gen_range(0..hashes.len())];
            assert_eq!(
                mock.find(hash).await.unwrap(),
                pg.find(hash).await.unwrap(),
                "seed {seed}, step {step}"
            );
        }
        assert!(stranger
            .known(0)
            .await
            .unwrap()
            .iter()
            .all(|s| s.settled_at.is_none()));
    }
}
