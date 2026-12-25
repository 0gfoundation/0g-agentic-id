//! What a connection of `repo::connect` promises. Requires an isolated Postgres.

use sqlx::{Acquire, Connection, PgConnection};
use std::time::Duration;

/// Whoever gets the connection of a `begin` that was dropped before it was
/// answered does not write into its transaction.
#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_begin_that_was_cancelled_swallows_no_later_write() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    // Sometimes the answer is there at once.
    loop {
        let mut connection = pool.acquire().await.unwrap();
        let begin = tokio::time::timeout(Duration::ZERO, connection.begin());
        if begin.await.is_err() {
            break;
        }
    }
    while pool.num_idle() < pool.size() as usize {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let mut connections = Vec::new();
    for _ in 0..pool.size() {
        connections.push(pool.acquire().await.unwrap());
    }
    let mut written: Vec<i64> = Vec::new();
    for connection in &mut connections {
        let note = sqlx::query_scalar(
            "INSERT INTO placed_creates(broker_app_id,seal_id,payer) VALUES('pool-test','\\x01','0x01') RETURNING id",
        );
        written.push(note.fetch_one(&mut **connection).await.unwrap());
    }
    let mut somebody_else = PgConnection::connect(&url).await.unwrap();
    let there: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM placed_creates WHERE id = ANY($1) ORDER BY id")
            .bind(&written)
            .fetch_all(&mut somebody_else)
            .await
            .unwrap();
    assert_eq!(
        there, written,
        "every acknowledged write is there for everybody"
    );
}
