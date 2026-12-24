use super::*;

fn retry(seal: B256, expires_at: i64) -> JobPayload {
    let signed = format!(
        r#"{{"action":"create","expires_at":{expires_at},"nonce":"03","payload":{{"snapshot":"stub","max_hourly_micros":20000}},"resource_id":""}}"#
    );
    JobPayload::ResumeDeploy {
        seal_id: seal,
        artifacts: vec![],
        sandbox_envelope: Some(envelope(&signed)),
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_job_queue_a_stop_voids_a_waiting_retry_of_its_agent() {
    let (queue, pool) = queue().await;
    let now = chrono::Utc::now().timestamp();
    let (stranger, with_reset, with_retry) = (minty_seal(91), minty_seal(92), minty_seal(93));

    let create = queue.submit(recreate(stranger, now + 180)).await.unwrap();
    let running = queue.claim_next("w", Lane::Others).await.unwrap().unwrap();
    assert_eq!(running.0, create);

    let reset = queue.submit(recreate(with_reset, now + 180)).await.unwrap();
    let stop_1 = queue.submit(stop(with_reset, now + 180)).await.unwrap();
    let claimed = queue.claim_next("w", Lane::Stops).await.unwrap();
    assert_eq!(claimed.unwrap().0, stop_1);
    assert_eq!(
        row(&pool, reset).await.0,
        "failed",
        "a stop taken on voids the waiting reset of its agent"
    );

    let retry = queue.submit(retry(with_retry, now + 180)).await.unwrap();
    let stop_2 = queue.submit(stop(with_retry, now + 180)).await.unwrap();
    let claimed = queue.claim_next("w", Lane::Stops).await.unwrap();
    assert_eq!(
        row(&pool, retry).await.0,
        "failed",
        "a stop taken on voids the waiting retry of its agent"
    );
    assert!(
        claimed.is_none() || claimed.as_ref().is_some_and(|(id, _)| *id == stop_2),
        "the stop's lane claims either nothing or the stop itself"
    );
    sqlx::query("UPDATE jobs SET expires_at = now() + interval '20 seconds' WHERE id=$1")
        .bind(stop_2)
        .execute(&pool)
        .await
        .unwrap();
    let late = queue.claim_next("w", Lane::Stops).await.unwrap();
    let reaped = queue.reap(300).await.unwrap();
    let dropped: Vec<_> = reaped
        .iter()
        .filter(|job| job.id == stop_2)
        .map(|job| (job.kind.clone(), job.cause, job.followed))
        .collect();
    assert!(
        claimed.is_some() || late.is_some(),
        "the stop never got a turn although all eight permits of its lane were free; it was dropped as {dropped:?}"
    );
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_job_queue_a_stop_takes_its_turn_past_a_retry_that_ran_out() {
    let (queue, pool) = queue().await;
    let now = chrono::Utc::now().timestamp();
    let (stranger, mine) = (minty_seal(94), minty_seal(95));
    queue.submit(recreate(stranger, now + 180)).await.unwrap();
    queue.claim_next("w", Lane::Others).await.unwrap().unwrap();
    let retry = queue.submit(retry(mine, now - 420)).await.unwrap();
    age(&pool, retry, 600).await;
    let stop = queue.submit(stop(mine, now + 180)).await.unwrap();
    queue.reap(300).await.unwrap();
    let claimed = queue.claim_next("w", Lane::Stops).await.unwrap();
    assert_eq!(
        claimed.map(|(id, _)| id),
        Some(stop),
        "the stop waits behind a retry that nothing can come of"
    );
}
