use super::*;
use attestor_shared::jobs::PostgresJobQueue;
use attestor_shared::sandbox::envelope_names_sandbox;
use attestor_shared::traits::{JobQueue as _, Lane};
use attestor_shared::types::{ReapCause, ReapedJob};
use std::time::Duration;

async fn queue() -> (Arc<PostgresJobQueue>, sqlx::PgPool) {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated test DB URL");
    let pool = attestor_shared::repo::connect(&url).await.unwrap();
    sqlx::query("DELETE FROM jobs")
        .execute(&pool)
        .await
        .unwrap();
    (PostgresJobQueue::new(pool.clone()), pool)
}

async fn serve(w: &StopWorld, queue: &PostgresJobQueue) {
    loop {
        let mut idle = true;
        for lane in [Lane::Stops, Lane::Others] {
            let Some((id, payload)) = queue.claim_next("w", lane).await.unwrap() else {
                continue;
            };
            idle = false;
            let kind = payload.kind();
            let done = crate::jobs::run(&w.ctx, payload).await;
            match done {
                Ok(()) => queue.complete(id).await.unwrap(),
                Err(e) => queue.fail(id, &e.to_string()).await.unwrap(),
            }
            let _ = kind;
        }
        if idle {
            return;
        }
    }
}

impl StopWorld {
    fn retry_job(&self, nonce: &str) -> JobPayload {
        JobPayload::ResumeDeploy {
            seal_id: AGENT,
            artifacts: vec![],
            sandbox_envelope: Some(self.reset_envelope(180, nonce)),
        }
    }

    fn reset_job(&self, nonce: &str) -> JobPayload {
        JobPayload::SandboxRecreate {
            seal_id: AGENT,
            sandbox_envelope: self.reset_envelope(180, nonce),
        }
    }

    fn stop_job(&self, sandbox: &str, nonce: &str) -> JobPayload {
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: owner_envelope("stop", sandbox, nonce),
            delegation: None,
        }
    }

    async fn went_offline(&self, id: &str) {
        let mut row = self.deployments.get(AGENT).await.unwrap().unwrap();
        row.container_stage = StageStatus::Failed {
            at: chrono::Utc::now(),
            reason: "the agent went offline".into(),
        };
        self.deployments.seed(row);
        self.broker
            .orders
            .lock()
            .unwrap()
            .get_mut(id)
            .unwrap()
            .state = "stopped".into();
    }

    fn running(&self) -> Vec<String> {
        self.broker
            .orders
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, order)| order.state == "started")
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn told(&self) -> Vec<String> {
        self.events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                WsEvent::ContainerWarning { reason, .. } => Some(format!("warning: {reason}")),
                WsEvent::ContainerFailed { reason, .. } => Some(format!("failed: {reason}")),
                WsEvent::ContainerStopped { reason, .. } => Some(format!("stopped: {reason}")),
                _ => None,
            })
            .collect()
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_stop_after_a_waiting_retry_or_reset_is_the_last_word() {
    let mut left = Vec::new();
    for by_retry in [false, true] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.went_offline("sb-old").await;
        let (queue, _pool) = queue().await;
        let (name, first) = match by_retry {
            false => ("reset", w.reset_job("first")),
            true => ("retry", w.retry_job("first")),
        };
        queue.submit(first).await.unwrap();
        queue
            .submit(w.stop_job("sb-old", "last-word"))
            .await
            .unwrap();
        serve(&w, &queue).await;
        left.push((name, w.running()));
    }
    for (name, running) in left {
        assert_eq!(running, Vec::<String>::new(), "after {name}, then stop");
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_stop_pressed_during_a_reset_stops_the_agent() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.broker
        .takes
        .lock()
        .unwrap()
        .insert("create", Duration::from_millis(600));
    let (queue, _pool) = queue().await;
    queue.submit(w.reset_job("reset")).await.unwrap();
    let press_stop = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        let stop = owner_envelope("stop", "sb-old", "stop-now");
        assert!(
            envelope_names_sandbox(&stop, row.sandbox_id.as_deref()),
            "the api takes this stop on: it signs for the row's sandbox"
        );
        queue
            .submit(w.stop_job("sb-old", "stop-now"))
            .await
            .unwrap();
    };
    tokio::join!(serve(&w, &queue), press_stop);
    assert_eq!(w.running(), Vec::<String>::new(), "after reset, then stop");
}

#[tokio::test]
async fn a_silent_chain_is_told_as_a_refusal() {
    let mut silent = Vec::new();
    for verb in ["stop", "start", "reset"] {
        let mut w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let chain = attestor_shared::mocks::MockChain::new();
        chain.set_owner_of(StopWorld::agent_owner());
        chain.set_owner_of_failure(true);
        w.ctx.chain = Arc::new(chain);
        let job = match verb {
            "stop" => w.stop_job("sb-old", "s"),
            "reset" => w.reset_job("s"),
            _ => JobPayload::SandboxStart {
                seal_id: AGENT,
                sandbox_envelope: owner_envelope("start", "sb-old", "s"),
                delegation: None,
            },
        };
        let done = crate::jobs::run(&w.ctx, job).await;
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        if row.last_provision_error.is_none() && w.told().is_empty() {
            silent.push(verb);
        }
        let _ = done;
    }
    assert_eq!(silent, Vec::<&str>::new(), "refused and told to nobody");
}

#[tokio::test]
async fn a_reset_cut_off_after_its_stop_is_told_in_the_row() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.broker
        .takes
        .lock()
        .unwrap()
        .insert("stop", Duration::from_millis(500));
    tokio::select! {
        _ = crate::jobs::run(&w.ctx, w.reset_job("cut")) => panic!("not cut off"),
        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
    }
    assert!(w.stopped_the_old_sandbox());
    w.broker
        .orders
        .lock()
        .unwrap()
        .get_mut("sb-old")
        .unwrap()
        .state = "stopped".into();
    let settled = crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        ReapedJob {
            id: Default::default(),
            kind: Some("sandbox_recreate".into()),
            seal_id: Some(AGENT),
            cause: ReapCause::Abandoned,
            followed: false,
        },
    )
    .await;
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        row.last_provision_error.is_some() || !w.told().is_empty(),
        "the agent is down, the row says it runs, and nobody is told"
    );
    let _ = settled;
}

#[tokio::test]
async fn a_reset_refused_right_before_its_stop_is_told_in_the_row() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let broker = w.broker.clone();
    w.broker
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if matches!(call, BrokerCall::Get(_)) {
                broker.down.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }));
    let done = w.reset(&w.reset_envelope(180, "second-look")).await;
    assert!(!w.stopped_the_old_sandbox());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        row.last_provision_error
            .is_some_and(|words| words.starts_with("reset refused: ")),
        "the row has to say why nothing happened"
    );
    let _ = done;
}

#[tokio::test]
async fn a_refused_reset_gives_the_boot_back_to_whoever_started_it() {
    let mut stages = Vec::new();
    for started_by_operator in [false, true] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        if started_by_operator {
            let mut boots = w.deployments.boot_authorizations.lock().unwrap();
            let boot = boots.get_mut(&AGENT).unwrap();
            boot.operator = Some(alloy::primitives::Address::repeat_byte(0x0b));
            boot.operator_version = Some(1);
        }
        w.broker.refuse("create", 409, "rate_mismatch", "");
        let done = w.reset(&w.reset_envelope(180, "owner-reset")).await;
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        stages.push((started_by_operator, row.container_stage.state_tag()));
        let _ = done;
    }
    assert_eq!(stages, [(false, "stopped"), (true, "stopped")]);
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL; takes 100 s"]
async fn a_panicking_job_frees_its_lane_and_its_agent() {
    let w = stop_world();
    let (queue, pool) = queue().await;
    let other = SealId::repeat_byte(0x56);
    let job = queue.submit(w.reset_job("panics")).await.unwrap();
    let lane = tokio::spawn(crate::serve_lane(
        queue.clone(),
        "w".into(),
        Lane::Others,
        1,
        |payload: JobPayload| async move {
            assert!(
                payload.seal_id() != AGENT,
                "a bug that one agent's job hits"
            );
            Ok(())
        },
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = queue
        .submit(JobPayload::SandboxTeardown {
            seal_id: other,
            expected_sandbox_id: None,
        })
        .await
        .unwrap();
    let _stop = queue.submit(w.stop_job("sb-old", "now")).await.unwrap();
    let mut claimed = None;
    for _ in 0..98 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        claimed = queue.claim_next("w", Lane::Stops).await.unwrap();
        if claimed.is_some() {
            break;
        }
    }
    let state = |id| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<f64>)>(
                "SELECT status, EXTRACT(EPOCH FROM now() - heartbeat_at)::float8 FROM jobs WHERE id=$1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let (_, beat_age) = state(job).await;
    assert!(
        beat_age.is_some_and(|age| age > 45.0),
        "the heartbeat of the panicked job must stop when the job is gone; {} s old",
        beat_age.unwrap_or(0.0)
    );
    lane.abort();
    assert!(
        claimed.is_some(),
        "the stop never gets a turn while this worker lives"
    );
}
