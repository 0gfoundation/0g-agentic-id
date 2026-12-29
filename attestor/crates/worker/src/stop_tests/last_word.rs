use super::*;
use attestor_shared::jobs::PostgresJobQueue;
use attestor_shared::sandbox::envelope_names_sandbox;
use attestor_shared::traits::{ChainClient as _, JobQueue as _, Lane};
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
            match crate::jobs::run(&w.ctx, payload).await {
                Ok(()) => queue.complete(id).await.unwrap(),
                Err(e) => queue.fail(id, &e.to_string()).await.unwrap(),
            }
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

#[tokio::test(start_paused = true)]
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
        assert!(crate::jobs::run(&w.ctx, job).await.is_err(), "{verb}");
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        if row.last_provision_error.is_none() && w.told().is_empty() {
            silent.push(verb);
        }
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
            taken_at: None,
            kind: Some("sandbox_recreate".into()),
            seal_id: Some(AGENT),
            cause: ReapCause::Abandoned,
            followed: false,
        },
    )
    .await;
    assert!(settled);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("reset refused: the attestor was restarted while it was at it; look at the agent and reset it again"),
        "the agent is down, the row says it runs, and nobody is told"
    );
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
    assert!(w
        .reset(&w.reset_envelope(180, "second-look"))
        .await
        .is_err());
    assert!(!w.stopped_the_old_sandbox());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("reset refused: the sandbox broker is not available right now; try again"),
        "the row has to say why nothing happened"
    );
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
        assert!(w
            .reset(&w.reset_envelope(180, "owner-reset"))
            .await
            .is_err());
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        stages.push((started_by_operator, row.container_stage.state_tag()));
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
        tokio::sync::watch::channel(false).1,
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

fn sign_raw(key: [u8; 32], value: serde_json::Value) -> attestor_shared::types::SandboxEnvelope {
    use alloy::signers::{local::PrivateKeySigner, SignerSync};
    use base64::Engine as _;
    let signer = PrivateKeySigner::from_bytes(&alloy::primitives::B256::from(key)).unwrap();
    let bytes = serde_json::to_vec(&value).unwrap();
    let digest = attestor_shared::sandbox::eip191_digest(&bytes);
    let sig: Vec<u8> = signer
        .sign_hash_sync(&alloy::primitives::B256::from(digest))
        .unwrap()
        .into();
    attestor_shared::types::SandboxEnvelope {
        wallet_address: signer.address(),
        signed_message_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        wallet_signature: alloy::primitives::Bytes::from(sig),
    }
}

impl StopWorld {
    async fn runs_after_a_reset_on(&self, id: &str) {
        self.agent_runs_on(id).await;
        self.boot_holds(id).await;
    }

    fn stopped_at_the_broker(&self, id: &str) -> usize {
        self.broker
            .calls()
            .iter()
            .filter(|call| matches!(call, BrokerCall::Stop(sb) if sb == id))
            .count()
    }

    async fn stage_reason(&self) -> String {
        let row = self.deployments.get(AGENT).await.unwrap().unwrap();
        match &row.container_stage {
            StageStatus::Stopped { reason, .. } => format!("stopped: {reason}"),
            StageStatus::Failed { reason, .. } => format!("failed: {reason}"),
            other => other.state_tag().to_string(),
        }
    }
}

#[tokio::test]
async fn a_row_sandbox_stop_spends_the_envelope_once() {
    let w = stop_world();
    w.runs_after_a_reset_on("sb-new").await;
    let envelope = owner_envelope("stop", "sb-old", "spend-once");
    let first = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope.clone(),
            delegation: None,
        },
    )
    .await;
    let second = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await;
    assert!(first.is_ok(), "{first:?}");
    assert!(second.is_err(), "one envelope buys one call");
    assert_eq!(w.stopped_at_the_broker("sb-new"), 1);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(row.last_provision_error, None);
    assert!(matches!(row.container_stage, StageStatus::Stopped { .. }));
}

#[tokio::test]
async fn an_operators_stop_of_a_reset_sandbox_stops_the_row() {
    use attestor_shared::auth::operator::OperatorGrant;
    let mut w = stop_world();
    w.runs_after_a_reset_on("sb-new").await;
    let owner = attestor_shared::mocks::signed_request(
        &[0x11; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    let operator = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = owner;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(owner);
    w.ctx.chain = chain.clone();
    let checkpoint = chain.operator_checkpoint().await.ok();
    let proof = sign_raw(
        [0x11; 32],
        serde_json::json!({
            "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
            "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
            "owner": owner, "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": chrono::Utc::now().timestamp() + 3600,
            "issued_at": chrono::Utc::now().timestamp(),
            "checkpoint": checkpoint,
        }),
    );
    let mut grant = OperatorGrant {
        version: 1,
        owner,
        signed_message_b64: proof.signed_message_b64.clone(),
        signature: proof.wallet_signature,
        checkpoint_acceptance: None,
    };
    grant.checkpoint_acceptance =
        Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
    w.deployments
        .compare_and_swap_operator(AGENT, 0, grant)
        .await
        .unwrap()
        .unwrap();
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.sandbox_id = Some("sb-new".into());
        row.container_stage = StageStatus::Confirmed {
            at: chrono::Utc::now(),
        };
    }
    let envelope = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "stop",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 1},
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "operator-last-word",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-old",
        }),
    );
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await;
    assert!(done.is_ok(), "{done:?}");
    assert_eq!(w.stopped_at_the_broker("sb-new"), 1);
    assert_eq!(w.stage_reason().await, "stopped: operator_stop");
}

#[tokio::test]
async fn a_stop_for_the_old_deposit_sandbox_stops_the_new_one() {
    let w = stop_world();
    w.runs_after_a_reset_on("sb-new").await;
    let done = crate::jobs::run(&w.ctx, w.stop_job("sb-old", "cross-ways")).await;
    assert!(done.is_ok(), "{done:?}");
    assert_eq!(w.stopped_at_the_broker("sb-new"), 1);
    assert!(matches!(
        w.deployments
            .get(AGENT)
            .await
            .unwrap()
            .unwrap()
            .container_stage,
        StageStatus::Stopped { .. }
    ));
}

#[tokio::test]
async fn a_stop_for_an_account_sandbox_of_a_deposit_row_is_refused() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-dep").await;
    let done = crate::jobs::run(&w.ctx, w.stop_job("placed-1", "other-way")).await;
    assert!(done.is_err());
    assert!(w.calls().is_empty());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        row.last_provision_error
            .is_some_and(|words| words.starts_with("stop refused: ")),
        "the row has to say why nothing happened"
    );
}

#[tokio::test]
async fn a_stranger_envelope_sends_nothing_and_tells_nobody() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let envelope = attestor_shared::mocks::signed_request(
        &[0x99; 32],
        serde_json::json!({
            "action": "stop",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "stranger",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-old",
        }),
    );
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    assert!(w.calls().is_empty());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(row.last_provision_error, None);
}

#[tokio::test(start_paused = true)]
async fn a_chain_read_that_fails_once_costs_one_read_more() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_fails_first(1);
    w.ctx.chain = chain.clone();
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStart {
            seal_id: AGENT,
            sandbox_envelope: owner_envelope("start", "sb-old", "second-read"),
            delegation: None,
        },
    )
    .await;
    assert!(done.is_ok(), "{done:?}");
    assert_eq!(chain.owner_of_calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_chain_that_stays_silent_is_refused_told_and_sends_nothing() {
    for (verb, job) in [("start", "start"), ("stop", "stop"), ("reset", "reset")] {
        let mut w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let chain = Arc::new(attestor_shared::mocks::MockChain::new());
        chain.set_owner_of(StopWorld::agent_owner());
        chain.set_owner_of_failure(true);
        w.ctx.chain = chain.clone();
        let payload = match job {
            "reset" => w.reset_job("silent"),
            "stop" => w.stop_job("sb-old", "silent"),
            _ => JobPayload::SandboxStart {
                seal_id: AGENT,
                sandbox_envelope: owner_envelope("start", "sb-old", "silent"),
                delegation: None,
            },
        };
        let done = crate::jobs::run(&w.ctx, payload).await;
        assert!(done.is_err(), "{verb}: nothing was done");
        assert_eq!(chain.owner_of_calls(), 3, "{verb}: three reads");
        assert!(w.calls().is_empty(), "{verb}: nothing was sent");
        let envelope = match job {
            "reset" => w.reset_envelope(180, "silent"),
            "stop" => owner_envelope("stop", "sb-old", "silent"),
            _ => owner_envelope("start", "sb-old", "silent"),
        };
        assert!(
            !<InMemorySpentEnvelopes as attestor_shared::sandbox_ways::SpentEnvelopes>::is_spent(
                &*w.spent,
                envelope.wallet_address,
                "silent"
            )
            .await
            .unwrap(),
            "{verb}: the envelope was not used"
        );
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert_eq!(
            row.last_provision_error.as_deref(),
            Some(format!("{verb} refused: the chain did not answer; sign it again").as_str()),
            "{verb}: the row says why"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_reverted_owner_read_is_an_answer_not_repeated() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let mut agent = w.deployments.get(AGENT).await.unwrap().unwrap();
    agent.mint_stage = StageStatus::Confirmed {
        at: chrono::Utc::now() - chrono::Duration::hours(1),
    };
    w.deployments.seed(agent);
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_reverts(true);
    w.ctx.chain = chain.clone();
    let done = crate::jobs::run(&w.ctx, w.stop_job("sb-old", "reverted")).await;
    assert!(done.is_err(), "an answer that says no fails the request");
    assert_eq!(chain.owner_of_calls(), 1);
    assert!(w.calls().is_empty());
}

#[tokio::test]
async fn an_abandoned_start_with_no_open_stage_is_told_in_the_row() {
    for followed in [false, true] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        let settled = crate::jobs::settle_reaped_job(
            w.deployments.as_ref(),
            w.events.as_ref(),
            ReapedJob {
                id: Default::default(),
                taken_at: None,
                kind: Some("sandbox_start".into()),
                seal_id: Some(AGENT),
                cause: ReapCause::Abandoned,
                followed,
            },
        )
        .await;
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        if followed {
            assert!(settled);
            assert_eq!(
                row.last_provision_error, None,
                "a later request of the agent tells"
            );
        } else {
            assert_eq!(
                row.last_provision_error.as_deref(),
                Some("start refused: the attestor was restarted while it was at it; sign it again"),
                "the row has to say that the start did not happen"
            );
            assert!(w.told().iter().any(|words| words.contains("restarted")));
        }
    }
}

#[tokio::test]
async fn an_abandoned_start_with_an_open_stage_is_settled_as_today() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.container_stage = StageStatus::Submitted {
            tx_hash: None,
            at: chrono::Utc::now(),
        };
        row.provision_deadline = None;
    }
    let settled = crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        ReapedJob {
            id: Default::default(),
            taken_at: None,
            kind: Some("sandbox_start".into()),
            seal_id: Some(AGENT),
            cause: ReapCause::Abandoned,
            followed: false,
        },
    )
    .await;
    assert!(settled);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error, None,
        "an open stage is settled as today, not told"
    );
    assert!(row.provision_deadline.is_some());
}

#[tokio::test]
async fn an_operators_stop_of_a_reset_deposit_sandbox_is_told_as_refused() {
    use attestor_shared::auth::operator::OperatorGrant;
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    w.boot_holds("sb-new").await;
    let owner = attestor_shared::mocks::signed_request(
        &[0x11; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    let operator = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = owner;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(owner);
    w.ctx.chain = chain.clone();
    let checkpoint = chain.operator_checkpoint().await.ok();
    let proof = sign_raw(
        [0x11; 32],
        serde_json::json!({
            "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
            "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
            "owner": owner, "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": chrono::Utc::now().timestamp() + 3600,
            "issued_at": chrono::Utc::now().timestamp(),
            "checkpoint": checkpoint,
        }),
    );
    let mut grant = OperatorGrant {
        version: 1,
        owner,
        signed_message_b64: proof.signed_message_b64.clone(),
        signature: proof.wallet_signature,
        checkpoint_acceptance: None,
    };
    grant.checkpoint_acceptance =
        Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
    w.deployments
        .compare_and_swap_operator(AGENT, 0, grant)
        .await
        .unwrap()
        .unwrap();
    let envelope = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "stop",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 1},
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "operator-deposit-refused",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-old",
        }),
    );
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        row.last_provision_error
            .is_some_and(|it| it.starts_with("stop refused: ")),
        "sb-new runs on, and the operator's stop has left no trace"
    );
}

#[tokio::test]
async fn a_refused_stop_is_still_told_after_the_new_container_booted() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    let generation = w.boot_holds("sb-new").await;
    crate::jobs::run(&w.ctx, w.stop_job("sb-old", "during-reset"))
        .await
        .unwrap_err();
    let record = attestor_shared::ContainerRecord {
        pubkey: alloy::primitives::Bytes::from_static(&[2u8; 33]),
        image_hash: alloy::primitives::B256::repeat_byte(0x11),
        provider: attestor_shared::ProviderInstance {
            chain_id: 1,
            registry_address: alloy::primitives::Address::ZERO,
            app_id: "p".into(),
            registered_at: 1,
            signer: alloy::primitives::Address::ZERO,
        },
    };
    let claim = attestor_shared::auth::status::BootClaim {
        generation,
        ticket_hash: [9u8; 32],
        boot_id: alloy::primitives::B256::repeat_byte(1),
        started_at: 1,
    };
    let bound = w
        .deployments
        .bind_status_boot(AGENT, &record, [1u8; 32], None, &claim)
        .await;
    assert!(bound.unwrap());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        row.last_provision_error
            .is_some_and(|it| it.starts_with("stop refused: ")),
        "sb-new runs on, and the owner's stop has left no trace"
    );
}

#[tokio::test]
async fn a_stop_behind_a_reset_tells_no_raw_error_of_the_broker() {
    let w = stop_world();
    w.runs_after_a_reset_on("sb-new").await;
    w.broker
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    crate::jobs::run(&w.ctx, w.stop_job("sb-old", "down"))
        .await
        .unwrap_err();
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("stop refused: the sandbox broker is not available right now; try again")
    );
}

/// The identity is still known when the broker goes away: the stop itself
/// gets no connection.
#[tokio::test]
async fn a_stop_while_the_broker_cannot_be_had_says_so() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let broker = w.broker.clone();
    w.broker
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if matches!(call, BrokerCall::Stop(_)) {
                broker.down.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }));
    crate::jobs::run(&w.ctx, w.stop_job("sb-old", "stop-silent"))
        .await
        .unwrap_err();
    let d = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
    assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));
    assert_eq!(
        d.last_provision_error.as_deref(),
        Some("stop refused: the sandbox broker is not available right now; try again")
    );
}

#[tokio::test(start_paused = true)]
async fn a_report_during_the_chain_retries_does_not_swallow_the_refusal() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_failure(true);
    w.ctx.chain = Arc::new(chain);
    let report = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        w.deployments
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&AGENT)
            .unwrap()
            .container_stage = StageStatus::Confirmed {
            at: chrono::Utc::now(),
        };
    };
    let (done, ()) = tokio::join!(
        crate::jobs::run(&w.ctx, w.stop_job("sb-old", "report")),
        report
    );
    assert!(done.is_err());
    assert!(w.calls().is_empty(), "nothing was stopped");
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("stop refused: the chain did not answer; sign it again")
    );
}

#[tokio::test]
async fn a_stop_used_on_the_deposit_way_cannot_stop_the_account_sandbox() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let envelope = signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "stop", "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "one-signature", "payload": {}, "resource_id": "sb-old",
        }),
    );
    let job = || JobPayload::SandboxStop {
        seal_id: AGENT,
        sandbox_envelope: envelope.clone(),
        delegation: None,
    };
    crate::jobs::run(&w.ctx, job()).await.unwrap();
    w.runs_after_a_reset_on("sb-new").await;
    let again = crate::jobs::run(&w.ctx, job()).await;
    assert_eq!(
        w.stopped_at_the_broker("sb-new"),
        0,
        "one signature buys one stop"
    );
    assert!(again.is_err());
}

#[tokio::test]
async fn a_stop_overtaken_by_the_recovery_of_a_create_is_not_lost() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let rows = w.deployments.clone();
    w.broker
        .meanwhile
        .lock()
        .unwrap()
        .replace(Box::new(move |call| {
            if matches!(call, BrokerCall::Stop(_)) {
                rows.by_seal
                    .lock()
                    .unwrap()
                    .get_mut(&AGENT)
                    .unwrap()
                    .sandbox_id = Some("sb-new".into());
                rows.boot_authorizations
                    .lock()
                    .unwrap()
                    .get_mut(&AGENT)
                    .unwrap()
                    .sandbox_id = Some("sb-new".into());
            }
            Ok(())
        }));
    let _ = crate::jobs::run(&w.ctx, w.stop_job("sb-old", "overtaken")).await;
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        matches!(row.container_stage, StageStatus::Stopped { .. })
            || row
                .last_provision_error
                .is_some_and(|it| it.starts_with("stop refused: ")),
        "sb-new runs on and the row says nothing"
    );
}

#[tokio::test]
async fn a_stop_whose_write_came_too_late_is_told_only_when_another_sandbox_runs_on() {
    for (names, told) in [
        (Some("sb-new"), true),
        (Some("sb-old"), false),
        (None, false),
    ] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let rows = w.deployments.clone();
        w.broker
            .meanwhile
            .lock()
            .unwrap()
            .replace(Box::new(move |call| {
                if matches!(call, BrokerCall::Stop(_)) {
                    let now_on = names.map(String::from);
                    rows.by_seal.lock().unwrap().get_mut(&AGENT).unwrap().sandbox_id =
                        now_on.clone();
                    let mut boots = rows.boot_authorizations.lock().unwrap();
                    let boot = boots.get_mut(&AGENT).unwrap();
                    boot.sandbox_id = now_on;
                    boot.generation += 1;
                }
                Ok(())
            }));
        let ran = crate::jobs::run(&w.ctx, w.stop_job("sb-old", "too-late")).await;
        assert_eq!(ran.is_err(), told, "{names:?}: {ran:?}");
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert!(!matches!(row.container_stage, StageStatus::Stopped { .. }));
        assert_eq!(
            row.last_provision_error,
            told.then(|| format!("stop refused: {}", crate::jobs::CHANGED_MEANWHILE)),
            "{names:?}"
        );
    }
}

fn session_stop_envelope(
    nonce: &str,
    resource: &str,
    expires_in: i64,
) -> attestor_shared::types::SandboxEnvelope {
    signed_request(
        &[0x33; 32],
        serde_json::json!({
            "action": "stop",
            "expires_at": chrono::Utc::now().timestamp() + expires_in,
            "nonce": nonce,
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": resource,
        }),
    )
}

fn signed_session_record(
    w: &StopWorld,
) -> attestor_shared::auth::delegation::PresentedDelegation {
    use attestor_shared::auth::delegation::DelegationWire;
    let owner = StopWorld::agent_owner();
    let holder = session_stop_envelope("holder", "sb-old", 180).wallet_address;
    let record = DelegationWire {
        owner,
        holder,
        kind: "session".into(),
        agents: vec![format!("{AGENT:#x}")],
        permissions: vec!["start".into(), "stop".into()],
        issued_at: chrono::Utc::now().timestamp() - 10,
        expires_at: chrono::Utc::now().timestamp() + 3600,
        id: alloy::primitives::B256::repeat_byte(9),
    };
    let digest = record
        .signing_hash(w.ctx.cfg.chain_id, w.ctx.cfg.agentic_id_addr)
        .unwrap();
    let signature = sign_hash([7; 32], *digest);
    attestor_shared::auth::delegation::PresentedDelegation {
        record,
        signature,
    }
}

fn sign_hash(key: [u8; 32], digest: [u8; 32]) -> Vec<u8> {
    use alloy::signers::{local::PrivateKeySigner, SignerSync};
    let signer = PrivateKeySigner::from_bytes(&alloy::primitives::B256::from(key)).unwrap();
    signer
        .sign_hash_sync(&alloy::primitives::B256::from(digest))
        .unwrap()
        .into()
}

async fn remember_session(
    w: &StopWorld,
    presented: &attestor_shared::auth::delegation::PresentedDelegation,
) {
    w.ctx
        .delegations
        .record_seen(&presented.record, &presented.signature, chrono::Utc::now())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_session_stop_of_a_reset_deposit_sandbox_is_told_as_refused() {
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    w.boot_holds("sb-new").await;
    let presented = signed_session_record(&w);
    remember_session(&w, &presented).await;
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: session_stop_envelope("session-other-sandbox", "sb-old", 180),
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert!(
        row.last_provision_error
            .is_some_and(|it| it.starts_with("stop refused: ")),
        "sb-new runs on, and the session's stop has left no trace"
    );
}

#[tokio::test(start_paused = true)]
async fn an_expired_session_stop_is_told_as_refused() {
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let presented = signed_session_record(&w);
    remember_session(&w, &presented).await;
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: session_stop_envelope("session-late", "sb-old", -1),
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("stop refused: the request ran out before its turn came; sign it again"),
        "sb-old runs on, and the expired stop has left no trace"
    );
}

#[tokio::test]
async fn an_expired_operator_stop_is_told_as_refused() {
    use attestor_shared::auth::operator::OperatorGrant;
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    w.boot_holds("sb-new").await;
    let owner = attestor_shared::mocks::signed_request(
        &[0x11; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    let operator = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = owner;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(owner);
    w.ctx.chain = chain.clone();
    let checkpoint = chain.operator_checkpoint().await.ok();
    let proof = sign_raw(
        [0x11; 32],
        serde_json::json!({
            "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
            "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
            "owner": owner, "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": chrono::Utc::now().timestamp() + 3600,
            "issued_at": chrono::Utc::now().timestamp(),
            "checkpoint": checkpoint,
        }),
    );
    let mut grant = OperatorGrant {
        version: 1,
        owner,
        signed_message_b64: proof.signed_message_b64.clone(),
        signature: proof.wallet_signature,
        checkpoint_acceptance: None,
    };
    grant.checkpoint_acceptance =
        Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
    w.deployments
        .compare_and_swap_operator(AGENT, 0, grant)
        .await
        .unwrap()
        .unwrap();
    let envelope = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "stop",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 1},
            "expires_at": chrono::Utc::now().timestamp() - 1,
            "nonce": "operator-late",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-new",
        }),
    );
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("stop refused: the request ran out before its turn came; sign it again"),
        "sb-new runs on, and the expired operator stop has left no trace"
    );
}

#[tokio::test]
async fn a_revoked_session_stop_tells_nobody() {
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let presented = signed_session_record(&w);
    remember_session(&w, &presented).await;
    w.ctx
        .delegations
        .revoke(presented.record.id, presented.record.owner, chrono::Utc::now())
        .await
        .unwrap();
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: session_stop_envelope("session-revoked", "sb-old", 180),
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error, None,
        "a revoked session is not told"
    );
}

#[tokio::test]
async fn a_stop_valid_longer_than_five_minutes_stays_a_rejected_envelope() {
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let presented = signed_session_record(&w);
    remember_session(&w, &presented).await;
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: session_stop_envelope("session-too-long", "sb-old", 400),
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err(), "sign the same thing again and again");
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(row.last_provision_error, None, "too long is a bad request, not a refusal that ran out");
}

#[test]
fn the_row_carries_only_sentences_written_for_people() {
    use attestor_shared::sandbox_ways::Refused;
    let cases: Vec<(anyhow::Error, String)> = vec![
        (
            attestor_shared::broker::BrokerError {
                op: "stop",
                status: 403,
                code: "no_grant".into(),
                detail: String::new(),
                excluded_max_hourly: 0,
            }
            .into(),
            "this wallet has not allowed AgentDNA to order sandboxes from its 0G account, or that permission has ended; allow it again, then bring the agent back online".into(),
        ),
        (
            attestor_shared::broker::NoAnswer { op: "stop" }.into(),
            attestor_shared::broker::NO_ANSWER.into(),
        ),
        (
            attestor_shared::auth::operator::RuntimeAuthorizationError::Refused(
                attestor_shared::sandbox::NOT_CURRENT_SANDBOX,
            )
            .into(),
            attestor_shared::sandbox::NOT_CURRENT_SANDBOX.into(),
        ),
        (
            attestor_shared::auth::operator::RuntimeAuthorizationError::ChainUnavailable(
                anyhow::anyhow!("error sending request for url (https://rpc.0g.ai/)"),
            )
            .into(),
            "the chain did not answer; sign it again".into(),
        ),
        ( crate::jobs::ChainSilent.into(), "the chain did not answer; sign it again".into()),
        ( anyhow::Error::new(Refused::WrongSeller).into(), Refused::WrongSeller.to_string() ),
        ( anyhow::anyhow!(crate::jobs::CHANGED_MEANWHILE), crate::jobs::CHANGED_MEANWHILE.into() ),
        ( anyhow::anyhow!("error sending request for url (https://evmrpc-testnet.0g.ai/)"), "the attestor could not finish it; sign it again".into() ),
        ( anyhow::anyhow!("a bug of mine, plain and internal"), "the attestor could not finish it; sign it again".into() ),
        (
            attestor_shared::sandbox::SandboxError {
                op: "stop".into(),
                status: Some(409),
                message: "the deposit provider refused this stop".into(),
            }
            .into(),
            "sandbox stop: 409 — the deposit provider refused this stop".into(),
        ),
        (
            attestor_shared::sandbox::SandboxError {
                op: "stop".into(),
                status: None,
                message: "error sending request for url (https://rpc.0g.ai/)".into(),
            }
            .into(),
            "the attestor could not finish it; sign it again".into(),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(
            crate::jobs::row_words(&error),
            expected,
            "{error:#}",
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_the_row_cannot_hold_keeps_the_job_open_for_the_reaper() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_failure(true);
    w.ctx.chain = Arc::new(chain);
    w.deployments
        .fail_record_provision_error
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let done = crate::jobs::run(&w.ctx, w.stop_job("sb-old", "silent-row")).await;
    assert!(
        done.as_ref().is_err_and(crate::jobs::is_unsettled),
        "{done:?}"
    );
    w.deployments
        .fail_record_provision_error
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let settled = crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        attestor_shared::types::ReapedJob {
            id: Default::default(),
            taken_at: None,
            kind: Some("sandbox_stop".into()),
            seal_id: Some(AGENT),
            cause: attestor_shared::types::ReapCause::Abandoned,
            followed: false,
        },
    )
    .await;
    assert!(settled);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("stop refused: the attestor was restarted while it was at it; sign it again"),
        "the reaper tells what the row could not hold"
    );
}

#[tokio::test(start_paused = true)]
async fn a_row_that_cannot_be_read_leaves_the_job_open() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(StopWorld::agent_owner());
    w.ctx.chain = Arc::new(chain);
    w.deployments.fail_get.store(true, std::sync::atomic::Ordering::SeqCst);
    let done = crate::jobs::run(&w.ctx, w.stop_job("sb-old", "unreadable")).await;
    assert!(
        done.as_ref().is_err_and(crate::jobs::is_unsettled),
        "{done:?}"
    );
    assert!(w.calls().is_empty(), "nothing was stopped");
}

#[tokio::test]
async fn a_stop_of_a_sandbox_paid_the_other_way_names_the_way() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-dep").await;
    let done = crate::jobs::run(&w.ctx, w.stop_job("sb-dep", "wrong-seller")).await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some(
            "stop refused: this sandbox is paid another way than the signed request says; refresh and sign again"
        ),
        "a refusal written for people reaches the row in its own words"
    );
}

#[tokio::test]
async fn an_owners_stop_of_another_sandbox_names_the_sandbox_in_the_row() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    w.boot_holds("sb-new").await;
    crate::jobs::run(&w.ctx, w.stop_job("sb-old", "other-sandbox"))
        .await
        .unwrap_err();
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some(
            "stop refused: the signed sandbox is not this agent's current sandbox; refresh and sign again"
        ),
    );
}

#[tokio::test]
async fn a_stop_while_the_broker_cannot_be_authenticated_says_so() {
    let w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.broker
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    crate::jobs::run(&w.ctx, w.stop_job("placed-1", "broker-away"))
        .await
        .unwrap_err();
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("stop refused: the sandbox broker is not available right now; try again"),
    );
}

#[tokio::test]
async fn a_start_by_a_wallet_that_is_not_the_payer_names_the_payer() {
    use attestor_shared::auth::operator::OperatorGrant;
    let mut w = stop_world();
    w.agent_runs_on("placed-1").await;
    w.boot_holds("placed-1").await;
    let owner = attestor_shared::mocks::signed_request(
        &[0x11; 32],
        serde_json::json!({"action": "stop", "resource_id": "placed-1"}),
    )
    .wallet_address;
    let operator = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({"action": "stop", "resource_id": "placed-1"}),
    )
    .wallet_address;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = owner;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(owner);
    w.ctx.chain = chain.clone();
    let checkpoint = chain.operator_checkpoint().await.ok();
    let proof = sign_raw(
        [0x11; 32],
        serde_json::json!({
            "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
            "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
            "owner": owner, "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": chrono::Utc::now().timestamp() + 3600,
            "issued_at": chrono::Utc::now().timestamp(),
            "checkpoint": checkpoint,
        }),
    );
    let mut grant = OperatorGrant {
        version: 1,
        owner,
        signed_message_b64: proof.signed_message_b64.clone(),
        signature: proof.wallet_signature,
        checkpoint_acceptance: None,
    };
    grant.checkpoint_acceptance =
        Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
    w.deployments
        .compare_and_swap_operator(AGENT, 0, grant)
        .await
        .unwrap()
        .unwrap();
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.sandbox_id = Some("placed-1".into());
        row.container_stage = StageStatus::Confirmed {
            at: chrono::Utc::now(),
        };
    }
    {
        let mut boots = w.deployments.boot_authorizations.lock().unwrap();
        let boot = boots.get_mut(&AGENT).unwrap();
        boot.sandbox_id = Some("placed-1".into());
        boot.enabled = true;
        boot.owner = Some(owner);
        boot.operator = Some(operator);
        boot.operator_version = Some(1);
    }
    w.broker
        .orders
        .lock()
        .unwrap()
        .get_mut("placed-1")
        .unwrap()
        .state = "stopped".into();
    let envelope = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "start",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 1},
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "operator-not-the-payer",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "placed-1",
        }),
    );
    crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStart {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await
    .unwrap_err();
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    let told = row.last_provision_error.expect("told");
    assert!(
        told.starts_with("start refused: only the wallet that pays for this sandbox can start it"),
        "{told}"
    );
    assert!(
        told.ends_with("); reset the agent to run it on your own account"),
        "{told}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_refusal_whose_second_read_fails_leaves_the_job_open() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_failure(true);
    w.ctx.chain = Arc::new(chain);
    let rows = w.deployments.clone();
    let set_failure = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        rows.fail_get.store(true, std::sync::atomic::Ordering::SeqCst);
    };
    let (done, ()) = tokio::join!(
        crate::jobs::run(&w.ctx, w.stop_job("sb-old", "late-read")),
        set_failure
    );
    assert!(
        done.as_ref().is_err_and(crate::jobs::is_unsettled),
        "{done:?}"
    );
}

#[tokio::test]
async fn a_stop_of_an_agent_stopped_already_spends_its_envelope() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.container_stage = StageStatus::Stopped {
            at: chrono::Utc::now(),
            reason: "user_stop".into(),
        };
    }
    *w.sandbox.sandbox_state.lock().unwrap() = Some("stopped".into());
    let envelope = signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "stop", "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "already-stopped", "payload": {}, "resource_id": "sb-old",
        }),
    );
    let job = || JobPayload::SandboxStop {
        seal_id: AGENT,
        sandbox_envelope: envelope.clone(),
        delegation: None,
    };
    crate::jobs::run(&w.ctx, job()).await.unwrap();
    w.runs_after_a_reset_on("sb-new").await;
    let again = crate::jobs::run(&w.ctx, job()).await;
    assert_eq!(w.stopped_at_the_broker("sb-new"), 0, "one signature buys one stop");
    assert!(again.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error, None,
        "the second copy is only logged"
    );
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn an_operators_stop_behind_an_owners_reset_stops_the_new_sandbox_once() {
    use attestor_shared::auth::operator::OperatorGrant;
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let owner = attestor_shared::mocks::signed_request(
        &[0x11; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-old"}),
    )
    .wallet_address;
    let operator = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-old"}),
    )
    .wallet_address;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = owner;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(owner);
    w.ctx.chain = chain.clone();
    let checkpoint = chain.operator_checkpoint().await.ok();
    let proof = sign_raw(
        [0x11; 32],
        serde_json::json!({
            "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
            "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
            "owner": owner, "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": chrono::Utc::now().timestamp() + 3600,
            "issued_at": chrono::Utc::now().timestamp(),
            "checkpoint": checkpoint,
        }),
    );
    let mut grant = OperatorGrant {
        version: 1,
        owner,
        signed_message_b64: proof.signed_message_b64.clone(),
        signature: proof.wallet_signature,
        checkpoint_acceptance: None,
    };
    grant.checkpoint_acceptance =
        Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
    w.deployments
        .compare_and_swap_operator(AGENT, 0, grant)
        .await
        .unwrap()
        .unwrap();
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.sandbox_id = Some("sb-old".into());
        row.container_stage = StageStatus::Confirmed {
            at: chrono::Utc::now(),
        };
    }
    {
        let mut boots = w.deployments.boot_authorizations.lock().unwrap();
        let boot = boots.get_mut(&AGENT).unwrap();
        boot.sandbox_id = Some("sb-old".into());
        boot.enabled = true;
        boot.owner = Some(owner);
    }
    let (queue, _pool) = queue().await;
    w.broker
        .takes
        .lock()
        .unwrap()
        .insert("create", Duration::from_millis(600));
    let owner_reset = signed_request(
        &[0x11; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "owner-reset",
            "payload": {"snapshot": "stub", "max_hourly_micros": 20000},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "",
        }),
    );
    queue
        .submit(JobPayload::SandboxRecreate {
            seal_id: AGENT,
            sandbox_envelope: owner_reset,
        })
        .await
        .unwrap();
    let envelope = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "stop",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 1},
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "operator-behind-reset",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-old",
        }),
    );
    let press_stop = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        queue
            .submit(JobPayload::SandboxStop {
                seal_id: AGENT,
                sandbox_envelope: envelope,
                delegation: None,
            })
            .await
            .unwrap();
    };
    tokio::join!(serve(&w, &queue), press_stop);
    assert_eq!(
        w.broker
            .calls()
            .iter()
            .filter(|call| matches!(call, BrokerCall::Stop(sb) if sb != "sb-old"))
            .count(),
        1,
        "the new sandbox is stopped at the broker, once: {:?}",
        w.broker.calls()
    );
    assert_eq!(w.running(), Vec::<String>::new(), "nothing runs on");
}

#[tokio::test]
async fn a_reaped_start_whose_row_was_written_since_it_was_taken_is_not_told() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let settled = crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        attestor_shared::types::ReapedJob {
            id: Default::default(),
            kind: Some("sandbox_start".into()),
            seal_id: Some(AGENT),
            cause: attestor_shared::types::ReapCause::Abandoned,
            taken_at: Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
            followed: false,
        },
    )
    .await;
    assert!(settled);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error, None,
        "the worker died after the start; the row shows it ran"
    );
}

#[tokio::test]
async fn a_reaped_stop_whose_sandbox_stopped_since_it_was_taken_is_not_told() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.container_stage = StageStatus::Stopped {
            at: chrono::Utc::now(),
            reason: "user_stop".into(),
        };
    }
    let settled = crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        attestor_shared::types::ReapedJob {
            id: Default::default(),
            kind: Some("sandbox_stop".into()),
            seal_id: Some(AGENT),
            cause: attestor_shared::types::ReapCause::Abandoned,
            taken_at: Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
            followed: false,
        },
    )
    .await;
    assert!(settled);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error, None,
        "the worker died after the stop was carried out"
    );
}

#[tokio::test]
async fn a_reaped_start_whose_call_never_reached_the_row_is_told() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let settled = crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        attestor_shared::types::ReapedJob {
            id: Default::default(),
            kind: Some("sandbox_start".into()),
            seal_id: Some(AGENT),
            cause: attestor_shared::types::ReapCause::Abandoned,
            taken_at: Some(chrono::Utc::now() + chrono::Duration::minutes(1)),
            followed: false,
        },
    )
    .await;
    assert!(settled);
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error.as_deref(),
        Some("start refused: the attestor was restarted while it was at it; sign it again"),
        "the worker died before the call; whoever follows the row must not pay twice"
    );
}

#[tokio::test]
async fn a_cut_off_request_is_told_unless_the_row_went_on() {
    let ago = |seconds: i64| chrono::Utc::now() - chrono::Duration::seconds(seconds);
    let open = |at| StageStatus::Submitted { tx_hash: None, at };
    let runs = |at| StageStatus::Confirmed { at };
    let stopped = |at| StageStatus::Stopped { at, reason: "user_stop".into() };
    // The worker took each of them a minute ago.
    for (what, kind, stage, boot_made, told) in [
        ("a start whose stage an earlier start opened", "sandbox_start", open(ago(120)), 3600, false),
        ("a start that runs since", "sandbox_start", runs(ago(30)), 3600, false),
        ("a start by a clock three seconds behind", "sandbox_start", runs(ago(63)), 3600, false),
        ("a start that did nothing", "sandbox_start", stopped(ago(600)), 3600, true),
        ("a start of what never ran", "sandbox_start", StageStatus::NotStarted, 3600, true),
        ("a reset while the old container reports on", "sandbox_recreate", runs(ago(1)), 3600, true),
        ("a reset whose old container said goodbye", "sandbox_recreate", stopped(ago(50)), 3600, true),
        ("a reset right after its new boot was made", "sandbox_recreate", runs(ago(70)), 50, true),
        ("a reset whose new sandbox comes up", "sandbox_recreate", open(ago(50)), 50, false),
        ("a reset whose new sandbox runs", "sandbox_recreate", runs(ago(10)), 50, false),
        ("a reset whose new sandbox was stopped", "sandbox_recreate", stopped(ago(10)), 50, false),
        ("a stop that was carried out", "sandbox_stop", stopped(ago(50)), 3600, false),
        ("a stop of what still runs", "sandbox_stop", runs(ago(10)), 3600, true),
        ("a stop of what had stopped long before", "sandbox_stop", stopped(ago(600)), 3600, true),
    ] {
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        w.deployments
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&AGENT)
            .unwrap()
            .container_stage = stage.clone();
        if matches!(stage, StageStatus::Submitted { .. }) {
            w.deployments
                .by_seal
                .lock()
                .unwrap()
                .get_mut(&AGENT)
                .unwrap()
                .provision_deadline = Some(ago(-60));
        }
        w.deployments
            .boot_authorizations
            .lock()
            .unwrap()
            .get_mut(&AGENT)
            .unwrap()
            .ticket_issued_at = Some(ago(boot_made).timestamp());
        let settled = crate::jobs::settle_reaped_job(
            w.deployments.as_ref(),
            w.events.as_ref(),
            ReapedJob {
                id: Default::default(),
                kind: Some(kind.into()),
                seal_id: Some(AGENT),
                cause: ReapCause::Abandoned,
                taken_at: Some(ago(60)),
                followed: false,
            },
        )
        .await;
        assert!(settled, "{what}");
        let row = w.deployments.get(AGENT).await.unwrap().unwrap();
        assert_eq!(row.last_provision_error.is_some(), told, "{what}: {:?}", row.last_provision_error);
    }
}

#[tokio::test]
async fn a_cut_off_stop_is_told_once_its_row_can_be_read_again() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    for reads in [false, true] {
        w.deployments
            .fail_get
            .store(!reads, std::sync::atomic::Ordering::SeqCst);
        let settled = crate::jobs::settle_reaped_job(
            w.deployments.as_ref(),
            w.events.as_ref(),
            ReapedJob {
                id: Default::default(),
                kind: Some("sandbox_stop".into()),
                seal_id: Some(AGENT),
                cause: ReapCause::Abandoned,
                taken_at: Some(chrono::Utc::now()),
                followed: false,
            },
        )
        .await;
        assert_eq!(settled, reads);
    }
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    let told = row.last_provision_error.expect("the stop is told");
    assert!(told.starts_with("stop refused: "), "{told}");
}

#[tokio::test]
async fn a_stop_of_an_operator_whose_authorization_ended_tells_nobody() {
    use attestor_shared::auth::operator::OperatorGrant;
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    w.boot_holds("sb-new").await;
    let owner = attestor_shared::mocks::signed_request(
        &[0x11; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    let operator = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({"action": "stop", "resource_id": "sb-new"}),
    )
    .wallet_address;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = owner;
    let chain = Arc::new(attestor_shared::mocks::MockChain::new());
    chain.set_owner_of(owner);
    w.ctx.chain = chain.clone();
    let checkpoint = chain.operator_checkpoint().await.ok();
    let proof = sign_raw(
        [0x11; 32],
        serde_json::json!({
            "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
            "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
            "owner": owner, "base_version": 0, "operator": operator,
            "allow_recreate": false, "expires_at": chrono::Utc::now().timestamp() + 3600,
            "issued_at": chrono::Utc::now().timestamp(),
            "checkpoint": checkpoint,
        }),
    );
    let mut grant = OperatorGrant {
        version: 1,
        owner,
        signed_message_b64: proof.signed_message_b64.clone(),
        signature: proof.wallet_signature,
        checkpoint_acceptance: None,
    };
    grant.checkpoint_acceptance =
        Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
    w.deployments
        .compare_and_swap_operator(AGENT, 0, grant)
        .await
        .unwrap()
        .unwrap();
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.sandbox_id = Some("sb-new".into());
        row.container_stage = StageStatus::Confirmed {
            at: chrono::Utc::now(),
        };
    }
    w.deployments
        .boot_authorizations
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .owner = Some(owner);
    {
        let mut boots = w.deployments.boot_authorizations.lock().unwrap();
        let boot = boots.get_mut(&AGENT).unwrap();
        boot.operator = Some(operator);
        boot.operator_version = Some(1);
    }
    let envelope = attestor_shared::mocks::signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "stop",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 2},
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "operator-former",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-new",
        }),
    );
    let done = crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStop {
            seal_id: AGENT,
            sandbox_envelope: envelope,
            delegation: None,
        },
    )
    .await;
    assert!(done.is_err());
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    assert_eq!(
        row.last_provision_error, None,
        "an operator whose authorization has ended is not told"
    );
}

mod nothing_done;
