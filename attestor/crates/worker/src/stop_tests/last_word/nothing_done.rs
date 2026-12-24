use super::*;
use attestor_shared::auth::operator::OperatorGrant;

async fn told_text(w: &StopWorld) -> Option<String> {
    w.deployments
        .get(AGENT)
        .await
        .unwrap()
        .unwrap()
        .last_provision_error
}

fn reaped(kind: &str, taken_secs_ago: i64) -> ReapedJob {
    ReapedJob {
        id: Default::default(),
        kind: Some(kind.into()),
        seal_id: Some(AGENT),
        cause: ReapCause::Abandoned,
        taken_at: Some(chrono::Utc::now() - chrono::Duration::seconds(taken_secs_ago)),
        followed: false,
    }
}
#[tokio::test]
async fn a_reset_of_an_operator_renewed_while_it_waited_is_told() {
    let mut w = stop_world();
    w.deposit_agent_runs_on("sb-new").await;
    w.boot_holds("sb-new").await;
    let owner = signed_request(&[0x11; 32], serde_json::json!({"action": "stop"})).wallet_address;
    let operator =
        signed_request(&[0x22; 32], serde_json::json!({"action": "stop"})).wallet_address;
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
    for base_version in [0i64, 1] {
        let proof = sign_raw(
            [0x11; 32],
            serde_json::json!({
                "domain": "AgenticID.Operator.v1", "chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "owner": owner, "base_version": base_version, "operator": operator,
                "allow_recreate": true, "expires_at": chrono::Utc::now().timestamp() + 3600,
                "issued_at": chrono::Utc::now().timestamp(),
                "checkpoint": checkpoint,
            }),
        );
        let mut grant = OperatorGrant {
            version: base_version + 1,
            owner,
            signed_message_b64: proof.signed_message_b64.clone(),
            signature: proof.wallet_signature,
            checkpoint_acceptance: None,
        };
        grant.checkpoint_acceptance =
            Some(attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap());
        w.deployments
            .compare_and_swap_operator(AGENT, base_version, grant)
            .await
            .unwrap()
            .unwrap();
    }
    let reset = signed_request(
        &[0x22; 32],
        serde_json::json!({
            "action": "create",
            "agentic_id": {"chain_id": w.ctx.cfg.chain_id,
                "contract": w.ctx.cfg.agentic_id_addr, "seal_id": AGENT,
                "operator_version": 1},
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "operator-reset",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "",
        }),
    );
    let done = w.reset(&reset).await;
    let error = format!("{:#}", done.unwrap_err());
    assert!(error.contains("version mismatch"), "{error}");
    let told = told_text(&w).await;
    assert!(
        told.as_deref().is_some_and(|it| it.starts_with("reset refused: ")),
        "still the operator, nothing was reset, and the row says {told:?}"
    );
}
#[tokio::test]
async fn a_start_cut_off_right_after_a_stop_is_told() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .container_stage = StageStatus::Stopped {
        at: chrono::Utc::now() - chrono::Duration::seconds(302),
        reason: "user_stop".into(),
    };
    assert!(
        crate::jobs::settle_reaped_job(
            w.deployments.as_ref(),
            w.events.as_ref(),
            reaped("sandbox_start", 301),
        )
        .await
    );
    assert!(
        told_text(&w).await.is_some_and(|it| it.starts_with("start refused: ")),
        "the agent stays stopped, the start is gone, and the row says nothing"
    );
}
#[tokio::test]
async fn a_start_whose_container_stopped_after_it_was_taken_is_not_told_again() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.deployments
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&AGENT)
        .unwrap()
        .container_stage = StageStatus::Stopped {
        at: chrono::Utc::now() - chrono::Duration::seconds(10),
        reason: "user_stop".into(),
    };
    assert!(
        crate::jobs::settle_reaped_job(
            w.deployments.as_ref(),
            w.events.as_ref(),
            reaped("sandbox_start", 301),
        )
        .await
    );
    assert_eq!(told_text(&w).await, None, "the row tells it by itself");
}
async fn reaped_after(text: &str) -> Option<String> {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    w.deployments
        .record_provision_error(AGENT, text.into(), false, None)
        .await
        .unwrap();
    crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        reaped("sandbox_stop", 300),
    )
    .await;
    told_text(&w).await
}

#[tokio::test]
async fn a_start_dying_under_a_refused_stop_of_the_meantime_is_told() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        rows.get_mut(&AGENT).unwrap().container_stage = StageStatus::Stopped {
            at: chrono::Utc::now() - chrono::Duration::seconds(600),
            reason: "user_stop".into(),
        };
    }
    w.deployments
        .record_provision_error(
            AGENT,
            "stop refused: the chain did not answer; sign it again".into(),
            false,
            None,
        )
        .await
        .unwrap();
    crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        reaped("sandbox_start", 300),
    )
    .await;
    assert_eq!(
        told_text(&w).await.as_deref(),
        Some("start refused: the attestor was restarted while it was at it; sign it again")
    );
}
#[tokio::test]
async fn a_cut_off_request_keeps_the_refusal_it_told() {
    let text = "stop refused: the chain did not answer; sign it again";
    assert_eq!(reaped_after(text).await.as_deref(), Some(text));
}

#[tokio::test]
async fn a_cut_off_request_is_told_over_the_refusal_of_another_kind() {
    let text = "reset refused: the price has risen above the highest you signed for; look at it again and sign";
    assert_eq!(
        reaped_after(text).await.as_deref(),
        Some("stop refused: the attestor was restarted while it was at it; sign it again")
    );
}
#[tokio::test]
async fn a_cut_off_request_replaces_a_text_from_before_it_was_taken() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.last_provision_error = Some("stop refused: an older refusal".into());
        row.last_provision_error_at =
            Some(chrono::Utc::now() - chrono::Duration::seconds(400));
    }
    crate::jobs::settle_reaped_job(
        w.deployments.as_ref(),
        w.events.as_ref(),
        reaped("sandbox_stop", 300),
    )
    .await;
    assert_eq!(
        told_text(&w).await.as_deref(),
        Some("stop refused: the attestor was restarted while it was at it; sign it again")
    );
}
#[tokio::test(start_paused = true)]
async fn a_refused_provision_does_not_swallow_a_refused_stop() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_failure(true);
    w.ctx.chain = Arc::new(chain);
    let refused = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        w.deployments
            .record_provision_refusal(AGENT, "certificate signature: wrong signer".into(), None)
            .await
            .unwrap();
    };
    let (done, ()) = tokio::join!(
        crate::jobs::run(&w.ctx, w.stop_job("sb-old", "swallowed")),
        refused
    );
    assert!(done.is_err());
    assert!(w.calls().is_empty(), "nothing was stopped");
    assert_eq!(w.running(), vec!["sb-old".to_string()], "it runs on");
    let told = told_text(&w).await;
    assert!(
        told.as_deref().is_some_and(|it| it.starts_with("stop refused: ")),
        "the sandbox runs on; the row says {told:?}, the events {:?}",
        w.told()
    );
}
#[tokio::test(start_paused = true)]
async fn a_refused_provision_does_not_swallow_a_refused_start() {
    let mut w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    let chain = attestor_shared::mocks::MockChain::new();
    chain.set_owner_of(StopWorld::agent_owner());
    chain.set_owner_of_failure(true);
    w.ctx.chain = Arc::new(chain);
    let refused = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        w.deployments
            .record_provision_refusal(AGENT, "certificate signature: wrong signer".into(), None)
            .await
            .unwrap();
    };
    let start = JobPayload::SandboxStart {
        seal_id: AGENT,
        sandbox_envelope: owner_envelope("start", "sb-old", "swallowed-start"),
        delegation: None,
    };
    let (done, ()) = tokio::join!(crate::jobs::run(&w.ctx, start), refused);
    assert!(done.is_err());
    assert!(w.calls().is_empty(), "nothing was started");
    let told = told_text(&w).await;
    assert!(
        told.as_deref().is_some_and(|it| it.starts_with("start refused: ")),
        "the container runs on; the row says {told:?}, the events {:?}",
        w.told()
    );
}
#[tokio::test]
#[ignore = "needs AGENTDNA_TEST_DATABASE_URL"]
async fn a_second_copy_of_a_waiting_stop_leaves_a_later_start_alone() {
    for copied in [false, true] {
        let (queue, _pool) = queue().await;
        let w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let stop = w.stop_job("sb-old", "one-stop");
        queue.submit(stop.clone()).await.unwrap();
        queue
            .submit(JobPayload::SandboxStart {
                seal_id: AGENT,
                sandbox_envelope: owner_envelope("start", "sb-old", "then-start"),
                delegation: None,
            })
            .await
            .unwrap();
        if copied {
            queue.submit(stop).await.unwrap();
        }
        serve(&w, &queue).await;
        let started = w
            .calls()
            .iter()
            .any(|call| matches!(call, BrokerCall::Start(id) if id == "sb-old"));
        assert!(started, "copied={copied}: the start pressed last is gone; the row says {:?}", told_text(&w).await);
    }
}
#[tokio::test]
async fn nobody_reads_the_address_of_a_runner_after_a_failed_stop() {
    let w = stop_world();
    w.deposit_agent_runs_on("sb-old").await;
    {
        let mut rows = w.deployments.by_seal.lock().unwrap();
        let row = rows.get_mut(&AGENT).unwrap();
        row.container_stage = StageStatus::Submitted {
            tx_hash: None,
            at: chrono::Utc::now() - chrono::Duration::minutes(20),
        };
        row.provision_deadline = Some(chrono::Utc::now() - chrono::Duration::minutes(1));
    }
    *w.sandbox.sandbox_state.lock().unwrap() = Some("started".into());
    w.sandbox
        .app_stop_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    *w.sandbox.fail_status.lock().unwrap() = Some(502);
    *w.sandbox.fail_msg.lock().unwrap() =
        Some("connect ECONNREFUSED 10.1.2.3:3003 (http://runner.internal:3003/stop)".into());
    crate::provision_deadline::reconcile_provision_timeouts(
        w.deployments.as_ref(),
        attestor_shared::runtime_creates::in_memory().as_ref(),
        w.sandbox.as_ref(),
        w.events.as_ref(),
        chrono::Utc::now(),
    )
    .await;
    let row = w.deployments.get(AGENT).await.unwrap().unwrap();
    let public = serde_json::to_value(row.for_everybody()).unwrap();
    let public = public.to_string();
    assert!(
        !public.contains("10.1.2.3") && !public.contains("runner.internal"),
        "GET /deployment/:seal hands this to everybody: {public}"
    );
}
#[test]
fn a_stop_signed_for_the_old_deposit_provider_says_what_to_do() {
    let words = "owner envelope targets another provider; refresh config and sign again";
    let error: anyhow::Error = attestor_shared::sandbox::SandboxError {
        op: "stop".into(),
        status: None,
        message: words.into(),
    }
    .into();
    assert_eq!(attestor_shared::without_addresses(words), words, "it names no host");
    let row = crate::jobs::row_words(&error);
    assert!(row.contains(words), "d07cbd8c said it; now the row says: {row}");
}
