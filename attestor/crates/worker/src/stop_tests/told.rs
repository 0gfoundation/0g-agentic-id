use super::*;
use alloy::primitives::Address;
use attestor_shared::auth::operator::RuntimeAuthorizationError;
use attestor_shared::auth::status::NOT_RESUMABLE;
use attestor_shared::broker::BrokerError;
use attestor_shared::runtime_creates::PendingRuntimeCreate;
use attestor_shared::sandbox_ways::Refused;
use attestor_shared::types::Deployment;

const OVERTAKEN: &str = "start refused: the sandbox was stopped while this start was on its way; start it again if it should run";

impl StopWorld {
    async fn row(&self) -> Deployment {
        self.deployments.get(AGENT).await.unwrap().unwrap()
    }

    /// The agent was stopped; its sandbox is at the broker in `state`.
    async fn stopped_agent(&self, state: &str) {
        self.agent_runs_on("sb-old").await;
        let mut row = self.row().await;
        row.container_stage = StageStatus::Stopped {
            at: chrono::Utc::now(),
            reason: "user_stop".into(),
        };
        self.deployments.seed(row);
        self.broker
            .orders
            .lock()
            .unwrap()
            .get_mut("sb-old")
            .unwrap()
            .state = state.into();
    }

    async fn run_as_owner(&self, verb: &str) -> anyhow::Result<()> {
        let envelope = match verb {
            "reset" => self.reset_envelope(180, "by-owner"),
            _ => owner_envelope(verb, "sb-old", "by-owner"),
        };
        crate::jobs::run(
            &self.ctx,
            match verb {
                "start" => JobPayload::SandboxStart {
                    seal_id: AGENT,
                    sandbox_envelope: envelope,
                    delegation: None,
                },
                "stop" => JobPayload::SandboxStop {
                    seal_id: AGENT,
                    sandbox_envelope: envelope,
                    delegation: None,
                },
                _ => JobPayload::SandboxRecreate {
                    seal_id: AGENT,
                    sandbox_envelope: envelope,
                },
            },
        )
        .await
    }

    fn warnings(&self) -> Vec<String> {
        self.events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect()
    }

    async fn assert_told_once(&self, words: &str) {
        assert_eq!(self.row().await.last_provision_error.as_deref(), Some(words));
        assert!(self.row().await.last_provision_error_at.is_some());
        assert_eq!(self.warnings(), [words]);
    }
}

#[tokio::test]
async fn a_start_of_a_sandbox_that_lost_its_ticket_is_told_in_the_row() {
    let w = stop_world();
    w.stopped_agent("stopped").await;
    w.run_as_owner("start").await.unwrap_err();
    w.assert_told_once(&format!("start refused: {NOT_RESUMABLE}")).await;
    assert!(w.calls().is_empty(), "{:?}", w.calls());
}

#[tokio::test]
async fn a_reset_while_the_last_sandbox_is_still_being_set_up_is_told_in_the_row() {
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    let owner = StopWorld::agent_owner();
    let generation = w
        .deployments
        .prepare_status_boot(AGENT, Some([9u8; 32]), owner)
        .await
        .unwrap()
        .expect("generation");
    w.ctx
        .runtime_creates
        .record(&PendingRuntimeCreate {
            seal_id: AGENT,
            generation,
            sandbox_id: "sb-new".into(),
            container_pubkey: None,
            owner,
            actor: owner,
            operator_version: None,
            old_sandbox_id: Some("sb-old".into()),
        })
        .await
        .unwrap();
    w.run_as_owner("reset").await.unwrap();
    w.assert_told_once("reset refused: the sandbox of the last start is still being set up; try again in a few minutes")
        .await;
    assert!(!w.stopped_the_old_sandbox());
}

#[tokio::test]
async fn a_request_that_fails_anywhere_else_is_told_once_and_without_the_raw_error() {
    for verb in ["start", "stop", "reset"] {
        let mut w = stop_world();
        w.agent_runs_on("sb-old").await;
        w.boot_holds("sb-old").await;
        let chain = attestor_shared::mocks::MockChain::new();
        chain.set_owner_of_failure(true);
        w.ctx.chain = Arc::new(chain);
        let error = w.run_as_owner(verb).await.unwrap_err();
        let words = w.row().await.last_provision_error.unwrap_or_default();
        assert!(words.starts_with(&format!("{verb} refused: ")), "{words}");
        assert!(words.ends_with("; sign it again"), "{words}");
        w.assert_told_once(&words).await;
        let _ = error;
    }
}

#[test]
fn only_words_written_for_people_leave_the_worker() {
    let denied = |text: &'static str| anyhow::anyhow!(text);
    let broker = |status, code: &str| BrokerError {
        op: "start",
        status,
        code: code.into(),
        detail: String::new(),
        excluded_max_hourly: 0,
    };
    let cases: Vec<(anyhow::Error, Option<String>)> = vec![
        (Refused::UsedAlready.into(), None),
        (
            RuntimeAuthorizationError::Denied(denied("not the owner")).into(),
            None,
        ),
        (
            RuntimeAuthorizationError::ChainUnavailable(denied("http://10.0.0.7:3545")).into(),
            Some(crate::jobs::CHAIN_SILENT.into()),
        ),
        (
            RuntimeAuthorizationError::StoreUnavailable(denied("pool timed out")).into(),
            Some(crate::jobs::NOT_FINISHED.into()),
        ),
        (
            RuntimeAuthorizationError::BadEnvelopeRequest(denied("no such field")).into(),
            Some("no such field".into()),
        ),
        (
            broker(503, "registry_unavailable").into(),
            Some(broker(503, "registry_unavailable").sentence()),
        ),
        (
            anyhow::anyhow!(crate::jobs::CHANGED_MEANWHILE),
            Some(crate::jobs::CHANGED_MEANWHILE.into()),
        ),
        (
            sqlx::Error::PoolTimedOut.into(),
            Some(crate::jobs::NOT_FINISHED.into()),
        ),
        (
            anyhow::anyhow!("error sending request for url ({})", "http://10.0.0.7:3545"),
            Some(crate::jobs::NOT_FINISHED.into()),
        ),
    ];
    for (error, words) in cases {
        assert_eq!(crate::jobs::words_of(&error), words, "{error:?}");
    }
}

#[tokio::test]
async fn a_start_that_a_later_stop_overtook_leaves_the_agent_down() {
    let w = stop_world();
    w.stopped_agent("started").await;
    w.boot_holds("sb-old").await;
    w.broker.refuse("start", 409, "stopped_since", "");
    w.run_as_owner("start").await.unwrap();
    assert!(
        matches!(&w.row().await.container_stage, StageStatus::Stopped { reason, .. } if reason == "resume_not_started"),
        "{:?}",
        w.row().await.container_stage
    );
    w.assert_told_once(OVERTAKEN).await;
    assert_eq!(
        w.calls(),
        [BrokerCall::Get("sb-old".into()), BrokerCall::Start("sb-old".into())]
    );
}

#[tokio::test]
async fn a_start_beside_another_one_waits_for_the_container_of_that_one() {
    let w = stop_world();
    w.stopped_agent("starting").await;
    w.boot_holds("sb-old").await;
    w.broker.refuse("start", 409, "start_under_way", "");
    w.run_as_owner("start").await.unwrap();
    assert!(matches!(
        w.row().await.container_stage,
        StageStatus::Submitted { .. }
    ));
}

#[tokio::test]
async fn an_operator_whose_grant_ended_gains_nothing_from_a_boot_given_back() {
    let operator = signed_request(&[8; 32], serde_json::json!({})).wallet_address;
    assert_ne!(operator, Address::ZERO);
    let w = stop_world();
    w.agent_runs_on("sb-old").await;
    w.boot_holds("sb-old").await;
    {
        let mut boots = w.deployments.boot_authorizations.lock().unwrap();
        let boot = boots.get_mut(&AGENT).unwrap();
        boot.operator = Some(operator);
        boot.operator_version = Some(1);
    }
    w.broker.refuse("create", 409, "no_provider", "");
    w.run_as_owner("reset").await.unwrap_err();
    assert!(matches!(
        w.row().await.container_stage,
        StageStatus::Stopped { .. }
    ));
    let told = w.row().await.last_provision_error;
    let start = signed_request(
        &[8; 32],
        serde_json::json!({
            "action": "start",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "by-operator",
            "payload": {},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "sb-old",
        }),
    );
    crate::jobs::run(
        &w.ctx,
        JobPayload::SandboxStart {
            seal_id: AGENT,
            sandbox_envelope: start,
            delegation: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        !w.calls()
            .iter()
            .any(|call| matches!(call, BrokerCall::Start(_))),
        "{:?}",
        w.calls()
    );
    assert_eq!(w.row().await.last_provision_error, told);
}
