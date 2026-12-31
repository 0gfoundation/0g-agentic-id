use attestor_shared::commits::CommitStore;
use attestor_shared::runtime_creates::RuntimeCreateRepo;
use attestor_shared::traits::ExpiredProvision;
use attestor_shared::{
    ContainerReportStatus, DeploymentRepo, EventBus, SandboxClient, StageStatus, WsEvent,
};
use chrono::{DateTime, Duration, Utc};

use crate::jobs::ProviderView;
use crate::sweep::SLOW_START_GIVEUP_SECS;

/// Told to the owner whose start ended in an error.
const START_CRASHED: &str = "the sandbox failed while it started; start the agent again, or reset it to get a new sandbox";

pub const EXTEND_BY_SECS: i64 = 5 * 60;
const ASKS_AGAIN_WITHIN_SECS: i64 = 6 * 60;
const NO_SANDBOX: &str = "no sandbox was created for it";
const NEVER_REPORTED: &str = "the agent never reported that it runs";

pub async fn wait_for_open_saves(
    deployments: &dyn DeploymentRepo,
    commits: &dyn CommitStore,
    now: DateTime<Utc>,
) {
    let expired = match deployments.expired_provision_candidates(now).await {
        Ok(expired) => expired,
        Err(e) => {
            tracing::warn!(error = %e, "provision deadline query failed");
            return;
        }
    };
    for e in expired.iter().filter(|e| e.sandbox_id.as_deref().is_some_and(|s| !s.is_empty())) {
        let waits = async {
            let Some(boot) = deployments.boot_authorization(e.seal_id).await? else {
                return Ok(false);
            };
            let since = now - Duration::seconds(ASKS_AGAIN_WITHIN_SECS);
            commits.holds_up_a_start(e.seal_id, boot.ticket_hash, Some(since)).await
        }
        .await;
        match waits {
            Ok(true) => {
                tracing::warn!(?e.seal_id, "provision deadline: the start waits for the agent's last save, deadline moved 5 minutes ahead");
                extend(deployments, e, now).await;
            }
            Ok(false) => {}
            Err(error) => {
                let error: anyhow::Error = error;
                tracing::warn!(?e.seal_id, %error, "provision deadline: whether a save is open could not be read");
            }
        }
    }
}

pub async fn reconcile_provision_timeouts(
    deployments: &dyn DeploymentRepo,
    creates: &dyn RuntimeCreateRepo,
    sandbox: &dyn SandboxClient,
    events: &dyn EventBus,
    now: DateTime<Utc>,
) {
    let expired = match deployments.expired_provision_candidates(now).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "provision deadline query failed");
            return;
        }
    };
    for e in expired {
        if e.sandbox_id.as_deref().unwrap_or("").is_empty() {
            end_without_sandbox(deployments, creates, events, e, now).await;
        } else {
            reconcile_one(deployments, sandbox, events, e, now).await;
        }
    }
}

async fn end_without_sandbox(
    deployments: &dyn DeploymentRepo,
    creates: &dyn RuntimeCreateRepo,
    events: &dyn EventBus,
    e: ExpiredProvision,
    now: DateTime<Utc>,
) {
    let ended = async {
        if let Some(boot) = deployments.boot_authorization(e.seal_id).await? {
            if creates.has_pending(e.seal_id, boot.generation).await? {
                extend(deployments, &e, now).await;
                return Ok(false);
            }
        }
        let failed = StageStatus::Failed {
            at: now,
            reason: NO_SANDBOX.to_string(),
        };
        deployments
            .end_start_without_sandbox(e.seal_id, e.deadline, failed)
            .await
    }
    .await;
    match ended {
        Ok(true) => {
            tracing::warn!(?e.seal_id, "provision deadline: no sandbox was ever bound; the start is over");
            let _ = events
                .publish(WsEvent::ContainerFailed {
                    seal_id: e.seal_id,
                    reason: NO_SANDBOX.to_string(),
                })
                .await;
        }
        Ok(false) => {}
        Err(err) => {
            let err: anyhow::Error = err;
            tracing::warn!(?e.seal_id, error = %err, "provision deadline: a start without a sandbox could not be ended");
        }
    }
}

fn spent_stage(
    e: &ExpiredProvision,
    now: DateTime<Utc>,
    stopped_for: Option<&attestor_shared::SandboxInfo>,
    last_words: Option<String>,
) -> StageStatus {
    match &e.timeout_reason {
        Some(reason) => StageStatus::Stopped {
            at: now,
            reason: reason.clone(),
        },
        None => {
            let said = stopped_for
                .and_then(|info| info.stop_reason.as_deref())
                .and_then(|reason| attestor_shared::broker::stop_reason_in_words(Some(reason)));
            StageStatus::Failed {
                at: now,
                reason: said.unwrap_or_else(|| match last_words {
                    Some(words) if e.provisioned => format!("{NEVER_REPORTED}; it said last: {words}"),
                    None if e.provisioned => NEVER_REPORTED.to_string(),
                    _ => "provision timeout".to_string(),
                }),
            }
        }
    }
}

async fn extend(deployments: &dyn DeploymentRepo, e: &ExpiredProvision, now: DateTime<Utc>) {
    match deployments
        .set_provision_deadline_if(
            e.seal_id,
            e.deadline,
            e.timeout_reason.clone(),
            now + Duration::seconds(EXTEND_BY_SECS),
        )
        .await
    {
        Ok(written) if !written => {
            tracing::info!(?e.seal_id, "provision deadline: row changed while it was inspected — deadline not extended");
        }
        Err(err) => {
            tracing::warn!(?e.seal_id, error = %err, "provision deadline extension failed");
        }
        _ => {}
    }
}

/// Whether the sandbox was made for this very boot and the agent never came up
/// in it. Any other sandbox stays where it is when a start, reset or retry
/// fails: its disk is the only copy of what the agent has not saved.
async fn nobody_ran_in(deployments: &dyn DeploymentRepo, e: &ExpiredProvision, sandbox: &str) -> bool {
    if e.timeout_reason.is_some() || e.provisioned {
        return false;
    }
    let Ok(Some(boot)) = deployments.boot_authorization(e.seal_id).await else {
        return false;
    };
    let has_reported = e
        .last_heartbeat
        .is_some_and(|at| boot.ticket_issued_at.is_some_and(|issued| at.timestamp() >= issued));
    boot.enabled && boot.holds_current_ticket(Some(sandbox)) && !has_reported
}

async fn reconcile_one(
    deployments: &dyn DeploymentRepo,
    sandbox: &dyn SandboxClient,
    events: &dyn EventBus,
    e: ExpiredProvision,
    now: DateTime<Utc>,
) {
    let mut provider_state: Option<String> = None;
    let mut stopped_for: Option<attestor_shared::SandboxInfo> = None;
    let view = match e.sandbox_id.as_deref().filter(|s| !s.is_empty()) {
        None => ProviderView::Unknown,
        Some(sb) => match sandbox.get_sandbox(sb).await {
            Ok(None) => ProviderView::Missing,
            Ok(Some(info)) => {
                let view = ProviderView::of(&info.state, info.desired_state.as_deref());
                if matches!(view, ProviderView::Broken | ProviderView::Crashed) {
                    provider_state = Some(info.state.clone());
                } else if matches!(view, ProviderView::Draining | ProviderView::Down) {
                    stopped_for = Some(info);
                }
                view
            }
            Err(err) => {
                tracing::warn!(?e.seal_id, sandbox_id = sb, error = %err, "provision deadline: get_sandbox failed");
                ProviderView::Unknown
            }
        },
    };
    match view {
        ProviderView::StartPending | ProviderView::Unknown => {
            if matches!(view, ProviderView::Unknown) {
                crate::sweep::publish_warning(
                    deployments,
                    events,
                    e.seal_id,
                    crate::sweep::UNKNOWN_WARNING.to_string(),
                    now,
                )
                .await;
            }
            if matches!(view, ProviderView::StartPending) && e.start_seen_at.is_some() {
                if let Some(sb) = e.sandbox_id.as_deref() {
                    let _ = deployments.set_start_seen_at(e.seal_id, sb, None).await;
                }
            }
            tracing::warn!(
                ?e.seal_id,
                ?view,
                "provision deadline: keeping Submitted, deadline moved 5 minutes ahead"
            );
            extend(deployments, &e, now).await;
            return;
        }
        ProviderView::StartStuck => {
            let first_seen = match e.start_seen_at {
                Some(first_seen) => first_seen,
                None => {
                    if let Some(sb) = e.sandbox_id.as_deref() {
                        let _ = deployments
                            .set_start_seen_at(e.seal_id, sb, Some(now))
                            .await;
                    }
                    now
                }
            };
            if now - first_seen < Duration::seconds(SLOW_START_GIVEUP_SECS) {
                tracing::warn!(
                    ?e.seal_id,
                    "provision deadline: the provider has not finished starting the sandbox, deadline moved 5 minutes ahead"
                );
                extend(deployments, &e, now).await;
                return;
            }
        }
        _ => {}
    }
    let Some(sb) = e.sandbox_id.clone().filter(|s| !s.is_empty()) else {
        return;
    };
    let broken_state = provider_state.clone();
    let start_crashed = matches!(view, ProviderView::Crashed) && e.timeout_reason.is_some();
    let row = deployments.get(e.seal_id).await.ok().flatten();
    let refusal = row.as_ref().and_then(|d| d.last_provision_refusal.clone());
    let last_words = row
        .and_then(|d| d.container_status)
        .filter(|s| s.level == ContainerReportStatus::Starting)
        .and_then(|s| s.reason);
    let stage = match refusal {
        Some(refusal) => StageStatus::Failed {
            at: now,
            reason: refusal,
        },
        None => match view {
            ProviderView::Missing => StageStatus::Failed {
                at: now,
                reason: "the sandbox is gone".to_string(),
            },
            ProviderView::Broken | ProviderView::Crashed if !start_crashed => StageStatus::Failed {
                at: now,
                reason: broken_state
                    .as_deref()
                    .map(|state| format!("sandbox {state}"))
                    .unwrap_or_else(|| "the sandbox is broken".to_string()),
            },
            _ => spent_stage(&e, now, stopped_for.as_ref(), last_words),
        },
    };
    if matches!(view, ProviderView::Running | ProviderView::StartStuck) {
        let unchanged = match deployments.expired_provision_candidates(now).await {
            Ok(still) => still
                .iter()
                .any(|c| c.seal_id == e.seal_id && c.sandbox_id == e.sandbox_id),
            Err(_) => false,
        };
        if !unchanged {
            tracing::info!(?e.seal_id, sandbox_id = %sb, "provision deadline: deployment changed while its sandbox was inspected — no stop");
            return;
        }
        if let Err(err) = sandbox.stop_as_app(e.seal_id, &sb).await {
            tracing::warn!(?e.seal_id, sandbox_id = %sb, error = %err, "provision deadline: stop failed (a later pass retries)");
            if matches!(view, ProviderView::Running) && e.start_seen_at.is_some() {
                let _ = deployments.set_start_seen_at(e.seal_id, &sb, None).await;
            }
            crate::sweep::publish_warning(
                deployments,
                events,
                e.seal_id,
                format!("stop failed: {}", crate::jobs::row_words(&err)),
                now,
            )
            .await;
            return;
        }
    }
    match deployments
        .set_provision_stage_if(e.seal_id, &sb, now, stage.clone())
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(?e.seal_id, sandbox_id = %sb, "provision deadline: deployment changed during reconcile — leaving alone");
            return;
        }
        Err(err) => {
            tracing::warn!(?e.seal_id, error = %err, "provision deadline: stage write failed");
            return;
        }
    }
    if matches!(view, ProviderView::Broken | ProviderView::Crashed)
        && broken_state
            .as_deref()
            .is_some_and(|state| matches!(state, "error" | "build_failed"))
        && nobody_ran_in(deployments, &e, &sb).await
    {
        if let Err(err) = sandbox.admin_delete(&sb).await {
            tracing::warn!(?e.seal_id, sandbox_id = %sb, error = %err, "provision deadline: admin_delete failed (non-fatal)");
        }
    }
    if start_crashed && matches!(stage, StageStatus::Stopped { .. }) {
        if let Err(err) =
            crate::jobs::tell_refused_by(deployments, events, e.seal_id, "start", START_CRASHED).await
        {
            tracing::warn!(?e.seal_id, error = %err, "provision deadline: the owner could not be told that the start failed");
        }
    }
    let event = match stage {
        StageStatus::Stopped { reason, .. } => WsEvent::ContainerStopped {
            seal_id: e.seal_id,
            reason,
        },
        StageStatus::Failed { reason, .. } => WsEvent::ContainerFailed {
            seal_id: e.seal_id,
            reason,
        },
        _ => return,
    };
    let _ = events.publish(event).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::B256;
    use attestor_shared::mocks::{ConfigurableSandbox, InMemoryDeploymentRepo, InMemoryEventBus};
    use attestor_shared::{SandboxEnvelope, SandboxInfo as Info};
    use attestor_shared::SealId;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    const SEAL: [u8; 32] = [0x9c; 32];

    struct World {
        repo: InMemoryDeploymentRepo,
        sandbox: ConfigurableSandbox,
        events: InMemoryEventBus,
    }

    impl World {
        fn new(reason: Option<&str>, start_seen: Option<DateTime<Utc>>) -> Self {
            let repo = InMemoryDeploymentRepo::new();
            let mut d = attestor_shared::mocks::deployment_fixture(B256::from(SEAL));
            d.phase = attestor_shared::DeploymentPhase::Running;
            d.storage_stage = StageStatus::Confirmed { at: Utc::now() };
            d.mint_stage = StageStatus::Confirmed { at: Utc::now() };
            d.container_stage = StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            };
            d.sandbox_id = Some("sb-1".into());
            d.provision_deadline = Some(Utc::now() - Duration::minutes(1));
            d.provision_timeout_reason = reason.map(str::to_string);
            d.start_seen_at = start_seen;
            repo.seed(d);
            Self {
                repo,
                sandbox: ConfigurableSandbox::new(),
                events: InMemoryEventBus::new(),
            }
        }

        fn set_state(&self, state: Option<&str>, desired: Option<&str>) {
            *self.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            *self.sandbox.sandbox_desired_state.lock().unwrap() = desired.map(str::to_string);
        }

        /// The boot as a create leaves it, with the sandbox that came of it.
        fn boot_made(&self, sandbox: Option<&str>, issued: DateTime<Utc>) {
            self.repo.boot_authorizations.lock().unwrap().insert(
                B256::from(SEAL),
                attestor_shared::auth::status::BootAuthorization {
                    generation: 1,
                    ticket_hash: [7; 32],
                    ticket_issued_at: Some(issued.timestamp()),
                    enabled: true,
                    started_at: 0,
                    owner: None,
                    sandbox_id: sandbox.map(str::to_string),
                    container_pubkey: None,
                    operator: None,
                    operator_version: None,
                },
            );
        }

        async fn run(&self, now: DateTime<Utc>) {
            reconcile_provision_timeouts(
                &self.repo,
                attestor_shared::runtime_creates::in_memory().as_ref(),
                &self.sandbox,
                &self.events,
                now,
            )
            .await;
        }

        fn stage(&self) -> StageStatus {
            self.repo
                .by_seal
                .lock()
                .unwrap()
                .get(&B256::from(SEAL))
                .unwrap()
                .container_stage
                .clone()
        }

        fn row(&self) -> attestor_shared::Deployment {
            self.repo
                .by_seal
                .lock()
                .unwrap()
                .get(&B256::from(SEAL))
                .unwrap()
                .clone()
        }
    }

    #[tokio::test]
    async fn a_start_that_waits_for_the_last_save_is_not_late() {
        use attestor_shared::auth::status::BootAuthorization;
        use attestor_shared::commits::{AgentCommit, InMemoryCommitStore, KnownBoot, Outcome};
        let now = Utc::now();
        let save = AgentCommit::parse(
            &serde_json::json!({
                "v": 1, "seal_id": B256::from(SEAL), "agent_id": "1", "base": B256::ZERO,
                "entries": [{"description": "{}", "hash": B256::ZERO}], "sealed_keys": ["0xaa"], "files": [],
            })
            .to_string(),
        )
        .unwrap();
        let (disk, other_disk) = ([1; 32], [2; 32]);
        for (saved_on, waits) in [(other_disk, true), (disk, false)] {
            let commits = InMemoryCommitStore::new();
            let w = World::new(None, None);
            w.set_state(Some("started"), None);
            w.repo.boot_authorizations.lock().unwrap().insert(
                B256::from(SEAL),
                BootAuthorization {
                    generation: 1,
                    ticket_hash: disk,
                    ticket_issued_at: None,
                    enabled: true,
                    started_at: 1,
                    owner: None,
                    sandbox_id: Some("sb-1".into()),
                    container_pubkey: None,
                    operator: None,
                    operator_version: None,
                },
            );
            let boot = [7; 32];
            commits.know(
                B256::from(SEAL),
                KnownBoot { current: Some(boot), ticket: Some(saved_on), ..KnownBoot::default() },
            );
            commits.submit(&save, boot, alloy::primitives::Address::ZERO, now).await.unwrap();
            let look = |at: DateTime<Utc>| {
                let (w, commits) = (&w, commits.as_ref());
                async move {
                    wait_for_open_saves(&w.repo, commits, at).await;
                    w.run(at).await;
                    matches!(w.stage(), StageStatus::Submitted { .. })
                }
            };
            assert_eq!(look(now).await, waits, "{:?}", w.stage());
            if !waits {
                continue;
            }
            let until = now + Duration::seconds(EXTEND_BY_SECS);
            assert_eq!(w.row().provision_deadline, Some(until));
            let open = commits.claim("w", now).await.unwrap().unwrap();
            let seal = B256::from(SEAL);
            commits.settle(seal, 1, &open.claim, &Outcome::Stale, false, now).await.unwrap();
            let soon = until + Duration::seconds(1);
            assert!(look(soon).await, "it may not have asked again since: {:?}", w.stage());
            let late = soon + Duration::seconds(EXTEND_BY_SECS + 1);
            assert!(!look(late).await);
            assert!(matches!(w.stage(), StageStatus::Failed { .. }), "{:?}", w.stage());
        }
    }

    #[tokio::test]
    async fn a_start_that_never_ran_ends_with_what_the_agent_said_last() {
        use attestor_shared::ContainerStatus;
        let now = Utc::now();
        for (level, bound, ends) in [
            (ContainerReportStatus::Starting, true, format!("{NEVER_REPORTED}; it said last: the storage does not answer")),
            (ContainerReportStatus::Warning, true, NEVER_REPORTED.to_string()),
            (ContainerReportStatus::Starting, false, "provision timeout".to_string()),
        ] {
            let w = World::new(None, None);
            w.set_state(Some("started"), None);
            if bound {
                w.repo.status_bindings.lock().unwrap().insert(B256::from(SEAL), [7; 32]);
            }
            w.repo.by_seal.lock().unwrap().get_mut(&B256::from(SEAL)).unwrap().container_status = Some(ContainerStatus {
                level,
                reason: Some("the storage does not answer".into()),
                at: now,
            });
            w.run(now).await;
            match w.stage() {
                StageStatus::Failed { reason, .. } => assert_eq!(reason, ends),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_running_sandbox_is_stopped_then_recorded_by_its_reason() {
        let now = Utc::now();
        let w = World::new(Some("resume_not_started"), None);
        w.set_state(Some("started"), None);
        w.run(now).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "resume_not_started");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);

        let w = World::new(None, None);
        w.set_state(Some("started"), None);
        w.run(now).await;
        match w.stage() {
            StageStatus::Failed { reason, .. } => {
                assert_eq!(reason, "provision timeout");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_running_sandbox_whose_stop_fails_keeps_its_deadline() {
        let now = Utc::now();
        let w = World::new(Some("resume_not_started"), None);
        w.set_state(Some("started"), None);
        w.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        w.run(now).await;
        assert!(matches!(w.stage(), StageStatus::Submitted { .. }), "{:?}", w.stage());
        assert!(w.row().provision_deadline.is_some());
        let warns: Vec<String> = w
            .events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(warns.len(), 1);
        assert!(warns[0].starts_with("stop failed: "), "{warns:?}");
    }

    #[tokio::test]
    async fn a_start_pending_sandbox_keeps_submitted_with_the_deadline_moved_ahead() {
        let now = Utc::now();
        let w = World::new(None, None);
        w.set_state(Some("restoring"), Some("started"));
        w.run(now).await;
        let row = w.row();
        assert!(matches!(row.container_stage, StageStatus::Submitted { .. }));
        assert!(row
            .provision_deadline
            .is_some_and(|d| d > now + Duration::seconds(4 * 60)));
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_start_stuck_sandbox_under_30_minutes_keeps_submitted_and_marks_the_row() {
        let now = Utc::now();
        let w = World::new(None, None);
        w.set_state(Some("creating"), None);
        w.run(now).await;
        let row = w.row();
        assert!(matches!(row.container_stage, StageStatus::Submitted { .. }));
        assert_eq!(row.start_seen_at.map(|t| t.timestamp_micros()), Some(now.timestamp_micros()));
        assert!(row
            .provision_deadline
            .is_some_and(|d| d > now + Duration::seconds(4 * 60)));
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_recorded_refusal_becomes_the_failed_outcome() {
        let now = Utc::now();
        for reason in [Some("resume_not_started"), None] {
            let w = World::new(reason, None);
            {
                let mut rows = w.repo.by_seal.lock().unwrap();
                rows.get_mut(&B256::from(SEAL))
                    .unwrap()
                    .last_provision_refusal = Some("provision refused: bad image".into());
            }
            w.set_state(Some("started"), None);
            w.run(now).await;
            match w.stage() {
                StageStatus::Failed { reason, .. } => {
                    assert_eq!(reason, "provision refused: bad image", "{reason:?}");
                }
                other => panic!("{reason:?}: expected Failed, got {other:?}"),
            }
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1, "{reason:?}");
        }
    }

    #[tokio::test]
    async fn a_once_refused_stop_then_a_dead_resume_ends_resume_not_started() {
        let now = Utc::now();
        let w = World::new(Some("resume_not_started"), None);
        {
            let mut rows = w.repo.by_seal.lock().unwrap();
            rows.get_mut(&B256::from(SEAL))
                .unwrap()
                .last_provision_error = Some("stop refused: upstream 503".into());
        }
        w.set_state(Some("started"), None);
        w.run(now).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "resume_not_started");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_real_refusal_ends_failed_with_its_text_for_every_ending_view() {
        let now = Utc::now();
        let views = [
            (Some("started"), None::<&str>),
            (None::<&str>, None::<&str>),
            (Some("error"), None::<&str>),
        ];
        for (state, desired) in views {
            let w = World::new(Some("resume_not_started"), None);
            {
                let mut rows = w.repo.by_seal.lock().unwrap();
                rows.get_mut(&B256::from(SEAL))
                    .unwrap()
                    .last_provision_refusal = Some("provision refused: bad image".into());
            }
            w.set_state(state, desired);
            w.run(now).await;
            match w.stage() {
                StageStatus::Failed { reason, .. } => {
                    assert_eq!(reason, "provision refused: bad image", "{state:?}");
                }
                other => panic!("{state:?}: expected Failed, got {other:?}"),
            }
            let told = w.row().last_provision_error;
            assert!(told.is_none(), "{state:?}: a start would only be refused again: {told:?}");
        }
    }

    #[tokio::test]
    async fn the_final_write_clears_the_row_warning() {
        let now = Utc::now();
        for (state, desired) in [("started", None), ("started", Some("stopped"))] {
            let w = World::new(Some("resume_not_started"), None);
            w.repo
                .set_container_warning(
                    B256::from(SEAL),
                    crate::sweep::UNKNOWN_WARNING.to_string(),
                    now,
                )
                .await
                .unwrap();
            w.set_state(Some(state), desired);
            w.run(now).await;
            match w.stage() {
                StageStatus::Stopped { .. } => {}
                other => panic!("{state}: expected Stopped, got {other:?}"),
            }
            assert!(
                w.row()
                    .container_status
                    .and_then(|cs| cs.reason.clone())
                    .is_none(),
                "a Stopped/Failed write clears the warning"
            );
            assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn a_running_sandbox_whose_stop_fails_clears_the_start_mark() {
        let now = Utc::now();
        let w = World::new(None, Some(now - Duration::minutes(10)));
        w.set_state(Some("started"), None);
        w.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        w.run(now).await;
        assert!(matches!(w.stage(), StageStatus::Submitted { .. }), "{:?}", w.stage());
        assert!(
            w.row().start_seen_at.is_none(),
            "a pass that sees Running clears the mark, a failed stop included"
        );
    }

    #[tokio::test]
    async fn a_start_stuck_sandbox_past_the_limit_whose_stop_fails_tries_again_at_once() {
        let now = Utc::now();
        let w = World::new(Some("resume_not_started"), Some(now - Duration::minutes(31)));
        w.set_state(Some("creating"), None);
        w.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        w.run(now).await;
        assert!(matches!(w.stage(), StageStatus::Submitted { .. }), "{:?}", w.stage());
        assert!(
            w.row().start_seen_at.is_some(),
            "a failed stop keeps the StartStuck mark"
        );
        w.sandbox.app_stop_fails.store(false, Ordering::SeqCst);
        w.run(now + Duration::seconds(1)).await;
        assert_eq!(
            w.sandbox.app_stop_calls.load(Ordering::SeqCst),
            2,
            "the next pass tries the stop again at once"
        );
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "resume_not_started");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_refusal_survives_an_unknown_extension_and_decides_the_deadline() {
        let now = Utc::now();
        let w = World::new(Some("resume_not_started"), None);
        {
            let mut rows = w.repo.by_seal.lock().unwrap();
            rows.get_mut(&B256::from(SEAL))
                .unwrap()
                .last_provision_refusal = Some("provision refused: bad image".into());
        }
        w.set_state(Some("teleported"), None);
        w.run(now).await;
        let extended = w
            .row()
            .provision_deadline
            .expect("the extension moved the deadline");
        assert_eq!(
            w.row().last_provision_refusal.as_deref(),
            Some("provision refused: bad image"),
            "a single pass with an unreadable provider keeps the refusal"
        );
        w.set_state(Some("started"), None);
        w.run(extended + Duration::seconds(1)).await;
        match w.stage() {
            StageStatus::Failed { reason, .. } => {
                assert_eq!(reason, "provision refused: bad image");
            }
            other => panic!("expected Failed with the refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_start_pending_answer_clears_the_start_mark() {
        let now = Utc::now();
        let w = World::new(None, Some(now - Duration::minutes(10)));
        w.set_state(Some("restoring"), Some("started"));
        w.run(now).await;
        assert_eq!(w.row().start_seen_at, None);
    }

    #[tokio::test]
    async fn a_start_stuck_sandbox_at_30_minutes_is_stopped_as_running() {
        let now = Utc::now();
        let w = World::new(Some("resume_not_started"), Some(now - Duration::minutes(31)));
        w.set_state(Some("creating"), None);
        w.run(now).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "resume_not_started");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert!(w.row().start_seen_at.is_none());
    }

    #[tokio::test]
    async fn draining_and_down_sandboxes_record_their_reason_without_a_stop() {
        let now = Utc::now();
        for (state, desired) in [("started", Some("stopped")), ("stopped", None)] {
            let w = World::new(Some("resume_not_started"), None);
            w.set_state(Some(state), desired);
            w.run(now).await;
            match w.stage() {
                StageStatus::Stopped { reason, .. } => {
                    assert_eq!(reason, "resume_not_started", "{state}");
                }
                other => panic!("{state}: expected Stopped, got {other:?}"),
            }
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0, "{state}");

            let w = World::new(None, None);
            w.set_state(Some(state), desired);
            w.run(now).await;
            match w.stage() {
                StageStatus::Failed { reason, .. } => {
                    assert_eq!(reason, "provision timeout", "{state}");
                }
                other => panic!("{state}: expected Failed, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_missing_sandbox_is_failed_and_never_reaped() {
        let now = Utc::now();
        let w = World::new(None, None);
        *w.sandbox.sandbox_state.lock().unwrap() = None;
        w.run(now).await;
        match w.stage() {
            StageStatus::Failed { reason, .. } => {
                assert_eq!(reason, "the sandbox is gone");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_start_that_ends_in_an_error_leaves_the_agents_disk_alone() {
        let now = Utc::now();
        for state in ["build_failed", "destroyed"] {
            let w = World::new(Some(attestor_shared::traits::RESUME_NOT_STARTED), None);
            w.set_state(Some(state), Some("started"));
            w.run(now).await;
            match w.stage() {
                StageStatus::Failed { reason, .. } => {
                    assert_eq!(reason, format!("sandbox {state}"));
                }
                other => panic!("{state}: expected Failed, got {other:?}"),
            }
            assert_eq!(w.row().sandbox_id.as_deref(), Some("sb-1"), "{state}");
            assert_eq!(
                w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                0,
                "{state}"
            );
        }
    }

    #[tokio::test]
    async fn a_start_that_ends_in_an_error_can_be_tried_again_and_says_so() {
        let now = Utc::now();
        for desired in [Some("started"), None] {
            let w = World::new(Some(attestor_shared::traits::RESUME_NOT_STARTED), None);
            w.set_state(Some("error"), desired);
            w.run(now).await;
            assert!(
                matches!(w.stage(), StageStatus::Stopped { ref reason, .. } if reason == "resume_not_started"),
                "{desired:?}: {:?}",
                w.stage()
            );
            assert_eq!(w.row().sandbox_id.as_deref(), Some("sb-1"));
            let told = w.row().last_provision_error.unwrap_or_default();
            assert_eq!(told, format!("start refused: {START_CRASHED}"));
            assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
        }
    }

    /// The first start of a new sandbox: the agent has nothing in it that a second one could bring back.
    #[tokio::test]
    async fn a_new_sandbox_that_ends_in_an_error_is_a_failed_one() {
        let now = Utc::now();
        let w = World::new(None, None);
        w.set_state(Some("error"), Some("started"));
        w.run(now).await;
        assert!(
            matches!(w.stage(), StageStatus::Failed { ref reason, .. } if reason == "sandbox error"),
            "{:?}",
            w.stage()
        );
        assert!(w.row().last_provision_error.is_none(), "{:?}", w.row().last_provision_error);
    }

    #[tokio::test]
    async fn a_broken_sandbox_made_for_this_boot_is_failed_and_only_error_and_build_failed_are_deleted() {
        let now = Utc::now();
        for (state, reaped) in [("error", 1), ("build_failed", 1), ("destroyed", 0)] {
            for ran_before in [false, true] {
                let w = World::new(None, None);
                w.boot_made(Some("sb-1"), now);
                if ran_before {
                    let before = now - Duration::hours(1);
                    w.repo.heartbeats.lock().unwrap().insert(B256::from(SEAL), before);
                }
                w.set_state(Some(state), None);
                w.run(now).await;
                assert!(
                    matches!(w.stage(), StageStatus::Failed { .. }),
                    "{state}: {:?}",
                    w.stage()
                );
                assert_eq!(
                    w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                    reaped,
                    "{state}, the agent ran in another sandbox before: {ran_before}"
                );
            }
        }
    }

    // In each of these the sandbox may hold what the agent wrote.
    #[tokio::test]
    async fn a_sandbox_in_which_the_agent_may_have_run_is_never_deleted() {
        type Case = (&'static str, Option<&'static str>, fn(&World, DateTime<Utc>));
        let seal = || B256::from(SEAL);
        let cases: [Case; 7] = [
            ("a sandbox that is started again, its agent has not reported yet", Some(attestor_shared::traits::RESUME_NOT_STARTED), |w, now| {
                w.boot_made(Some("sb-1"), now - Duration::hours(1));
            }),
            ("a reset or retry was cut off, the row still has the old sandbox", None, |w, now| {
                w.boot_made(None, now);
            }),
            ("the new sandbox is another one", None, |w, now| {
                w.boot_made(Some("sb-2"), now);
            }),
            ("the agent has got its keys", None, |w, now| {
                w.boot_made(Some("sb-1"), now);
                w.repo.status_bindings.lock().unwrap().insert(B256::from(SEAL), [9; 32]);
            }),
            ("the agent has reported from it", None, |w, now| {
                w.boot_made(Some("sb-1"), now - Duration::hours(1));
                w.repo.heartbeats.lock().unwrap().insert(B256::from(SEAL), now - Duration::minutes(30));
            }),
            ("the boot is over", None, |w, now| {
                w.boot_made(Some("sb-1"), now);
                w.repo.boot_authorizations.lock().unwrap().get_mut(&B256::from(SEAL)).unwrap().enabled = false;
            }),
            ("nobody knows what it was made for", None, |_, _| {}),
        ];
        let now = Utc::now();
        for (case, reason, set_up) in cases {
            for state in ["error", "build_failed"] {
                let w = World::new(reason, None);
                set_up(&w, now);
                w.set_state(Some(state), None);
                w.run(now).await;
                match w.stage() {
                    StageStatus::Failed { reason, .. } => {
                        assert_eq!(reason, format!("sandbox {state}"), "{case}");
                    }
                    StageStatus::Stopped { reason: why, .. } => {
                        assert!(state == "error" && reason == Some(why.as_str()), "{case}: {why}");
                    }
                    other => panic!("{case}: {other:?}"),
                }
                assert_eq!(w.repo.by_seal.lock().unwrap()[&seal()].sandbox_id.as_deref(), Some("sb-1"), "{case}");
                assert_eq!(
                    w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                    0,
                    "{case}"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_unreadable_sandbox_keeps_submitted_with_the_deadline_moved_ahead() {
        let now = Utc::now();
        for unknown in [("teleported", None)] {
            let w = World::new(None, None);
            w.set_state(Some(unknown.0), unknown.1);
            w.run(now).await;
            let row = w.row();
            assert!(
                matches!(row.container_stage, StageStatus::Submitted { .. }),
                "{:?}",
                unknown
            );
            assert!(row.provision_deadline.is_some());
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
        }

        let w = World::new(None, None);
        w.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);
        w.run(now).await;
        let row = w.row();
        assert!(matches!(row.container_stage, StageStatus::Submitted { .. }));
        assert!(row.provision_deadline.is_some());
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
    }


    /// A sandbox whose answer also names why the broker stopped it.
    struct StoppedFor {
        inner: ConfigurableSandbox,
        stop_reason: &'static str,
    }

    #[async_trait::async_trait]
    impl attestor_shared::SandboxClient for StoppedFor {
        async fn create(
            &self,
            _seal_id: SealId,
            _envelope: &SandboxEnvelope,
            _boot_ticket: Option<&str>,
        ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
            unreachable!("the deadline pass never creates")
        }
        async fn start(
            &self,
            _seal_id: SealId,
            _envelope: &SandboxEnvelope,
        ) -> anyhow::Result<()> {
            unreachable!("the deadline pass never starts")
        }
        async fn stop(
            &self,
            _seal_id: SealId,
            _envelope: &SandboxEnvelope,
        ) -> anyhow::Result<()> {
            unreachable!("the deadline pass never stops by envelope")
        }
        async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.admin_delete(sandbox_id).await
        }
        async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<Info>> {
            Ok(self
                .inner
                .get_sandbox(sandbox_id)
                .await?
                .map(|mut info| {
                    info.stop_reason = Some(self.stop_reason.into());
                    info
                }))
        }
        async fn start_as_app(&self, _seal_id: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
            unreachable!("the deadline pass never starts as app")
        }
        async fn grant_lookup(
            &self,
            _owner: alloy::primitives::Address,
            _grantee: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            unreachable!("the deadline pass never looks up grants")
        }
        async fn relay_grant(
            &self,
            _envelope: &SandboxEnvelope,
            _body: Option<&str>,
            _revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            unreachable!("the deadline pass never relays a grant")
        }
        async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.stop_as_app(seal_id, sandbox_id).await
        }
    }

    #[tokio::test]
    async fn a_stopped_sandbox_says_why_the_broker_stopped_it() {
        let now = Utc::now();
        let w = World::new(None, None);
        w.set_state(Some("stopped"), None);
        let state = w.sandbox.sandbox_state.lock().unwrap().clone();
        let inner = ConfigurableSandbox::new();
        *inner.sandbox_state.lock().unwrap() = state;
        let sandbox = StoppedFor {
            inner,
            stop_reason: "no_funds",
        };
        reconcile_provision_timeouts(
            &w.repo,
            attestor_shared::runtime_creates::in_memory().as_ref(),
            &sandbox,
            &w.events,
            now,
        )
        .await;
        match w.stage() {
            StageStatus::Failed { reason, .. } => assert_eq!(
                reason,
                "stopped by the provider: the 0G account has no money left"
            ),
            other => panic!("{other:?}"),
        }
    }

    struct RowChanging {
        inner: ConfigurableSandbox,
        repo: Arc<InMemoryDeploymentRepo>,
    }

    #[async_trait::async_trait]
    impl attestor_shared::SandboxClient for RowChanging {
        async fn create(
            &self,
            _seal_id: SealId,
            _envelope: &SandboxEnvelope,
            _boot_ticket: Option<&str>,
        ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
            unreachable!("the deadline pass never creates")
        }
        async fn stop(&self, _seal_id: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("the deadline pass never stops by envelope")
        }
        async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.admin_delete(sandbox_id).await
        }
        async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<Info>> {
            let seal = B256::from(SEAL);
            {
                let mut rows = self.repo.by_seal.lock().unwrap();
                if let Some(d) = rows.get_mut(&seal) {
                    d.sandbox_id = Some("sb-2".into());
                }
            }
            self.inner.get_sandbox(sandbox_id).await
        }
        async fn start(&self, _seal_id: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("the deadline pass never starts")
        }
        async fn start_as_app(&self, _seal_id: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
            unreachable!("the deadline pass never starts an app sandbox")
        }
        async fn grant_lookup(
            &self,
            owner: alloy::primitives::Address,
            grantee: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            self.inner.grant_lookup(owner, grantee).await
        }
        async fn relay_grant(
            &self,
            envelope: &SandboxEnvelope,
            body: Option<&str>,
            revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            self.inner.relay_grant(envelope, body, revoke).await
        }
        async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.stop_as_app(seal_id, sandbox_id).await
        }
    }

    struct RacingStart {
        inner: ConfigurableSandbox,
        repo: Arc<InMemoryDeploymentRepo>,
    }

    #[async_trait::async_trait]
    impl attestor_shared::SandboxClient for RacingStart {
        async fn create(
            &self,
            _seal_id: SealId,
            _envelope: &SandboxEnvelope,
            _boot_ticket: Option<&str>,
        ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
            unreachable!("the deadline pass never creates")
        }
        async fn stop(&self, _seal_id: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("the deadline pass never stops by envelope")
        }
        async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.admin_delete(sandbox_id).await
        }
        async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<Info>> {
            {
                let mut rows = self.repo.by_seal.lock().unwrap();
                if let Some(d) = rows.get_mut(&B256::from(SEAL)) {
                    d.provision_timeout_reason = Some("resume_not_started".into());
                    d.provision_deadline = Some(Utc::now() + Duration::minutes(30));
                }
            }
            self.inner.get_sandbox(sandbox_id).await
        }
        async fn start(&self, _seal_id: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("the deadline pass never starts")
        }
        async fn start_as_app(&self, _seal_id: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
            unreachable!("the deadline pass never starts an app sandbox")
        }
        async fn grant_lookup(
            &self,
            owner: alloy::primitives::Address,
            grantee: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            self.inner.grant_lookup(owner, grantee).await
        }
        async fn relay_grant(
            &self,
            envelope: &SandboxEnvelope,
            body: Option<&str>,
            revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            self.inner.relay_grant(envelope, body, revoke).await
        }
        async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.stop_as_app(seal_id, sandbox_id).await
        }
    }

    #[tokio::test]
    async fn an_unknown_answer_keeps_submitted_with_one_warning() {
        let now = Utc::now();
        let w = World::new(None, None);
        w.set_state(Some("teleported"), None);
        w.run(now).await;
        w.run(now + Duration::seconds(1)).await;
        let warns: Vec<String> = w
            .events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            warns,
            vec![crate::sweep::UNKNOWN_WARNING.to_string()],
            "the second pass keeps the row and adds no second event"
        );
        assert_eq!(
            w.row()
                .container_status
                .and_then(|cs| cs.reason.clone()),
            Some(crate::sweep::UNKNOWN_WARNING.to_string())
        );
    }

    #[tokio::test]
    async fn an_extension_does_not_overwrite_a_racing_owner_start() {
        let now = Utc::now();
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let mut d = attestor_shared::mocks::deployment_fixture(B256::from(SEAL));
        d.phase = attestor_shared::DeploymentPhase::Running;
        d.storage_stage = StageStatus::Confirmed { at: now };
        d.mint_stage = StageStatus::Confirmed { at: now };
        d.container_stage = StageStatus::Submitted {
            tx_hash: None,
            at: now,
        };
        d.sandbox_id = Some("sb-1".into());
        d.provision_deadline = Some(now - Duration::minutes(1));
        d.provision_timeout_reason = None;
        repo.seed(d);
        let inner = ConfigurableSandbox::new();
        *inner.sandbox_state.lock().unwrap() = Some("restoring".into());
        *inner.sandbox_desired_state.lock().unwrap() = Some("started".into());
        let sandbox = RacingStart {
            inner,
            repo: repo.clone(),
        };
        let events = InMemoryEventBus::new();
        reconcile_provision_timeouts(
            repo.as_ref(),
            attestor_shared::runtime_creates::in_memory().as_ref(),
            &sandbox,
            &events,
            now,
        )
        .await;
        let row = repo
            .by_seal
            .lock()
            .unwrap()
            .get(&B256::from(SEAL))
            .unwrap()
            .clone();
        assert_eq!(
            row.provision_timeout_reason.as_deref(),
            Some("resume_not_started"),
            "the racing owner start keeps its reason"
        );
        assert!(
            row.provision_deadline.is_some_and(|dl| dl > now + Duration::minutes(25)),
            "the racing owner start keeps its deadline: {:?}",
            row.provision_deadline
        );
    }

    #[tokio::test]
    async fn a_row_that_changed_while_it_was_inspected_is_not_stopped() {
        let now = Utc::now();
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let mut d = attestor_shared::mocks::deployment_fixture(B256::from(SEAL));
        d.phase = attestor_shared::DeploymentPhase::Running;
        d.storage_stage = StageStatus::Confirmed { at: now };
        d.mint_stage = StageStatus::Confirmed { at: now };
        d.container_stage = StageStatus::Submitted {
            tx_hash: None,
            at: now,
        };
        d.sandbox_id = Some("sb-1".into());
        d.provision_deadline = Some(now - Duration::minutes(1));
        d.provision_timeout_reason = Some("resume_not_started".into());
        repo.seed(d);
        let inner = ConfigurableSandbox::new();
        *inner.sandbox_state.lock().unwrap() = Some("started".into());
        let sandbox = RowChanging {
            inner,
            repo: repo.clone(),
        };
        let events = InMemoryEventBus::new();
        reconcile_provision_timeouts(
            repo.as_ref(),
            attestor_shared::runtime_creates::in_memory().as_ref(),
            &sandbox,
            &events,
            now,
        )
        .await;
        assert_eq!(
            sandbox.inner.app_stop_calls.load(Ordering::SeqCst),
            0,
            "the row changed while it was inspected, so the sandbox is not stopped"
        );
        let row = repo
            .by_seal
            .lock()
            .unwrap()
            .get(&B256::from(SEAL))
            .unwrap()
            .clone();
        assert!(matches!(row.container_stage, StageStatus::Submitted { .. }));
        assert!(row.provision_deadline.is_some());
    }
}

