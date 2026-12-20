#![doc = "Heartbeat staleness: the sweep's reconciliation of running deployments"]
#![doc = "whose sealed runtime has stopped reporting. One column of the table in"]
#![doc = "`attestor/docs/sandbox-lifecycle.md`, which decides every verdict here"]
#![doc = "for each of the provider's eight views."]
#![doc = ""]
#![doc = "A running row becomes a candidate once its last `/status` is older than"]
#![doc = "[`HEARTBEAT_STALENESS_SECS`]; Running is the only view that probes"]
#![doc = "`/healthz`, and a sandbox the sweep stops is stopped only after the row"]
#![doc = "is read again unchanged, and before its row is written: when the stop"]
#![doc = "fails, the row keeps its phase with a warning, its StartStuck mark"]
#![doc = "stays, and the next pass tries again."]
#![doc = ""]
#![doc = "A stale heartbeat means something only while the container could report:"]
#![doc = "  - The container must hold a status token, which only a 0.4 provision"]
#![doc = "    issues ([`StaleRunner::can_report`]). The attestor refuses the reports"]
#![doc = "    of a container created before 0.4, so its heartbeat stays stale while"]
#![doc = "    it serves; such a row is decided only by the provider's own answers,"]
#![doc = "    and is never probed or reaped for being unreachable. Its owner's"]
#![doc = "    reset replaces the container."]
#![doc = "  - sealed reports over a TLS connection pinned by the provider-signed"]
#![doc = "    statement the api relays at `GET /attestor-tls`, which is valid for"]
#![doc = "    at most 300 s. While the provider serves no such statement, no"]
#![doc = "    container can report. [`ReportPath`] therefore records whether the"]
#![doc = "    provider served a valid statement at every check, and a stale"]
#![doc = "    heartbeat counts only once that has held for a whole staleness"]
#![doc = "    window. Until then such agents are left running."]
#![doc = ""]
#![doc = "The `/healthz` probe goes through the provider's preview proxy, which can"]
#![doc = "fail on its own while the statement is still served, so a probe failure"]
#![doc = "alone never decides: it confirms a heartbeat that the container could"]
#![doc = "have sent and did not. The provider's own answers (404, `error`, a"]
#![doc = "stopped state) depend on neither."]

use alloy::primitives::Address;
use attestor_shared::attestor_tls::{self, StatementSource};
use attestor_shared::{DeploymentRepo, EventBus, SandboxClient, SealId, StageStatus, StaleRunner, WsEvent};
use chrono::{DateTime, Duration, Utc};
use std::future::Future;
use std::sync::Arc;

/// 15 minutes = 3 missed 5-min heartbeats. Sandbox-side terminations
/// (balance exhaustion, manual kill, hardware failure) all surface within
/// one window.
pub const HEARTBEAT_STALENESS_SECS: i64 = 15 * 60;

pub const SLOW_START_GIVEUP_SECS: i64 = 30 * 60;

fn window() -> Duration {
    Duration::seconds(HEARTBEAT_STALENESS_SECS)
}

struct Provider {
    source: Arc<dyn StatementSource>,
    chain_id: u64,
    registry_address: Address,
}

/// Whether sealed's status reports could have reached this attestor.
pub struct ReportPath {
    /// `None` when reports do not depend on a provider statement (mock
    /// sandbox, development setups without sandbox discovery).
    provider: Option<Provider>,
    /// Start of the current unbroken run of successful checks.
    up_since: Option<DateTime<Utc>>,
    /// Outcome of the last check, to log only changes.
    last_ok: Option<bool>,
}

impl ReportPath {
    pub fn unpinned() -> Self {
        Self {
            provider: None,
            up_since: None,
            last_ok: None,
        }
    }

    pub fn pinned(
        source: Arc<dyn StatementSource>,
        chain_id: u64,
        registry_address: Address,
    ) -> Self {
        Self {
            provider: Some(Provider {
                source,
                chain_id,
                registry_address,
            }),
            up_since: None,
            last_ok: None,
        }
    }

    /// Ask the provider for its statement now and record the outcome.
    /// Returns [`ReportPath::covered`] after it.
    pub async fn check(&mut self, now: DateTime<Utc>) -> bool {
        let Some(provider) = &self.provider else {
            return true;
        };
        let result = attestor_tls::check_source(
            provider.source.as_ref(),
            provider.chain_id,
            provider.registry_address,
        )
        .await;
        match result {
            Ok(()) => {
                if self.last_ok != Some(true) {
                    tracing::info!(
                        "sweep: the provider serves a valid attestor TLS statement; stale heartbeats count as failures once it has for {} min",
                        HEARTBEAT_STALENESS_SECS / 60
                    );
                }
                self.up_since.get_or_insert(now);
                self.last_ok = Some(true);
            }
            Err(error) => {
                if self.last_ok != Some(false) {
                    tracing::warn!(%error, "sweep: the provider serves no valid attestor TLS statement, so containers cannot report status; stale heartbeats are not treated as failures until it has for {} min", HEARTBEAT_STALENESS_SECS / 60);
                }
                self.up_since = None;
                self.last_ok = Some(false);
            }
        }
        self.covered(now)
    }

    /// Whether every check over the last staleness window succeeded, so a
    /// heartbeat that stayed silent through it means the container stopped
    /// reporting.
    pub fn covered(&self, now: DateTime<Utc>) -> bool {
        self.provider.is_none() || self.up_since.is_some_and(|since| now - since >= window())
    }
}

pub(crate) const UNKNOWN_WARNING: &str = "the sandbox state is unknown";
pub(crate) const NO_SANDBOX_WARNING: &str = "no sandbox id is recorded for the deployment";
pub(crate) const START_PENDING_WARNING: &str = "the provider is restarting it";
pub(crate) const ALIVE_WARNING: &str = "the agent answers /healthz but posts no heartbeats";

pub(crate) async fn publish_warning(
    deployments: &dyn DeploymentRepo,
    events: &dyn EventBus,
    seal_id: SealId,
    reason: String,
    now: DateTime<Utc>,
) {
    match deployments
        .set_container_warning(seal_id, reason.clone(), now)
        .await
    {
        Ok(true) => {
            if let Err(e) = events
                .publish(WsEvent::ContainerWarning {
                    seal_id,
                    reason,
                })
                .await
            {
                tracing::warn!(?seal_id, error = %e, "sweep: warning publish failed");
            }
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(?seal_id, error = %e, "sweep: warning write failed"),
    }
}

enum Act {
    Skip,
    Hold,
    Keep,
    Unreported,
    Stop(String, bool),
    Fail(String, bool, bool),
}

enum Probe {
    Alive,
    Hold,
    Unreachable,
}

async fn probe<H, F>(
    reports: &mut ReportPath,
    healthz_ok: &H,
    sandbox_id: &str,
    now: DateTime<Utc>,
) -> Probe
where
    H: Fn(String) -> F,
    F: Future<Output = bool>,
{
    if !reports.covered(now) {
        return Probe::Hold;
    }
    if healthz_ok(sandbox_id.to_string()).await {
        return Probe::Alive;
    }
    if !reports.check(now).await {
        return Probe::Hold;
    }
    Probe::Unreachable
}

/// One pass over the stale running deployments. `healthz_ok` probes the
/// agent's `/healthz` in the given sandbox.
pub async fn reconcile_stale_runners<H, F>(
    deployments: &dyn DeploymentRepo,
    sandbox: &dyn SandboxClient,
    events: &dyn EventBus,
    reports: &mut ReportPath,
    healthz_ok: H,
    now: DateTime<Utc>,
) where
    H: Fn(String) -> F,
    F: Future<Output = bool>,
{
    // Every pass checks, with or without candidates, so a short outage is
    // seen even while no heartbeat is stale yet.
    reports.check(now).await;
    let candidates = match deployments
        .stale_running_candidates(now, HEARTBEAT_STALENESS_SECS)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "stale-candidate query failed");
            return;
        }
    };

    let mut held = 0usize;
    for StaleRunner {
        seal_id,
        sandbox_id,
        can_report,
        start_seen_at,
    } in candidates
    {
        let Some(sb) = sandbox_id.filter(|s| !s.is_empty()) else {
            publish_warning(
                deployments,
                events,
                seal_id,
                NO_SANDBOX_WARNING.to_string(),
                now,
            )
            .await;
            continue;
        };

        let lookup = sandbox.get_sandbox(&sb).await;
        let seen = match &lookup {
            Ok(None) => crate::jobs::ProviderView::Missing,
            Ok(Some(i)) => crate::jobs::ProviderView::of(&i.state, i.desired_state.as_deref()),
            Err(_) => crate::jobs::ProviderView::Unknown,
        };
        let act = match lookup {
            Ok(None) => Act::Fail("the sandbox is gone".to_string(), false, false),
            Ok(Some(ref i)) => {
                match seen {
                    crate::jobs::ProviderView::Missing => unreachable!("Missing comes from the lookup"),
                    crate::jobs::ProviderView::Broken => Act::Fail(
                        format!("sandbox {}", i.state),
                        matches!(i.state.as_str(), "error" | "build_failed"),
                        false,
                    ),
                    crate::jobs::ProviderView::Draining
                    | crate::jobs::ProviderView::Down => {
                        Act::Stop("stopped by the provider".to_string(), false)
                    }
                    crate::jobs::ProviderView::StartPending => {
                        publish_warning(
                            deployments,
                            events,
                            seal_id,
                            START_PENDING_WARNING.to_string(),
                            now,
                        )
                        .await;
                        Act::Keep
                    }
                    crate::jobs::ProviderView::StartStuck => {
                        let first_seen = match start_seen_at {
                            Some(first_seen) => first_seen,
                            None => {
                                let _ = deployments
                                    .set_start_seen_at(seal_id, &sb, Some(now))
                                    .await;
                                now
                            }
                        };
                        if now - first_seen >= Duration::seconds(SLOW_START_GIVEUP_SECS) {
                            Act::Stop(
                                "the provider never finished starting it".to_string(),
                                true,
                            )
                        } else {
                            tracing::warn!(
                                ?seal_id,
                                sandbox_id = %sb,
                                state = %i.state,
                                "sweep: the provider has not finished starting the sandbox — leaving the row alone"
                            );
                            Act::Keep
                        }
                    }
                    crate::jobs::ProviderView::Unknown => {
                        publish_warning(
                            deployments,
                            events,
                            seal_id,
                            UNKNOWN_WARNING.to_string(),
                            now,
                        )
                        .await;
                        Act::Keep
                    }
                    crate::jobs::ProviderView::Running => {
                        if !can_report {
                            Act::Unreported
                        } else {
                            match probe(reports, &healthz_ok, &sb, now).await {
                                Probe::Alive => {
                                    publish_warning(
                                        deployments,
                                        events,
                                        seal_id,
                                        ALIVE_WARNING.to_string(),
                                        now,
                                    )
                                    .await;
                                    Act::Skip
                                }
                                Probe::Hold => Act::Hold,
                                Probe::Unreachable => Act::Stop(
                                    "the agent stopped answering".to_string(),
                                    true,
                                ),
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(?seal_id, sandbox_id = %sb, error = %e, "sweep: get_sandbox failed");
                publish_warning(
                    deployments,
                    events,
                    seal_id,
                    UNKNOWN_WARNING.to_string(),
                    now,
                )
                .await;
                Act::Keep
            }
        };

        let clears_mark = matches!(
            seen,
            crate::jobs::ProviderView::Running
                | crate::jobs::ProviderView::StartPending
                | crate::jobs::ProviderView::Draining
                | crate::jobs::ProviderView::Down
                | crate::jobs::ProviderView::Missing
                | crate::jobs::ProviderView::Broken
        );
        if clears_mark && start_seen_at.is_some() {
            let _ = deployments.set_start_seen_at(seal_id, &sb, None).await;
        }

        // A lifecycle job (a reset onto a new sandbox, a resume) may have
        // moved this row on while the sandbox was being inspected. The
        // verdict lands only while the row still names this sandbox, is
        // running and is still stale, and a sandbox is reaped only after
        // that write landed.
        let cutoff = now - window();
        let slow_start_stop = matches!(act, Act::Stop(_, true));
        let (stage, event, reap, stop) = match act {
            Act::Skip => {
                tracing::warn!(?seal_id, sandbox_id = %sb, "sweep: heartbeat stale but /healthz answers — leaving alone");
                continue;
            }
            Act::Hold => {
                tracing::debug!(?seal_id, sandbox_id = %sb, "sweep: heartbeat stale while containers could not report — leaving alone");
                held += 1;
                continue;
            }
            Act::Unreported => {
                tracing::debug!(?seal_id, sandbox_id = %sb, "sweep: heartbeat stale but the container cannot report — leaving alone");
                continue;
            }
            Act::Keep => continue,
            Act::Stop(reason, stop) => (
                StageStatus::Stopped {
                    at: now,
                    reason: reason.clone(),
                },
                WsEvent::ContainerStopped { seal_id, reason },
                false,
                stop,
            ),
            Act::Fail(reason, reap, stop) => (
                StageStatus::Failed {
                    at: now,
                    reason: reason.clone(),
                },
                WsEvent::ContainerFailed { seal_id, reason },
                reap,
                stop,
            ),
        };
        let target = stage.state_tag();
        if stop {
            let unchanged = match deployments
                .stale_running_candidates(now, HEARTBEAT_STALENESS_SECS)
                .await
            {
                Ok(still) => still.iter().any(|c| c.seal_id == seal_id
                    && c.sandbox_id.as_deref() == Some(sb.as_str())),
                Err(_) => false,
            };
            if !unchanged {
                tracing::info!(?seal_id, sandbox_id = %sb, "sweep: deployment changed while its sandbox was inspected — no stop");
                continue;
            }
            if let Err(e) = sandbox.stop_as_app(seal_id, &sb).await {
                tracing::warn!(?seal_id, sandbox_id = %sb, error = %e, "sweep: stop failed (a later pass retries)");
                publish_warning(
                    deployments,
                    events,
                    seal_id,
                    format!("stop failed: {e}"),
                    now,
                )
                .await;
                continue;
            }
        }
        match deployments
            .set_container_stage_if(seal_id, &sb, "confirmed", Some(cutoff), stage)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(?seal_id, sandbox_id = %sb, "sweep: deployment changed during reconcile — leaving alone");
                continue;
            }
            Err(e) => {
                tracing::warn!(?seal_id, error = %e, "sweep: stage write failed");
                continue;
            }
        }
        if slow_start_stop {
            let _ = deployments.set_start_seen_at(seal_id, &sb, None).await;
        }
        if reap {
            if let Err(e) = sandbox.admin_delete(&sb).await {
                tracing::warn!(?seal_id, sandbox_id = %sb, error = %e, "sweep: admin_delete failed (non-fatal)");
            }
        }
        let _ = events.publish(event).await;
        tracing::info!(?seal_id, sandbox_id = %sb, reaped = reap, stage = target, "sweep: stale runner reconciled");
    }
    if held > 0 {
        tracing::info!(
            held,
            "sweep: stale agents left running: containers could not report status during the last {} min",
            HEARTBEAT_STALENESS_SECS / 60
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::B256;
    use alloy::signers::local::PrivateKeySigner;
    use attestor_shared::mocks::{
        signed_attestor_tls, ConfigurableSandbox, InMemoryDeploymentRepo, InMemoryEventBus,
        StaticStatementSource,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    const SEAL: [u8; 32] = [0xab; 32];
    const CHAIN: u64 = 16602;
    const REGISTRY: [u8; 20] = [0x79; 20];
    const OWN_KEY: [u8; 32] = [0x01; 32];

    fn provider_key() -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap()
    }

    fn statement_source() -> Arc<StaticStatementSource> {
        let now = Utc::now().timestamp() as u64;
        let body = signed_attestor_tls(
            &provider_key(),
            CHAIN,
            Address::from(REGISTRY),
            &[B256::from(OWN_KEY)],
            now,
            now + 288,
        );
        Arc::new(StaticStatementSource::new(
            provider_key().address(),
            body,
            B256::from(OWN_KEY),
        ))
    }

    /// A running row; `can_report` gives it the container record a 0.4
    /// provision writes.
    fn running(repo: &InMemoryDeploymentRepo, last_heartbeat: DateTime<Utc>, can_report: bool) {
        let confirmed = serde_json::json!({"state": "confirmed", "at": last_heartbeat});
        let mut d: attestor_shared::Deployment = serde_json::from_value(serde_json::json!({
            "seal_id": B256::from(SEAL),
            "agent_seal_addr": "0x2222222222222222222222222222222222222222",
            "owner": "0x1111111111111111111111111111111111111111",
            "agent_id": null,
            "agent_uri": "",
            "agent_card": {},
            "phase": "running",
            "storage_stage": confirmed,
            "mint_stage": confirmed,
            "container_stage": confirmed,
            "sandbox_id": "sb-1",
            "created_at": last_heartbeat,
            "updated_at": last_heartbeat,
        }))
        .expect("deployment fixture");
        d.container_record = can_report.then(|| attestor_shared::ContainerRecord {
            pubkey: alloy::primitives::Bytes::from_static(&[2u8; 33]),
            image_hash: B256::repeat_byte(0x11),
            provider: attestor_shared::ProviderInstance {
                chain_id: CHAIN,
                registry_address: Address::from(REGISTRY),
                app_id: "sandbox".into(),
                registered_at: 100,
                signer: provider_key().address(),
            },
        });
        repo.seed(d);
        repo.heartbeats
            .lock()
            .unwrap()
            .insert(B256::from(SEAL), last_heartbeat);
    }

    struct World {
        repo: InMemoryDeploymentRepo,
        sandbox: ConfigurableSandbox,
        events: InMemoryEventBus,
        source: Arc<StaticStatementSource>,
        reports: ReportPath,
        healthz_calls: AtomicU64,
    }

    impl World {
        /// A running agent silent for 20 min, with the statement path
        /// pinned to a provider that serves a valid statement.
        fn new(now: DateTime<Utc>) -> Self {
            Self::with_container(now, true)
        }

        /// The same, for a container created before 0.4, which cannot
        /// report.
        fn legacy(now: DateTime<Utc>) -> Self {
            Self::with_container(now, false)
        }

        fn with_container(now: DateTime<Utc>, can_report: bool) -> Self {
            Self::with_heartbeat_age(now, Duration::minutes(20), can_report)
        }

        fn with_heartbeat_age(
            now: DateTime<Utc>,
            age: Duration,
            can_report: bool,
        ) -> Self {
            let repo = InMemoryDeploymentRepo::new();
            running(&repo, now - age, can_report);
            let source = statement_source();
            let reports = ReportPath::pinned(source.clone(), CHAIN, Address::from(REGISTRY));
            Self {
                repo,
                sandbox: ConfigurableSandbox::new(),
                events: InMemoryEventBus::new(),
                source,
                reports,
                healthz_calls: AtomicU64::new(0),
            }
        }

        fn provider_down(&self, down: bool) {
            self.source.set_body(if down {
                Err("provider 502".into())
            } else {
                let now = Utc::now().timestamp() as u64;
                Ok(signed_attestor_tls(
                    &provider_key(),
                    CHAIN,
                    Address::from(REGISTRY),
                    &[B256::from(OWN_KEY)],
                    now,
                    now + 288,
                ))
            });
        }

        /// One sweep pass with `/healthz` answering `healthy`; `during_probe`
        /// runs when the probe is sent.
        async fn sweep(&mut self, now: DateTime<Utc>, healthy: bool, during_probe: impl Fn(&Self)) {
            let mut reports = std::mem::replace(&mut self.reports, ReportPath::unpinned());
            let world = &*self;
            let healthz = |_sb: String| {
                world.healthz_calls.fetch_add(1, Ordering::SeqCst);
                during_probe(world);
                async move { healthy }
            };
            reconcile_stale_runners(
                &world.repo,
                &world.sandbox,
                &world.events,
                &mut reports,
                healthz,
                now,
            )
            .await;
            self.reports = reports;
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

        fn mark(&self) -> Option<DateTime<Utc>> {
            self.repo
                .by_seal
                .lock()
                .unwrap()
                .get(&B256::from(SEAL))
                .unwrap()
                .start_seen_at
        }

        fn row_warning(&self) -> Option<String> {
            self.repo
                .by_seal
                .lock()
                .unwrap()
                .get(&B256::from(SEAL))
                .unwrap()
                .container_status
                .as_ref()
                .and_then(|cs| cs.reason.clone())
        }

        fn stage_untouched(&self) -> bool {
            matches!(self.stage(), StageStatus::Confirmed { .. })
                && self.repo.set_container_stage_calls.load(Ordering::SeqCst) == 0
                && self.sandbox.admin_delete_calls.load(Ordering::SeqCst) == 0
        }

        fn warnings(&self) -> Vec<String> {
            self.events
                .events
                .lock()
                .unwrap()
                .iter()
                .filter_map(|e| match e {
                    WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
                    _ => None,
                })
                .collect()
        }

        fn untouched(&self) -> bool {
            matches!(self.stage(), StageStatus::Confirmed { .. })
                && self.repo.set_container_stage_calls.load(Ordering::SeqCst) == 0
                && self.sandbox.admin_delete_calls.load(Ordering::SeqCst) == 0
                && self.events.events.lock().unwrap().is_empty()
        }
    }

    fn quiet(_: &World) {}

    #[tokio::test]
    async fn a_provider_outage_never_flips_or_reaps_running_agents() {
        let now = Utc::now();
        let mut w = World::new(now);
        // The provider served statements for the last 20 min.
        w.reports.check(now - Duration::minutes(20)).await;
        // Then its front end goes down: the lookup, the statement and the
        // preview proxy all fail.
        w.provider_down(true);
        w.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);
        for minute in 0..30 {
            w.sweep(now + Duration::minutes(minute), false, quiet).await;
        }
        assert!(w.stage_untouched(), "{:?}", w.stage());
        assert_eq!(w.warnings(), vec![UNKNOWN_WARNING.to_string()]);
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn after_an_outage_stale_heartbeats_count_only_after_a_full_window() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.provider_down(true);
        w.sweep(now, false, quiet).await;
        // Recovered, but the preview proxy still fails the probe (or the
        // agents have not reported yet): left running for a window.
        w.provider_down(false);
        w.sweep(now + Duration::minutes(1), false, quiet).await;
        w.sweep(now + Duration::minutes(15), false, quiet).await;
        assert!(w.untouched(), "{:?}", w.stage());
        w.sweep(now + Duration::minutes(16), false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_outage_that_starts_during_the_probe_does_not_reap() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        w.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);
        w.sweep(now, false, |w| w.provider_down(true)).await;
        assert!(w.stage_untouched(), "{:?}", w.stage());
        assert_eq!(w.warnings(), vec![UNKNOWN_WARNING.to_string()]);
        assert_eq!(
            w.healthz_calls.load(Ordering::SeqCst),
            0,
            "a failed lookup is the Unknown view, which keeps the row without probing"
        );
    }

    #[tokio::test]
    async fn a_dead_agent_is_stopped_but_its_sandbox_is_kept() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        w.sweep(now, false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("expected Stopped \"the agent stopped answering\", got {other:?}"),
        }
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(w.events.events.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_row_that_changed_while_the_probe_ran_is_not_stopped() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        w.sweep(now, false, |w| {
            w.repo
                .heartbeats
                .lock()
                .unwrap()
                .insert(B256::from(SEAL), now);
        })
        .await;
        assert_eq!(
            w.sandbox.app_stop_calls.load(Ordering::SeqCst),
            0,
            "the row changed while it was being inspected, so the sandbox is not stopped"
        );
        assert!(
            matches!(w.stage(), StageStatus::Confirmed { .. }),
            "{:?}",
            w.stage()
        );
    }

    #[tokio::test]
    async fn a_reachable_agent_is_left_alone() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        w.sweep(now, true, quiet).await;
        assert!(w.stage_untouched());
        assert_eq!(w.warnings(), vec![ALIVE_WARNING.to_string()]);
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_providers_own_verdicts_do_not_wait_for_the_report_path() {
        let cases: [(Option<&str>, bool, bool); 3] = [
            (None, true, false),
            (Some("error"), true, true),
            (Some("stopped"), false, false),
        ];
        for (state, failed, reaped) in cases {
            let now = Utc::now();
            let mut w = World::new(now);
            // The statement is unavailable (say, it does not pin this
            // attestor yet) while the provider API answers.
            w.provider_down(true);
            *w.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            w.sweep(now, false, quiet).await;
            let stage = w.stage();
            if failed {
                assert!(
                    matches!(stage, StageStatus::Failed { .. }),
                    "{state:?}: {stage:?}"
                );
            } else {
                assert!(
                    matches!(stage, StageStatus::Stopped { .. }),
                    "{state:?}: {stage:?}"
                );
            }
            assert_eq!(
                w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                reaped as u64,
                "{state:?}"
            );
        }
    }

    #[tokio::test]
    async fn without_a_pinned_report_path_the_probe_decides_at_once() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports = ReportPath::unpinned();
        set_state(&w, "started", None);
        w.sweep(now, false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_worker_restart_waits_a_window_before_trusting_stale_heartbeats() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.sweep(now, false, quiet).await;
        w.sweep(now + Duration::minutes(14), false, quiet).await;
        assert!(w.untouched(), "{:?}", w.stage());
        w.sweep(now + Duration::minutes(15), false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_container_that_cannot_report_is_never_probed_or_reaped() {
        // An AgenticID 1.3 container still serving: the provider answers
        // started (or cannot be asked), its statement path is up, and the
        // preview proxy fails the probe.
        for (state, lookup_fails) in [
            (Some("started"), false),
            (Some("starting"), false),
            (Some("started"), true),
        ] {
            let now = Utc::now();
            let mut w = World::legacy(now);
            w.reports.check(now - Duration::minutes(20)).await;
            *w.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            w.sandbox
                .get_sandbox_fails
                .store(lookup_fails, Ordering::SeqCst);
            for minute in 0..30 {
                w.sweep(now + Duration::minutes(minute), false, quiet).await;
            }
            assert!(w.stage_untouched(), "{state:?} {lookup_fails}: {:?}", w.stage());
            assert_eq!(
                w.warnings(),
                if lookup_fails { vec![UNKNOWN_WARNING.to_string()] } else { Vec::new() },
                "{state:?} {lookup_fails}"
            );
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{state:?}");
        }
    }

    #[tokio::test]
    async fn a_container_that_cannot_report_still_follows_the_providers_own_answers() {
        let cases: [(Option<&str>, bool, bool); 3] = [
            (None, true, false),
            (Some("error"), true, true),
            (Some("archived"), false, false),
        ];
        for (state, failed, reaped) in cases {
            let now = Utc::now();
            let mut w = World::legacy(now);
            *w.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            w.sweep(now, false, quiet).await;
            let stage = w.stage();
            if failed {
                assert!(
                    matches!(stage, StageStatus::Failed { .. }),
                    "{state:?}: {stage:?}"
                );
            } else {
                assert!(
                    matches!(stage, StageStatus::Stopped { .. }),
                    "{state:?}: {stage:?}"
                );
            }
            assert_eq!(
                w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                reaped as u64,
                "{state:?}"
            );
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{state:?}");
        }
    }

    #[tokio::test]
    async fn a_slow_start_mark_lives_in_the_row_not_worker_memory() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "starting", None);
        w.sweep(now, false, quiet).await;
        assert_eq!(w.mark(), Some(now), "the first pass that sees StartStuck stamps the row");
        w.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        w.sweep(now + Duration::minutes(31), false, quiet).await;
        assert_eq!(
            w.mark(),
            Some(now),
            "a failed stop keeps the mark, so the clock is not restarted"
        );
        assert!(matches!(w.stage(), StageStatus::Confirmed { .. }), "{:?}", w.stage());
        w.sandbox.app_stop_fails.store(false, Ordering::SeqCst);
        w.sweep(now + Duration::minutes(32), false, quiet).await;
        assert!(matches!(w.stage(), StageStatus::Stopped { .. }), "{:?}", w.stage());
        assert_eq!(w.mark(), None, "the recorded stop clears the mark");
    }

    #[tokio::test]
    async fn a_row_without_a_sandbox_id_gets_the_unknown_warning() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        w.repo
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&B256::from(SEAL))
            .unwrap()
            .sandbox_id = None;
        w.sweep(now, false, quiet).await;
        assert!(w.stage_untouched(), "{:?}", w.stage());
        assert_eq!(w.warnings(), vec![NO_SANDBOX_WARNING.to_string()]);
        assert_eq!(w.row_warning(), Some(NO_SANDBOX_WARNING.to_string()));
    }

    #[tokio::test]
    async fn a_kept_warning_publishes_once_while_the_sentence_stays() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "teleported", None);
        for minute in 0..3 {
            w.sweep(now + Duration::minutes(minute), false, quiet).await;
        }
        assert_eq!(
            w.warnings(),
            vec![UNKNOWN_WARNING.to_string()],
            "a warning event goes out only when the sentence changes"
        );
        w.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        set_state(&w, "started", None);
        w.sweep(now + Duration::minutes(5), false, quiet).await;
        assert_eq!(
            w.warnings().len(),
            2,
            "a failed stop is a new sentence: {:?}",
            w.warnings()
        );
        w.sweep(now + Duration::minutes(6), false, quiet).await;
        assert_eq!(w.warnings().len(), 2, "the same stop failure is not re-published");
    }

    fn set_mark(w: &World, at: chrono::DateTime<Utc>) {
        w.repo
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&B256::from(SEAL))
            .unwrap()
            .start_seen_at = Some(at);
    }

    #[tokio::test]
    async fn a_pass_that_sees_start_pending_clears_the_start_mark() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "restoring", Some("started"));
        set_mark(&w, now - Duration::minutes(10));
        w.sweep(now, false, quiet).await;
        assert_eq!(w.mark(), None, "a StartPending answer restarts the limit");
    }

    #[tokio::test]
    async fn a_held_probe_still_clears_the_start_mark() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        set_mark(&w, now - Duration::minutes(10));
        w.provider_down(true);
        w.sweep(now, false, quiet).await;
        assert_eq!(
            w.mark(),
            None,
            "the pass saw Running; the report path cannot restart the start clock"
        );
    }

    #[tokio::test]
    async fn an_unknown_answer_keeps_the_start_mark() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "teleported", None);
        set_mark(&w, now - Duration::minutes(10));
        w.sweep(now, false, quiet).await;
        assert_eq!(
            w.mark(),
            Some(now - Duration::minutes(10)),
            "an unreachable provider must not restart the start clock"
        );
    }

    fn set_state(w: &World, state: &str, desired: Option<&str>) {
        *w.sandbox.sandbox_state.lock().unwrap() = Some(state.to_string());
        *w.sandbox.sandbox_desired_state.lock().unwrap() = desired.map(str::to_string);
    }

    #[tokio::test]
    async fn a_sandbox_the_provider_is_still_starting_keeps_its_stage() {
        for (state, desired) in [
            ("restoring", Some("started")),
            ("starting", Some("started")),
            ("pending", Some("started")),
            ("archived", Some("started")),
            ("stopped", Some("started")),
        ] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, state, desired);
            w.sweep(now, false, quiet).await;
            assert!(w.stage_untouched(), "{state}/{desired:?}: {:?}", w.stage());
            assert_eq!(
                w.warnings(),
                vec![START_PENDING_WARNING.to_string()],
                "{state}/{desired:?}"
            );
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{state}");
        }
    }

    #[tokio::test]
    async fn a_broken_sandbox_fails_even_with_a_start_requested() {
        for (state, desired, reaped) in [
            ("build_failed", Some("started"), true),
            ("error", Some("started"), true),
            ("destroyed", Some("started"), false),
            ("destroying", Some("started"), false),
            ("started", Some("destroyed"), false),
        ] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, state, desired);
            w.sweep(now, false, quiet).await;
            assert!(
                matches!(w.stage(), StageStatus::Failed { .. }),
                "{state}: {:?}",
                w.stage()
            );
            assert_eq!(
                w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                reaped as u64,
                "{state}"
            );
        }
    }

    #[tokio::test]
    async fn a_sandbox_that_is_draining_and_unreachable_is_stopped_not_deleted() {
        for (state, desired) in [
            ("started", Some("stopped")),
            ("starting", Some("stopped")),
            ("started", Some("archived")),
        ] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, state, desired);
            w.sweep(now, false, quiet).await;
            match w.stage() {
                StageStatus::Stopped { reason, .. } => {
                    assert_eq!(reason, "stopped by the provider", "{state}/{desired:?}");
                }
                other => panic!("{state}/{desired:?}: expected Stopped, got {other:?}"),
            }
            assert_eq!(
                w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                0,
                "{state}"
            );
            assert_eq!(
                w.healthz_calls.load(Ordering::SeqCst),
                0,
                "Draining is decided by the provider's own answer, without a probe ({state})"
            );
        }
    }

    #[tokio::test]
    async fn a_slow_start_is_measured_from_the_first_pass_that_sees_it() {
        let now = Utc::now();
        let mut w = World::with_heartbeat_age(now, Duration::minutes(20), true);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "starting", None);
        w.sweep(now, false, quiet).await;
        assert!(w.untouched(), "{:?}", w.stage());
        w.sweep(now + Duration::minutes(1), false, quiet).await;
        assert!(
            w.untouched(),
            "a heartbeat 21 minutes old does not stop a start state first seen 1 minute ago: {:?}",
            w.stage()
        );
        w.sweep(now + Duration::minutes(11), false, quiet).await;
        assert!(
            w.untouched(),
            "a heartbeat 31 minutes old does not stop a start state first seen 11 minutes ago: {:?}",
            w.stage()
        );
        w.sweep(now + Duration::minutes(31), false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the provider never finished starting it");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn leaving_the_start_states_restarts_the_limit() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "starting", None);
        w.sweep(now, false, quiet).await;
        assert!(w.untouched(), "{:?}", w.stage());
        set_state(&w, "started", None);
        w.sweep(now + Duration::minutes(5), true, quiet).await;
        assert!(w.stage_untouched(), "{:?}", w.stage());
        assert_eq!(w.warnings(), vec![ALIVE_WARNING.to_string()]);
        set_state(&w, "starting", None);
        w.sweep(now + Duration::minutes(40), false, quiet).await;
        assert!(
            w.stage_untouched(),
            "the limit restarted when the sandbox left the start states: {:?}",
            w.stage()
        );
        assert_eq!(
            w.warnings(),
            vec![ALIVE_WARNING.to_string()],
            "the StartStuck keep itself stays silent"
        );
        w.sweep(now + Duration::minutes(71), false, quiet).await;
        assert!(
            matches!(w.stage(), StageStatus::Stopped { .. }),
            "{:?}",
            w.stage()
        );
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_start_state_with_no_desired_state_for_half_an_hour_is_stopped() {
        let now = Utc::now();
        let mut w = World::with_heartbeat_age(now, Duration::minutes(35), true);
        w.reports.check(now - Duration::minutes(35)).await;
        set_state(&w, "starting", None);
        w.sweep(now, false, quiet).await;
        assert!(w.untouched(), "{:?}", w.stage());
        w.sweep(now + Duration::minutes(31), false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the provider never finished starting it");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_start_state_with_a_newer_stale_heartbeat_stays_in_slow_start() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "starting", None);
        w.sweep(now, false, quiet).await;
        assert!(w.untouched(), "{:?}", w.stage());
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_stop_that_fails_once_records_the_row_on_a_later_pass() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        w.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        w.sweep(now, false, quiet).await;
        assert!(
            matches!(w.stage(), StageStatus::Confirmed { .. }),
            "{:?}",
            w.stage()
        );
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(w.repo.set_container_stage_calls.load(Ordering::SeqCst), 0);
        assert_eq!(w.warnings().len(), 1);
        assert!(
            w.warnings()[0].starts_with("stop failed: "),
            "{:?}",
            w.warnings()
        );
        w.sandbox.app_stop_fails.store(false, Ordering::SeqCst);
        w.sweep(now + Duration::minutes(1), false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 2);
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_down_sandbox_is_stopped_by_the_provider_with_no_call() {
        for state in ["stopped", "stopping", "archived", "archiving"] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, state, None);
            w.sweep(now, false, quiet).await;
            match w.stage() {
                StageStatus::Stopped { reason, .. } => {
                    assert_eq!(reason, "stopped by the provider", "{state}");
                }
                other => panic!("{state}: expected Stopped, got {other:?}"),
            }
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0, "{state}");
            assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0, "{state}");
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{state}");
        }
    }

    #[tokio::test]
    async fn a_missing_sandbox_is_failed_and_never_reaped() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        *w.sandbox.sandbox_state.lock().unwrap() = None;
        w.sweep(now, false, quiet).await;
        match w.stage() {
            StageStatus::Failed { reason, .. } => {
                assert_eq!(reason, "the sandbox is gone");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_started_sandbox_unreachable_past_the_window_is_stopped_not_failed() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        w.sweep(now, false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_sandbox_the_provider_is_starting_is_never_decided_by_a_dead_probe() {
        for state in [
            "starting",
            "restoring",
            "creating",
            "pending",
            "pulling_snapshot",
            "pending_build",
            "building_snapshot",
        ] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, state, None);
            w.sweep(now, false, quiet).await;
            assert!(w.untouched(), "{state}: {:?}", w.stage());
            assert_eq!(
                w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
                0,
                "{state}"
            );
            assert_eq!(
                w.healthz_calls.load(Ordering::SeqCst),
                0,
                "StartStuck is not probed: the 30-minute limit alone decides ({state})"
            );
        }
    }

    #[tokio::test]
    async fn a_start_state_with_desired_stopped_or_archived_is_draining() {
        for (state, desired) in [
            ("restoring", Some("stopped")),
            ("creating", Some("archived")),
            ("pending", Some("stopped")),
        ] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, state, desired);
            w.sweep(now, false, quiet).await;
            match w.stage() {
                StageStatus::Stopped { reason, .. } => {
                    assert_eq!(reason, "stopped by the provider", "{state}/{desired:?}");
                }
                other => panic!("{state}/{desired:?}: expected Stopped, got {other:?}"),
            }
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0, "{state}");
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{state}");
        }
    }

    #[tokio::test]
    async fn a_draining_sandbox_is_stopped_by_the_provider_even_its_agent_answers() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", Some("stopped"));
        w.sweep(now, true, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "stopped by the provider");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);

        let mut w = World::legacy(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", Some("stopped"));
        w.sweep(now, false, quiet).await;
        assert!(
            matches!(w.stage(), StageStatus::Stopped { .. }),
            "{:?}",
            w.stage()
        );
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unknown_provider_state_keeps_the_stage_whatever_the_provider_wants() {
        for desired in [Some("stopped"), Some("archived"), Some("started")] {
            let now = Utc::now();
            let mut w = World::new(now);
            w.reports.check(now - Duration::minutes(20)).await;
            set_state(&w, "teleported", desired);
            w.sweep(now, false, quiet).await;
            assert!(w.stage_untouched(), "teleported/{desired:?}: {:?}", w.stage());
            assert_eq!(w.warnings(), vec![UNKNOWN_WARNING.to_string()], "{desired:?}");
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{desired:?}");
        }
    }
    #[tokio::test]
    async fn an_unknown_provider_state_keeps_the_stage() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "teleported", None);
        w.sweep(now, false, quiet).await;
        assert!(w.stage_untouched(), "{:?}", w.stage());
        assert_eq!(w.warnings(), vec![UNKNOWN_WARNING.to_string()]);
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "the probe is not the decider for a state the attestor does not know");
    }

}
