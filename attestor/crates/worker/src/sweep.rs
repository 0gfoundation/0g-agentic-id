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
    Stop(String, bool),
    Fail(String, bool, bool),
}

enum Probe {
    Alive,
    Hold,
    Unreachable,
}

enum Path<'a> {
    Deposit(&'a mut ReportPath),
    Account(&'a mut AccountReportPaths, &'a str),
}

impl Path<'_> {
    fn covered(&mut self, now: DateTime<Utc>) -> bool {
        match self {
            Path::Deposit(reports) => reports.covered(now),
            Path::Account(paths, app) => paths.covered(app, now),
        }
    }

    async fn check(&mut self, now: DateTime<Utc>) -> bool {
        match self {
            Path::Deposit(reports) => reports.check(now).await,
            Path::Account(paths, app) => paths.check(app).await,
        }
    }
}

async fn probe<H, F>(
    reports: &mut Path<'_>,
    healthz_ok: &H,
    ask: (String, Option<std::collections::BTreeMap<u16, String>>),
    now: DateTime<Utc>,
) -> Probe
where
    H: Fn((String, Option<std::collections::BTreeMap<u16, String>>)) -> F,
    F: Future<Output = bool>,
{
    if !reports.covered(now) {
        return Probe::Hold;
    }
    if healthz_ok(ask).await {
        return Probe::Alive;
    }
    if !reports.check(now).await {
        return Probe::Hold;
    }
    Probe::Unreachable
}

/// The report paths of the providers that run agents of the account way:
/// one per provider, named by the placements of the stage-confirmed rows.
/// Every pass checks every one of them, side by side, whether or not any
/// heartbeat is stale, so a short outage is seen and a provider that came
/// back serves its silent agents only after its own window — one left out
/// of a pass starts again.
pub struct AccountReportPaths {
    providers: Option<std::sync::Arc<dyn attestor_shared::broker::ProviderDirectory>>,
    up_since: std::collections::HashMap<String, Option<DateTime<Utc>>>,
}

impl AccountReportPaths {
    pub fn new(
        providers: Option<std::sync::Arc<dyn attestor_shared::broker::ProviderDirectory>>,
    ) -> Self {
        Self {
            providers,
            up_since: Default::default(),
        }
    }

    /// Keeps only the providers this pass runs agents of; the rest start
    /// again when they return.
    pub fn only(&mut self, apps: &[String]) {
        let keep: std::collections::HashSet<&str> = apps.iter().map(String::as_str).collect();
        self.up_since.retain(|app, _| keep.contains(app.as_str()));
        for app in apps {
            self.up_since.entry(app.clone()).or_insert(None);
        }
    }

    /// Ask every kept provider, side by side, within the window. A provider
    /// that does not answer in time counts as down for this pass.
    pub async fn check_all(&mut self, now: DateTime<Utc>) {
        let Some(providers) = self.providers.clone() else {
            return;
        };
        let apps: Vec<String> = self.up_since.keys().cloned().collect();
        let mut asked = futures::future::join_all(apps.iter().map(|app| {
            let providers = providers.clone();
            let app = app.clone();
            async move {
                let answer = tokio::time::timeout(asking_window(), {
                    let providers = providers.clone();
                    let app = app.clone();
                    async move { providers.check_reports(&app).await.is_ok() }
                })
                .await;
                (app, answer.unwrap_or(false))
            }
        }))
        .await;
        for (app, ok) in asked.drain(..) {
            if ok {
                self.up_since
                    .entry(app)
                    .and_modify(|since| {
                        if since.is_none() {
                            *since = Some(now);
                        }
                    })
                    .or_insert(Some(now));
            } else {
                self.up_since.insert(app, None);
            }
        }
    }

    fn covered(&self, app_id: &str, now: DateTime<Utc>) -> bool {
        matches!(self.up_since.get(app_id), Some(Some(up)) if *up + window() <= now)
    }

    async fn check(&mut self, app_id: &str) -> bool {
        let answer = match &self.providers {
            Some(providers) => tokio::time::timeout(asking_window(), async move {
                providers.check_reports(app_id).await.is_ok()
            })
            .await
            .unwrap_or(false),
            None => false,
        };
        if !answer {
            self.up_since.insert(app_id.to_string(), None);
        }
        answer
    }
}

/// Has the broker's providers checked from the worker's start on, so that no
/// create is the first to ask for them.
pub async fn keep_checked(
    providers: std::sync::Arc<dyn attestor_shared::broker::ProviderDirectory>,
) {
    loop {
        providers.check_listed().await;
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

fn asking_window() -> std::time::Duration {
    std::time::Duration::from_secs(10)
}

/// One pass over the stale running deployments. `healthz_ok` probes the
/// agent's `/healthz`, given the sandbox id and the preview addresses of
/// its placement.
pub async fn reconcile_stale_runners<H, F>(
    deployments: &dyn DeploymentRepo,
    placements: &dyn attestor_shared::broker::PlacementRepo,
    sandbox: &dyn SandboxClient,
    events: &dyn EventBus,
    reports: &mut ReportPath,
    account: &mut AccountReportPaths,
    healthz_ok: H,
    now: DateTime<Utc>,
) where
    H: Fn((String, Option<std::collections::BTreeMap<u16, String>>)) -> F,
    F: Future<Output = bool>,
{
    // Every pass checks, with or without candidates, so a short outage is
    // seen even while no heartbeat is stale yet — on the deposit way as on
    // the account way.
    reports.check(now).await;
    let confirmed = match deployments.confirmed_sandboxes().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "sweep: the confirmed sandboxes could not be read; this pass decides nothing");
            return;
        }
    };
    let placed = match placements
        .get_many(
            &confirmed
                .iter()
                .filter_map(|(_, sb)| (!sb.is_empty()).then(|| sb.to_string()))
                .collect::<Vec<_>>(),
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "sweep: the placements could not be read; this pass decides nothing");
            return;
        }
    };
    let mut apps: Vec<String> = placed.values().map(|p| p.provider_app_id.clone()).collect();
    apps.sort();
    apps.dedup();
    account.only(&apps);
    account.check_all(now).await;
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
    let candidate_ids = candidates
        .iter()
        .filter_map(|c| c.sandbox_id.as_deref().map(str::to_string))
        .filter(|sb| !sb.is_empty())
        .collect::<Vec<_>>();
    let candidate_placements = match placements.get_many(&candidate_ids).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "sweep: the placements could not be read; this pass decides nothing");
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
        if !can_report {
            continue;
        }
        let Some(sb) = sandbox_id.filter(|s| !s.is_empty()) else {
            publish_warning(
                deployments,
                events,
                seal_id,
                UNKNOWN_WARNING.to_string(),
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
                    | crate::jobs::ProviderView::Down => Act::Stop(
                        attestor_shared::broker::stop_reason_in_words(i.stop_reason.as_deref())
                            .unwrap_or_else(|| "stopped by the provider".to_string()),
                        false,
                    ),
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
                        let placement = candidate_placements.get(&sb);
                        let ask = (
                            sb.clone(),
                            placement.map(|p| p.preview_urls.clone()),
                        );
                        let mut path = match placement {
                            Some(placement) => Path::Account(account, &placement.provider_app_id),
                            None => Path::Deposit(reports),
                        };
                        match probe(&mut path, &healthz_ok, ask, now).await {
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
                    format!("stop failed: {}", crate::jobs::stop_failure_words(&e)),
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
    use attestor_shared::broker::Placement;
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
        placements: std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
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
                placements: attestor_shared::placements::PlacementsMirror::new(),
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
            let healthz = |_| {
                world.healthz_calls.fetch_add(1, Ordering::SeqCst);
                during_probe(world);
                async move { healthy }
            };
            reconcile_stale_runners(
                &world.repo,
                world.placements.as_ref(),
                &world.sandbox,
                &world.events,
                &mut reports,
                &mut AccountReportPaths::new(None),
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

    async fn place(
        placements: &std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
        sb: &str,
        provider_app: &str,
    ) {
        use attestor_shared::broker::PlacementRepo as _;
        placements
            .record(&attestor_shared::broker::Placement {
                sandbox_id: sb.into(),
                broker_app_id: "broker-app".into(),
                seal_id: B256::from(SEAL),
                payer: alloy::primitives::Address::ZERO,
                provider_app_id: provider_app.into(),
                preview_urls: Default::default(),
                hourly_micros: None,
                stopped_hourly_micros: None,
            })
            .await
            .unwrap();
    }

    /// A running row for `seal_byte` in the sandbox `sb`, silent for 20 min.
    async fn running_in(
        repo: &InMemoryDeploymentRepo,
        placements: &std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
        seal_byte: u8,
        sb: &str,
        provider_app: &str,
        at: DateTime<Utc>,
    ) {
        let confirmed = serde_json::json!({"state": "confirmed", "at": at});
        let mut d: attestor_shared::Deployment = serde_json::from_value(serde_json::json!({
            "seal_id": B256::repeat_byte(seal_byte),
            "agent_seal_addr": "0x2222222222222222222222222222222222222222",
            "owner": "0x1111111111111111111111111111111111111111",
            "agent_id": null,
            "agent_uri": "",
            "agent_card": {},
            "phase": "running",
            "storage_stage": confirmed,
            "mint_stage": confirmed,
            "container_stage": confirmed,
            "sandbox_id": sb,
            "created_at": at,
            "updated_at": at,
        }))
        .expect("deployment fixture");
        d.container_record = Some(attestor_shared::ContainerRecord {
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
            .insert(B256::repeat_byte(seal_byte), at);
        place(placements, sb, provider_app).await;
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
            _seal_id: attestor_shared::SealId,
            _envelope: &attestor_shared::SandboxEnvelope,
            _boot_ticket: Option<&str>,
        ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
            unreachable!("the sweep never creates")
        }
        async fn start(
            &self,
            _seal_id: attestor_shared::SealId,
            _envelope: &attestor_shared::SandboxEnvelope,
        ) -> anyhow::Result<()> {
            unreachable!("the sweep never starts by envelope")
        }
        async fn stop(
            &self,
            _seal_id: attestor_shared::SealId,
            _envelope: &attestor_shared::SandboxEnvelope,
        ) -> anyhow::Result<()> {
            unreachable!("the sweep never stops by envelope")
        }
        async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.admin_delete(sandbox_id).await
        }
        async fn get_sandbox(
            &self,
            sandbox_id: &str,
        ) -> anyhow::Result<Option<attestor_shared::SandboxInfo>> {
            Ok(self
                .inner
                .get_sandbox(sandbox_id)
                .await?
                .map(|mut info| {
                    info.stop_reason = Some(self.stop_reason.into());
                    info
                }))
        }
        async fn grant_lookup(
            &self,
            _owner: alloy::primitives::Address,
            _grantee: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            unreachable!("the sweep never looks up grants")
        }
        async fn relay_grant(
            &self,
            _envelope: &attestor_shared::SandboxEnvelope,
            _body: Option<&str>,
            _revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            unreachable!("the sweep never relays a grant")
        }
        async fn start_as_app(
            &self,
            _seal_id: attestor_shared::SealId,
            _sandbox_id: &str,
        ) -> anyhow::Result<()> {
            unreachable!("the sweep never starts as app")
        }
        async fn stop_as_app(
            &self,
            seal_id: attestor_shared::SealId,
            sandbox_id: &str,
        ) -> anyhow::Result<()> {
            self.inner.stop_as_app(seal_id, sandbox_id).await
        }
    }

    fn stage_of(repo: &InMemoryDeploymentRepo) -> StageStatus {
        repo.by_seal
            .lock()
            .unwrap()
            .get(&B256::from(SEAL))
            .unwrap()
            .container_stage
            .clone()
    }


    #[tokio::test]
    async fn forty_agents_of_a_silent_provider_delay_only_their_own() {
        let now = Utc::now();
        let repo = InMemoryDeploymentRepo::new();
        let placements = attestor_shared::placements::PlacementsMirror::new();
        let silent_ids: std::collections::HashSet<String> = (0..40u8)
            .map(|n| format!("silent-{n}"))
            .collect();
        for n in 0..40u8 {
            running_in(
                &repo,
                &placements,
                n,
                &format!("silent-{n}"),
                "silent-app",
                now - Duration::minutes(20),
            )
            .await;
        }
        for n in 40..45u8 {
            running_in(
                &repo,
                &placements,
                n,
                &format!("healthy-{n}"),
                "healthy-app",
                now - Duration::minutes(20),
            )
            .await;
        }
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(
            now.timestamp(),
        ));
        let clock_now: attestor_shared::identity::NowFn = {
            let clock = clock.clone();
            std::sync::Arc::new(move || clock.load(std::sync::atomic::Ordering::SeqCst))
        };
        let broker = attestor_shared::broker_mocks::MockBroker::new();
        let silent_for_broker = silent_ids.clone();
        *broker.meanwhile.lock().unwrap() = Some(Box::new(move |call| match call {
            attestor_shared::broker_mocks::BrokerCall::Get(id)
                if silent_for_broker.contains(id) =>
            {
                Err(attestor_shared::broker::BrokerError {
                    op: "get",
                    status: 502,
                    code: "provider_unreachable".into(),
                    detail: String::new(),
                    excluded_max_hourly: 0,
                }
                .into())
            }
            _ => Ok(()),
        }));
        for n in 40..45u8 {
            broker.orders.lock().unwrap().insert(
                format!("healthy-{n}"),
                attestor_shared::broker_mocks::MockOrder {
                    seal_id: B256::repeat_byte(n),
                    payer: alloy::primitives::Address::ZERO,
                    state: "started".into(),
                    desired_state: None,
                    ordered_at: None,
                },
            );
        }
        let ways = std::sync::Arc::new(
            attestor_shared::sandbox_ways::SandboxWays::new(
                std::sync::Arc::new(ConfigurableSandbox::new()),
                Some((
                    attestor_shared::broker_mocks::BROKER_APP.into(),
                    attestor_shared::broker_mocks::account_way(
                        broker.clone(),
                        attestor_shared::broker_mocks::MockProviders::new(),
                    ),
                )),
                placements.clone(),
                attestor_shared::sandbox_ways::InMemorySpentEnvelopes::new(),
            )
            .with_clock(clock_now),
        );
        let passes = ways.for_passes();
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let mut account =
            AccountReportPaths::new(Some(attestor_shared::broker_mocks::MockProviders::new()));
        let healthy = |_| async { true };
        let gets = |silent: bool| {
            broker
                .calls()
                .iter()
                .filter(|call| match call {
                    attestor_shared::broker_mocks::BrokerCall::Get(id) => {
                        (silent && silent_ids.contains(id)) || (!silent && !silent_ids.contains(id))
                    }
                    _ => false,
                })
                .count()
        };
        let started = std::time::Instant::now();
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            passes.as_ref(),
            &events,
            &mut deposits,
            &mut account,
            healthy,
            now,
        )
        .await;
        assert_eq!(gets(true), 1, "one look at the silent provider");
        assert_eq!(gets(false), 5, "the healthy provider's agents all looked at");
        assert!(started.elapsed() < std::time::Duration::from_secs(30), "{started:?}");
        for n in 0..45u8 {
            let stage = repo
                .by_seal
                .lock()
                .unwrap()
                .get(&B256::repeat_byte(n))
                .map(|row| row.container_stage.clone())
                .unwrap();
            assert!(
                matches!(stage, StageStatus::Confirmed { .. }),
                "an unknown outcome keeps the row: {n}"
            );
        }

        clock.fetch_add(61, std::sync::atomic::Ordering::SeqCst);
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            passes.as_ref(),
            &events,
            &mut deposits,
            &mut account,
            healthy,
            now + Duration::minutes(1),
        )
        .await;
        assert_eq!(gets(true), 2, "after the minute the pass looks again");
        assert_eq!(gets(false), 10, "the healthy ones are looked at again");
    }


    #[tokio::test]
    async fn a_stopped_sandbox_says_why_the_broker_stopped_it() {
        let now = Utc::now();
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let placements = attestor_shared::placements::PlacementsMirror::new();
        place(&placements, "sb-1", "provider-app").await;
        let sandbox = StoppedFor {
            inner: {
                let inner = ConfigurableSandbox::new();
                *inner.sandbox_state.lock().unwrap() = Some("stopped".into());
                inner
            },
            stop_reason: "no_funds",
        };
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let mut account =
            AccountReportPaths::new(Some(attestor_shared::broker_mocks::MockProviders::new()));
        let healthy = |_| async { true };
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            healthy,
            now + Duration::minutes(21),
        )
        .await;
        match stage_of(&repo) {
            StageStatus::Stopped { reason, .. } => assert_eq!(
                reason,
                "stopped by the provider: the 0G account has no money left"
            ),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_silent_agent_of_the_account_way_is_stopped_at_its_first_stale_look() {
        let now = Utc::now();
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let placements = attestor_shared::placements::PlacementsMirror::new();
        place(&placements, "sb-1", "provider-app").await;
        let sandbox = ConfigurableSandbox::new();
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let mut account =
            AccountReportPaths::new(Some(attestor_shared::broker_mocks::MockProviders::new()));
        let healthy = |_| async { true };
        let silent = |_| async { false };
        for _ in 0..3 {
            reconcile_stale_runners(
                &repo,
                placements.as_ref(),
                &sandbox,
                &events,
                &mut deposits,
                &mut account,
                healthy,
                now,
            )
            .await;
        }
        assert!(
            matches!(stage_of(&repo), StageStatus::Confirmed { .. }),
            "still running: not stale yet"
        );
        assert!(
            account.up_since.contains_key("provider-app"),
            "the pass kept one report path per provider of a placed agent"
        );
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now + Duration::minutes(16),
        )
        .await;
        match stage_of(&repo) {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering")
            }
            other => panic!(
                "the first stale look stops it, after the pass saw nothing stale for 15 good minutes: {other:?}"
            ),
        }
    }

    #[tokio::test]
    async fn a_provider_left_out_of_a_pass_starts_again() {
        let now = Utc::now();
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let placements = attestor_shared::placements::PlacementsMirror::new();
        place(&placements, "sb-1", "provider-app").await;
        let sandbox = ConfigurableSandbox::new();
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let mut account =
            AccountReportPaths::new(Some(attestor_shared::broker_mocks::MockProviders::new()));
        let silent = |_| async { false };
        for _ in 0..30 {
            reconcile_stale_runners(
                &repo,
                placements.as_ref(),
                &sandbox,
                &events,
                &mut deposits,
                &mut account,
                silent,
                now,
            )
            .await;
            account.only(&[]);
        }
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now + Duration::minutes(16),
        )
        .await;
        assert!(
            matches!(stage_of(&repo), StageStatus::Confirmed { .. }),
            "a provider left out of a pass starts again, so its silent agents are held"
        );
    }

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

            assert!(w.warnings().is_empty(), "{state:?} {lookup_fails}");
            assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "{state:?}");
        }
    }

    #[tokio::test]
    async fn a_container_that_cannot_report_is_not_judged_by_the_sweep() {
        for (state, lookup_fails) in [
            (None, false),
            (Some("error"), false),
            (Some("archived"), false),
            (Some("started"), true),
            (Some("started"), false),
        ] {
            let now = Utc::now();
            let mut w = World::legacy(now);
            w.reports.check(now - Duration::minutes(20)).await;
            *w.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            w.sandbox
                .get_sandbox_fails
                .store(lookup_fails, Ordering::SeqCst);
            w.sweep(now, false, quiet).await;
            assert!(
                matches!(w.stage(), StageStatus::Confirmed { .. }),
                "{state:?}: {:?}",
                w.stage()
            );
            assert!(w.warnings().is_empty(), "{state:?}");
            assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0, "{state:?}");
            assert_eq!(w.sandbox.app_stop_calls.load(Ordering::SeqCst), 0, "{state:?}");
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
        assert_eq!(
            w.warnings(),
            vec![UNKNOWN_WARNING.to_string()],
            "the sweep's no-sandbox-id row and the deadline's unknown use the same sentence"
        );
        assert_eq!(w.row_warning(), Some(UNKNOWN_WARNING.to_string()));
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
    async fn a_stop_verdict_clears_the_row_warning() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        w.repo
            .set_container_warning(B256::from(SEAL), "the sandbox state is unknown".into(), now)
            .await
            .unwrap();
        set_state(&w, "stopped", None);
        w.sweep(now, false, quiet).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "stopped by the provider");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(w.row_warning(), None, "a Stopped write clears the warning");
    }

    #[tokio::test]
    async fn a_fail_verdict_clears_the_row_warning() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        w.repo
            .set_container_warning(B256::from(SEAL), "the sandbox state is unknown".into(), now)
            .await
            .unwrap();
        *w.sandbox.sandbox_state.lock().unwrap() = None;
        w.sweep(now, false, quiet).await;
        assert!(matches!(w.stage(), StageStatus::Failed { .. }));
        assert_eq!(w.row_warning(), None, "a Failed write clears the warning");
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
            matches!(w.stage(), StageStatus::Confirmed { .. }),
            "a container that cannot report is not judged: {:?}",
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

    struct UnreadablePlacements {
        rows: std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
        fail: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl attestor_shared::broker::PlacementRepo for UnreadablePlacements {
        async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
            self.rows.record(placement).await
        }
        async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
            self.rows.get(sandbox_id).await
        }
        async fn get_many(
            &self,
            sandbox_ids: &[String],
        ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("the placement store does not answer");
            }
            self.rows.get_many(sandbox_ids).await
        }
    }

    async fn sweep_over(
        w: &mut World,
        placements: &UnreadablePlacements,
        now: DateTime<Utc>,
        healthy: bool,
    ) {
        let mut reports = std::mem::replace(&mut w.reports, ReportPath::unpinned());
        let world = &*w;
        let healthz = move |_| {
            world.healthz_calls.fetch_add(1, Ordering::SeqCst);
            async move { healthy }
        };
        reconcile_stale_runners(
            &world.repo,
            placements,
            &world.sandbox,
            &world.events,
            &mut reports,
            &mut AccountReportPaths::new(None),
            healthz,
            now,
        )
        .await;
        w.reports = reports;
    }

    struct UnreadableCandidates {
        rows: std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl attestor_shared::broker::PlacementRepo for UnreadableCandidates {
        async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
            self.rows.record(placement).await
        }
        async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
            self.rows.get(sandbox_id).await
        }
        async fn get_many(
            &self,
            sandbox_ids: &[String],
        ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
            if self.reads.fetch_add(1, Ordering::SeqCst) > 0 {
                anyhow::bail!("the placement store does not answer");
            }
            self.rows.get_many(sandbox_ids).await
        }
    }

    #[tokio::test]
    async fn a_pass_whose_candidates_cannot_be_read_decides_nothing() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        let rows = UnreadableCandidates {
            rows: w.placements.clone(),
            reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut reports = std::mem::replace(&mut w.reports, ReportPath::unpinned());
        let world = &w;
        let healthz = |_ask: (String, Option<std::collections::BTreeMap<u16, String>>)| {
            world.healthz_calls.fetch_add(1, Ordering::SeqCst);
            async { false }
        };
        reconcile_stale_runners(
            &world.repo,
            &rows,
            &world.sandbox,
            &world.events,
            &mut reports,
            &mut AccountReportPaths::new(None),
            healthz,
            now,
        )
        .await;
        w.reports = reports;
        assert!(w.untouched(), "{:?}", w.stage());
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "nobody is asked");
    }

    struct UnreadableFirst {
        rows: std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl attestor_shared::broker::PlacementRepo for UnreadableFirst {
        async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
            self.rows.record(placement).await
        }
        async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
            self.rows.get(sandbox_id).await
        }
        async fn get_many(
            &self,
            sandbox_ids: &[String],
        ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
            if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                anyhow::bail!("the placement store does not answer");
            }
            self.rows.get_many(sandbox_ids).await
        }
    }

    #[tokio::test]
    async fn a_pass_whose_confirmed_placements_cannot_be_read_decides_nothing() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        let rows = UnreadableFirst {
            rows: w.placements.clone(),
            reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut reports = std::mem::replace(&mut w.reports, ReportPath::unpinned());
        let world = &w;
        let healthz = |_ask: (String, Option<std::collections::BTreeMap<u16, String>>)| {
            world.healthz_calls.fetch_add(1, Ordering::SeqCst);
            async { false }
        };
        reconcile_stale_runners(
            &world.repo,
            &rows,
            &world.sandbox,
            &world.events,
            &mut reports,
            &mut AccountReportPaths::new(None),
            healthz,
            now,
        )
        .await;
        assert!(w.untouched(), "{:?}", w.stage());
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "nobody is asked");
        reconcile_stale_runners(
            &world.repo,
            &rows,
            &world.sandbox,
            &world.events,
            &mut reports,
            &mut AccountReportPaths::new(None),
            healthz,
            now + Duration::minutes(1),
        )
        .await;
        w.reports = reports;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("the next good pass judges as before: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_pass_whose_placements_cannot_be_read_decides_nothing() {
        let now = Utc::now();
        let mut w = World::new(now);
        w.reports.check(now - Duration::minutes(20)).await;
        set_state(&w, "started", None);
        let rows = UnreadablePlacements {
            rows: w.placements.clone(),
            fail: std::sync::atomic::AtomicBool::new(true),
        };
        sweep_over(&mut w, &rows, now, false).await;
        assert!(w.untouched(), "{:?}", w.stage());
        assert_eq!(w.healthz_calls.load(Ordering::SeqCst), 0, "nobody is asked");
        sweep_over(&mut w, &rows, now + Duration::minutes(1), false).await;
        assert!(w.untouched(), "a store that fails for good holds every pass");
        rows.fail.store(false, Ordering::SeqCst);
        sweep_over(&mut w, &rows, now + Duration::minutes(2), false).await;
        match w.stage() {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("the next good pass judges as before: {other:?}"),
        }
    }

    struct LatePlacements {
        rows: std::sync::Arc<attestor_shared::placements::PlacementsMirror>,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl attestor_shared::broker::PlacementRepo for LatePlacements {
        async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
            self.rows.record(placement).await
        }
        async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
            self.rows.get(sandbox_id).await
        }
        async fn get_many(
            &self,
            sandbox_ids: &[String],
        ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
            if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(Default::default());
            }
            self.rows.get_many(sandbox_ids).await
        }
    }

    #[tokio::test]
    async fn a_candidate_the_pass_did_not_know_when_it_began_is_judged_by_its_own_provider() {
        let now = Utc::now();
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let placements = attestor_shared::placements::PlacementsMirror::new();
        place(&placements, "sb-1", "provider-app").await;
        let late = LatePlacements {
            rows: placements,
            reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let sandbox = ConfigurableSandbox::new();
        *sandbox.sandbox_state.lock().unwrap() = Some("started".into());
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let mut account =
            AccountReportPaths::new(Some(attestor_shared::broker_mocks::MockProviders::new()));
        let healthz_calls = AtomicU64::new(0);
        let silent = {
            let healthz_calls = &healthz_calls;
            move |_| {
                healthz_calls.fetch_add(1, Ordering::SeqCst);
                async move { false }
            }
        };
        reconcile_stale_runners(
            &repo,
            &late,
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now,
        )
        .await;
        assert!(
            matches!(stage_of(&repo), StageStatus::Confirmed { .. }),
            "the candidate's own provider's report path holds it, not the deposit way's: {:?}",
            stage_of(&repo)
        );
        assert_eq!(healthz_calls.load(Ordering::SeqCst), 0);
        for minute in [16, 30] {
            reconcile_stale_runners(
                &repo,
                &late,
                &sandbox,
                &events,
                &mut deposits,
                &mut account,
                silent,
                now + Duration::minutes(minute),
            )
            .await;
            assert!(
                matches!(stage_of(&repo), StageStatus::Confirmed { .. }),
                "its own provider's window has to pass first (minute {minute}): {:?}",
                stage_of(&repo)
            );
        }
        reconcile_stale_runners(
            &repo,
            &late,
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now + Duration::minutes(45),
        )
        .await;
        match stage_of(&repo) {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "the agent stopped answering");
            }
            other => panic!("judged by its own provider once the window passed: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_provider_that_fails_the_last_check_needs_a_full_window_again() {
        let now = Utc::now();
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let placements = attestor_shared::placements::PlacementsMirror::new();
        place(&placements, "sb-1", "provider-app").await;
        let sandbox = ConfigurableSandbox::new();
        *sandbox.sandbox_state.lock().unwrap() = Some("started".into());
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let providers = attestor_shared::broker_mocks::MockProviders::new();
        let mut account = AccountReportPaths::new(Some(providers.clone()));
        let fail_now = std::sync::atomic::AtomicBool::new(false);
        let silent = |_: (String, Option<std::collections::BTreeMap<u16, String>>)| {
            if fail_now.swap(false, Ordering::SeqCst) {
                providers
                    .no_reports
                    .lock()
                    .unwrap()
                    .insert(attestor_shared::broker_mocks::PROVIDER_APP.into());
            }
            async { false }
        };
        for minute in 0..15 {
            reconcile_stale_runners(
                &repo,
                placements.as_ref(),
                &sandbox,
                &events,
                &mut deposits,
                &mut account,
                silent,
                now + Duration::minutes(minute),
            )
            .await;
        }
        fail_now.store(true, Ordering::SeqCst);
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now + Duration::minutes(16),
        )
        .await;
        assert!(
            matches!(stage_of(&repo), StageStatus::Confirmed { .. }),
            "the provider failed the last check, so the agent is held: {:?}",
            stage_of(&repo)
        );
        providers
            .no_reports
            .lock()
            .unwrap()
            .remove(attestor_shared::broker_mocks::PROVIDER_APP);
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now + Duration::minutes(17),
        )
        .await;
        assert!(
            matches!(stage_of(&repo), StageStatus::Confirmed { .. }),
            "the failed check starts the provider's window again: {:?}",
            stage_of(&repo)
        );
        reconcile_stale_runners(
            &repo,
            placements.as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            silent,
            now + Duration::minutes(32),
        )
        .await;
        assert!(
            matches!(stage_of(&repo), StageStatus::Stopped { .. }),
            "a full window later the silent agent is stopped: {:?}",
            stage_of(&repo)
        );
    }

    async fn placed(
        sb: &str,
        urls: Option<std::collections::BTreeMap<u16, String>>,
    ) -> std::sync::Arc<attestor_shared::placements::PlacementsMirror> {
        let rows = attestor_shared::placements::PlacementsMirror::new();
        use attestor_shared::broker::PlacementRepo as _;
        rows.record(&Placement {
            sandbox_id: sb.into(),
            broker_app_id: "broker-app".into(),
            seal_id: B256::from(SEAL),
            payer: alloy::primitives::Address::ZERO,
            provider_app_id: "provider-app".into(),
            preview_urls: urls.unwrap_or_default(),
            hourly_micros: None,
            stopped_hourly_micros: None,
        })
        .await
        .unwrap();
        rows
    }

    #[tokio::test]
    async fn the_probe_is_asked_at_the_preview_address_of_a_placed_sandbox() {
        let preview = std::collections::BTreeMap::from([(
            8080u16,
            "https://8080-sb-1.provider.test".to_string(),
        )]);
        let now = Utc::now();
        let sandbox = ConfigurableSandbox::new();
        *sandbox.sandbox_state.lock().unwrap() = Some("started".into());
        let events = InMemoryEventBus::new();
        let mut deposits = ReportPath::unpinned();
        let asked: std::sync::Mutex<
            Vec<(String, Option<std::collections::BTreeMap<u16, String>>)>,
        > = std::sync::Mutex::new(Vec::new());
        let probe = {
            let asked = &asked;
            move |ask: (String, Option<std::collections::BTreeMap<u16, String>>)| {
                asked.lock().unwrap().push(ask);
                async move { false }
            }
        };
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let mut account = AccountReportPaths::new(None);
        reconcile_stale_runners(
            &repo,
            attestor_shared::placements::PlacementsMirror::new().as_ref(),
            &sandbox,
            &events,
            &mut deposits,
            &mut account,
            probe,
            now,
        )
        .await;
        assert_eq!(
            asked.into_inner().unwrap(),
            vec![("sb-1".to_string(), None)],
            "a deposit agent is asked at the usual address"
        );

        let asked: std::sync::Mutex<
            Vec<(String, Option<std::collections::BTreeMap<u16, String>>)>,
        > = std::sync::Mutex::new(Vec::new());
        let probe = {
            let asked = &asked;
            move |ask: (String, Option<std::collections::BTreeMap<u16, String>>)| {
                asked.lock().unwrap().push(ask);
                async move { false }
            }
        };
        let repo = InMemoryDeploymentRepo::new();
        running(&repo, now - Duration::minutes(20), true);
        let placements = placed("sb-1", Some(preview.clone())).await;
        let mut account = AccountReportPaths::new(Some(
            attestor_shared::broker_mocks::MockProviders::new(),
        ));
        for minute in [0, 16] {
            reconcile_stale_runners(
                &repo,
                placements.as_ref(),
                &sandbox,
                &events,
                &mut deposits,
                &mut account,
                probe,
                now + Duration::minutes(minute),
            )
            .await;
        }
        assert_eq!(
            asked.into_inner().unwrap(),
            vec![("sb-1".to_string(), Some(preview))],
            "a placed agent is asked at its placement's preview address"
        );
    }


    #[tokio::test(start_paused = true)]
    async fn the_providers_are_checked_at_the_start_and_every_minute() {
        let providers = attestor_shared::broker_mocks::MockProviders::new();
        let looked = || providers.looked.load(std::sync::atomic::Ordering::SeqCst);
        let task = tokio::spawn(super::keep_checked(providers.clone()));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(looked(), 1, "before the first create");
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        assert_eq!(looked(), 11);
        task.abort();
    }
}
