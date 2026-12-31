//! POST /probe — on-demand container liveness check.
//!
//! The worker sweep (via `stale_running_candidates`) only fires every minute and
//! waits 15 min before declaring a deployment dead. That's fine for
//! background reaping but leaves a window where the UI shows "running"
//! while Say-hi already returns 502. This route lets the frontend
//! collapse that window on demand: when a user-visible call to the
//! agent fails, the UI fires `/probe { seal_id }` and the attestor
//! synchronously checks the sandbox.
//!
//! A flip is written only while the deployment still names the probed
//! sandbox in the container state the probe read, so a resume or reset that
//! lands while the provider is being asked is never overwritten.
//!
//! No auth: anyone can ask attestor to probe a specific seal_id. The
//! sandbox-side call uses attestor's admin signer, so the auth surface
//! is the same as the worker's own probes. A malicious caller can only
//! *accelerate* the discovery of a truly-dead container, which is the
//! desired behavior.

use super::ways::answered;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::sandbox_ways::SandboxWays;
use attestor_shared::{
    DeploymentPhase, DeploymentRepo, EventBus, SandboxClient, SealId, StageStatus, WsEvent,
};
use axum::extract::State;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct ProbeRequest {
    pub seal_id: SealId,
}

#[derive(Serialize)]
pub struct ProbeResponse {
    pub seal_id: SealId,
    /// Phase after the probe — equals current phase if probe was a
    /// no-op, otherwise the freshly-flipped value.
    pub phase: DeploymentPhase,
    /// Set when the probe flipped state, surfacing the sandbox-reported
    /// state or "missing" for 404. Omitted on no-op.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flipped_to: Option<String>,
}

pub async fn handle(
    State(state): State<AppState>,
    Json(req): Json<ProbeRequest>,
) -> ApiResult<Json<ProbeResponse>> {
    probe(
        state.deployments.as_ref(),
        state.sandbox.as_ref(),
        &state.ways,
        state.events.as_ref(),
        req,
    )
    .await
}

async fn probe(
    deployments: &dyn DeploymentRepo,
    sandbox: &dyn SandboxClient,
    ways: &SandboxWays,
    events: &dyn EventBus,
    req: ProbeRequest,
) -> ApiResult<Json<ProbeResponse>> {
    let d = deployments
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;

    // Running and Stopped are both probe candidates: a Running agent
    // can silently die (sweep / explicit probe flips Failed), and a
    // Stopped one can be externally deleted on the sandbox provider
    // (TTL, manual cleanup) — in which case the UI keeps offering
    // Resume that will never succeed. Probing both states catches it.
    // Other phases (pending / provisioning / failed / ready-without-
    // sandbox) either have no sandbox to probe or are already terminal.
    if d.phase != DeploymentPhase::Running && d.phase != DeploymentPhase::Stopped {
        return Ok(Json(ProbeResponse {
            seal_id: req.seal_id,
            phase: d.phase,
            flipped_to: None,
        }));
    }
    let Some(sandbox_id) = d.sandbox_id.as_deref().filter(|s| !s.is_empty()) else {
        // Phase=running but no sandbox_id means an internal state we
        // can't probe; leave alone and let an operator investigate.
        return Ok(Json(ProbeResponse {
            seal_id: req.seal_id,
            phase: d.phase,
            flipped_to: None,
        }));
    };

    let looked_up = answered(ways, sandbox_id, sandbox.get_sandbox(sandbox_id)).await;
    let info = match looked_up {
        Ok(v) => v,
        Err(e) => {
            // Transport / auth / parse failure. Don't mutate state — a
            // flapping sandbox RPC shouldn't silently reap healthy
            // deployments. Sweep will catch genuinely-stuck cases.
            tracing::warn!(?req.seal_id, %sandbox_id, error = %e, "probe: sandbox lookup failed (non-fatal)");
            return Ok(Json(ProbeResponse {
                seal_id: req.seal_id,
                phase: d.phase,
                flipped_to: None,
            }));
        }
    };

    enum Outcome {
        Alive,
        Stopped(String),
        Failed(String),
    }
    let outcome = match info {
        None => Outcome::Failed("the sandbox is gone".to_string()),
        Some(ref i) => {
            match attestor_shared::sandbox::ProviderView::of(
                &i.state,
                i.desired_state.as_deref(),
            ) {
                attestor_shared::sandbox::ProviderView::Draining
                | attestor_shared::sandbox::ProviderView::Down => {
                    Outcome::Stopped(
                        attestor_shared::broker::stop_reason_in_words(
                            i.stop_reason.as_deref(),
                        )
                        .unwrap_or_else(|| "stopped by the provider".to_string()),
                    )
                }
                attestor_shared::sandbox::ProviderView::Broken => {
                    Outcome::Failed(format!("sandbox {}", i.state))
                }
                attestor_shared::sandbox::ProviderView::Crashed => {
                    Outcome::Stopped(attestor_shared::sandbox::CRASHED.to_string())
                }
                _ => Outcome::Alive,
            }
        }
    };

    let unchanged = Json(ProbeResponse {
        seal_id: req.seal_id,
        phase: d.phase,
        flipped_to: None,
    });
    let now = Utc::now();
    let (stage, event, phase, reason) = match outcome {
        // Still alive, or already recorded as stopped — no-op, return
        // current state.
        Outcome::Alive => return Ok(unchanged),
        Outcome::Stopped(_) if matches!(d.container_stage, StageStatus::Stopped { .. }) => {
            return Ok(unchanged);
        }
        Outcome::Stopped(reason) => (
            StageStatus::Stopped {
                at: now,
                reason: reason.clone(),
            },
            WsEvent::ContainerStopped {
                seal_id: req.seal_id,
                reason: reason.clone(),
            },
            DeploymentPhase::Stopped,
            reason,
        ),
        Outcome::Failed(reason) => (
            StageStatus::Failed {
                at: now,
                reason: reason.clone(),
            },
            WsEvent::ContainerFailed {
                seal_id: req.seal_id,
                reason: reason.clone(),
            },
            DeploymentPhase::Failed,
            reason,
        ),
    };

    // The flip lands only while the row is still what was inspected (the
    // same sandbox, the same container state): a resume or reset that moved
    // it on while the provider was being asked keeps it. A failed write is
    // logged and the current state returned; the next sweep (or another
    // /probe) will reconcile.
    match deployments
        .set_container_stage_if(
            req.seal_id,
            sandbox_id,
            d.container_stage.state_tag(),
            None,
            stage,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(?req.seal_id, %sandbox_id, "probe: deployment changed during the probe — leaving alone");
            return Ok(unchanged);
        }
        Err(e) => {
            tracing::warn!(?req.seal_id, error = %e, "probe: stage write failed (non-fatal)");
            return Ok(unchanged);
        }
    }
    if let Err(e) = events.publish(event).await {
        tracing::warn!(?req.seal_id, error = %e, "probe: publish event failed (non-fatal)");
    }
    tracing::info!(?req.seal_id, %sandbox_id, %reason, ?phase, "probe: flipped container stage");

    Ok(Json(ProbeResponse {
        seal_id: req.seal_id,
        phase,
        flipped_to: Some(reason),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::B256;
    use attestor_shared::mocks::{
        deposit_only, ConfigurableSandbox, InMemoryDeploymentRepo, InMemoryEventBus,
    };
    use attestor_shared::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    const SEAL: [u8; 32] = [0xab; 32];

    fn running_on(sandbox: &str) -> attestor_shared::Deployment {
        let now = Utc::now();
        let confirmed = serde_json::json!({"state": "confirmed", "at": now});
        serde_json::from_value(serde_json::json!({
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
            "sandbox_id": sandbox,
            "created_at": now,
            "updated_at": now,
        }))
        .expect("deployment fixture")
    }

    /// A provider whose lookup races a lifecycle job: by the time it
    /// answers, the agent has been moved on to a new boot.
    struct RacingSandbox {
        repo: Arc<InMemoryDeploymentRepo>,
        answer: Option<&'static str>,
    }

    #[async_trait::async_trait]
    impl SandboxClient for RacingSandbox {
        async fn create(
            &self,
            _: SealId,
            _: &SandboxEnvelope,
            _: Option<&str>,
        ) -> anyhow::Result<SandboxCreateResponse> {
            unreachable!("probe never creates")
        }
        async fn start(&self, _: SealId, _: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("probe never starts")
        }
        async fn stop(&self, _: SealId, _: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("probe never stops")
        }
        async fn admin_delete(&self, _: &str) -> anyhow::Result<()> {
            unreachable!("probe never deletes")
        }
        async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
            self.repo
                .set_container_stage(
                    B256::from(SEAL),
                    StageStatus::Submitted {
                        tx_hash: None,
                        at: Utc::now(),
                    },
                )
                .await?;
            Ok(self.answer.map(|state| SandboxInfo {
                id: sandbox_id.into(),
                state: state.into(),
                desired_state: None,
                            stop_reason: None,
            }))
        }
        async fn grant_lookup(
            &self,
            _owner: alloy::primitives::Address,
            _grantee: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            unreachable!("probe never looks up grants")
        }
        async fn relay_grant(
            &self,
            _envelope: &SandboxEnvelope,
            _body: Option<&str>,
            _revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            unreachable!("probe never relays grants")
        }
        async fn start_as_app(
            &self,
            _seal_id: SealId,
            _sandbox_id: &str,
        ) -> anyhow::Result<()> {
            unreachable!("probe never starts")
        }
        async fn stop_as_app(&self, _seal_id: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
            unreachable!("probe never stops")
        }
    }

    fn request() -> ProbeRequest {
        ProbeRequest {
            seal_id: B256::from(SEAL),
        }
    }

    #[tokio::test]
    async fn a_deleted_sandbox_marks_the_agent_failed() {
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        repo.seed(running_on("sb-1"));
        let sandbox = ConfigurableSandbox::new();
        *sandbox.sandbox_state.lock().unwrap() = None;
        let events = InMemoryEventBus::new();
        let out = probe(repo.as_ref(), &sandbox, &deposit_only(), &events, request())
            .await
            .unwrap();
        assert_eq!(out.flipped_to.as_deref(), Some("the sandbox is gone"));
        let d = repo.get(B256::from(SEAL)).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Failed { .. }));
        assert_eq!(events.events.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_lifecycle_job_that_lands_during_the_lookup_keeps_the_row() {
        for answer in [None, Some("stopped"), Some("error")] {
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            repo.seed(running_on("sb-1"));
            let sandbox = RacingSandbox {
                repo: repo.clone(),
                answer,
            };
            let events = InMemoryEventBus::new();
            let out = probe(repo.as_ref(), &sandbox, &deposit_only(), &events, request())
                .await
                .unwrap();
            assert_eq!(out.flipped_to, None, "{answer:?}");
            let d = repo.get(B256::from(SEAL)).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Submitted { .. }),
                "{answer:?}: {:?}",
                d.container_stage
            );
            assert!(events.events.lock().unwrap().is_empty(), "{answer:?}");
        }
    }


    /// A sandbox whose answer also names why the broker stopped it.
    struct StoppedFor {
        stop_reason: &'static str,
    }

    #[async_trait::async_trait]
    impl SandboxClient for StoppedFor {
        async fn create(
            &self,
            _: SealId,
            _: &SandboxEnvelope,
            _: Option<&str>,
        ) -> anyhow::Result<SandboxCreateResponse> {
            unreachable!("probe never creates")
        }
        async fn start(&self, _: SealId, _: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("probe never starts")
        }
        async fn stop(&self, _: SealId, _: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!("probe never stops")
        }
        async fn admin_delete(&self, _: &str) -> anyhow::Result<()> {
            unreachable!("probe never deletes")
        }
        async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
            Ok(Some(SandboxInfo {
                id: sandbox_id.into(),
                state: "stopped".into(),
                desired_state: None,
                stop_reason: Some(self.stop_reason.into()),
            }))
        }
        async fn grant_lookup(
            &self,
            _: alloy::primitives::Address,
            _: alloy::primitives::Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            unreachable!("probe never looks up grants")
        }
        async fn relay_grant(
            &self,
            _: &SandboxEnvelope,
            _: Option<&str>,
            _: bool,
        ) -> anyhow::Result<(u16, String)> {
            unreachable!("probe never relays a grant")
        }
        async fn start_as_app(&self, _: SealId, _: &str) -> anyhow::Result<()> {
            unreachable!("probe never starts as app")
        }
        async fn stop_as_app(&self, _: SealId, _: &str) -> anyhow::Result<()> {
            unreachable!("probe never stops as app")
        }
    }

    #[tokio::test]
    async fn a_stopped_sandbox_says_why_the_broker_stopped_it() {
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        repo.seed(running_on("sb-1"));
        let sandbox = StoppedFor {
            stop_reason: "account_budget",
        };
        let events = InMemoryEventBus::new();
        let out = probe(repo.as_ref(), &sandbox, &deposit_only(), &events, request())
            .await
            .unwrap();
        assert_eq!(
            out.flipped_to.as_deref(),
            Some("stopped by the provider: the account's limit is reached")
        );
        let d = repo.get(B256::from(SEAL)).await.unwrap().unwrap();
        match &d.container_stage {
            StageStatus::Stopped { reason, .. } => assert_eq!(
                reason,
                "stopped by the provider: the account's limit is reached"
            ),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn each_not_running_view_records_only_what_the_provider_reports() {
        for (state, desired, tag, reason) in [
            ("started", Some("stopped"), "Stopped", "stopped by the provider"),
            ("restoring", Some("archived"), "Stopped", "stopped by the provider"),
            ("stopped", None, "Stopped", "stopped by the provider"),
            ("archiving", None, "Stopped", "stopped by the provider"),
            ("error", Some("started"), "Stopped", "the sandbox failed; start the agent again"),
            ("error", Some("destroyed"), "Failed", "sandbox error"),
            ("build_failed", None, "Failed", "sandbox build_failed"),
            ("creating", Some("bogus"), "Alive", ""),
        ] {
            let repo = Arc::new(InMemoryDeploymentRepo::new());
            repo.seed(running_on("sb-1"));
            let sandbox = ConfigurableSandbox::new();
            *sandbox.sandbox_state.lock().unwrap() = Some(state.into());
            *sandbox.sandbox_desired_state.lock().unwrap() = desired.map(Into::into);
            let events = InMemoryEventBus::new();
            let out = probe(repo.as_ref(), &sandbox, &deposit_only(), &events, request())
                .await
                .unwrap();
            let d = repo.get(B256::from(SEAL)).await.unwrap().unwrap();
            match tag {
                "Stopped" => assert!(
                    matches!(&d.container_stage, StageStatus::Stopped { reason: got, .. } if got == reason),
                    "{state}/{desired:?}: {:?}",
                    d.container_stage
                ),
                "Failed" => assert!(
                    matches!(&d.container_stage, StageStatus::Failed { reason: got, .. } if got == reason),
                    "{state}/{desired:?}: {:?}",
                    d.container_stage
                ),
                _ => assert!(
                    matches!(d.container_stage, StageStatus::Confirmed { .. }),
                    "{state}/{desired:?} changes nothing: {:?}",
                    d.container_stage
                ),
            }
            if tag == "Alive" {
                assert_eq!(out.flipped_to, None, "{state}/{desired:?}");
            }
            assert_eq!(sandbox.app_stop_calls.load(Ordering::SeqCst), 0, "{state}");
            assert_eq!(sandbox.admin_delete_calls.load(Ordering::SeqCst), 0, "{state}");
        }
    }

    #[tokio::test]
    async fn a_start_under_way_counts_as_alive() {
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        repo.seed(running_on("sb-1"));
        let sandbox = ConfigurableSandbox::new();
        *sandbox.sandbox_state.lock().unwrap() = Some("archived".into());
        *sandbox.sandbox_desired_state.lock().unwrap() = Some("started".into());
        let events = InMemoryEventBus::new();
        let out = probe(repo.as_ref(), &sandbox, &deposit_only(), &events, request())
            .await
            .unwrap();
        assert_eq!(out.flipped_to, None);
        let d = repo.get(B256::from(SEAL)).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));
    }

    #[tokio::test]
    async fn a_stopped_agent_whose_sandbox_is_stopped_is_left_alone() {
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        repo.seed(running_on("sb-1"));
        repo.set_container_stage(
            B256::from(SEAL),
            StageStatus::Stopped {
                at: Utc::now(),
                reason: "user".into(),
            },
        )
        .await
        .unwrap();
        let calls = repo.set_container_stage_calls.load(Ordering::SeqCst);
        let sandbox = ConfigurableSandbox::new();
        *sandbox.sandbox_state.lock().unwrap() = Some("stopped".into());
        let events = InMemoryEventBus::new();
        let out = probe(repo.as_ref(), &sandbox, &deposit_only(), &events, request())
            .await
            .unwrap();
        assert_eq!(out.flipped_to, None);
        assert_eq!(
            repo.set_container_stage_calls.load(Ordering::SeqCst),
            calls,
            "no write, so a resume authorized meanwhile is never revoked"
        );
        assert!(events.events.lock().unwrap().is_empty());
    }
}
