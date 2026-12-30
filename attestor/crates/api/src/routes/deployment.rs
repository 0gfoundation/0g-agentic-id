//! GET /deployment/:seal_id — fetch the current state of a deployment.
//!
//! Unauthenticated, and `/deployments` publishes every seal_id, so whatever
//! the row serializes is readable fleet-wide. What must stay inside the
//! process is kept out at the type (`#[serde(skip_serializing)]` on
//! `Deployment`): the owner's settings document, the container pubkey and
//! its master-secret-derived MAC, and the iData retry material.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::B256;
use attestor_shared::Deployment;
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;

const MOST_WAIT: Duration = Duration::from_secs(20);
const LOOK_AGAIN: Duration = Duration::from_secs(2);
static WAITING: Semaphore = Semaphore::const_new(512);

#[derive(Default, Deserialize)]
pub struct Waits {
    wait: Option<u64>,
    seen: Option<String>,
}

#[derive(Serialize)]
pub struct Stamped {
    #[serde(flatten)]
    view: DeploymentView,
    stamp: String,
}

#[derive(Serialize)]
pub struct DeploymentView {
    #[serde(flatten)]
    deployment: Deployment,
    /// Who sold the sandbox (`deposit` or `account`), for whoever is about to
    /// sign a start or a stop: that names the seller. Absent without a
    /// sandbox. Who pays and which provider runs it is the owner's to know
    /// (`/deployments`).
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_way: Option<&'static str>,
    /// Where the sandbox answers, by port, when its seller is the broker: every
    /// provider has addresses of its own. The one it serves at stands in the
    /// agent's card for everybody anyway.
    #[serde(skip_serializing_if = "Option::is_none")]
    preview_urls: Option<BTreeMap<u16, String>>,
}

pub async fn handle(
    State(state): State<AppState>,
    Path(seal_id_hex): Path<String>,
    Query(asked): Query<Waits>,
) -> ApiResult<Json<Stamped>> {
    let seal_id: B256 = seal_id_hex
        .parse()
        .map_err(|_| ApiError::bad_request("seal_id must be 0x-prefixed 32-byte hex"))?;
    let (Some(wait), Some(seen)) = (asked.wait, asked.seen) else {
        return read(&state, seal_id).await.map(Json);
    };
    let Ok(_place) = WAITING.try_acquire() else {
        return read(&state, seal_id).await.map(Json);
    };
    let until = Instant::now() + Duration::from_secs(wait).min(MOST_WAIT);
    let mut events = state.events.subscribe(seal_id).await.ok();
    loop {
        let row = read(&state, seal_id).await?;
        if row.stamp != seen || Instant::now() >= until {
            return Ok(Json(row));
        }
        let heard = async {
            if let Some(events) = events.as_mut() {
                if events.recv().await.is_some() {
                    while events.try_recv().is_ok() {}
                    return;
                }
            }
            std::future::pending::<()>().await
        };
        tokio::select! {
            _ = tokio::time::sleep_until(until.min(Instant::now() + LOOK_AGAIN)) => {}
            _ = heard => {}
        }
    }
}

async fn read(state: &AppState, seal_id: B256) -> ApiResult<Stamped> {
    let d = state
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("deployment not found"))?;
    let (sandbox_way, preview_urls) = match d.sandbox_id.as_deref().filter(|id| !id.is_empty()) {
        Some(id) => match state.ways.placement(id).await? {
            Some(placement) => (Some("account"), Some(placement.preview_urls)),
            None => (Some("deposit"), None),
        },
        None => (None, None),
    };
    let view = DeploymentView {
        deployment: d.for_everybody(),
        sandbox_way,
        preview_urls,
    };
    let said = serde_json::to_vec(&view).map_err(anyhow::Error::from)?;
    let stamp = hex::encode(&alloy::primitives::keccak256(said)[..8]);
    Ok(Stamped { view, stamp })
}

#[cfg(test)]
mod everybody_tests {
    use super::*;
    use crate::state::state_for_tests;
    use attestor_shared::mocks::InMemoryDeploymentRepo;
    use attestor_shared::{DeploymentPhase, StageStatus};
    use chrono::Utc;
    use std::sync::Arc;

    #[tokio::test]
    async fn the_deployment_route_carries_no_address_of_the_attestor() {
        let raw = "mint submit: error sending request for url (https://rpc.example/)";
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id: alloy::primitives::B256::from([7u8; 32]),
            agent_seal_addr: Default::default(),
            owner: Default::default(),
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::Failed {
                at: now,
                reason: raw.into(),
            },
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None,
            last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        });
        let state = AppState {
            deployments: repo.clone(),
            ..state_for_tests()
        };
        let seal_id = format!("{:#x}", alloy::primitives::B256::from([7u8; 32]));
        let answer = handle(State(state), Path(seal_id), Query(Waits::default()))
            .await
            .unwrap();
        let text = serde_json::to_string(&answer.0).unwrap();
        assert!(
            text.contains("mint submit: error sending request for url (…)"),
            "{text}"
        );
        assert!(!text.contains("rpc.example"), "{text}");
    }
}

#[cfg(test)]
mod waiting_tests {
    use super::*;
    use crate::state::state_for_tests;
    use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo};
    use attestor_shared::traits::EventSubscription;
    use attestor_shared::{EventBus, SealId, StageStatus, WsEvent};
    use chrono::Utc;
    use std::sync::{Arc, Mutex};

    const SEAL: [u8; 32] = [7; 32];

    #[derive(Default)]
    struct Bell(Mutex<Vec<tokio::sync::mpsc::Sender<WsEvent>>>);

    #[async_trait::async_trait]
    impl EventBus for Bell {
        async fn publish(&self, event: WsEvent) -> anyhow::Result<()> {
            let listeners = self.0.lock().unwrap().clone();
            for one in listeners {
                let _ = one.send(event.clone()).await;
            }
            Ok(())
        }

        async fn subscribe(&self, _: SealId) -> anyhow::Result<EventSubscription> {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            self.0.lock().unwrap().push(tx);
            Ok(rx)
        }
    }

    struct World {
        repo: Arc<InMemoryDeploymentRepo>,
        bell: Arc<Bell>,
        state: AppState,
    }

    fn world() -> World {
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        repo.seed(deployment_fixture(SEAL.into()));
        let bell = Arc::new(Bell::default());
        let state = AppState {
            deployments: repo.clone(),
            events: bell.clone(),
            ..state_for_tests()
        };
        World { repo, bell, state }
    }

    impl World {
        fn moves_on(&self) {
            let mut d = deployment_fixture(SEAL.into());
            d.container_stage = StageStatus::Confirmed { at: Utc::now() };
            self.repo.seed(d);
        }

        async fn look(&self, wait: Option<u64>, seen: Option<&str>) -> String {
            let asked = Waits {
                wait,
                seen: seen.map(str::to_owned),
            };
            let seal_id = format!("{:#x}", B256::from(SEAL));
            handle(State(self.state.clone()), Path(seal_id), Query(asked))
                .await
                .unwrap()
                .0
                .stamp
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_look_that_waits_is_answered_as_soon_as_the_agent_moves_on() {
        let w = world();
        let seen = w.look(None, None).await;
        let began = Instant::now();
        let moves = async {
            tokio::time::sleep(Duration::from_millis(700)).await;
            w.moves_on();
            let seal_id = SEAL.into();
            w.bell
                .publish(WsEvent::ContainerRunning { seal_id })
                .await
                .unwrap();
        };
        let (stamp, ()) = tokio::join!(w.look(Some(20), Some(&seen)), moves);
        assert_ne!(stamp, seen);
        assert_eq!(began.elapsed().as_millis(), 700);
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_that_nobody_told_of_is_seen_two_seconds_later_at_most() {
        let w = world();
        let seen = w.look(None, None).await;
        let began = Instant::now();
        let moves = async {
            tokio::time::sleep(Duration::from_millis(2_100)).await;
            w.moves_on();
        };
        let (stamp, ()) = tokio::join!(w.look(Some(20), Some(&seen)), moves);
        assert_ne!(stamp, seen);
        assert!(
            began.elapsed() <= Duration::from_millis(4_001),
            "{:?}",
            began.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_event_that_changes_nothing_ends_no_wait() {
        let w = world();
        let seen = w.look(None, None).await;
        let began = Instant::now();
        let rings = async {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let seal_id = SEAL.into();
                w.bell
                    .publish(WsEvent::ContainerStarting { seal_id })
                    .await
                    .unwrap();
            }
        };
        let (stamp, ()) = tokio::join!(w.look(Some(3), Some(&seen)), rings);
        assert_eq!(stamp, seen);
        assert_eq!(began.elapsed().as_secs(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn no_look_waits_longer_than_twenty_seconds() {
        let w = world();
        let seen = w.look(None, None).await;
        let began = Instant::now();
        assert_eq!(w.look(Some(86_400), Some(&seen)).await, seen);
        assert_eq!(began.elapsed().as_secs(), 20);
    }

    #[tokio::test(start_paused = true)]
    async fn a_look_waits_only_for_what_it_has_seen() {
        let w = world();
        let seen = w.look(None, None).await;
        w.moves_on();
        let began = Instant::now();
        let now = w.look(Some(20), Some(&seen)).await;
        assert_ne!(now, seen);
        assert_eq!(w.look(Some(20), None).await, now);
        assert_eq!(w.look(None, Some(&now)).await, now);
        assert_eq!(began.elapsed().as_millis(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn where_the_events_are_closed_the_wait_goes_on_by_the_clock() {
        let w = world();
        let state = AppState {
            events: state_for_tests().events,
            ..w.state.clone()
        };
        let w = World { state, ..w };
        let seen = w.look(None, None).await;
        let began = Instant::now();
        assert_eq!(w.look(Some(5), Some(&seen)).await, seen);
        assert_eq!(began.elapsed().as_secs(), 5);
    }
}
