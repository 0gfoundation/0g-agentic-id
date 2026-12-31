use super::*;
use attestor_shared::runtime_creates::{PendingRuntimeCreate, RuntimeCreateRepo};
use attestor_shared::{AgentId, DeploymentPhase, IDataArtifact, StorageRoot, WsEvent};

const LIVE: &str = "sb-live";

fn artifact(byte: u8) -> IDataArtifact {
    IDataArtifact {
        role: "persona".into(),
        description: "{}".into(),
        storage_root: StorageRoot {
            root_hash: B256::repeat_byte(byte),
            indexer: "indexer.example".into(),
            size: 32,
        },
        sealed_key: Bytes::from_static(b"sealed"),
        data_hash: B256::repeat_byte(byte),
        ciphertext: Bytes::from(vec![byte; 32]),
    }
}

fn calls_on(w: &World, sandbox: &str, method: &str) -> usize {
    let calls = w.sandbox.calls.lock().unwrap();
    calls
        .iter()
        .filter(|c| c.sandbox_id.as_deref() == Some(sandbox) && c.method == method)
        .count()
}

async fn retry(w: &World) -> anyhow::Result<()> {
    let artifacts = row(w).await.i_data;
    let payload = JobPayload::ResumeDeploy {
        seal_id: seal(),
        artifacts,
        sandbox_envelope: Some(envelope("create", "")),
    };
    jobs::run(&w.ctx, payload).await
}

async fn days_pass(w: &World) {
    let now = Utc::now();
    for hours in [1, 24, 720] {
        all_passes(w, now + Duration::hours(hours)).await;
    }
}

fn failed(reason: &str) -> StageStatus {
    StageStatus::Failed {
        at: Utc::now() - Duration::days(9),
        reason: reason.into(),
    }
}

fn confirmed() -> StageStatus {
    StageStatus::Confirmed { at: Utc::now() }
}

fn stopped() -> StageStatus {
    StageStatus::Stopped {
        at: Utc::now(),
        reason: "user_stop".into(),
    }
}

struct Earlier {
    storage: StageStatus,
    mint: StageStatus,
    container: StageStatus,
    has_id: bool,
    has_reported: bool,
    has_ciphertext: bool,
    is_in_storage: bool,
}

impl Default for Earlier {
    fn default() -> Self {
        Self {
            storage: failed("upload[0]: timed out; the outcome is unknown"),
            mint: confirmed(),
            container: confirmed(),
            has_id: true,
            has_reported: true,
            has_ciphertext: false,
            is_in_storage: true,
        }
    }
}

fn left_by_an_earlier_release(e: Earlier) -> World {
    let w = world();
    let agent = U256::from(5u64);
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal()).unwrap();
        d.storage_stage = e.storage;
        d.mint_stage = e.mint;
        d.container_stage = e.container;
        d.phase = DeploymentPhase::Failed;
        d.agent_id = e.has_id.then_some(agent);
        d.agent_uri = "https://oss.example/card.json".into();
        d.agent_card = serde_json::json!({"name": "Sage", "description": "helper"});
        d.i_data = if e.has_ciphertext {
            vec![artifact(3)]
        } else {
            Vec::new()
        };
        d.sandbox_id = Some(LIVE.into());
        d.container_record = Some(record());
        d.updated_at = Utc::now() - Duration::days(9);
    }
    if e.has_reported {
        w.repo
            .heartbeats
            .lock()
            .unwrap()
            .insert(seal(), Utc::now());
    }
    w.chain.seal_to_agent.lock().unwrap().insert(seal(), agent);
    let root = B256::repeat_byte(3);
    w.chain.seed_idata(
        vec![IntelligentData {
            description: "{}".into(),
            data_hash: root,
        }],
        vec![Bytes::from_static(b"sealed")],
    );
    if e.is_in_storage {
        w.storage.held.lock().unwrap().insert(root);
    }
    w
}

async fn holds_its_boot(w: &World, provisioned: bool) {
    let put = |storage, mint, container| {
        let mut rows = w.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal()).unwrap();
        d.storage_stage = storage;
        d.mint_stage = mint;
        d.container_stage = container;
        d.provision_deadline = None;
        d.updated_at = Utc::now() - Duration::days(9);
    };
    let before = row(w).await;
    put(confirmed(), confirmed(), StageStatus::NotStarted);
    w.repo
        .prepare_status_boot(seal(), Some([7; 32]), Address::ZERO)
        .await
        .unwrap();
    w.repo
        .set_sandbox_id(seal(), LIVE.into(), Some(vec![2; 33]))
        .await
        .unwrap();
    if provisioned {
        container_provisions(&w.repo, seal()).await.unwrap();
    }
    put(
        before.storage_stage,
        before.mint_stage,
        before.container_stage,
    );
}

fn start() -> JobPayload {
    JobPayload::SandboxStart {
        seal_id: seal(),
        sandbox_envelope: envelope("start", LIVE),
        delegation: None,
    }
}

async fn warnings(w: &World) -> Vec<String> {
    let events = w.events.events.lock().unwrap();
    events
        .iter()
        .filter_map(|e| match e {
            WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_running_agent_whose_row_says_failed_keeps_its_sandbox_and_is_running_again() {
    for wrong in ["storage", "mint", "both"] {
        let w = left_by_an_earlier_release(Earlier {
            storage: if wrong == "mint" {
                confirmed()
            } else {
                failed("upload[0]: timed out")
            },
            mint: if wrong == "storage" {
                confirmed()
            } else {
                failed("receipt: timed out")
            },
            ..Default::default()
        });
        jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
        let d = row(&w).await;
        assert_eq!(d.phase, DeploymentPhase::Running, "{wrong}");
        assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
        assert_eq!(provider_calls(&w), (0, 0));
        assert_eq!(queued(&w).await, Vec::<String>::new());
    }
}

#[tokio::test]
async fn such_an_agent_can_be_reset_afterwards() {
    let w = left_by_an_earlier_release(Earlier::default());
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    *w.sandbox.create_id.lock().unwrap() = "sb-new".into();
    jobs::run(&w.ctx, reset()).await.unwrap();
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some("sb-new"));
    assert_eq!(calls_on(&w, LIVE, "admin_delete"), 1);
}

#[tokio::test]
async fn a_running_agent_whose_id_was_never_recorded_gets_it_from_the_chain() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        mint: failed("receipt: timed out"),
        has_id: false,
        ..Default::default()
    });
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    let d = row(&w).await;
    assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    assert_eq!(d.phase, DeploymentPhase::Running);
    assert!(matches!(d.mint_stage, StageStatus::Submitted { .. }));
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal()).unwrap();
        d.mint_stage = StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now() - Duration::minutes(11),
        };
    }
    minute(&w).await;
    let d = row(&w).await;
    assert_eq!(d.agent_id, Some(U256::from(5u64)));
    assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
    assert_eq!(d.phase, DeploymentPhase::Running);
    assert_eq!(provider_calls(&w), (0, 0));
}

#[tokio::test]
async fn an_agent_that_ran_before_its_mint_was_recorded_is_looked_up_on_chain() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        mint: StageStatus::NotStarted,
        container: stopped(),
        has_id: false,
        ..Default::default()
    });
    jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned("deploy")).await;
    let d = row(&w).await;
    assert!(matches!(
        d.mint_stage,
        StageStatus::Submitted { tx_hash: None, .. }
    ));
    assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    *w.sandbox.create_id.lock().unwrap() = "sb-new".into();
    jobs::run(&w.ctx, reset()).await.unwrap();
    let d = row(&w).await;
    assert!(d.agent_id.is_some());
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-new"));
}

#[tokio::test]
async fn a_stopped_agent_that_ran_before_keeps_its_disk() {
    let w = left_by_an_earlier_release(Earlier {
        container: stopped(),
        ..Default::default()
    });
    holds_its_boot(&w, false).await;
    days_pass(&w).await;
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some(LIVE));
    jobs::run(&w.ctx, start()).await.unwrap();
    let d = row(&w).await;
    assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    assert_eq!(w.sandbox.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(w.first_data.kept_for(&[seal()]).await.unwrap(), Vec::<B256>::new());
    days_pass(&w).await;
    assert_eq!(calls_on(&w, LIVE, "admin_delete"), 0);
}

#[tokio::test]
async fn a_plain_start_keeps_the_data_for_the_storage_and_the_disk() {
    let w = left_by_an_earlier_release(Earlier {
        container: stopped(),
        has_ciphertext: true,
        is_in_storage: false,
        ..Default::default()
    });
    holds_its_boot(&w, false).await;
    minute(&w).await;
    jobs::run(&w.ctx, start()).await.unwrap();
    let d = row(&w).await;
    assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
    assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    assert_eq!(w.first_data.kept_for(&[seal()]).await.unwrap().len(), 1);
    assert_eq!(w.sandbox.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(calls_on(&w, LIVE, "admin_delete"), 0);
}

#[tokio::test]
async fn data_that_is_not_in_storage_buys_nothing_and_the_owner_is_told() {
    let w = left_by_an_earlier_release(Earlier {
        container: failed("bootstrap: one or more iData entries failed to decrypt"),
        is_in_storage: false,
        ..Default::default()
    });
    minute(&w).await;
    for _ in 0..3 {
        let said = jobs::run(&w.ctx, reset()).await.expect_err("nothing to boot").to_string();
        assert!(said.contains("not in storage"), "{said}");
    }
    let d = row(&w).await;
    assert!(
        matches!(&d.storage_stage, StageStatus::Failed { reason, .. } if reason.contains("not in storage"))
    );
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    w.storage.held.lock().unwrap().insert(B256::repeat_byte(3));
    jobs::run(&w.ctx, reset()).await.unwrap();
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_index_that_does_not_answer_changes_nothing_and_says_so() {
    for open in [false, true] {
        let w = left_by_an_earlier_release(Earlier {
            storage: if open {
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now() - Duration::days(9),
                }
            } else {
                failed("upload[0]: timed out")
            },
            container: stopped(),
            ..Default::default()
        });
        holds_its_boot(&w, false).await;
        let before = row(&w).await;
        w.storage.lookup_fails.store(true, Ordering::SeqCst);
        jobs::run(&w.ctx, start()).await.expect_err("it cannot be told");
        let d = row(&w).await;
        assert_eq!(d.storage_stage.state_tag(), before.storage_stage.state_tag());
        assert_eq!(d.container_stage.state_tag(), "stopped");
        assert_eq!(w.sandbox.start_calls.load(Ordering::SeqCst), 0);
        assert!(warnings(&w).await.iter().any(|r| r.contains("index")));
        w.storage.lookup_fails.store(false, Ordering::SeqCst);
        jobs::run(&w.ctx, start()).await.unwrap();
        assert_eq!(w.sandbox.start_calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn the_first_reset_of_an_agent_without_a_sandbox_works() {
    let w = left_by_an_earlier_release(Earlier {
        container: StageStatus::NotStarted,
        ..Default::default()
    });
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        rows.get_mut(&seal()).unwrap().sandbox_id = None;
    }
    days_pass(&w).await;
    jobs::run(&w.ctx, reset()).await.unwrap();
    assert!(row(&w).await.sandbox_id.is_some());
}

#[tokio::test]
async fn a_sandbox_left_running_under_a_failed_row_is_stopped_and_kept() {
    for (reason, reported) in [
        ("provision timeout", false),
        ("supervisor exhausted retries", true),
        ("agent unreachable", true),
    ] {
        let w = left_by_an_earlier_release(Earlier {
            storage: confirmed(),
            container: failed(reason),
            has_reported: reported,
            ..Default::default()
        });
        holds_its_boot(&w, true).await;
        jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
        assert_eq!(provider_calls(&w), (0, 1), "{reason}");
        let d = row(&w).await;
        assert!(d.container_stage.is_failed());
        assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
        *w.sandbox.sandbox_state.lock().unwrap() = Some("stopped".into());
        jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
        assert_eq!(provider_calls(&w), (0, 1), "{reason}");
    }
}

#[tokio::test]
async fn healthy_stopped_and_starting_rows_are_not_looked_at_by_that_check() {
    for container in [
        confirmed(),
        stopped(),
        StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        },
    ] {
        let w = left_by_an_earlier_release(Earlier {
            storage: confirmed(),
            container,
            ..Default::default()
        });
        holds_its_boot(&w, true).await;
        jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
        assert_eq!(provider_calls(&w), (0, 0));
        assert_eq!(w.sandbox.get_sandbox_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn an_owner_who_starts_during_that_check_keeps_the_sandbox() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        container: failed("provision timeout"),
        ..Default::default()
    });
    holds_its_boot(&w, false).await;
    let repo = w.repo.clone();
    *w.hooked.on_get.lock().unwrap() = Some(hook(move |_| {
        let repo = repo.clone();
        async move {
            let mut rows = repo.by_seal.lock().unwrap();
            rows.get_mut(&seal()).unwrap().container_stage = StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            };
        }
    }));
    jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
    assert_eq!(provider_calls(&w), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_does_not_answer_that_check_is_asked_again() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        container: failed("provision timeout"),
        ..Default::default()
    });
    w.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);
    let ctx = w.ctx.clone();
    let check = tokio::spawn(async move { jobs::stop_unjudged_sandboxes(&ctx, |_| async { false }).await });
    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    assert_eq!(provider_calls(&w), (0, 0));
    w.sandbox.get_sandbox_fails.store(false, Ordering::SeqCst);
    check.await.unwrap();
    assert_eq!(provider_calls(&w), (0, 1));
}

#[tokio::test]
async fn a_sellers_sandbox_under_a_running_row_is_stopped() {
    for (state, tag) in [(Some("started"), "stopped"), (None, "failed")] {
        let w = left_by_an_earlier_release(Earlier {
            storage: confirmed(),
            ..Default::default()
        });
        holds_its_boot(&w, true).await;
        w.repo
            .boot_authorizations
            .lock()
            .unwrap()
            .get_mut(&seal())
            .unwrap()
            .enabled = false;
        *w.sandbox.sandbox_state.lock().unwrap() = state.map(Into::into);
        jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
        assert_eq!(provider_calls(&w), (0, u64::from(state.is_some())));
        assert_eq!(row(&w).await.container_stage.state_tag(), tag);
    }
}

#[tokio::test]
async fn a_slow_container_of_a_failed_row_may_still_report_after_the_upgrade() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        container: failed("provision timeout"),
        has_reported: false,
        ..Default::default()
    });
    holds_its_boot(&w, false).await;
    let changed = |minutes: i64| {
        let mut rows = w.repo.by_seal.lock().unwrap();
        rows.get_mut(&seal()).unwrap().updated_at = Utc::now() - Duration::minutes(minutes);
    };
    changed(2);
    let check = jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false });
    let soon = std::time::Duration::from_millis(200);
    tokio::time::timeout(soon, check).await.expect_err("it waits");
    assert_eq!(provider_calls(&w), (0, 0));
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    assert_eq!(row(&w).await.phase, DeploymentPhase::Running);
    jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
    assert_eq!(provider_calls(&w), (0, 0));
}

#[tokio::test]
async fn an_agent_that_cannot_report_is_only_stopped_when_it_does_not_answer() {
    for container in [
        failed("agent unreachable"),
        StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now() - Duration::days(60),
        },
    ] {
        for answers in [true, false] {
            let w = left_by_an_earlier_release(Earlier {
                storage: confirmed(),
                container: container.clone(),
                ..Default::default()
            });
            rows_without_a_record(&w);
            jobs::stop_unjudged_sandboxes(&w.ctx, |_| async move { answers }).await;
            days_pass(&w).await;
            let stops = u64::from(container.is_failed() && !answers);
            assert_eq!(provider_calls(&w), (0, stops), "{container:?} {answers}");
            assert_eq!(row(&w).await.sandbox_id.as_deref(), Some(LIVE));
        }
    }
}

fn rows_without_a_record(w: &World) {
    let mut rows = w.repo.by_seal.lock().unwrap();
    rows.get_mut(&seal()).unwrap().container_record = None;
}

#[tokio::test]
async fn a_start_left_without_a_deadline_gets_one() {
    for (provisioned, reported) in [(true, true), (true, false), (false, true), (false, false)] {
        let w = left_by_an_earlier_release(Earlier {
            storage: confirmed(),
            container: StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
            has_reported: reported,
            ..Default::default()
        });
        holds_its_boot(&w, provisioned).await;
        let now = Utc::now();
        minute(&w).await;
        let wait = row(&w).await.provision_deadline.unwrap() - now;
        let expected = Duration::minutes(if provisioned { 30 } else { 5 });
        assert!(wait >= expected && wait < expected + Duration::minutes(1), "{wait}");
        all_passes(&w, now + Duration::hours(1)).await;
        assert_eq!(provider_calls(&w), (0, 1));
        let d = row(&w).await;
        let tag = if reported { "stopped" } else { "failed" };
        assert_eq!(d.container_stage.state_tag(), tag);
        assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    }
}

#[tokio::test]
async fn a_failed_row_that_waits_for_a_sandbox_stops_waiting() {
    let w = left_by_an_earlier_release(Earlier {
        container: StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        },
        has_reported: false,
        ..Default::default()
    });
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        rows.get_mut(&seal()).unwrap().sandbox_id = None;
    }
    minute(&w).await;
    holds_nothing(&w).await;
}

#[tokio::test]
async fn a_start_without_a_sandbox_ends_although_its_boot_is_off() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        container: StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        },
        has_reported: false,
        ..Default::default()
    });
    holds_its_boot(&w, false).await;
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        rows.get_mut(&seal()).unwrap().sandbox_id = None;
        let mut boots = w.repo.boot_authorizations.lock().unwrap();
        let boot = boots.get_mut(&seal()).unwrap();
        boot.enabled = false;
        boot.sandbox_id = None;
    }
    days_pass(&w).await;
    let d = row(&w).await;
    assert!(
        matches!(&d.container_stage, StageStatus::Failed { reason, .. } if reason == "no sandbox was created for it")
    );
}

#[tokio::test]
async fn a_transfer_read_twice_leaves_the_new_owners_stopped_sandbox_alone() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        container: stopped(),
        ..Default::default()
    });
    let agent = U256::from(5u64);
    w.repo.by_agent.lock().unwrap().insert(agent, seal());
    holds_its_boot(&w, false).await;
    w.repo
        .boot_authorizations
        .lock()
        .unwrap()
        .get_mut(&seal())
        .unwrap()
        .enabled = false;
    let taken = w
        .repo
        .clear_container_binding(agent, Address::ZERO)
        .await
        .unwrap();
    assert_eq!(taken, None);
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some(LIVE));
    let taken = w
        .repo
        .clear_container_binding(agent, Address::repeat_byte(9))
        .await
        .unwrap();
    assert_eq!(taken.as_deref(), Some(LIVE));
    assert_eq!(row(&w).await.sandbox_id, None);
}

#[tokio::test]
async fn a_row_that_can_still_be_repaired_is_left_to_its_owner_and_a_retry_repairs_it() {
    let w = left_by_an_earlier_release(Earlier {
        container: stopped(),
        has_ciphertext: true,
        ..Default::default()
    });
    days_pass(&w).await;
    let d = row(&w).await;
    assert!(d.storage_stage.is_failed());
    assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    assert_eq!(calls_on(&w, LIVE, "admin_delete"), 0);
    *w.sandbox.create_id.lock().unwrap() = "sb-new".into();
    retry(&w).await.unwrap();
    let d = row(&w).await;
    assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-new"));
    assert_eq!(calls_on(&w, LIVE, "admin_delete"), 1);
}

#[tokio::test]
async fn a_failed_deploy_whose_container_never_reported_loses_its_sandbox() {
    for container in [
        StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        },
        failed("provision timeout"),
        StageStatus::NotStarted,
    ] {
        let w = left_by_an_earlier_release(Earlier {
            container,
            has_reported: false,
            has_ciphertext: true,
            ..Default::default()
        });
        jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
        holds_nothing(&w).await;
        assert_eq!(calls_on(&w, LIVE, "admin_delete"), 1);
        assert_eq!(queued(&w).await, Vec::<String>::new());
    }
}

#[tokio::test]
async fn a_retry_never_costs_a_running_agent_its_sandbox() {
    let w = left_by_an_earlier_release(Earlier {
        has_ciphertext: true,
        ..Default::default()
    });
    let _ = retry(&w).await;
    days_pass(&w).await;
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some(LIVE));
    assert_eq!(calls_on(&w, LIVE, "admin_delete"), 0);
}

#[tokio::test]
async fn a_reaped_job_never_costs_a_running_agent_its_sandbox() {
    for kind in [
        "sandbox_stop",
        "sandbox_start",
        "sandbox_recreate",
        "resume_deploy",
        "deploy",
    ] {
        let w = left_by_an_earlier_release(Earlier {
            storage: StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now() - Duration::days(9),
            },
            has_ciphertext: true,
            ..Default::default()
        });
        jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned(kind)).await;
        jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
        let d = row(&w).await;
        assert_eq!(d.phase, DeploymentPhase::Running, "{kind}");
        assert_eq!(d.sandbox_id.as_deref(), Some(LIVE), "{kind}");
        assert_eq!(provider_calls(&w), (0, 0), "{kind}");
    }
}

#[tokio::test]
async fn a_reaped_start_or_stop_says_nothing_about_an_unfinished_upload() {
    for kind in ["sandbox_stop", "sandbox_start"] {
        let w = left_by_an_earlier_release(Earlier {
            storage: StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
            container: stopped(),
            has_ciphertext: true,
            ..Default::default()
        });
        jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned(kind)).await;
        let d = row(&w).await;
        assert!(matches!(d.storage_stage, StageStatus::Submitted { .. }));
        assert_eq!(d.sandbox_id.as_deref(), Some(LIVE));
    }
}

#[tokio::test]
async fn a_worker_killed_during_the_create_leaves_an_agent_that_can_be_started() {
    for way in ["retry", "reset"] {
        let w = world();
        w.sandbox.create_delay_ms.store(60_000, Ordering::SeqCst);
        let job = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            jobs::run(&w.ctx, deploy()),
        )
        .await;
        assert!(job.is_err());
        jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned("deploy")).await;
        w.sandbox.create_delay_ms.store(0, Ordering::SeqCst);
        if way == "retry" {
            retry(&w).await.expect("a retry does not wait for the deadline");
        } else {
            all_passes(&w, Utc::now() + Duration::minutes(6)).await;
            let d = row(&w).await;
            assert_eq!(d.phase, DeploymentPhase::Offline);
            assert!(
                matches!(&d.container_stage, StageStatus::Failed { reason, .. } if reason == "no sandbox was created for it")
            );
            jobs::run(&w.ctx, reset()).await.unwrap();
        }
        let d = row(&w).await;
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"), "{way}");
        assert!(!d.agent_uri.is_empty());
    }
}

#[tokio::test]
async fn a_container_that_only_ever_says_starting_is_stopped() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    let now = Utc::now();
    let starting = StageStatus::Submitted {
        tx_hash: None,
        at: now,
    };
    let status = ContainerStatus {
        level: ContainerReportStatus::Starting,
        reason: None,
        at: now,
    };
    assert!(w
        .repo
        .apply_status_report(seal(), token, starting, None, &status)
        .await
        .unwrap());
    all_passes(&w, now + Duration::minutes(31)).await;
    assert_eq!(provider_calls(&w), (0, 1));
}

#[tokio::test]
async fn a_container_that_boots_over_and_over_gets_one_half_hour() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    container_provisions(&w.repo, seal()).await.unwrap();
    let first = row(&w).await.provision_deadline.unwrap();
    for _ in 0..4 {
        container_provisions(&w.repo, seal()).await.unwrap();
        assert_eq!(row(&w).await.provision_deadline, Some(first));
    }
    all_passes(&w, first + Duration::minutes(1)).await;
    let d = row(&w).await;
    assert!(
        matches!(&d.container_stage, StageStatus::Failed { reason, .. } if reason == "the agent never reported that it runs")
    );
}

struct Dropping {
    inner: Arc<ConfigurableChain>,
    first: u64,
}

#[async_trait::async_trait]
impl ChainClient for Dropping {
    async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<B256> {
        let tx = self.inner.register_with_seal(params).await?;
        if self.inner.register_calls.load(Ordering::SeqCst) <= self.first {
            self.inner.seal_to_agent.lock().unwrap().clear();
            self.inner.dropped.lock().unwrap().insert(tx);
        }
        Ok(tx)
    }
    async fn wait_receipt(&self, tx: B256) -> anyhow::Result<ReceiptSummary> {
        tokio::task::yield_now().await;
        let outcome = self.transaction_outcome(tx).await?;
        anyhow::ensure!(
            !matches!(outcome, TransactionOutcome::Unknown),
            "no receipt in time"
        );
        self.inner.wait_receipt(tx).await
    }
    async fn transaction_outcome(&self, tx: B256) -> anyhow::Result<TransactionOutcome> {
        self.inner.transaction_outcome(tx).await
    }
    async fn get_agent_id_by_seal_id(&self, seal: SealId) -> anyhow::Result<Option<AgentId>> {
        self.inner.get_agent_id_by_seal_id(seal).await
    }
    async fn owner_of(&self, agent: AgentId) -> anyhow::Result<Address> {
        self.inner.owner_of(agent).await
    }
    async fn is_valid_framework_hash(&self, hash: B256) -> anyhow::Result<bool> {
        self.inner.is_valid_framework_hash(hash).await
    }
    async fn is_trusted_attestor(&self, addr: Address) -> anyhow::Result<bool> {
        self.inner.is_trusted_attestor(addr).await
    }
    async fn identity_registry_of(&self, registry: Address) -> anyhow::Result<Address> {
        self.inner.identity_registry_of(registry).await
    }
    async fn is_acknowledged(&self, r: Address, user: Address, app: &str) -> anyhow::Result<bool> {
        self.inner.is_acknowledged(r, user, app).await
    }
    async fn sandbox_balance(&self, s: Address, u: Address, p: Address) -> anyhow::Result<U256> {
        self.inner.sandbox_balance(s, u, p).await
    }
    async fn token_uri(&self, agent: AgentId) -> anyhow::Result<String> {
        self.inner.token_uri(agent).await
    }
    async fn intelligent_datas_of(&self, agent: AgentId) -> anyhow::Result<Vec<IntelligentData>> {
        self.inner.intelligent_datas_of(agent).await
    }
    async fn sealed_keys_of(&self, agent: AgentId) -> anyhow::Result<Vec<Bytes>> {
        self.inner.sealed_keys_of(agent).await
    }
    async fn clone_authorizer_of(&self, agent: AgentId) -> anyhow::Result<Address> {
        self.inner.clone_authorizer_of(agent).await
    }
    async fn can_clone(
        &self,
        authorizer: Address,
        source: AgentId,
        target: Address,
        caller: Address,
        data: Bytes,
    ) -> anyhow::Result<bool> {
        self.inner
            .can_clone(authorizer, source, target, caller, data)
            .await
    }
    async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<B256> {
        ChainClient::clone_from(self.inner.as_ref(), params).await
    }
    async fn set_agent_uri(&self, agent: AgentId, uri: String) -> anyhow::Result<B256> {
        self.inner.set_agent_uri(agent, uri).await
    }
}

#[tokio::test]
async fn a_dropped_mint_is_sent_again_by_a_retry() {
    let mut w = world();
    w.ctx.chain = Arc::new(Dropping {
        inner: w.chain.clone(),
        first: 1,
    });
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    let before = row(&w).await;
    let said = retry(&w).await.expect_err("too early to tell").to_string();
    assert!(said.contains("try again in a few"), "{said}");
    let d = row(&w).await;
    assert!(matches!(d.mint_stage, StageStatus::Submitted { .. }));
    assert_eq!(d.sandbox_id, before.sandbox_id);
    assert!(d.sandbox_id.is_some());
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), 1);
    is_older(&w, 11);
    retry(&w).await.unwrap();
    let d = row(&w).await;
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), 2);
    assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
    assert!(d.sandbox_id.is_some() && !d.agent_uri.is_empty());
}

#[tokio::test]
async fn a_dropped_mint_is_called_failed_after_ten_minutes_and_not_before() {
    let mut w = world();
    w.ctx.chain = Arc::new(Dropping {
        inner: w.chain.clone(),
        first: 1,
    });
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    is_older(&w, 9);
    minute(&w).await;
    assert!(matches!(
        row(&w).await.mint_stage,
        StageStatus::Submitted { .. }
    ));
    is_older(&w, 11);
    minute(&w).await;
    holds_nothing(&w).await;
    retry(&w).await.unwrap();
    assert!(row(&w).await.sandbox_id.is_some());
}

#[tokio::test]
async fn a_mint_that_is_still_pending_is_waited_for() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    w.chain.seal_to_agent.lock().unwrap().clear();
    w.chain.receipts.lock().unwrap().clear();
    is_older(&w, 60);
    minute(&w).await;
    retry(&w).await.expect_err("still no receipt");
    let d = row(&w).await;
    assert!(matches!(d.mint_stage, StageStatus::Submitted { .. }));
    assert!(d.sandbox_id.is_some());
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_mint_whose_receipt_nobody_read_is_found_on_chain() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    is_older(&w, 11);
    *w.sandbox.sandbox_state.lock().unwrap() = None;
    all_passes(&w, Utc::now() + Duration::hours(1)).await;
    let d = row(&w).await;
    assert!(d.agent_id.is_some());
    assert_eq!(d.phase, DeploymentPhase::Offline);
}

#[tokio::test]
async fn a_reverted_mint_whose_receipt_was_never_read_is_called_failed() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    w.chain.seal_to_agent.lock().unwrap().clear();
    let sent_again_dearer = B256::repeat_byte(0x5e);
    for receipt in w.chain.receipts.lock().unwrap().values_mut() {
        receipt.success = false;
        receipt.agent_id = None;
        receipt.tx_hash = sent_again_dearer;
    }
    is_older(&w, 11);
    minute(&w).await;
    let d = row(&w).await;
    assert!(
        matches!(&d.mint_stage, StageStatus::Failed { reason, .. } if reason.contains("reverted"))
    );
    holds_nothing(&w).await;
}

#[tokio::test]
async fn a_second_mint_that_reverts_because_the_first_one_landed_is_not_a_failure() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    w.chain.receipts_unread.store(false, Ordering::SeqCst);
    w.chain.seal_to_agent.lock().unwrap().clear();
    let first = *w.chain.receipts.lock().unwrap().keys().next().unwrap();
    w.chain.dropped.lock().unwrap().insert(first);
    *w.chain.minted_meanwhile.lock().unwrap() = Some(U256::from(41u64));
    is_older(&w, 11);
    *w.sandbox.create_id.lock().unwrap() = "sb-second".into();
    retry(&w).await.unwrap();
    let d = row(&w).await;
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), 2);
    assert_eq!(d.agent_id, Some(U256::from(41u64)));
    assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-second"));
    assert!(!d.agent_uri.is_empty());
}

#[tokio::test]
async fn an_agent_whose_deploy_ended_before_its_card_gets_it_once() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    is_older(&w, 11);
    minute(&w).await;
    assert!(row(&w).await.agent_uri.is_empty());
    is_older(&w, 1);
    minute(&w).await;
    assert!(row(&w).await.agent_uri.is_empty());
    is_older(&w, 3);
    minute(&w).await;
    minute(&w).await;
    let d = row(&w).await;
    assert_eq!(d.phase, DeploymentPhase::Running);
    assert!(!d.agent_uri.is_empty());
    assert!(d.agent_card.get("url").is_some());
    assert_eq!(w.chain.set_uri_calls.load(Ordering::SeqCst), 0, "the mint has named it");
}

#[tokio::test(start_paused = true)]
async fn a_deploy_that_is_tried_again_after_a_month_still_has_its_data() {
    let w = world();
    w.chain.register_fails.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no mint");
    assert_eq!(w.first_data.kept_for(&[seal()]).await.unwrap().len(), 1);
    tokio::time::advance(std::time::Duration::from_secs(31 * 24 * 3600)).await;
    assert_eq!(w.first_data.forget().await.unwrap(), 1);
    w.chain.register_fails.store(false, Ordering::SeqCst);
    retry(&w).await.unwrap();
    assert!(row(&w).await.agent_id.is_some());
    let kept = w.first_data.kept_for(&[seal()]).await.unwrap();
    assert_eq!(kept.len(), 1, "the row's copy is gone with the last step of the deploy");
    assert_eq!(w.first_data.forget().await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_has_not_heard_of_the_new_agent_costs_no_minute() {
    let w = world();
    w.sandbox.create_delay_ms.store(300, Ordering::SeqCst);
    w.chain.owner_of_reverts_first.store(8, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    assert!(row(&w).await.sandbox_id.is_some());
    assert!(started.elapsed() < std::time::Duration::from_secs(4), "{:?}", started.elapsed());

    w.chain.owner_of_reverts_first.store(5, Ordering::SeqCst);
    *w.sandbox.create_id.lock().unwrap() = "sb-reset".into();
    jobs::run(&w.ctx, reset()).await.unwrap();
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some("sb-reset"));
}

#[tokio::test]
async fn a_reset_names_the_new_sandbox_while_the_old_one_is_still_going() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    let url = |d: &attestor_shared::Deployment| d.agent_card["url"].as_str().unwrap().to_string();
    let before = row(&w).await;
    assert!(url(&before).contains(before.sandbox_id.as_deref().unwrap()));
    *w.sandbox.create_id.lock().unwrap() = "sb-reset".into();
    *w.hooked.on_delete.lock().unwrap() = Some(hook(|_| std::future::pending::<()>()));
    let within = std::time::Duration::from_millis(700);
    assert!(tokio::time::timeout(within, jobs::run(&w.ctx, reset())).await.is_err());
    let after = row(&w).await;
    assert_eq!(after.sandbox_id.as_deref(), Some("sb-reset"));
    assert!(url(&after).contains("sb-reset"), "{}", url(&after));
    assert_eq!(cards(&w).last().unwrap()["url"], after.agent_card["url"]);
}

fn cards(w: &World) -> Vec<serde_json::Value> {
    let written = w.ctx.oss.written_in_test();
    written.iter().map(|(_, body)| serde_json::from_slice(body).unwrap()).collect()
}

#[tokio::test]
async fn whoever_reads_the_card_when_the_mint_names_it_finds_one() {
    let w = world();
    let when_mined: Arc<Mutex<Vec<serde_json::Value>>> = Default::default();
    *w.chain.on_receipt.lock().unwrap() = Some(Arc::new({
        let (oss, seen) = (w.ctx.oss.clone(), when_mined.clone());
        move |_| {
            let written = oss.written_in_test();
            *seen.lock().unwrap() = written.iter().map(|(_, body)| serde_json::from_slice(body).unwrap()).collect();
            Box::pin(async { None })
        }
    }));
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let first = when_mined.lock().unwrap().clone();
    assert_eq!((first.len(), &first[0]["name"]), (1, &serde_json::json!("Sage")));
    assert_eq!(first[0]["registrations"], serde_json::json!([]), "it has no number yet");
    let last = cards(&w).pop().unwrap();
    assert_eq!(last["registrations"][0]["agentId"], row(&w).await.agent_id.unwrap().to_string());
    assert_eq!(w.chain.set_uri_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_agent_that_does_not_run_gets_the_card_its_mint_names_too() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    let without_a_sandbox = match deploy() {
        JobPayload::Deploy { seal_id, owner, i_data, name, description, image, await_credentials, await_storage_card, .. } => {
            JobPayload::Deploy { seal_id, owner, i_data, name, description, image, sandbox_envelope: None, await_credentials, await_storage_card }
        }
        _ => unreachable!(),
    };
    jobs::run(&w.ctx, without_a_sandbox).await.expect_err("no receipt");
    is_older(&w, 11);
    minute(&w).await;
    assert!(row(&w).await.agent_id.is_some() && row(&w).await.agent_uri.is_empty());
    is_older(&w, 3);
    minute(&w).await;
    minute(&w).await;
    assert!(!row(&w).await.agent_uri.is_empty());
    assert_eq!(cards(&w).last().unwrap()["registrations"].as_array().unwrap().len(), 1);

    let old = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        container: stopped(),
        ..Default::default()
    });
    old.repo.by_seal.lock().unwrap().get_mut(&seal()).unwrap().agent_uri = String::new();
    is_older(&old, 3 * 24 * 60);
    minute(&old).await;
    assert!(row(&old).await.agent_uri.is_empty(), "nobody pays for the cards of long ago");
}

#[tokio::test]
async fn a_card_whose_transaction_went_out_unseen_is_not_sent_again() {
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        ..Default::default()
    });
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        rows.get_mut(&seal()).unwrap().agent_uri = String::new();
    }
    is_older(&w, 11);
    w.chain.set_uri_fails.store(true, Ordering::SeqCst);
    for _ in 0..30 {
        minute(&w).await;
    }
    assert_eq!(w.chain.set_uri_calls.load(Ordering::SeqCst), 1);
    assert!(!row(&w).await.agent_uri.is_empty());
}

#[tokio::test]
async fn a_verdict_on_an_old_mint_never_touches_a_newer_one() {
    let (old, new) = (B256::repeat_byte(0x99), B256::repeat_byte(0xa1));
    let sent = |tx: B256| StageStatus::Submitted {
        tx_hash: Some(tx),
        at: Utc::now() - Duration::minutes(30),
    };
    let w = left_by_an_earlier_release(Earlier {
        storage: confirmed(),
        mint: sent(new),
        container: StageStatus::NotStarted,
        has_id: false,
        has_reported: false,
        ..Default::default()
    });
    let dropped = failed("dropped");
    assert!(!w.repo.close_mint(seal(), Some(old), dropped.clone()).await.unwrap());
    assert!(!w.repo.close_mint(seal(), None, dropped.clone()).await.unwrap());
    assert!(matches!(
        row(&w).await.mint_stage,
        StageStatus::Submitted { .. }
    ));
    assert!(w.repo.close_mint(seal(), Some(new), dropped).await.unwrap());
    assert!(row(&w).await.mint_stage.is_failed());
}

#[tokio::test(start_paused = true)]
async fn a_chain_that_hangs_does_not_hold_up_the_deletes() {
    let w = world();
    w.chain.receipts_unread.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no receipt");
    is_older(&w, 11);
    w.chain.lookups_hang.store(true, Ordering::SeqCst);
    w.repo
        .enqueue_operator_teardown(seal(), "sb-revoked")
        .await
        .unwrap();
    let from = tokio::time::Instant::now();
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    assert!(from.elapsed().as_secs() < 5);
    assert_eq!(calls_on(&w, "sb-revoked", "admin_delete"), 1);
}

#[tokio::test]
async fn a_strangers_reset_completes_nothing() {
    let w = left_by_an_earlier_release(Earlier {
        container: stopped(),
        has_ciphertext: true,
        ..Default::default()
    });
    let mut theirs = envelope("create", "");
    theirs.wallet_address = Address::repeat_byte(0x66);
    let payload = JobPayload::SandboxRecreate {
        seal_id: seal(),
        sandbox_envelope: theirs,
    };
    jobs::run(&w.ctx, payload).await.expect_err("not theirs");
    assert!(row(&w).await.storage_stage.is_failed());
    assert_eq!(w.first_data.kept_for(&[seal()]).await.unwrap(), Vec::<B256>::new());
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_agent_that_was_never_minted_belongs_to_its_recorded_owner() {
    let w = world();
    w.chain.register_fails.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("no mint");
    w.chain.register_fails.store(false, Ordering::SeqCst);
    let (minted, made) = (
        w.chain.register_calls.load(Ordering::SeqCst),
        w.sandbox.create_calls.load(Ordering::SeqCst),
    );
    let mut theirs = envelope("create", "");
    theirs.wallet_address = Address::repeat_byte(0x66);
    let payload = JobPayload::SandboxRecreate {
        seal_id: seal(),
        sandbox_envelope: theirs,
    };
    jobs::run(&w.ctx, payload).await.expect_err("not theirs");
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), minted);
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), made);
    jobs::run(&w.ctx, reset()).await.unwrap();
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), minted + 1);
}

struct RootFails {
    inner: ConfigurableStorage,
    times: std::sync::atomic::AtomicU64,
}

#[async_trait::async_trait]
impl StorageClient for RootFails {
    async fn compute_root(&self, data: &[u8]) -> anyhow::Result<B256> {
        if self.times.load(Ordering::SeqCst) > 0 {
            self.times.fetch_sub(1, Ordering::SeqCst);
            anyhow::bail!("a temporary error before the tracks start")
        }
        self.inner.compute_root(data).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_deploy_survives_a_short_outage_before_it_begins() {
    let mut w = world();
    w.ctx.storage = Arc::new(RootFails {
        inner: ConfigurableStorage::new(),
        times: 2.into(),
    });
    jobs::run(&w.ctx, deploy()).await.unwrap();
    assert!(row(&w).await.sandbox_id.is_some());
}

#[tokio::test(start_paused = true)]
async fn what_a_deploy_kept_before_it_began_again_is_not_stored_twice() {
    let w = world();
    w.repo.set_storage_stage_fails_first.store(1, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.unwrap();
    assert_eq!(w.first_data.kept_for(&[seal()]).await.unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_deploy_that_never_began_says_so_and_a_retry_buys_nothing() {
    let mut w = world();
    w.ctx.storage = Arc::new(RootFails {
        inner: ConfigurableStorage::new(),
        times: 3.into(),
    });
    jobs::run(&w.ctx, deploy()).await.expect_err("it never began");
    holds_nothing(&w).await;
    for way in ["retry", "reset"] {
        let refused = if way == "retry" {
            retry(&w).await
        } else {
            jobs::run(&w.ctx, reset()).await
        };
        let said = refused.expect_err("nothing is left").to_string();
        assert!(said.contains("create the agent again"), "{said}");
    }
    holds_nothing(&w).await;
    assert_eq!(w.chain.register_calls.load(Ordering::SeqCst), 0);
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_job_whose_stages_cannot_be_settled_is_left_to_the_reaper() {
    let w = world();
    w.repo
        .fail_resolve_abandoned_stages
        .store(true, Ordering::SeqCst);
    w.chain.register_fails.store(true, Ordering::SeqCst);
    let e = jobs::run(&w.ctx, deploy()).await.expect_err("it fails");
    assert!(jobs::is_unsettled(&e));
    w.repo
        .fail_resolve_abandoned_stages
        .store(false, Ordering::SeqCst);
    let e = jobs::run(&w.ctx, deploy()).await.expect_err("it fails");
    assert!(!jobs::is_unsettled(&e));
}

struct LostNotify {
    inner: Arc<InMemoryEventBus>,
}

#[async_trait::async_trait]
impl attestor_shared::EventBus for LostNotify {
    async fn publish(&self, _event: WsEvent) -> anyhow::Result<()> {
        anyhow::bail!("NOTIFY failed: connection reset")
    }
    async fn subscribe(
        &self,
        seal: SealId,
    ) -> anyhow::Result<attestor_shared::traits::EventSubscription> {
        self.inner.subscribe(seal).await
    }
}

#[tokio::test]
async fn events_nobody_can_publish_do_not_fail_a_deploy() {
    let mut w = world();
    w.ctx.events = Arc::new(LostNotify {
        inner: w.events.clone(),
    });
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let d = row(&w).await;
    assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    assert!(d.sandbox_id.is_some() && !d.agent_uri.is_empty());
}

#[tokio::test]
async fn a_sellers_sandbox_is_deleted_although_the_teardown_job_was_lost() {
    let w = world();
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal()).unwrap();
        d.storage_stage = confirmed();
        d.mint_stage = confirmed();
        d.sandbox_id = Some("sb-seller".into());
    }
    w.repo.set_agent_id(seal(), U256::from(5u64)).await.unwrap();
    let (seller, buyer) = (Address::repeat_byte(1), Address::repeat_byte(2));
    w.repo
        .prepare_status_boot(seal(), Some([7; 32]), seller)
        .await
        .unwrap();
    w.repo
        .set_sandbox_id(seal(), "sb-seller".into(), Some(vec![2; 33]))
        .await
        .unwrap();
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    let old = w
        .repo
        .clear_container_binding(U256::from(5u64), buyer)
        .await
        .unwrap();
    assert_eq!(old.as_deref(), Some("sb-seller"));
    let d = row(&w).await;
    assert_eq!((d.sandbox_id, d.phase), (None, DeploymentPhase::Offline));
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    assert_eq!(calls_on(&w, "sb-seller", "admin_delete"), 1);
    assert_eq!(queued(&w).await, Vec::<String>::new());
}

#[tokio::test]
async fn a_sandbox_whose_delete_is_refused_is_stopped_meanwhile() {
    let w = world();
    after_boot(&w, Boot::Provisioned, Mint::Reverts);
    w.sandbox.admin_delete_fails.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("the mint is reverted");
    assert!(calls_on(&w, "mock-id", "stop_as_app") > 0);
    assert_eq!(queued(&w).await, vec!["mock-id"]);
}

struct RecordsThenHangs {
    inner: Arc<dyn RuntimeCreateRepo>,
    hang: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl RuntimeCreateRepo for RecordsThenHangs {
    async fn record(&self, r: &PendingRuntimeCreate) -> anyhow::Result<()> {
        self.inner.record(r).await?;
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn pending(&self) -> anyhow::Result<Vec<PendingRuntimeCreate>> {
        self.inner.pending().await
    }
    async fn has_pending(&self, s: SealId, g: i64) -> anyhow::Result<bool> {
        self.inner.has_pending(s, g).await
    }
    async fn mark_attempt(&self, r: &PendingRuntimeCreate) -> anyhow::Result<()> {
        self.inner.mark_attempt(r).await
    }
    async fn complete_key(&self, s: SealId, g: i64, b: &str) -> anyhow::Result<()> {
        self.inner.complete_key(s, g, b).await
    }
}

#[tokio::test]
async fn a_recorded_create_is_bound_after_the_deadline_and_gets_one_of_its_own() {
    for first in [true, false] {
        let mut w = world();
        let journal = Arc::new(RecordsThenHangs {
            inner: w.ctx.runtime_creates.clone(),
            hang: first.into(),
        });
        w.ctx.runtime_creates = journal.clone();
        if !first {
            jobs::run(&w.ctx, deploy()).await.unwrap();
            journal.hang.store(true, Ordering::SeqCst);
        }
        *w.sandbox.create_id.lock().unwrap() = "sb-late".into();
        let job = tokio::time::timeout(
            std::time::Duration::from_millis(400),
            jobs::run(&w.ctx, if first { deploy() } else { reset() }),
        )
        .await;
        assert!(job.is_err());
        *w.sandbox.sandbox_state.lock().unwrap() = Some("stopped".into());
        let now = Utc::now();
        provision_deadline::reconcile_provision_timeouts(
            w.repo.as_ref(),
            w.ctx.runtime_creates.as_ref(),
            w.ctx.sandbox.as_ref(),
            w.events.as_ref(),
            now + Duration::minutes(6),
        )
        .await;
        *w.sandbox.sandbox_state.lock().unwrap() = Some("started".into());
        jobs::recover_created_runtimes(&w.ctx).await.unwrap();
        let d = row(&w).await;
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-late"), "first={first}");
        assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
        assert!(d.provision_deadline.is_some());
        all_passes(&w, now + Duration::hours(1)).await;
        assert_eq!(calls_on(&w, "sb-late", "stop_as_app"), 1);
    }
}

#[tokio::test]
async fn a_reset_during_an_interrupted_deploy_finishes_it_and_keeps_the_data_until_then() {
    let w = world();
    after_boot(&w, Boot::Provisioned, Mint::IsStillAwaited);
    let job = tokio::time::timeout(
        std::time::Duration::from_millis(700),
        jobs::run(&w.ctx, deploy()),
    )
    .await;
    assert!(job.is_err());
    let d = row(&w).await;
    assert!(matches!(d.mint_stage, StageStatus::Submitted { .. }));
    assert!(d.i_data.iter().all(|a| !a.ciphertext.is_empty()) && !d.i_data.is_empty());
    *w.chain.on_receipt.lock().unwrap() = None;
    *w.sandbox.create_id.lock().unwrap() = "sb-reset".into();
    jobs::run(&w.ctx, reset()).await.unwrap();
    jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned("deploy")).await;
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    let d = row(&w).await;
    assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
    assert_eq!(d.sandbox_id.as_deref(), Some("sb-reset"));
    assert!(!d.agent_uri.is_empty());
    assert_eq!(calls_on(&w, "mock-id", "admin_delete"), 1);
}

#[tokio::test]
async fn a_reset_does_not_wait_for_the_storage_either() {
    let w = world();
    w.storage.lookup_fails.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let kept = w.first_data.kept_for(&[seal()]).await.unwrap();
    *w.sandbox.create_id.lock().unwrap() = "sb-reset".into();
    jobs::run(&w.ctx, reset()).await.unwrap();
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some("sb-reset"));
    assert_eq!(w.first_data.kept_for(&[seal()]).await.unwrap(), kept, "the new container finds it there");
}

fn mint_ends_after(w: &World, ms: u64, reverts: bool) {
    let chain = w.chain.clone();
    *w.chain.on_receipt.lock().unwrap() = Some(Arc::new(move |tx_hash| {
        let chain = chain.clone();
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            if !reverts {
                return None;
            }
            chain.seal_to_agent.lock().unwrap().remove(&seal());
            Some(Ok(ReceiptSummary {
                tx_hash,
                block_number: 0,
                success: false,
                agent_id: None,
            }))
        })
    }));
}

async fn one_order(
    fails: (bool, bool),
    create_ms: u64,
    end_ms: u64,
    kill_ms: Option<u64>,
) -> Vec<&'static str> {
    let w = world();
    w.sandbox.create_delay_ms.store(create_ms, Ordering::SeqCst);
    mint_ends_after(&w, end_ms, fails.0);
    w.chain.register_fails.store(fails.1, Ordering::SeqCst);
    let limit = std::time::Duration::from_millis(kill_ms.unwrap_or(5_000));
    let job = tokio::time::timeout(limit, jobs::run(&w.ctx, deploy())).await;
    if job.is_err() {
        jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned("deploy")).await;
    }
    let mut bad = Vec::new();
    let d = row(&w).await;
    let has_failed = d.storage_stage.is_failed() || d.mint_stage.is_failed();
    let boot = w.repo.boot_authorization(seal()).await.unwrap();
    if has_failed
        && (d.sandbox_id.is_some()
            || boot.is_some_and(|b| b.enabled)
            || d.provision_deadline.is_some()
            || !matches!(d.container_stage, StageStatus::NotStarted))
    {
        bad.push("a failed row holds something");
    }
    jobs::recover_created_runtimes(&w.ctx).await.unwrap();
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    let deleted = calls_on(&w, "mock-id", "admin_delete") > 0;
    let was_bound = w.repo.set_sandbox_id_calls.load(Ordering::SeqCst) > 0;
    let d = row(&w).await;
    if has_failed && was_bound && !deleted {
        bad.push("bound once, never deleted");
    }
    if !has_failed && deleted {
        bad.push("a sound identity lost its sandbox");
    }
    if !has_failed && job.is_ok() && d.sandbox_id.is_none() {
        bad.push("a sound identity has no sandbox");
    }
    bad
}

#[tokio::test(start_paused = true)]
async fn every_order_of_the_mint_its_receipt_and_the_create_keeps_the_rule() {
    let mut bad = Vec::new();
    for mint_reverts in [false, true] {
        for mint_fails in [false, true] {
            for create_ms in [0u64, 60] {
                for end_ms in [0u64, 20, 120] {
                    for kill_ms in [None, Some(40u64), Some(90), Some(200)] {
                        let fails = (mint_reverts, mint_fails);
                        for what in one_order(fails, create_ms, end_ms, kill_ms).await {
                            bad.push(format!(
                                "fails={fails:?} create={create_ms} end={end_ms} kill={kill_ms:?}: {what}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(bad, Vec::<String>::new());
}
